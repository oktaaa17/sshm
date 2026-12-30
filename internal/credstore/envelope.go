package credstore

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	EnvelopeMagic          = "SSHM2"
	EnvelopeModeAsymmetric = "asymmetric"
	EnvelopeModePassphrase = "passphrase"
	MaxBundleBytes         = 32 * 1024 * 1024 // 32 MiB hard DoS cap
	paddingBlockSize       = 4096
	maxClockSkew           = 15 * time.Minute
)

// RecipientEnvelope holds an ephemeral-static X25519 + HKDF-SHA256 wrapped DEK for one recipient.
type RecipientEnvelope struct {
	Fingerprint        string `json:"fingerprint"`
	EphemeralX25519Pub string `json:"ephemeral_x25519_pub"`
	HKDFSalt           string `json:"hkdf_salt"`
	WrapNonce          string `json:"wrap_nonce"`
	WrappedDEK         string `json:"wrapped_dek"`
}

// envelopeHeader contains all authenticated metadata (canonical JSON serialized without maps).
type envelopeHeader struct {
	Magic             string              `json:"magic"`
	Mode              string              `json:"mode"`
	BundleID          string              `json:"bundle_id"`
	CreatedAt         string              `json:"created_at"`
	ExpiresAt         string              `json:"expires_at,omitempty"`
	SenderLabel       string              `json:"sender_label,omitempty"`
	SenderFingerprint string              `json:"sender_fingerprint,omitempty"`
	Recipients        []RecipientEnvelope `json:"recipients,omitempty"`
	PassphraseSalt    string              `json:"passphrase_salt,omitempty"`
}

// SSHM2Envelope is the wire format for Passbolt-style encrypted & signed portable bundles.
type SSHM2Envelope struct {
	Magic             string              `json:"magic"`
	Mode              string              `json:"mode"`
	BundleID          string              `json:"bundle_id"`
	CreatedAt         string              `json:"created_at"`
	ExpiresAt         string              `json:"expires_at,omitempty"`
	SenderLabel       string              `json:"sender_label,omitempty"`
	SenderFingerprint string              `json:"sender_fingerprint,omitempty"`
	Recipients        []RecipientEnvelope `json:"recipients,omitempty"`
	PassphraseSalt    string              `json:"passphrase_salt,omitempty"`
	PayloadNonce      string              `json:"payload_nonce"`
	PayloadCiphertext string              `json:"payload_ciphertext"`
	Signature         string              `json:"signature,omitempty"`
}

// OpenOptions configures envelope verification policies.
type OpenOptions struct {
	AllowExpired    bool
	AllowUnsigned   bool // Only applies to passphrase cold-backup mode
	PassphraseFn    func() ([]byte, error)
	Now             time.Time
}

// OpenedEnvelope returns verified envelope metadata alongside decrypted plaintext (caller must zero Plaintext).
type OpenedEnvelope struct {
	Plaintext             []byte
	Mode                  string
	BundleID              string
	CreatedAt             time.Time
	ExpiresAt             time.Time
	SenderLabel           string
	SenderFingerprint     string
	RecipientFingerprints []string
	Signed                bool
}

func sealAESGCM(key, plaintext, aad []byte) (nonce, ciphertext []byte, err error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	ciphertext = gcm.Seal(nil, nonce, plaintext, aad)
	return nonce, ciphertext, nil
}

func openAESGCM(key, nonce, ciphertext, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, errors.New("invalid GCM nonce length")
	}
	return gcm.Open(nil, nonce, ciphertext, aad)
}

func padPlaintext(plain []byte) []byte {
	total := 4 + len(plain)
	rem := total % paddingBlockSize
	if rem != 0 {
		total += paddingBlockSize - rem
	}
	buf := make([]byte, total)
	binary.BigEndian.PutUint32(buf[:4], uint32(len(plain))) // #nosec G115 -- bounded by MaxBundleBytes (32 MiB)
	copy(buf[4:], plain)
	return buf
}

func unpadPlaintext(padded []byte) ([]byte, error) {
	if len(padded) < 4 || len(padded)%paddingBlockSize != 0 {
		return nil, errors.New("invalid padded payload length")
	}
	n := binary.BigEndian.Uint32(padded[:4])
	if int64(n) > int64(len(padded)-4) {
		return nil, errors.New("corrupted plaintext length prefix")
	}
	for _, b := range padded[4+n:] {
		if b != 0 {
			return nil, errors.New("corrupted plaintext padding bytes")
		}
	}
	out := make([]byte, n)
	copy(out, padded[4:4+n])
	return out, nil
}

func (e *SSHM2Envelope) canonicalHeader() ([]byte, error) {
	hdr := envelopeHeader{
		Magic:             e.Magic,
		Mode:              e.Mode,
		BundleID:          e.BundleID,
		CreatedAt:         e.CreatedAt,
		ExpiresAt:         e.ExpiresAt,
		SenderLabel:       e.SenderLabel,
		SenderFingerprint: e.SenderFingerprint,
		Recipients:        e.Recipients,
		PassphraseSalt:    e.PassphraseSalt,
	}
	return json.Marshal(hdr)
}

func computeSignatureDigest(headerCanonical, nonce, ciphertext []byte) [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte("SSHM2-SIG-V1\x00"))
	_, _ = h.Write(headerCanonical)
	_, _ = h.Write(nonce)
	_, _ = h.Write(ciphertext)
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum
}

func wrapAAD(bundleID, senderFP, recipFP string) []byte {
	return []byte("SSHM2-WRAP-AAD-V1\x00" + bundleID + "\x00" + senderFP + "\x00" + recipFP)
}

func deriveWrapKey(shared, salt, ephemPub, recipPub []byte) ([]byte, error) {
	info := make([]byte, 0, len("SSHM2-DEK-WRAP-V1\x00")+len(ephemPub)+len(recipPub))
	info = append(info, []byte("SSHM2-DEK-WRAP-V1\x00")...)
	info = append(info, ephemPub...)
	info = append(info, recipPub...)
	return hkdf.Key(sha256.New, shared, salt, string(info), vaultKeyLen)
}

func newBundleID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

// SealAsymmetric encrypts plaintext to 1..N trusted recipients (X25519 + HKDF-SHA256 + AES-256-GCM)
// and signs the canonical header + nonce + ciphertext with sender's Ed25519 private key.
func SealAsymmetric(sender *IdentityKeypair, recipients []TrustedPeer, plaintext []byte, bundleID string, now time.Time, ttl time.Duration) ([]byte, string, error) {
	if sender == nil || len(sender.Ed25519Priv) != ed25519.PrivateKeySize {
		return nil, "", errors.New("sender identity keypair is required")
	}
	if len(recipients) == 0 {
		return nil, "", errors.New("at least one recipient is required")
	}
	if len(plaintext) > MaxBundleBytes-1024*1024 {
		return nil, "", errors.New("bundle plaintext exceeds maximum allowed size")
	}
	if bundleID == "" {
		var err error
		bundleID, err = newBundleID()
		if err != nil {
			return nil, "", err
		}
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	// Deduplicate and sort recipients ascending by fingerprint for deterministic canonicalization.
	dedup := make(map[string]TrustedPeer, len(recipients))
	for _, r := range recipients {
		fp := NormalizeFingerprint(r.Fingerprint)
		if len(fp) != 64 {
			return nil, "", fmt.Errorf("invalid recipient fingerprint for %q", r.Label)
		}
		dedup[fp] = r
	}
	sortedFPs := make([]string, 0, len(dedup))
	for fp := range dedup {
		sortedFPs = append(sortedFPs, fp)
	}
	sort.Strings(sortedFPs)

	dek := make([]byte, vaultKeyLen)
	if _, err := rand.Read(dek); err != nil {
		return nil, "", err
	}
	defer ZeroBytes(dek)

	wrappedRecips := make([]RecipientEnvelope, 0, len(sortedFPs))
	for _, fp := range sortedFPs {
		peer := dedup[fp]
		recipPubBytes, err := base64.StdEncoding.DecodeString(peer.X25519Pub)
		if err != nil || len(recipPubBytes) != 32 {
			return nil, "", fmt.Errorf("invalid X25519 public key for recipient %q", peer.Label)
		}
		recipPub, err := ecdh.X25519().NewPublicKey(recipPubBytes)
		if err != nil {
			return nil, "", fmt.Errorf("parse X25519 key for recipient %q: %w", peer.Label, err)
		}
		ephemPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, "", err
		}
		ephemPubBytes := ephemPriv.PublicKey().Bytes()
		shared, err := ephemPriv.ECDH(recipPub)
		ephemRaw := ephemPriv.Bytes()
		ZeroBytes(ephemRaw)
		if err != nil {
			return nil, "", fmt.Errorf("ECDH wrap failed for %q: %w", peer.Label, err)
		}

		salt := make([]byte, 32)
		if _, err := rand.Read(salt); err != nil {
			ZeroBytes(shared)
			return nil, "", err
		}
		wrapKey, err := deriveWrapKey(shared, salt, ephemPubBytes, recipPubBytes)
		ZeroBytes(shared)
		if err != nil {
			return nil, "", err
		}
		aad := wrapAAD(bundleID, sender.Fingerprint, fp)
		wrapNonce, wrappedDEK, err := sealAESGCM(wrapKey, dek, aad)
		ZeroBytes(wrapKey)
		if err != nil {
			return nil, "", err
		}

		wrappedRecips = append(wrappedRecips, RecipientEnvelope{
			Fingerprint:        fp,
			EphemeralX25519Pub: base64.StdEncoding.EncodeToString(ephemPubBytes),
			HKDFSalt:           base64.StdEncoding.EncodeToString(salt),
			WrapNonce:          base64.StdEncoding.EncodeToString(wrapNonce),
			WrappedDEK:         base64.StdEncoding.EncodeToString(wrappedDEK),
		})
	}

	expiresAt := ""
	if ttl > 0 {
		expiresAt = now.Add(ttl).Format(time.RFC3339)
	}

	env := SSHM2Envelope{
		Magic:             EnvelopeMagic,
		Mode:              EnvelopeModeAsymmetric,
		BundleID:          bundleID,
		CreatedAt:         now.Format(time.RFC3339),
		ExpiresAt:         expiresAt,
		SenderLabel:       sender.Label,
		SenderFingerprint: sender.Fingerprint,
		Recipients:        wrappedRecips,
	}

	hdrBytes, err := env.canonicalHeader()
	if err != nil {
		return nil, "", err
	}
	padded := padPlaintext(plaintext)
	defer ZeroBytes(padded)

	payloadNonce, payloadCT, err := sealAESGCM(dek, padded, hdrBytes)
	if err != nil {
		return nil, "", err
	}

	digest := computeSignatureDigest(hdrBytes, payloadNonce, payloadCT)
	sig := ed25519.Sign(sender.Ed25519Priv, digest[:])

	env.PayloadNonce = base64.StdEncoding.EncodeToString(payloadNonce)
	env.PayloadCiphertext = base64.StdEncoding.EncodeToString(payloadCT)
	env.Signature = base64.StdEncoding.EncodeToString(sig)

	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return nil, "", err
	}
	if len(out) > MaxBundleBytes {
		return nil, "", fmt.Errorf("encoded bundle exceeds %d byte cap", MaxBundleBytes)
	}
	return out, bundleID, nil
}

// SealPassphrase creates a cold-backup SSHM2 passphrase-encrypted envelope (Argon2id + AES-256-GCM),
// optionally signed by sender's Ed25519 private key for anti-tampering authenticity.
func SealPassphrase(passphrase []byte, signer *IdentityKeypair, plaintext []byte, bundleID string, now time.Time, ttl time.Duration) ([]byte, string, error) {
	if len(passphrase) == 0 {
		return nil, "", errors.New("passphrase cannot be empty")
	}
	if len(plaintext) > MaxBundleBytes-1024*1024 {
		return nil, "", errors.New("bundle plaintext exceeds maximum allowed size")
	}
	if bundleID == "" {
		var err error
		bundleID, err = newBundleID()
		if err != nil {
			return nil, "", err
		}
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	salt := make([]byte, vaultSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, "", err
	}
	key := argon2.IDKey(passphrase, salt, 3, 64*1024, 4, vaultKeyLen)
	defer ZeroBytes(key)

	expiresAt := ""
	if ttl > 0 {
		expiresAt = now.Add(ttl).Format(time.RFC3339)
	}
	env := SSHM2Envelope{
		Magic:          EnvelopeMagic,
		Mode:           EnvelopeModePassphrase,
		BundleID:       bundleID,
		CreatedAt:      now.Format(time.RFC3339),
		ExpiresAt:      expiresAt,
		PassphraseSalt: base64.StdEncoding.EncodeToString(salt),
	}
	if signer != nil && len(signer.Ed25519Priv) == ed25519.PrivateKeySize {
		env.SenderLabel = signer.Label
		env.SenderFingerprint = signer.Fingerprint
	}

	hdrBytes, err := env.canonicalHeader()
	if err != nil {
		return nil, "", err
	}
	padded := padPlaintext(plaintext)
	defer ZeroBytes(padded)

	payloadNonce, payloadCT, err := sealAESGCM(key, padded, hdrBytes)
	if err != nil {
		return nil, "", err
	}
	env.PayloadNonce = base64.StdEncoding.EncodeToString(payloadNonce)
	env.PayloadCiphertext = base64.StdEncoding.EncodeToString(payloadCT)

	if signer != nil && len(signer.Ed25519Priv) == ed25519.PrivateKeySize {
		digest := computeSignatureDigest(hdrBytes, payloadNonce, payloadCT)
		sig := ed25519.Sign(signer.Ed25519Priv, digest[:])
		env.Signature = base64.StdEncoding.EncodeToString(sig)
	}

	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return nil, "", err
	}
	if len(out) > MaxBundleBytes {
		return nil, "", fmt.Errorf("encoded bundle exceeds %d byte cap", MaxBundleBytes)
	}
	return out, bundleID, nil
}

// PeekEnvelopeMode returns "SSHM2:asymmetric", "SSHM2:passphrase", or "SSHM1" without decrypting.
func PeekEnvelopeMode(blob []byte) string {
	if bytes.HasPrefix(blob, []byte(vaultMagic)) {
		return vaultMagic
	}
	var head struct {
		Magic string `json:"magic"`
		Mode  string `json:"mode"`
	}
	if err := json.Unmarshal(blob, &head); err == nil && head.Magic == EnvelopeMagic {
		return EnvelopeMagic + ":" + head.Mode
	}
	return "unknown"
}

// OpenEnvelope verifies signature against pinned trusted keys BEFORE decrypting, enforces expiry,
// unwraps the DEK (asymmetric) or derives via Argon2id (passphrase), and returns verified plaintext.
func OpenEnvelope(blob []byte, recipient *IdentityKeypair, trust *TrustStore, opts OpenOptions) (OpenedEnvelope, error) {
	if len(blob) > MaxBundleBytes {
		return OpenedEnvelope{}, fmt.Errorf("bundle exceeds maximum allowed size (%d bytes)", MaxBundleBytes)
	}
	var env SSHM2Envelope
	if err := strictJSONUnmarshal(blob, &env); err != nil {
		return OpenedEnvelope{}, fmt.Errorf("invalid SSHM2 envelope: %w", err)
	}
	if env.Magic != EnvelopeMagic {
		return OpenedEnvelope{}, fmt.Errorf("unsupported envelope magic %q", env.Magic)
	}
	if strings.TrimSpace(env.BundleID) == "" {
		return OpenedEnvelope{}, errors.New("missing bundle_id in envelope")
	}

	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	createdAt, err := time.Parse(time.RFC3339, env.CreatedAt)
	if err != nil {
		return OpenedEnvelope{}, fmt.Errorf("invalid created_at timestamp: %w", err)
	}
	if createdAt.After(now.Add(maxClockSkew)) {
		return OpenedEnvelope{}, fmt.Errorf("bundle created_at (%s) is too far in the future", env.CreatedAt)
	}
	var expiresAt time.Time
	if env.ExpiresAt != "" {
		expiresAt, err = time.Parse(time.RFC3339, env.ExpiresAt)
		if err != nil {
			return OpenedEnvelope{}, fmt.Errorf("invalid expires_at timestamp: %w", err)
		}
		if !opts.AllowExpired && now.After(expiresAt) {
			return OpenedEnvelope{}, fmt.Errorf("bundle expired at %s (pass --allow-expired only if intended)", env.ExpiresAt)
		}
	}

	hdrBytes, err := env.canonicalHeader()
	if err != nil {
		return OpenedEnvelope{}, err
	}
	payloadNonce, err := base64.StdEncoding.DecodeString(env.PayloadNonce)
	if err != nil {
		return OpenedEnvelope{}, errors.New("invalid payload_nonce encoding")
	}
	payloadCT, err := base64.StdEncoding.DecodeString(env.PayloadCiphertext)
	if err != nil {
		return OpenedEnvelope{}, errors.New("invalid payload_ciphertext encoding")
	}

	switch env.Mode {
	case EnvelopeModeAsymmetric:
		return openAsymmetricLocked(env, hdrBytes, payloadNonce, payloadCT, createdAt, expiresAt, recipient, trust)
	case EnvelopeModePassphrase:
		return openPassphraseLocked(env, hdrBytes, payloadNonce, payloadCT, createdAt, expiresAt, recipient, trust, opts)
	default:
		return OpenedEnvelope{}, fmt.Errorf("unsupported SSHM2 mode %q", env.Mode)
	}
}

func resolvePinnedSender(fp string, self *IdentityKeypair, trust *TrustStore) (ed25519.PublicKey, string, error) {
	norm := NormalizeFingerprint(fp)
	if len(norm) != 64 {
		return nil, "", errors.New("invalid sender fingerprint in envelope")
	}
	if self != nil && VerifyFingerprintMatch(self.Fingerprint, norm) {
		return self.Ed25519Pub, self.Label, nil
	}
	if trust != nil {
		if peer, ok := trust.FindByFingerprint(norm); ok {
			pubBytes, err := base64.StdEncoding.DecodeString(peer.Ed25519Pub)
			if err != nil || len(pubBytes) != ed25519.PublicKeySize {
				return nil, "", fmt.Errorf("corrupted pinned Ed25519 key for %q", peer.Label)
			}
			return ed25519.PublicKey(pubBytes), peer.Label, nil
		}
	}
	return nil, "", fmt.Errorf("MITM PROTECTION: untrusted sender fingerprint %s (verify out-of-band and run `sshm trust add`)", FormatFingerprint(norm))
}

func openAsymmetricLocked(
	env SSHM2Envelope,
	hdrBytes, payloadNonce, payloadCT []byte,
	createdAt, expiresAt time.Time,
	recipient *IdentityKeypair,
	trust *TrustStore,
) (OpenedEnvelope, error) {
	if recipient == nil || len(recipient.X25519Priv) != 32 {
		return OpenedEnvelope{}, errors.New("local recipient identity required to decrypt asymmetric bundle")
	}
	if len(env.Recipients) == 0 {
		return OpenedEnvelope{}, errors.New("envelope contains no recipient entries")
	}

	// Reject unsorted or duplicate recipients before trusting canonical header.
	recipFPs := make([]string, len(env.Recipients))
	for i, r := range env.Recipients {
		fp := NormalizeFingerprint(r.Fingerprint)
		if len(fp) != 64 {
			return OpenedEnvelope{}, errors.New("invalid recipient fingerprint in envelope")
		}
		if i > 0 && fp <= recipFPs[i-1] {
			return OpenedEnvelope{}, errors.New("non-canonical recipient ordering or duplicate recipient in envelope")
		}
		recipFPs[i] = fp
	}

	// 1. Verify sender Ed25519 signature against PINNED public key BEFORE decrypting or unwrapping!
	senderPub, pinnedLabel, err := resolvePinnedSender(env.SenderFingerprint, recipient, trust)
	if err != nil {
		return OpenedEnvelope{}, err
	}
	sig, err := base64.StdEncoding.DecodeString(env.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return OpenedEnvelope{}, errors.New("missing or malformed sender signature")
	}
	digest := computeSignatureDigest(hdrBytes, payloadNonce, payloadCT)
	if !ed25519.Verify(senderPub, digest[:], sig) {
		return OpenedEnvelope{}, errors.New("MITM WARNING: bundle signature verification FAILED (tampered bundle or forged sender)")
	}

	// 2. Locate local recipient entry and unwrap DEK using X25519 + HKDF-SHA256.
	var match *RecipientEnvelope
	for i := range env.Recipients {
		if VerifyFingerprintMatch(recipFPs[i], recipient.Fingerprint) {
			match = &env.Recipients[i]
			break
		}
	}
	if match == nil {
		return OpenedEnvelope{}, fmt.Errorf("this device (%s) is not a recipient of this bundle", FormatFingerprint(recipient.Fingerprint[:16]))
	}

	ephemPubBytes, err := base64.StdEncoding.DecodeString(match.EphemeralX25519Pub)
	if err != nil || len(ephemPubBytes) != 32 {
		return OpenedEnvelope{}, errors.New("invalid ephemeral X25519 public key")
	}
	ephemPub, err := ecdh.X25519().NewPublicKey(ephemPubBytes)
	if err != nil {
		return OpenedEnvelope{}, errors.New("malformed ephemeral X25519 public key")
	}
	salt, err := base64.StdEncoding.DecodeString(match.HKDFSalt)
	if err != nil || len(salt) != 32 {
		return OpenedEnvelope{}, errors.New("invalid HKDF salt")
	}
	wrapNonce, err := base64.StdEncoding.DecodeString(match.WrapNonce)
	if err != nil {
		return OpenedEnvelope{}, errors.New("invalid wrap_nonce")
	}
	wrappedDEK, err := base64.StdEncoding.DecodeString(match.WrappedDEK)
	if err != nil {
		return OpenedEnvelope{}, errors.New("invalid wrapped_dek")
	}

	recipPriv, err := ecdh.X25519().NewPrivateKey(recipient.X25519Priv)
	if err != nil {
		return OpenedEnvelope{}, errors.New("invalid local X25519 private key")
	}
	shared, err := recipPriv.ECDH(ephemPub)
	if err != nil {
		return OpenedEnvelope{}, errors.New("ECDH key agreement failed")
	}
	wrapKey, err := deriveWrapKey(shared, salt, ephemPubBytes, recipient.X25519Pub)
	ZeroBytes(shared)
	if err != nil {
		return OpenedEnvelope{}, err
	}
	aad := wrapAAD(env.BundleID, NormalizeFingerprint(env.SenderFingerprint), recipient.Fingerprint)
	dek, err := openAESGCM(wrapKey, wrapNonce, wrappedDEK, aad)
	ZeroBytes(wrapKey)
	if err != nil {
		return OpenedEnvelope{}, errors.New("failed to unwrap bundle encryption key")
	}
	defer ZeroBytes(dek)

	// 3. Decrypt & unpad payload using headerCanonical as AAD.
	padded, err := openAESGCM(dek, payloadNonce, payloadCT, hdrBytes)
	if err != nil {
		return OpenedEnvelope{}, errors.New("failed to decrypt bundle payload")
	}
	defer ZeroBytes(padded)

	plain, err := unpadPlaintext(padded)
	if err != nil {
		return OpenedEnvelope{}, err
	}

	return OpenedEnvelope{
		Plaintext:             plain,
		Mode:                  env.Mode,
		BundleID:              env.BundleID,
		CreatedAt:             createdAt,
		ExpiresAt:             expiresAt,
		SenderLabel:           pinnedLabel,
		SenderFingerprint:     NormalizeFingerprint(env.SenderFingerprint),
		RecipientFingerprints: recipFPs,
		Signed:                true,
	}, nil
}

func openPassphraseLocked(
	env SSHM2Envelope,
	hdrBytes, payloadNonce, payloadCT []byte,
	createdAt, expiresAt time.Time,
	recipient *IdentityKeypair,
	trust *TrustStore,
	opts OpenOptions,
) (OpenedEnvelope, error) {
	signed := false
	senderLabel := env.SenderLabel
	senderFP := NormalizeFingerprint(env.SenderFingerprint)

	if env.Signature != "" {
		senderPub, pinnedLabel, err := resolvePinnedSender(senderFP, recipient, trust)
		if err != nil {
			return OpenedEnvelope{}, err
		}
		sig, err := base64.StdEncoding.DecodeString(env.Signature)
		if err != nil || len(sig) != ed25519.SignatureSize {
			return OpenedEnvelope{}, errors.New("missing or malformed sender signature")
		}
		digest := computeSignatureDigest(hdrBytes, payloadNonce, payloadCT)
		if !ed25519.Verify(senderPub, digest[:], sig) {
			return OpenedEnvelope{}, errors.New("MITM WARNING: signed passphrase bundle signature verification FAILED")
		}
		signed = true
		senderLabel = pinnedLabel
	} else if !opts.AllowUnsigned {
		return OpenedEnvelope{}, errors.New("passphrase bundle is unsigned (pass --allow-unsigned to accept unauthenticated cold backup)")
	}

	if opts.PassphraseFn == nil {
		return OpenedEnvelope{}, errors.New("passphrase required to decrypt passphrase-mode bundle")
	}
	salt, err := base64.StdEncoding.DecodeString(env.PassphraseSalt)
	if err != nil || len(salt) != vaultSaltLen {
		return OpenedEnvelope{}, errors.New("invalid passphrase salt")
	}
	pass, err := opts.PassphraseFn()
	if err != nil {
		return OpenedEnvelope{}, err
	}
	defer ZeroBytes(pass)

	key := argon2.IDKey(pass, salt, 3, 64*1024, 4, vaultKeyLen)
	defer ZeroBytes(key)

	padded, err := openAESGCM(key, payloadNonce, payloadCT, hdrBytes)
	if err != nil {
		return OpenedEnvelope{}, errors.New("decryption failed (wrong passphrase or corrupted bundle)")
	}
	defer ZeroBytes(padded)

	plain, err := unpadPlaintext(padded)
	if err != nil {
		return OpenedEnvelope{}, err
	}

	return OpenedEnvelope{
		Plaintext:         plain,
		Mode:              env.Mode,
		BundleID:          env.BundleID,
		CreatedAt:         createdAt,
		ExpiresAt:         expiresAt,
		SenderLabel:       senderLabel,
		SenderFingerprint: senderFP,
		Signed:            signed,
	}, nil
}

func strictJSONUnmarshal(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	// Reject trailing garbage after JSON object.
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing data after JSON document")
	}
	return nil
}
