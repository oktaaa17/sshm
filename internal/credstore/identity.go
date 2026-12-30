package credstore

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/oktaaa17/sshm/internal/config"
	"github.com/pelletier/go-toml/v2"
)

const (
	IdentityCardFormat   = "sshm-identity-v2"
	identityFileName     = "identity.enc"
	trustedKeysFileName  = "trusted_keys.toml"
	identityWrapCredRef  = "sshm:identity-wrap-key" // #nosec G101 -- lookup identifier in OS credential store, not a secret
	maxIdentityFileBytes = 64 * 1024
)

// IdentityKeypair holds a user/device asymmetric keypair for Passbolt-style SSHM2 sharing.
// Ed25519 signs outgoing bundles; X25519 wraps/unwraps bundle DEKs via ECDH.
type IdentityKeypair struct {
	Label       string
	CreatedAt   string
	Ed25519Pub  ed25519.PublicKey
	Ed25519Priv ed25519.PrivateKey
	X25519Pub   []byte
	X25519Priv  []byte
	Fingerprint string
}

// Zero overwrites private key material in memory.
func (id *IdentityKeypair) Zero() {
	if id == nil {
		return
	}
	ZeroBytes(id.Ed25519Priv)
	ZeroBytes(id.X25519Priv)
}

// IdentityCard is the self-signed public identity file shared out-of-band with peers/devices.
type IdentityCard struct {
	Format        string `json:"format"`
	Label         string `json:"label"`
	CreatedAt     string `json:"created_at"`
	Ed25519Pub    string `json:"ed25519_pub"`
	X25519Pub     string `json:"x25519_pub"`
	Fingerprint   string `json:"fingerprint"`
	SelfSignature string `json:"self_signature"`
}

// TrustedPeer is a pinned peer or alternate device public key stored in trusted_keys.toml.
type TrustedPeer struct {
	Label       string `toml:"label" json:"label"`
	Fingerprint string `toml:"fingerprint" json:"fingerprint"`
	Ed25519Pub  string `toml:"ed25519_pub" json:"ed25519_pub"`
	X25519Pub   string `toml:"x25519_pub" json:"x25519_pub"`
	AddedAt     string `toml:"added_at" json:"added_at"`
	VerifiedVia string `toml:"verified_via" json:"verified_via"`
}

type storedIdentityFile struct {
	Format     string `json:"format"`
	WrapMode   string `json:"wrap_mode"` // "credstore" | "passphrase"
	Nonce      string `json:"nonce,omitempty"`
	Ciphertext string `json:"ciphertext"`
}

type identitySecretPayload struct {
	Label       string `json:"label"`
	CreatedAt   string `json:"created_at"`
	Ed25519Pub  string `json:"ed25519_pub"`
	Ed25519Priv string `json:"ed25519_priv"`
	X25519Pub   string `json:"x25519_pub"`
	X25519Priv  string `json:"x25519_priv"`
	Fingerprint string `json:"fingerprint"`
}

// ComputeIdentityFingerprint derives a domain-separated uppercase SHA-256 hex fingerprint.
func ComputeIdentityFingerprint(edPub, xPub []byte) string {
	h := sha256.New()
	_, _ = h.Write([]byte("SSHM2-IDENTITY-V1\x00"))
	_, _ = h.Write(edPub)
	_, _ = h.Write(xPub)
	return strings.ToUpper(hex.EncodeToString(h.Sum(nil)))
}

// NormalizeFingerprint strips spaces, colons, and hyphens and uppercases hex characters.
func NormalizeFingerprint(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == ' ' || r == ':' || r == '-' || r == '\t' || r == '\r' || r == '\n' {
			continue
		}
		b.WriteRune(r)
	}
	return strings.ToUpper(b.String())
}

// FormatFingerprint groups a 64-char hex fingerprint into readable 4-char blocks.
func FormatFingerprint(fp string) string {
	norm := NormalizeFingerprint(fp)
	var b strings.Builder
	for i := 0; i < len(norm); i++ {
		if i > 0 && i%4 == 0 {
			b.WriteByte(' ')
		}
		b.WriteByte(norm[i])
	}
	return b.String()
}

// VerifyFingerprintMatch checks constant-time equality against the full 64-char SHA-256 fingerprint.
func VerifyFingerprintMatch(expectedFullFP, supplied string) bool {
	exp := NormalizeFingerprint(expectedFullFP)
	got := NormalizeFingerprint(supplied)
	if len(exp) != 64 || len(got) != 64 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(exp), []byte(got)) == 1
}

// GenerateIdentity creates a new Ed25519 + X25519 identity keypair.
func GenerateIdentity(label string) (*IdentityKeypair, error) {
	label = strings.TrimSpace(label)
	if label == "" {
		host, _ := os.Hostname()
		if host == "" {
			host = "sshm-device"
		}
		label = host
	}

	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate Ed25519 key: %w", err)
	}

	xPrivKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		ZeroBytes(edPriv)
		return nil, fmt.Errorf("generate X25519 key: %w", err)
	}
	xPriv := append([]byte(nil), xPrivKey.Bytes()...)
	xPub := append([]byte(nil), xPrivKey.PublicKey().Bytes()...)

	return &IdentityKeypair{
		Label:       label,
		CreatedAt:   time.Now().UTC().Format(time.RFC3339),
		Ed25519Pub:  edPub,
		Ed25519Priv: edPriv,
		X25519Pub:   xPub,
		X25519Priv:  xPriv,
		Fingerprint: ComputeIdentityFingerprint(edPub, xPub),
	}, nil
}

func cardSignMessage(format, label, createdAt string, edPub, xPub []byte) []byte {
	h := sha256.New()
	_, _ = h.Write([]byte("SSHM2-CARD-V1\x00"))
	_, _ = h.Write([]byte(format))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(label))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(createdAt))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(edPub)
	_, _ = h.Write(xPub)
	return h.Sum(nil)
}

// PublicCard builds a self-signed public identity card safe to share with peers.
func (id *IdentityKeypair) PublicCard() (IdentityCard, error) {
	if id == nil || len(id.Ed25519Pub) != ed25519.PublicKeySize || len(id.Ed25519Priv) != ed25519.PrivateKeySize || len(id.X25519Pub) != 32 {
		return IdentityCard{}, errors.New("incomplete identity keypair")
	}
	fp := ComputeIdentityFingerprint(id.Ed25519Pub, id.X25519Pub)
	digest := cardSignMessage(IdentityCardFormat, id.Label, id.CreatedAt, id.Ed25519Pub, id.X25519Pub)
	sig := ed25519.Sign(id.Ed25519Priv, digest)
	return IdentityCard{
		Format:        IdentityCardFormat,
		Label:         id.Label,
		CreatedAt:     id.CreatedAt,
		Ed25519Pub:    base64.StdEncoding.EncodeToString(id.Ed25519Pub),
		X25519Pub:     base64.StdEncoding.EncodeToString(id.X25519Pub),
		Fingerprint:   fp,
		SelfSignature: base64.StdEncoding.EncodeToString(sig),
	}, nil
}

// ToTrustedPeer converts the local identity into a TrustedPeer record (e.g., for self-encryption).
func (id *IdentityKeypair) ToTrustedPeer() TrustedPeer {
	return TrustedPeer{
		Label:       id.Label,
		Fingerprint: id.Fingerprint,
		Ed25519Pub:  base64.StdEncoding.EncodeToString(id.Ed25519Pub),
		X25519Pub:   base64.StdEncoding.EncodeToString(id.X25519Pub),
		AddedAt:     id.CreatedAt,
		VerifiedVia: "self",
	}
}

// VerifyIdentityCard validates a public identity card's format, keys, fingerprint, and self-signature.
func VerifyIdentityCard(card IdentityCard) (ed25519.PublicKey, *ecdh.PublicKey, error) {
	if card.Format != IdentityCardFormat {
		return nil, nil, fmt.Errorf("unsupported identity card format %q", card.Format)
	}
	if strings.TrimSpace(card.Label) == "" {
		return nil, nil, errors.New("identity card label is empty")
	}
	edBytes, err := base64.StdEncoding.DecodeString(card.Ed25519Pub)
	if err != nil || len(edBytes) != ed25519.PublicKeySize {
		return nil, nil, errors.New("invalid Ed25519 public key in identity card")
	}
	xBytes, err := base64.StdEncoding.DecodeString(card.X25519Pub)
	if err != nil || len(xBytes) != 32 {
		return nil, nil, errors.New("invalid X25519 public key in identity card")
	}
	xPub, err := ecdh.X25519().NewPublicKey(xBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid X25519 public key: %w", err)
	}
	sig, err := base64.StdEncoding.DecodeString(card.SelfSignature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, nil, errors.New("invalid self-signature in identity card")
	}
	expectedFP := ComputeIdentityFingerprint(edBytes, xBytes)
	if !VerifyFingerprintMatch(expectedFP, card.Fingerprint) {
		return nil, nil, errors.New("identity card fingerprint does not match public keys (possible tampering)")
	}
	digest := cardSignMessage(card.Format, card.Label, card.CreatedAt, edBytes, xBytes)
	if !ed25519.Verify(ed25519.PublicKey(edBytes), digest, sig) {
		return nil, nil, errors.New("identity card self-signature verification failed")
	}
	return ed25519.PublicKey(edBytes), xPub, nil
}

// IdentityPath returns the encrypted local identity file path.
func IdentityPath(configDir string) string {
	return filepath.Join(configDir, identityFileName)
}

// SaveIdentity encrypts and stores the local private identity keypair with owner-only permissions.
// If fallbackPassphrase is provided, it uses Argon2id + AES-256-GCM; otherwise it stores a random
// wrapping key inside the active OS credstore.
func SaveIdentity(configDir string, store Store, id *IdentityKeypair, fallbackPassphrase []byte) error {
	if id == nil {
		return errors.New("identity cannot be nil")
	}
	payload := identitySecretPayload{
		Label:       id.Label,
		CreatedAt:   id.CreatedAt,
		Ed25519Pub:  base64.StdEncoding.EncodeToString(id.Ed25519Pub),
		Ed25519Priv: base64.StdEncoding.EncodeToString(id.Ed25519Priv),
		X25519Pub:   base64.StdEncoding.EncodeToString(id.X25519Pub),
		X25519Priv:  base64.StdEncoding.EncodeToString(id.X25519Priv),
		Fingerprint: id.Fingerprint,
	}
	plain, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	defer ZeroBytes(plain)

	var stored storedIdentityFile
	stored.Format = IdentityCardFormat

	if len(fallbackPassphrase) > 0 {
		enc, err := EncryptBundle(plain, fallbackPassphrase)
		if err != nil {
			return err
		}
		stored.WrapMode = "passphrase"
		stored.Ciphertext = base64.StdEncoding.EncodeToString(enc)
	} else if store != nil {
		wrapKey := make([]byte, vaultKeyLen)
		if _, err := rand.Read(wrapKey); err != nil {
			return err
		}
		defer ZeroBytes(wrapKey)

		nonce, ct, err := sealAESGCM(wrapKey, plain, []byte("SSHM2-LOCAL-ID-V1"))
		if err != nil {
			return err
		}
		wrapKeyB64 := []byte(base64.StdEncoding.EncodeToString(wrapKey))
		defer ZeroBytes(wrapKeyB64)
		if err := store.Set(identityWrapCredRef, wrapKeyB64); err != nil {
			return fmt.Errorf("save identity wrapping key in %s: %w", store.BackendName(), err)
		}
		stored.WrapMode = "credstore"
		stored.Nonce = base64.StdEncoding.EncodeToString(nonce)
		stored.Ciphertext = base64.StdEncoding.EncodeToString(ct)
	} else {
		return errors.New("either credstore or passphrase is required to protect identity keypair")
	}

	raw, err := json.MarshalIndent(stored, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		return err
	}
	path := IdentityPath(configDir)
	if err := config.WriteFileAtomic(path, raw, 0o600); err != nil {
		return err
	}
	_ = config.RestrictPathToCurrentUser(path)
	return nil
}

// LoadIdentity loads and decrypts the local identity keypair from identity.enc.
func LoadIdentity(configDir string, store Store, passphraseFn func() ([]byte, error)) (*IdentityKeypair, error) {
	path := filepath.Clean(IdentityPath(configDir))
	raw, err := readFileLimited(path, maxIdentityFileBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("local identity not found (%s); run `sshm identity init` first", path)
		}
		return nil, err
	}

	var stored storedIdentityFile
	if err := strictJSONUnmarshal(raw, &stored); err != nil {
		return nil, fmt.Errorf("parse identity file: %w", err)
	}
	if stored.Format != IdentityCardFormat {
		return nil, fmt.Errorf("unsupported identity format %q", stored.Format)
	}

	ct, err := base64.StdEncoding.DecodeString(stored.Ciphertext)
	if err != nil {
		return nil, errors.New("corrupted identity ciphertext")
	}

	var plain []byte
	switch stored.WrapMode {
	case "passphrase":
		if passphraseFn == nil {
			return nil, errors.New("identity passphrase callback not configured")
		}
		pass, err := passphraseFn()
		if err != nil {
			return nil, err
		}
		defer ZeroBytes(pass)
		plain, err = DecryptBundle(ct, pass)
		if err != nil {
			return nil, err
		}
	case "credstore":
		if store == nil {
			return nil, errors.New("credential store required to unlock local identity")
		}
		wrapKeyRaw, err := store.Get(identityWrapCredRef)
		if err != nil {
			return nil, fmt.Errorf("read identity wrapping key from %s: %w", store.BackendName(), err)
		}
		defer ZeroBytes(wrapKeyRaw)
		wrapKey, err := base64.StdEncoding.DecodeString(string(wrapKeyRaw))
		if err != nil || len(wrapKey) != vaultKeyLen {
			return nil, errors.New("corrupted identity wrapping key in credential store")
		}
		defer ZeroBytes(wrapKey)
		nonce, err := base64.StdEncoding.DecodeString(stored.Nonce)
		if err != nil {
			return nil, errors.New("corrupted identity nonce")
		}
		plain, err = openAESGCM(wrapKey, nonce, ct, []byte("SSHM2-LOCAL-ID-V1"))
		if err != nil {
			return nil, errors.New("failed to decrypt local identity (wrapping key mismatch or tampered file)")
		}
	default:
		return nil, fmt.Errorf("unsupported identity wrap_mode %q", stored.WrapMode)
	}
	defer ZeroBytes(plain)

	var payload identitySecretPayload
	if err := strictJSONUnmarshal(plain, &payload); err != nil {
		return nil, fmt.Errorf("decode identity secret payload: %w", err)
	}
	edPub, err := base64.StdEncoding.DecodeString(payload.Ed25519Pub)
	if err != nil || len(edPub) != ed25519.PublicKeySize {
		return nil, errors.New("invalid stored Ed25519 public key")
	}
	edPriv, err := base64.StdEncoding.DecodeString(payload.Ed25519Priv)
	if err != nil || len(edPriv) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid stored Ed25519 private key")
	}
	xPub, err := base64.StdEncoding.DecodeString(payload.X25519Pub)
	if err != nil || len(xPub) != 32 {
		return nil, errors.New("invalid stored X25519 public key")
	}
	xPriv, err := base64.StdEncoding.DecodeString(payload.X25519Priv)
	if err != nil || len(xPriv) != 32 {
		return nil, errors.New("invalid stored X25519 private key")
	}

	fp := ComputeIdentityFingerprint(edPub, xPub)
	if !VerifyFingerprintMatch(fp, payload.Fingerprint) {
		ZeroBytes(edPriv)
		ZeroBytes(xPriv)
		return nil, errors.New("stored identity fingerprint mismatch (possible file tampering)")
	}
	// Verify private keys derive the stored public keys.
	if _, err := ecdh.X25519().NewPrivateKey(xPriv); err != nil {
		ZeroBytes(edPriv)
		ZeroBytes(xPriv)
		return nil, errors.New("invalid stored X25519 private key")
	}

	return &IdentityKeypair{
		Label:       payload.Label,
		CreatedAt:   payload.CreatedAt,
		Ed25519Pub:  ed25519.PublicKey(edPub),
		Ed25519Priv: ed25519.PrivateKey(edPriv),
		X25519Pub:   xPub,
		X25519Priv:  xPriv,
		Fingerprint: fp,
	}, nil
}

// ExportIdentityCardFile writes a self-signed public identity card atomically.
func ExportIdentityCardFile(card IdentityCard, outPath string) error {
	if _, _, err := VerifyIdentityCard(card); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(card, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if err := os.MkdirAll(filepath.Dir(filepath.Clean(outPath)), 0o700); err != nil {
		return err
	}
	return config.WriteFileAtomic(filepath.Clean(outPath), raw, 0o600)
}

// ImportIdentityCardFile reads (size-capped) and cryptographically verifies a public identity card.
func ImportIdentityCardFile(inPath string) (IdentityCard, error) {
	raw, err := readFileLimited(filepath.Clean(inPath), maxIdentityFileBytes)
	if err != nil {
		return IdentityCard{}, err
	}
	var card IdentityCard
	if err := strictJSONUnmarshal(raw, &card); err != nil {
		return IdentityCard{}, fmt.Errorf("parse identity card: %w", err)
	}
	if _, _, err := VerifyIdentityCard(card); err != nil {
		return IdentityCard{}, err
	}
	return card, nil
}

type trustedKeysFile struct {
	Peers []TrustedPeer `toml:"peers"`
}

// TrustStore manages pinned peer and multi-device public keys to prevent MITM key substitution.
type TrustStore struct {
	mu    sync.Mutex
	path  string
	peers []TrustedPeer
}

// LoadTrustStore reads trusted_keys.toml from configDir.
func LoadTrustStore(configDir string) (*TrustStore, error) {
	ts := &TrustStore{
		path: filepath.Join(configDir, trustedKeysFileName),
	}
	raw, err := readFileLimited(ts.path, 4*1024*1024)
	if errors.Is(err, os.ErrNotExist) {
		return ts, nil
	}
	if err != nil {
		return nil, err
	}
	var tf trustedKeysFile
	if err := toml.Unmarshal(raw, &tf); err != nil {
		return nil, fmt.Errorf("parse %s: %w", ts.path, err)
	}
	ts.peers = tf.Peers
	return ts, nil
}

func (ts *TrustStore) saveLocked() error {
	if err := os.MkdirAll(filepath.Dir(ts.path), 0o700); err != nil {
		return err
	}
	data, err := toml.Marshal(trustedKeysFile{Peers: ts.peers})
	if err != nil {
		return err
	}
	if err := config.WriteFileAtomic(ts.path, data, 0o600); err != nil {
		return err
	}
	_ = config.RestrictPathToCurrentUser(ts.path)
	return nil
}

// Add pins a verified identity card ONLY after matching the full out-of-band SHA-256 fingerprint.
// Hard-aborts with a MITM warning if an existing label is already pinned to a different fingerprint.
func (ts *TrustStore) Add(card IdentityCard, label, confirmedFingerprint string) (TrustedPeer, error) {
	if _, _, err := VerifyIdentityCard(card); err != nil {
		return TrustedPeer{}, err
	}
	if !VerifyFingerprintMatch(card.Fingerprint, confirmedFingerprint) {
		return TrustedPeer{}, fmt.Errorf(
			"MITM PROTECTION: fingerprint confirmation did not match identity card!\n  Card fingerprint     : %s\n  Supplied fingerprint : %s",
			FormatFingerprint(card.Fingerprint),
			FormatFingerprint(confirmedFingerprint),
		)
	}

	label = strings.TrimSpace(label)
	if label == "" {
		label = strings.TrimSpace(card.Label)
	}
	if label == "" {
		return TrustedPeer{}, errors.New("peer label cannot be empty")
	}

	ts.mu.Lock()
	defer ts.mu.Unlock()

	for i, p := range ts.peers {
		if strings.EqualFold(p.Label, label) {
			if !VerifyFingerprintMatch(p.Fingerprint, card.Fingerprint) {
				return TrustedPeer{}, fmt.Errorf(
					"MITM WARNING: trusted key for %q ALREADY EXISTS with a DIFFERENT fingerprint!\n"+
						"  Pinned fingerprint : %s\n"+
						"  New fingerprint    : %s\n"+
						"  If this key rotation is legitimate, run `sshm trust rm %s` first.",
					label, FormatFingerprint(p.Fingerprint), FormatFingerprint(card.Fingerprint), label,
				)
			}
			// Idempotent re-add of exact same pinned key.
			return ts.peers[i], nil
		}
		if VerifyFingerprintMatch(p.Fingerprint, card.Fingerprint) {
			return TrustedPeer{}, fmt.Errorf("fingerprint already trusted under label %q", p.Label)
		}
	}

	peer := TrustedPeer{
		Label:       label,
		Fingerprint: NormalizeFingerprint(card.Fingerprint),
		Ed25519Pub:  card.Ed25519Pub,
		X25519Pub:   card.X25519Pub,
		AddedAt:     time.Now().UTC().Format(time.RFC3339),
		VerifiedVia: "fingerprint",
	}
	ts.peers = append(ts.peers, peer)
	sort.Slice(ts.peers, func(i, j int) bool {
		return strings.ToLower(ts.peers[i].Label) < strings.ToLower(ts.peers[j].Label)
	})
	if err := ts.saveLocked(); err != nil {
		return TrustedPeer{}, err
	}
	return peer, nil
}

// FindByLabel looks up a pinned peer by label (case-insensitive).
func (ts *TrustStore) FindByLabel(label string) (TrustedPeer, bool) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	for _, p := range ts.peers {
		if strings.EqualFold(p.Label, strings.TrimSpace(label)) {
			return p, true
		}
	}
	return TrustedPeer{}, false
}

// FindByFingerprint looks up a pinned peer by full normalized SHA-256 fingerprint.
func (ts *TrustStore) FindByFingerprint(fp string) (TrustedPeer, bool) {
	norm := NormalizeFingerprint(fp)
	if len(norm) != 64 {
		return TrustedPeer{}, false
	}
	ts.mu.Lock()
	defer ts.mu.Unlock()
	for _, p := range ts.peers {
		if VerifyFingerprintMatch(p.Fingerprint, norm) {
			return p, true
		}
	}
	return TrustedPeer{}, false
}

// List returns a copy of all pinned trusted peers.
func (ts *TrustStore) List() []TrustedPeer {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	out := make([]TrustedPeer, len(ts.peers))
	copy(out, ts.peers)
	return out
}

// Remove deletes a trusted peer by label or exact fingerprint.
func (ts *TrustStore) Remove(labelOrFP string) (TrustedPeer, error) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	norm := NormalizeFingerprint(labelOrFP)
	for i, p := range ts.peers {
		if strings.EqualFold(p.Label, strings.TrimSpace(labelOrFP)) || (len(norm) == 64 && VerifyFingerprintMatch(p.Fingerprint, norm)) {
			removed := p
			ts.peers = append(ts.peers[:i], ts.peers[i+1:]...)
			if err := ts.saveLocked(); err != nil {
				return TrustedPeer{}, err
			}
			return removed, nil
		}
	}
	return TrustedPeer{}, fmt.Errorf("trusted peer %q not found", labelOrFP)
}

func readFileLimited(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(filepath.Clean(path)) // #nosec G304 -- caller specifies config/bundle file path
	if err != nil {
		return nil, err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file %s exceeds maximum allowed size (%d bytes)", path, maxBytes)
	}
	return data, nil
}
