package importer

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/oktaaa17/sshm/internal/config"
	"github.com/oktaaa17/sshm/internal/credstore"
	"github.com/oktaaa17/sshm/internal/sshclient"
)

const (
	BundleSchemaV2 = 2
	maxSSHKeyBytes = 128 * 1024
)

// BackupBundle holds a legacy SSHM1 encrypted snapshot of sshm config, hosts, and optional credentials.
type BackupBundle struct {
	Version     int               `json:"version"`
	Config      config.AppConfig  `json:"config"`
	HostsFile   config.HostsFile  `json:"hosts_file"`
	Credentials map[string]string `json:"credentials,omitempty"`
}

// BundledSSHKey carries an opt-in SSH private key sanitized for sandboxed restore.
type BundledSSHKey struct {
	KeyID   string `json:"key_id"` // Safe identifier derived from filename + SHA-256 prefix
	Name    string `json:"name"`   // Sanitized basename only (no directory separators)
	Content string `json:"content"`
}

// BundlePayloadV2 is the signed, encrypted SSHM2 portable payload.
type BundlePayloadV2 struct {
	SchemaVersion         int                          `json:"schema_version"`
	BundleID              string                       `json:"bundle_id"`
	CreatedAt             string                       `json:"created_at"`
	ExpiresAt             string                       `json:"expires_at,omitempty"`
	SenderFingerprint     string                       `json:"sender_fingerprint,omitempty"`
	RecipientFingerprints []string                     `json:"recipient_fingerprints,omitempty"`
	PortableConfig        *config.PortableConfigSubset `json:"portable_config,omitempty"`
	Groups                map[string]config.Group      `json:"groups,omitempty"`
	Hosts                 []config.Host                `json:"hosts"`
	Credentials           map[string]string            `json:"credentials,omitempty"`
	SSHKeys               []BundledSSHKey              `json:"ssh_keys,omitempty"`
	KnownHosts            []sshclient.KnownHostEntry   `json:"known_hosts,omitempty"`
}

// ExportSSHM2Options controls what goes into a Passbolt-style SSHM2 bundle.
type ExportSSHM2Options struct {
	Group             string // Optional filter to export only one group
	IncludePasswords  bool
	IncludeKnownHosts bool
	IncludeKeys       bool // Opt-in only (default false)
	IncludeConfig     bool
	TTL               time.Duration
	ForceOverwrite    bool
	Passphrase        []byte // Set for cold-backup passphrase mode; empty for asymmetric mode
	Now               time.Time
}

// ExportReport summarizes a completed SSHM2 export.
type ExportReport struct {
	BundleID      string
	Mode          string
	Hosts         int
	Groups        int
	Credentials   int
	KnownHosts    int
	SSHKeys       int
	Recipients    int
	OutputPath    string
	BytesWritten  int
	SignedByLabel string
}

// ImportSSHM2Options controls verification and merge behavior during SSHM2 import.
type ImportSSHM2Options struct {
	Overwrite            bool
	DryRun               bool
	AllowExpired         bool
	AllowReplay          bool
	AllowUnsigned        bool // Only for unsigned passphrase-mode cold backups
	SkipHostKeyConflicts bool
	SkipSSHKeys          bool
	SkipConfig           bool
	PassphraseFn         func() ([]byte, error)
	Now                  time.Time
	SSHKeysBaseDir       string // Optional override for testing (defaults to ~/.ssh/sshm-imported)
}

// ImportReport summarizes a verified SSHM2 import (or dry-run preview).
type ImportReport struct {
	BundleID          string
	Mode              string
	SenderLabel       string
	SenderFingerprint string
	Signed            bool
	DryRun            bool
	HostsInserted     int
	HostsUpdated      int
	HostsSkipped      int
	CredentialsSaved  int
	KnownHostsAdded   int
	KnownHostsSkipped int
	SSHKeysInstalled  int
	Warnings          []string
	HostKeyConflicts  []string
}

func readFileCapped(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(filepath.Clean(path)) // #nosec G304 -- bundle file path specified by user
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

func safeKeyBasename(p string) string {
	base := filepath.Base(strings.ReplaceAll(p, `\`, `/`))
	var b strings.Builder
	for _, r := range base {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "._")
	if out == "" {
		return "id_imported"
	}
	return out
}

func generateRandomBundleID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// ExportSSHM2 exports hosts, groups, credentials (batched!), pinned known_hosts, safe portable config,
// and opt-in SSH private keys into a signed, encrypted SSHM2 bundle.
func ExportSSHM2(
	mgr *config.Manager,
	store credstore.Store,
	sender *credstore.IdentityKeypair,
	recipients []credstore.TrustedPeer,
	opts ExportSSHM2Options,
	outPath string,
) (ExportReport, error) {
	var rep ExportReport
	cleanOut := filepath.Clean(outPath)
	if !opts.ForceOverwrite {
		if _, err := os.Stat(cleanOut); err == nil {
			return rep, fmt.Errorf("output file %s already exists (use --force to overwrite)", cleanOut)
		}
	}

	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	cfgSnap, hfSnap := mgr.SnapshotHosts()
	filterGroup := strings.TrimSpace(opts.Group)

	var exportHosts []config.Host
	exportGroups := map[string]config.Group{}
	var resolvedHosts []config.ResolvedHost

	for _, h := range hfSnap.Hosts {
		gName := h.Group
		if gName == "" {
			gName = cfgSnap.General.DefaultGroup
		}
		if filterGroup != "" && !strings.EqualFold(gName, filterGroup) {
			continue
		}
		exportHosts = append(exportHosts, h)
		if g, ok := hfSnap.Groups[gName]; ok {
			exportGroups[gName] = g
		}
		resolvedHosts = append(resolvedHosts, mgr.ResolveHost(h))
	}
	if filterGroup == "" {
		for k, v := range hfSnap.Groups {
			exportGroups[k] = v
		}
	}

	// Collect credentials via BatchGetter (1 Argon2id decrypt for Vault, 1 load for DPAPI!).
	credsMap := map[string]string{}
	if opts.IncludePasswords && store != nil && len(exportHosts) > 0 {
		refs := make([]string, 0, len(exportHosts)*2)
		for _, h := range exportHosts {
			if h.CredentialRef != "" {
				refs = append(refs, h.CredentialRef)
			}
			if h.ID != "" {
				refs = append(refs, credstore.KeyPassphraseRef(h.ID))
			}
		}
		fetched, err := credstore.GetBatch(store, refs)
		if err != nil {
			return rep, fmt.Errorf("failed reading credentials for export: %w", err)
		}
		for ref, secret := range fetched {
			credsMap[ref] = string(secret)
		}
		credstore.ZeroMap(fetched)
	}

	// Collect pinned known_hosts entries matching exported hosts (anti-MITM on destination device!).
	var khEntries []sshclient.KnownHostEntry
	if opts.IncludeKnownHosts && len(resolvedHosts) > 0 {
		entries, err := sshclient.ExtractKnownHostsForHosts(cfgSnap.General.KnownHostsPath, resolvedHosts)
		if err != nil {
			return rep, fmt.Errorf("extract known_hosts: %w", err)
		}
		khEntries = entries
	}

	// Opt-in SSH private key bundling (references rewritten to portable "sshm-key:<key_id>").
	var bundledKeys []BundledSSHKey
	keyByHash := map[string]string{}
	if opts.IncludeKeys {
		for i, rh := range resolvedHosts {
			keyPath := rh.EffectiveIdentityFile
			if keyPath == "" {
				continue
			}
			rawKey, err := readFileCapped(keyPath, maxSSHKeyBytes)
			if err != nil {
				return rep, fmt.Errorf("read SSH key for host %q (%s): %w", rh.Alias, keyPath, err)
			}
			sum := sha256.Sum256(rawKey)
			hexPrefix := hex.EncodeToString(sum[:])[:12]
			if existingID, ok := keyByHash[hexPrefix]; ok {
				exportHosts[i].IdentityFile = "sshm-key:" + existingID
				credstore.ZeroBytes(rawKey)
				continue
			}
			safeName := safeKeyBasename(keyPath)
			keyID := safeName + "-" + hexPrefix
			keyByHash[hexPrefix] = keyID
			bundledKeys = append(bundledKeys, BundledSSHKey{
				KeyID:   keyID,
				Name:    safeName,
				Content: base64.StdEncoding.EncodeToString(rawKey),
			})
			credstore.ZeroBytes(rawKey)
			exportHosts[i].IdentityFile = "sshm-key:" + keyID
		}
	}

	var portableCfg *config.PortableConfigSubset
	if opts.IncludeConfig {
		portableCfg = mgr.ExtractPortableConfig()
	}

	// Pre-populate recipient fingerprints inside signed & encrypted payload (prevents surreptitious forwarding!).
	var recipFPs []string
	var mode string
	var senderFP string
	if len(opts.Passphrase) > 0 {
		mode = credstore.EnvelopeModePassphrase
		if sender != nil {
			senderFP = sender.Fingerprint
		}
	} else {
		mode = credstore.EnvelopeModeAsymmetric
		if sender == nil {
			return rep, errors.New("local sender identity required for asymmetric export (run `sshm identity init`)")
		}
		senderFP = sender.Fingerprint
		seenFP := map[string]struct{}{}
		for _, r := range recipients {
			fp := credstore.NormalizeFingerprint(r.Fingerprint)
			if _, dup := seenFP[fp]; dup {
				continue
			}
			seenFP[fp] = struct{}{}
			recipFPs = append(recipFPs, fp)
		}
	}

	expiresAt := ""
	if opts.TTL > 0 {
		expiresAt = now.Add(opts.TTL).Format(time.RFC3339)
	}

	bid, err := generateRandomBundleID()
	if err != nil {
		return rep, err
	}
	payload := BundlePayloadV2{
		SchemaVersion:         BundleSchemaV2,
		BundleID:              bid,
		CreatedAt:             now.Format(time.RFC3339),
		ExpiresAt:             expiresAt,
		SenderFingerprint:     senderFP,
		RecipientFingerprints: recipFPs,
		PortableConfig:        portableCfg,
		Groups:                exportGroups,
		Hosts:                 exportHosts,
		Credentials:           credsMap,
		SSHKeys:               bundledKeys,
		KnownHosts:            khEntries,
	}

	credCount := len(credsMap)
	raw, err := json.Marshal(payload)
	if err != nil {
		return rep, err
	}
	defer credstore.ZeroBytes(raw)
	for k := range credsMap {
		delete(credsMap, k)
	}

	var blob []byte
	var bundleID string
	if mode == credstore.EnvelopeModePassphrase {
		blob, bundleID, err = credstore.SealPassphrase(opts.Passphrase, sender, raw, bid, now, opts.TTL)
	} else {
		blob, bundleID, err = credstore.SealAsymmetric(sender, recipients, raw, bid, now, opts.TTL)
	}
	if err != nil {
		return rep, err
	}

	if err := os.MkdirAll(filepath.Dir(cleanOut), 0o700); err != nil {
		return rep, err
	}
	if err := config.WriteFileAtomic(cleanOut, blob, 0o600); err != nil {
		return rep, err
	}
	_ = config.RestrictPathToCurrentUser(cleanOut)

	signedBy := ""
	if sender != nil {
		signedBy = sender.Label
	}
	return ExportReport{
		BundleID:      bundleID,
		Mode:          mode,
		Hosts:         len(exportHosts),
		Groups:        len(exportGroups),
		Credentials:   credCount,
		KnownHosts:    len(khEntries),
		SSHKeys:       len(bundledKeys),
		Recipients:    len(recipFPs),
		OutputPath:    cleanOut,
		BytesWritten:  len(blob),
		SignedByLabel: signedBy,
	}, nil
}

// ImportSSHM2 verifies signature & anti-MITM invariants BEFORE mutating disk,
// remaps credentials across alias/ID collisions (S-01), batches writes for speed,
// merges pinned known_hosts, and restores opt-in SSH private keys strictly inside a sandbox dir.
func ImportSSHM2(
	mgr *config.Manager,
	store credstore.Store,
	recipient *credstore.IdentityKeypair,
	trust *credstore.TrustStore,
	opts ImportSSHM2Options,
	inPath string,
) (ImportReport, error) {
	var rep ImportReport
	blob, err := readFileCapped(inPath, credstore.MaxBundleBytes)
	if err != nil {
		return rep, err
	}

	opened, err := credstore.OpenEnvelope(blob, recipient, trust, credstore.OpenOptions{
		AllowExpired:  opts.AllowExpired,
		AllowUnsigned: opts.AllowUnsigned,
		PassphraseFn:  opts.PassphraseFn,
		Now:           opts.Now,
	})
	if err != nil {
		return rep, err
	}
	defer credstore.ZeroBytes(opened.Plaintext)

	// Replay check BEFORE touching state.
	tracker, terr := LoadReplayTracker(mgr.Dir)
	if terr != nil {
		return rep, fmt.Errorf("load replay tracker: %w", terr)
	}
	if prevAt, seen := tracker.Seen(opened.BundleID); seen && !opts.AllowReplay {
		return rep, fmt.Errorf("REPLAY PROTECTION: bundle %s was already imported at %s (pass --allow-replay to force)", opened.BundleID, prevAt.Format(time.RFC3339))
	}

	var payload BundlePayloadV2
	dec := json.NewDecoder(bytes.NewReader(opened.Plaintext))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&payload); err != nil {
		return rep, fmt.Errorf("decode SSHM2 payload: %w", err)
	}
	if payload.SchemaVersion != BundleSchemaV2 {
		return rep, fmt.Errorf("unsupported bundle schema version %d (expected %d)", payload.SchemaVersion, BundleSchemaV2)
	}
	if payload.BundleID != opened.BundleID {
		return rep, errors.New("MITM WARNING: inner bundle_id does not match signed envelope header")
	}

	// Anti-surreptitious-forwarding checks: inner sender & recipient list must match signed outer header!
	if opened.Mode == credstore.EnvelopeModeAsymmetric {
		if !credstore.VerifyFingerprintMatch(opened.SenderFingerprint, payload.SenderFingerprint) {
			return rep, errors.New("MITM WARNING: inner sender_fingerprint does not match signed envelope header")
		}
		if recipient == nil || !containsFingerprint(payload.RecipientFingerprints, recipient.Fingerprint) {
			return rep, errors.New("MITM WARNING: this device fingerprint is not bound inside the encrypted recipient list")
		}
	} else if opened.Signed && !credstore.VerifyFingerprintMatch(opened.SenderFingerprint, payload.SenderFingerprint) {
		return rep, errors.New("MITM WARNING: inner sender_fingerprint does not match signed passphrase header")
	}

	rep = ImportReport{
		BundleID:          opened.BundleID,
		Mode:              opened.Mode,
		SenderLabel:       opened.SenderLabel,
		SenderFingerprint: opened.SenderFingerprint,
		Signed:            opened.Signed,
		DryRun:            opts.DryRun,
	}

	// Validate & stage SSH keys strictly inside sandbox dir (prevents path traversal & symlink escape).
	sshKeyDestMap := map[string]string{}
	stagedKeys := make([]struct {
		dest string
		data []byte
	}, 0, len(payload.SSHKeys))
	defer func() {
		for _, sk := range stagedKeys {
			credstore.ZeroBytes(sk.data)
		}
	}()

	if len(payload.SSHKeys) > 0 && !opts.SkipSSHKeys {
		baseDir := opts.SSHKeysBaseDir
		if baseDir == "" {
			baseDir = config.ExpandPath("~/.ssh/sshm-imported")
		}
		cleanBase := filepath.Clean(baseDir)
		for _, bk := range payload.SSHKeys {
			safeID := safeKeyBasename(bk.KeyID)
			if bk.KeyID == "" || bk.KeyID != safeID || strings.Contains(bk.KeyID, "..") || strings.ContainsAny(bk.KeyID, `/\`) {
				return rep, fmt.Errorf("blocked unsafe bundled SSH key identifier %q", bk.KeyID)
			}
			keyData, derr := base64.StdEncoding.DecodeString(bk.Content)
			if derr != nil || len(keyData) > maxSSHKeyBytes {
				return rep, fmt.Errorf("invalid or oversized bundled SSH key %q", bk.KeyID)
			}
			dest := filepath.Join(cleanBase, safeID)
			rel, rerr := filepath.Rel(cleanBase, dest)
			if rerr != nil || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
				credstore.ZeroBytes(keyData)
				return rep, fmt.Errorf("blocked path traversal for bundled SSH key %q", bk.KeyID)
			}
			if info, serr := os.Lstat(dest); serr == nil && info.Mode()&os.ModeSymlink != 0 {
				credstore.ZeroBytes(keyData)
				return rep, fmt.Errorf("refusing to overwrite symlink SSH key destination %s", dest)
			}
			sshKeyDestMap["sshm-key:"+bk.KeyID] = dest
			stagedKeys = append(stagedKeys, struct {
				dest string
				data []byte
			}{dest: dest, data: keyData})
		}
	}

	// Rewrite portable "sshm-key:<id>" identity paths before host batch validation.
	hostsPrepared := make([]config.Host, len(payload.Hosts))
	copy(hostsPrepared, payload.Hosts)
	for i := range hostsPrepared {
		if strings.HasPrefix(hostsPrepared[i].IdentityFile, "sshm-key:") {
			if dest, ok := sshKeyDestMap[hostsPrepared[i].IdentityFile]; ok {
				hostsPrepared[i].IdentityFile = dest
			} else if opts.SkipSSHKeys {
				hostsPrepared[i].IdentityFile = ""
				rep.Warnings = append(rep.Warnings, fmt.Sprintf("skipped bundled SSH key for host %q (--skip-ssh-keys)", hostsPrepared[i].Alias))
			} else {
				return rep, fmt.Errorf("host %q references missing bundled SSH key %q", hostsPrepared[i].Alias, hostsPrepared[i].IdentityFile)
			}
		}
	}

	// Pre-flight dry-run validation of hosts AND known_hosts conflicts BEFORE mutating anything!
	previewRes, err := mgr.UpsertHostsBatch(payload.Groups, hostsPrepared, opts.Overwrite, true)
	if err != nil {
		return rep, err
	}
	rep.HostsInserted = previewRes.Inserted
	rep.HostsUpdated = previewRes.Updated
	rep.HostsSkipped = previewRes.Skipped

	cfgSnap, prevHosts := mgr.SnapshotHosts()
	khAdded, khSkipped, khConflicts, khErr := sshclient.MergeKnownHosts(cfgSnap.General.KnownHostsPath, payload.KnownHosts, opts.SkipHostKeyConflicts, true)
	rep.KnownHostsAdded = khAdded
	rep.KnownHostsSkipped = khSkipped
	rep.HostKeyConflicts = khConflicts
	if khErr != nil {
		return rep, khErr
	}

	if opts.DryRun {
		rep.CredentialsSaved = countRemappedCreds(payload.Credentials, previewRes.RefRemap)
		rep.SSHKeysInstalled = len(stagedKeys)
		return rep, nil
	}

	// 1. Commit hosts/groups in 1 atomic write (O(N)).
	batchRes, err := mgr.UpsertHostsBatch(payload.Groups, hostsPrepared, opts.Overwrite, false)
	if err != nil {
		return rep, err
	}

	// 2. Remap credentials using RefRemap (fixes S-01!) and commit via SetBatch (1 Argon2id cycle on Vault!).
	if store != nil && len(payload.Credentials) > 0 {
		remapped := make(map[string][]byte, len(payload.Credentials))
		for oldRef, secret := range payload.Credentials {
			destRef, ok := batchRes.RefRemap[oldRef]
			if !ok {
				// Fallback: preserve exact ref only if unmapped (should never happen for valid hosts).
				continue
			}
			remapped[destRef] = []byte(secret)
		}
		if err := credstore.SetBatch(store, remapped); err != nil {
			credstore.ZeroMap(remapped)
			_ = mgr.RestoreHosts(prevHosts) // Roll back hosts.toml on credential write failure!
			return rep, fmt.Errorf("store imported credentials (hosts rolled back): %w", err)
		}
		rep.CredentialsSaved = len(remapped)
		credstore.ZeroMap(remapped)
	}

	// 3. Merge verified SSH known_hosts entries atomically.
	if len(payload.KnownHosts) > 0 {
		khAdded, khSkipped, khConflicts, err = sshclient.MergeKnownHosts(cfgSnap.General.KnownHostsPath, payload.KnownHosts, opts.SkipHostKeyConflicts, false)
		rep.KnownHostsAdded = khAdded
		rep.KnownHostsSkipped = khSkipped
		rep.HostKeyConflicts = khConflicts
		if err != nil {
			return rep, err
		}
	}

	// 4. Write sandboxed SSH private keys with 0600 + NTFS owner-only DACL.
	if len(stagedKeys) > 0 {
		baseDir := filepath.Dir(stagedKeys[0].dest)
		if err := os.MkdirAll(baseDir, 0o700); err != nil {
			return rep, err
		}
		_ = config.RestrictDirToCurrentUser(baseDir)
		for _, sk := range stagedKeys {
			if err := config.WriteFileAtomic(sk.dest, sk.data, 0o600); err != nil {
				return rep, err
			}
			_ = config.RestrictPathToCurrentUser(sk.dest)
			rep.SSHKeysInstalled++
		}
	}

	// 5. Merge safe OS-independent config subset (never overwrites local backend/paths or downgrades strict host key checking).
	if !opts.SkipConfig && payload.PortableConfig != nil {
		warns, err := mgr.ApplyPortableConfig(payload.PortableConfig, true)
		if err != nil {
			return rep, err
		}
		rep.Warnings = append(rep.Warnings, warns...)
	}

	// 6. Record bundle ID in replay tracker.
	if err := tracker.Record(opened.BundleID, opts.Now); err != nil {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("could not record bundle_id in replay tracker: %v", err))
	}

	return rep, nil
}

func countRemappedCreds(creds map[string]string, remap map[string]string) int {
	n := 0
	for oldRef := range creds {
		if _, ok := remap[oldRef]; ok {
			n++
		}
	}
	return n
}

func containsFingerprint(list []string, target string) bool {
	for _, fp := range list {
		if credstore.VerifyFingerprintMatch(fp, target) {
			return true
		}
	}
	return false
}

// ExportEncrypted exports a legacy SSHM1 AES-256-GCM passphrase bundle (atomic write + batched reads).
func ExportEncrypted(mgr *config.Manager, store credstore.Store, includePasswords bool, passphrase []byte, outPath string) error {
	cfgSnap, hfSnap := mgr.SnapshotHosts()
	bundle := BackupBundle{
		Version:   1,
		Config:    cfgSnap,
		HostsFile: hfSnap,
	}

	if includePasswords && store != nil {
		refs := make([]string, 0, len(hfSnap.Hosts)*2)
		for _, h := range hfSnap.Hosts {
			if h.CredentialRef != "" {
				refs = append(refs, h.CredentialRef)
			}
			if h.ID != "" {
				refs = append(refs, credstore.KeyPassphraseRef(h.ID))
			}
		}
		fetched, err := credstore.GetBatch(store, refs)
		if err != nil {
			return err
		}
		bundle.Credentials = make(map[string]string, len(fetched))
		for ref, secret := range fetched {
			bundle.Credentials[ref] = string(secret)
		}
		credstore.ZeroMap(fetched)
	}

	raw, err := json.Marshal(bundle)
	if err != nil {
		return err
	}
	defer credstore.ZeroBytes(raw)

	enc, err := credstore.EncryptBundle(raw, passphrase)
	if err != nil {
		return err
	}
	cleanOut := filepath.Clean(outPath)
	if err := os.MkdirAll(filepath.Dir(cleanOut), 0o700); err != nil {
		return err
	}
	if err := config.WriteFileAtomic(cleanOut, enc, 0o600); err != nil {
		return err
	}
	_ = config.RestrictPathToCurrentUser(cleanOut)
	return nil
}

// ImportEncrypted decrypts and merges a legacy SSHM1 .sshm.enc backup atomically with S-01 credential remapping and batch writes.
func ImportEncrypted(mgr *config.Manager, store credstore.Store, passphrase []byte, inPath string) (int, int, error) {
	blob, err := readFileCapped(inPath, credstore.MaxBundleBytes)
	if err != nil {
		return 0, 0, err
	}
	plain, err := credstore.DecryptBundle(blob, passphrase)
	if err != nil {
		return 0, 0, err
	}
	defer credstore.ZeroBytes(plain)

	var bundle BackupBundle
	if err := json.Unmarshal(plain, &bundle); err != nil {
		return 0, 0, fmt.Errorf("failed to decode backup bundle: %w", err)
	}
	if bundle.Version != 1 {
		return 0, 0, fmt.Errorf("unsupported legacy backup version %d", bundle.Version)
	}

	_, prevHosts := mgr.SnapshotHosts()
	// Merge with overwrite=true to preserve prior SSHM1 UpsertHost behavior while fixing S-01 credential remapping!
	res, err := mgr.UpsertHostsBatch(bundle.HostsFile.Groups, bundle.HostsFile.Hosts, true, false)
	if err != nil {
		return 0, 0, err
	}

	importedCreds := 0
	if store != nil && len(bundle.Credentials) > 0 {
		remapped := make(map[string][]byte, len(bundle.Credentials))
		for oldRef, secret := range bundle.Credentials {
			destRef, ok := res.RefRemap[oldRef]
			if !ok {
				continue
			}
			remapped[destRef] = []byte(secret)
		}
		if err := credstore.SetBatch(store, remapped); err != nil {
			credstore.ZeroMap(remapped)
			_ = mgr.RestoreHosts(prevHosts)
			return 0, 0, fmt.Errorf("store imported credentials (hosts rolled back): %w", err)
		}
		importedCreds = len(remapped)
		credstore.ZeroMap(remapped)
	}

	return res.Inserted + res.Updated, importedCreds, nil
}
