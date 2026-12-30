package credstore

import (
	"errors"
	"fmt"
	"strings"
)

// ErrNotFound is returned when no credential exists for a given reference.
var ErrNotFound = errors.New("credential not found")

// Store persists secrets securely outside plaintext config files.
type Store interface {
	Set(ref string, secret []byte) error
	Get(ref string) ([]byte, error)
	Delete(ref string) error
	BackendName() string
	Close() error
}

// BatchGetter is optionally implemented by stores that can amortize unlock/IO across multiple reads.
type BatchGetter interface {
	GetBatch(refs []string) (map[string][]byte, error)
}

// BatchSetter is optionally implemented by stores that can amortize encryption/fsync across multiple writes.
type BatchSetter interface {
	SetBatch(entries map[string][]byte) error
}

// GetBatch fetches multiple credential references efficiently, omitting ErrNotFound entries.
// Any backend error other than ErrNotFound is returned immediately.
func GetBatch(store Store, refs []string) (map[string][]byte, error) {
	if store == nil || len(refs) == 0 {
		return map[string][]byte{}, nil
	}
	if bg, ok := store.(BatchGetter); ok {
		return bg.GetBatch(refs)
	}
	out := make(map[string][]byte, len(refs))
	seen := make(map[string]struct{}, len(refs))
	for _, ref := range refs {
		if ref == "" {
			continue
		}
		if _, dup := seen[ref]; dup {
			continue
		}
		seen[ref] = struct{}{}
		val, err := store.Get(ref)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			for k, b := range out {
				ZeroBytes(b)
				delete(out, k)
			}
			return nil, fmt.Errorf("read credential %s: %w", ref, err)
		}
		if len(val) > 0 {
			out[ref] = val
		}
	}
	return out, nil
}

// SetBatch writes multiple credential references efficiently in a single transaction where supported.
func SetBatch(store Store, entries map[string][]byte) error {
	if store == nil || len(entries) == 0 {
		return nil
	}
	if bs, ok := store.(BatchSetter); ok {
		return bs.SetBatch(entries)
	}
	for ref, secret := range entries {
		if ref == "" {
			continue
		}
		if err := store.Set(ref, secret); err != nil {
			return fmt.Errorf("store credential %s: %w", ref, err)
		}
	}
	return nil
}

// ZeroBytes overwrites sensitive byte slices in memory.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// ZeroMap zeroes all byte slices in a credential map and clears entries.
func ZeroMap(m map[string][]byte) {
	for k, b := range m {
		ZeroBytes(b)
		delete(m, k)
	}
}

// KeyPassphraseRef returns the credential reference for a host's SSH key passphrase.
func KeyPassphraseRef(hostID string) string {
	return "sshm:key:" + hostID
}

// PasswordRef returns the credential reference for a host's SSH password.
func PasswordRef(hostID string) string {
	return "sshm:" + hostID
}

// New constructs a Store for the requested backend ("wincred", "dpapi", "vault").
func New(backend, configDir string, passphraseFn func() ([]byte, error)) (Store, error) {
	switch strings.ToLower(strings.TrimSpace(backend)) {
	case "", "wincred":
		return newWinCredStore(configDir, passphraseFn)
	case "dpapi":
		return newDPAPIStore(configDir, passphraseFn)
	case "vault":
		return NewVaultStore(configDir, passphraseFn), nil
	default:
		return nil, fmt.Errorf("unsupported credential backend %q (expected wincred, dpapi, or vault)", backend)
	}
}
