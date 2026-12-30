package credstore

import (
	"fmt"
	"testing"
	"time"

	"golang.org/x/crypto/argon2"
)

func BenchmarkArgon2id(b *testing.B) {
	pass := []byte("benchmark-master-passphrase")
	salt := []byte("0123456789abcdef")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		key := argon2.IDKey(pass, salt, 3, 64*1024, 4, vaultKeyLen)
		ZeroBytes(key)
	}
}

func BenchmarkVaultStoreSetBatch_10(b *testing.B) {
	batch := make(map[string][]byte, 10)
	for j := 0; j < 10; j++ {
		batch[fmt.Sprintf("sshm:H%03d", j)] = []byte("secret-value")
	}
	pass := []byte("bench-vault-passphrase")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		dir := b.TempDir()
		s := NewVaultStore(dir, func() ([]byte, error) { return append([]byte(nil), pass...), nil })
		if err := s.SetBatch(batch); err != nil {
			b.Fatalf("SetBatch: %v", err)
		}
		_ = s.Close()
	}
}

func BenchmarkVaultStoreSetBatch_500(b *testing.B) {
	batch := make(map[string][]byte, 500)
	for j := 0; j < 500; j++ {
		batch[fmt.Sprintf("sshm:H%03d", j)] = []byte("secret-value-500")
	}
	pass := []byte("bench-vault-passphrase")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		dir := b.TempDir()
		s := NewVaultStore(dir, func() ([]byte, error) { return append([]byte(nil), pass...), nil })
		if err := s.SetBatch(batch); err != nil {
			b.Fatalf("SetBatch: %v", err)
		}
		_ = s.Close()
	}
}

func BenchmarkSSHM2SealOpen_25Recipients(b *testing.B) {
	sender, _ := GenerateIdentity("sender")
	defer sender.Zero()
	trust, _ := LoadTrustStore(b.TempDir())
	card, _ := sender.PublicCard()
	_, _ = trust.Add(card, "sender", card.Fingerprint)

	recips := make([]TrustedPeer, 25)
	var firstRecip *IdentityKeypair
	for i := 0; i < 25; i++ {
		id, _ := GenerateIdentity(fmt.Sprintf("r-%d", i))
		if i == 0 {
			firstRecip = id
		} else {
			defer id.Zero()
		}
		recips[i] = id.ToTrustedPeer()
	}
	defer firstRecip.Zero()

	payload := make([]byte, 16*1024)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		blob, _, err := SealAsymmetric(sender, recips, payload, "", time.Now().UTC(), 0)
		if err != nil {
			b.Fatalf("SealAsymmetric: %v", err)
		}
		opened, err := OpenEnvelope(blob, firstRecip, trust, OpenOptions{})
		if err != nil {
			b.Fatalf("OpenEnvelope: %v", err)
		}
		ZeroBytes(opened.Plaintext)
	}
}
