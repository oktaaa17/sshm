package importer

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/oktaaa17/sshm/internal/config"
	"github.com/oktaaa17/sshm/internal/credstore"
)

func BenchmarkSSHM2ExportImportVault_10Hosts(b *testing.B) {
	alice, _ := credstore.GenerateIdentity("alice")
	bob, _ := credstore.GenerateIdentity("bob")
	defer alice.Zero()
	defer bob.Zero()
	bobDir := b.TempDir()
	bobTrust, _ := credstore.LoadTrustStore(bobDir)
	aliceCard, _ := alice.PublicCard()
	_, _ = bobTrust.Add(aliceCard, "alice", aliceCard.Fingerprint)

	srcDir := b.TempDir()
	srcMgr, _ := config.Load(srcDir)
	srcStore := credstore.NewVaultStore(srcDir, func() ([]byte, error) { return []byte("src-pw"), nil })
	seedHostsBatch(b, srcMgr, srcStore, 10)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out := filepath.Join(b.TempDir(), "b.sshm.bundle")
		if _, err := ExportSSHM2(srcMgr, srcStore, alice, []credstore.TrustedPeer{bob.ToTrustedPeer()}, ExportSSHM2Options{
			IncludePasswords: true,
			IncludeConfig:    true,
			ForceOverwrite:   true,
		}, out); err != nil {
			b.Fatalf("ExportSSHM2: %v", err)
		}
		dstDir := b.TempDir()
		dstMgr, _ := config.Load(dstDir)
		dstStore := credstore.NewVaultStore(dstDir, func() ([]byte, error) { return []byte("dst-pw"), nil })
		if _, err := ImportSSHM2(dstMgr, dstStore, bob, bobTrust, ImportSSHM2Options{}, out); err != nil {
			b.Fatalf("ImportSSHM2: %v", err)
		}
		_ = dstStore.Close()
	}
}

func BenchmarkSSHM2ExportImportVault_500Hosts(b *testing.B) {
	alice, _ := credstore.GenerateIdentity("alice")
	bob, _ := credstore.GenerateIdentity("bob")
	defer alice.Zero()
	defer bob.Zero()
	bobDir := b.TempDir()
	bobTrust, _ := credstore.LoadTrustStore(bobDir)
	aliceCard, _ := alice.PublicCard()
	_, _ = bobTrust.Add(aliceCard, "alice", aliceCard.Fingerprint)

	srcDir := b.TempDir()
	srcMgr, _ := config.Load(srcDir)
	srcStore := credstore.NewVaultStore(srcDir, func() ([]byte, error) { return []byte("src-pw"), nil })
	seedHostsBatch(b, srcMgr, srcStore, 500)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out := filepath.Join(b.TempDir(), "b500.sshm.bundle")
		if _, err := ExportSSHM2(srcMgr, srcStore, alice, []credstore.TrustedPeer{bob.ToTrustedPeer()}, ExportSSHM2Options{
			IncludePasswords: true,
			IncludeConfig:    true,
			ForceOverwrite:   true,
		}, out); err != nil {
			b.Fatalf("ExportSSHM2: %v", err)
		}
		dstDir := b.TempDir()
		dstMgr, _ := config.Load(dstDir)
		dstStore := credstore.NewVaultStore(dstDir, func() ([]byte, error) { return []byte("dst-pw"), nil })
		if _, err := ImportSSHM2(dstMgr, dstStore, bob, bobTrust, ImportSSHM2Options{}, out); err != nil {
			b.Fatalf("ImportSSHM2: %v", err)
		}
		_ = dstStore.Close()
	}
}

func seedHostsBatch(tb testing.TB, mgr *config.Manager, store credstore.Store, n int) {
	tb.Helper()
	hosts := make([]config.Host, n)
	for i := 0; i < n; i++ {
		hosts[i] = config.Host{
			Alias:    fmt.Sprintf("srv-%03d", i),
			Group:    fmt.Sprintf("grp-%d", i%5),
			Hostname: fmt.Sprintf("10.1.%d.%d", i/250, (i%250)+1),
			User:     "ops",
			Port:     22,
			Auth:     "password",
		}
	}
	if _, err := mgr.UpsertHostsBatch(nil, hosts, true, false); err != nil {
		tb.Fatalf("UpsertHostsBatch: %v", err)
	}
	batch := make(map[string][]byte, n)
	for _, h := range mgr.HostsFile.Hosts {
		batch[h.CredentialRef] = []byte("pw-" + h.Alias + "-secret!")
	}
	if err := credstore.SetBatch(store, batch); err != nil {
		tb.Fatalf("SetBatch: %v", err)
	}
}
