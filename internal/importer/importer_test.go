package importer

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/oktaaa17/sshm/internal/config"
	"github.com/oktaaa17/sshm/internal/credstore"
)

func TestImportSSHConfig(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "ssh_config")
	sample := `
# Global wildcard should be skipped
Host *
    ServerAliveInterval 60

Host prod-api
    HostName 10.0.1.12
    User deploy
    Port 2222
    IdentityFile ~/.ssh/id_ed25519
    ProxyJump bastion

Host dev-box
    HostName 192.168.1.50
    User ubuntu
`
	if err := os.WriteFile(cfgPath, []byte(sample), 0o600); err != nil {
		t.Fatalf("write sample config: %v", err)
	}

	hosts, err := ImportSSHConfig(cfgPath, "imported")
	if err != nil {
		t.Fatalf("ImportSSHConfig failed: %v", err)
	}
	if len(hosts) != 2 {
		t.Fatalf("expected 2 hosts, got %d", len(hosts))
	}
	if hosts[0].Alias != "prod-api" || hosts[0].Port != 2222 || hosts[0].JumpHost != "bastion" || hosts[0].Group != "imported" {
		t.Errorf("unexpected host[0]: %+v", hosts[0])
	}
	if hosts[1].Alias != "dev-box" || hosts[1].Hostname != "192.168.1.50" || hosts[1].User != "ubuntu" {
		t.Errorf("unexpected host[1]: %+v", hosts[1])
	}
}

func TestImportSSHConfigIncludeWildcardAndForwards(t *testing.T) {
	dir := t.TempDir()
	incPath := filepath.Join(dir, "extra.conf")
	mainPath := filepath.Join(dir, "config")
	if err := os.WriteFile(incPath, []byte(`
Host db-tunnel
    HostName 10.2.0.5
    LocalForward 5432 127.0.0.1:5432
    DynamicForward 1080
`), 0o600); err != nil {
		t.Fatalf("write inc: %v", err)
	}
	mainContent := "Include " + incPath + "\nInclude " + mainPath + "\nHost *\n    User defaultops\n    Port 2202\n"
	if err := os.WriteFile(mainPath, []byte(mainContent), 0o600); err != nil {
		t.Fatalf("write main: %v", err)
	}
	hosts, err := ImportSSHConfig(mainPath, "ops")
	if err != nil {
		t.Fatalf("ImportSSHConfig include failed: %v", err)
	}
	if len(hosts) != 1 {
		t.Fatalf("expected 1 host, got %d", len(hosts))
	}
	h := hosts[0]
	if h.User != "defaultops" || h.Port != 2202 || len(h.Forwards) != 2 {
		t.Fatalf("expected inherited Host * defaults & 2 forwards, got %+v", h)
	}
}

func TestEncryptedExportImportRoundTrip(t *testing.T) {
	srcDir := t.TempDir()
	srcMgr, err := config.Load(srcDir)
	if err != nil {
		t.Fatalf("Load src: %v", err)
	}
	srcStore := credstore.NewVaultStore(srcDir, func() ([]byte, error) { return []byte("vault-pw"), nil })

	saved, err := srcMgr.UpsertHost(config.Host{
		Alias:    "db-prod",
		Group:    "prod",
		Hostname: "10.0.0.99",
		User:     "postgres",
		Port:     5432,
	})
	if err != nil {
		t.Fatalf("UpsertHost: %v", err)
	}
	if err := srcStore.Set(saved.CredentialRef, []byte("secret-db-pass")); err != nil {
		t.Fatalf("Set secret: %v", err)
	}

	backupPath := filepath.Join(t.TempDir(), "backup.sshm.enc")
	if err := ExportEncrypted(srcMgr, srcStore, true, []byte("backup-pass"), backupPath); err != nil {
		t.Fatalf("ExportEncrypted failed: %v", err)
	}

	dstDir := t.TempDir()
	dstMgr, err := config.Load(dstDir)
	if err != nil {
		t.Fatalf("Load dst: %v", err)
	}
	dstStore := credstore.NewVaultStore(dstDir, func() ([]byte, error) { return []byte("dst-vault-pw"), nil })

	hCount, cCount, err := ImportEncrypted(dstMgr, dstStore, []byte("backup-pass"), backupPath)
	if err != nil {
		t.Fatalf("ImportEncrypted failed: %v", err)
	}
	if hCount != 1 || cCount != 1 {
		t.Fatalf("expected 1 host and 1 cred imported, got %d and %d", hCount, cCount)
	}

	h, _, ok := dstMgr.FindHost("db-prod")
	if !ok {
		t.Fatalf("db-prod missing after import")
	}
	gotPW, err := dstStore.Get(h.CredentialRef)
	if err != nil || string(gotPW) != "secret-db-pass" {
		t.Fatalf("expected restored password 'secret-db-pass', got %q (err=%v)", gotPW, err)
	}
}

func TestSSHM2CrossDeviceExportImportAntiMITMAndRemap(t *testing.T) {
	// Generate Alice (sender) and Bob (recipient on a different device).
	alice, err := credstore.GenerateIdentity("alice-laptop")
	if err != nil {
		t.Fatalf("GenerateIdentity alice: %v", err)
	}
	defer alice.Zero()
	bob, err := credstore.GenerateIdentity("bob-desktop")
	if err != nil {
		t.Fatalf("GenerateIdentity bob: %v", err)
	}
	defer bob.Zero()

	// Alice pins Bob; Bob pins Alice (out-of-band fingerprint verification).
	aliceTrust, _ := credstore.LoadTrustStore(t.TempDir())
	bobCard, _ := bob.PublicCard()
	bobPeer, err := aliceTrust.Add(bobCard, "bob", bobCard.Fingerprint)
	if err != nil {
		t.Fatalf("alice trust add bob: %v", err)
	}

	bobDir := t.TempDir()
	bobTrust, _ := credstore.LoadTrustStore(bobDir)
	aliceCard, _ := alice.PublicCard()
	if _, err := bobTrust.Add(aliceCard, "alice", aliceCard.Fingerprint); err != nil {
		t.Fatalf("bob trust add alice: %v", err)
	}

	// Setup Alice's hosts, credentials (password + key passphrase), opt-in SSH key, and known_hosts.
	aliceDir := t.TempDir()
	aliceMgr, err := config.Load(aliceDir)
	if err != nil {
		t.Fatalf("Load alice: %v", err)
	}
	aliceMgr.Config.General.KnownHostsPath = filepath.Join(aliceDir, "known_hosts")
	aliceMgr.Config.UI.Theme = "minimal-light"
	_ = aliceMgr.SaveConfig()
	aliceStore := credstore.NewVaultStore(aliceDir, func() ([]byte, error) { return []byte("alice-vault"), nil })
	defer aliceStore.Close()

	keyFile := filepath.Join(aliceDir, "id_test_ed25519")
	if err := os.WriteFile(keyFile, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nDUMMY-TEST-KEY\n-----END OPENSSH PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatalf("write keyFile: %v", err)
	}
	khSample := "10.0.1.50 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n"
	if err := os.WriteFile(aliceMgr.Config.General.KnownHostsPath, []byte(khSample), 0o600); err != nil {
		t.Fatalf("write known_hosts: %v", err)
	}

	h1, err := aliceMgr.UpsertHost(config.Host{
		Alias:        "prod-api",
		Group:        "prod",
		Hostname:     "10.0.1.50",
		Port:         22,
		User:         "deploy",
		Auth:         "password",
		Notes:        "Primary prod node",
		IdentityFile: keyFile,
	})
	if err != nil {
		t.Fatalf("UpsertHost h1: %v", err)
	}
	if err := aliceStore.Set(h1.CredentialRef, []byte("alice-prod-pw!")); err != nil {
		t.Fatalf("set pw: %v", err)
	}
	if err := aliceStore.Set(credstore.KeyPassphraseRef(h1.ID), []byte("alice-key-pass!")); err != nil {
		t.Fatalf("set key pass: %v", err)
	}

	// Pre-seed Bob with an alias collision ("prod-api") with a DIFFERENT ID & CredentialRef to verify S-01 fix!
	bobMgr, err := config.Load(bobDir)
	if err != nil {
		t.Fatalf("Load bob: %v", err)
	}
	bobMgr.Config.General.KnownHostsPath = filepath.Join(bobDir, "known_hosts")
	bobMgr.Config.General.CredentialBackend = "dpapi" // Must NOT be overwritten by Alice's config!
	_ = bobMgr.SaveConfig()
	bobStore := credstore.NewVaultStore(bobDir, func() ([]byte, error) { return []byte("bob-vault"), nil })
	defer bobStore.Close()

	existingBobHost, err := bobMgr.UpsertHost(config.Host{
		Alias:    "prod-api",
		Group:    "prod",
		Hostname: "10.0.1.50",
		User:     "deploy",
	})
	if err != nil {
		t.Fatalf("seed bob collision host: %v", err)
	}

	bundlePath := filepath.Join(t.TempDir(), "prod.sshm.bundle")
	expRep, err := ExportSSHM2(aliceMgr, aliceStore, alice, []credstore.TrustedPeer{bobPeer}, ExportSSHM2Options{
		IncludePasswords:  true,
		IncludeKnownHosts: true,
		IncludeKeys:       true,
		IncludeConfig:     true,
	}, bundlePath)
	if err != nil {
		t.Fatalf("ExportSSHM2 failed: %v", err)
	}
	if expRep.Hosts != 1 || expRep.Credentials != 2 || expRep.KnownHosts != 1 || expRep.SSHKeys != 1 {
		t.Fatalf("unexpected ExportReport: %+v", expRep)
	}

	// Refuse overwrite without ForceOverwrite (S-10).
	if _, err := ExportSSHM2(aliceMgr, aliceStore, alice, []credstore.TrustedPeer{bobPeer}, ExportSSHM2Options{
		IncludePasswords: true,
	}, bundlePath); err == nil {
		t.Fatalf("expected overwrite refusal without ForceOverwrite")
	}

	// Dry-run leaves zero writes on Bob's store or known_hosts.
	keysDir := filepath.Join(t.TempDir(), "sshm-imported")
	dryRep, err := ImportSSHM2(bobMgr, bobStore, bob, bobTrust, ImportSSHM2Options{
		DryRun:         true,
		SSHKeysBaseDir: keysDir,
	}, bundlePath)
	if err != nil {
		t.Fatalf("dry-run ImportSSHM2 failed: %v", err)
	}
	if !dryRep.DryRun || dryRep.HostsSkipped != 1 || dryRep.CredentialsSaved != 2 {
		t.Fatalf("unexpected dry-run report: %+v", dryRep)
	}
	if _, err := bobStore.Get(existingBobHost.CredentialRef); err == nil {
		t.Fatalf("dry-run must not write credentials")
	}

	// Real import on Bob's device (overwrite=true so IdentityFile updates too).
	impRep, err := ImportSSHM2(bobMgr, bobStore, bob, bobTrust, ImportSSHM2Options{
		Overwrite:      true,
		SSHKeysBaseDir: keysDir,
	}, bundlePath)
	if err != nil {
		t.Fatalf("ImportSSHM2 failed: %v", err)
	}
	if impRep.CredentialsSaved != 2 || impRep.KnownHostsAdded != 1 || impRep.SSHKeysInstalled != 1 {
		t.Fatalf("unexpected ImportReport: %+v", impRep)
	}

	// Verify S-01 fix: BOTH password and key passphrase mapped to Bob's existing host ID/CredentialRef!
	bobAfter, _, _ := bobMgr.FindHost("prod-api")
	if bobAfter.ID != existingBobHost.ID {
		t.Fatalf("expected destination host ID preserved")
	}
	if pw, err := bobStore.Get(bobAfter.CredentialRef); err != nil || string(pw) != "alice-prod-pw!" {
		t.Fatalf("password remap failed: got %q err=%v", pw, err)
	}
	if kp, err := bobStore.Get(credstore.KeyPassphraseRef(bobAfter.ID)); err != nil || string(kp) != "alice-key-pass!" {
		t.Fatalf("key passphrase remap failed: got %q err=%v", kp, err)
	}

	// Verify SSH key sandboxed inside keysDir.
	rel, err := filepath.Rel(keysDir, bobAfter.IdentityFile)
	if err != nil || len(rel) == 0 || rel == ".." {
		t.Fatalf("expected imported key inside sandbox %s, got %s", keysDir, bobAfter.IdentityFile)
	}

	// Verify S-08: portable UI theme merged, local credential_backend NOT overwritten!
	if bobMgr.Config.UI.Theme != "minimal-light" {
		t.Errorf("expected portable theme merged, got %q", bobMgr.Config.UI.Theme)
	}
	if bobMgr.Config.General.CredentialBackend != "dpapi" {
		t.Errorf("local credential_backend must not be overwritten, got %q", bobMgr.Config.General.CredentialBackend)
	}

	// Verify Replay Protection: second import MUST fail!
	if _, err := ImportSSHM2(bobMgr, bobStore, bob, bobTrust, ImportSSHM2Options{
		SSHKeysBaseDir: keysDir,
	}, bundlePath); err == nil {
		t.Fatalf("expected replay protection error on duplicate bundle import")
	}
}
