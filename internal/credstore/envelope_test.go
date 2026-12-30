package credstore

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestIdentityTrustAndAntiMITMPinning(t *testing.T) {
	alice, err := GenerateIdentity("alice-laptop")
	if err != nil {
		t.Fatalf("GenerateIdentity alice: %v", err)
	}
	defer alice.Zero()

	bob, err := GenerateIdentity("bob-desktop")
	if err != nil {
		t.Fatalf("GenerateIdentity bob: %v", err)
	}
	defer bob.Zero()

	aliceCard, err := alice.PublicCard()
	if err != nil {
		t.Fatalf("PublicCard: %v", err)
	}
	if _, _, err := VerifyIdentityCard(aliceCard); err != nil {
		t.Fatalf("VerifyIdentityCard valid failed: %v", err)
	}

	// Tampered label must break self-signature.
	tampered := aliceCard
	tampered.Label = "mallory"
	if _, _, err := VerifyIdentityCard(tampered); err == nil {
		t.Fatalf("expected tampered card to fail verification")
	}

	// Trust store must reject missing/wrong fingerprint confirmation.
	ts, err := LoadTrustStore(t.TempDir())
	if err != nil {
		t.Fatalf("LoadTrustStore: %v", err)
	}
	if _, err := ts.Add(aliceCard, "alice", "0000 1111"); err == nil {
		t.Fatalf("expected short/wrong fingerprint confirmation to fail")
	}

	// Grouped full SHA-256 fingerprint passes.
	peer, err := ts.Add(aliceCard, "alice", FormatFingerprint(aliceCard.Fingerprint))
	if err != nil {
		t.Fatalf("trust add alice failed: %v", err)
	}
	if peer.Fingerprint != alice.Fingerprint {
		t.Fatalf("fingerprint mismatch: got %s want %s", peer.Fingerprint, alice.Fingerprint)
	}

	// MITM key substitution under existing label MUST hard abort!
	bobCard, err := bob.PublicCard()
	if err != nil {
		t.Fatalf("bob PublicCard: %v", err)
	}
	if _, err := ts.Add(bobCard, "alice", bobCard.Fingerprint); err == nil || !strings.Contains(err.Error(), "MITM WARNING") {
		t.Fatalf("expected MITM WARNING on key substitution, got %v", err)
	}

	// Save + Load round-trip via encrypted local identity store (Vault backend).
	cfgDir := t.TempDir()
	vault := NewVaultStore(cfgDir, func() ([]byte, error) { return []byte("vault-master"), nil })
	defer vault.Close()

	if err := SaveIdentity(cfgDir, vault, alice, nil); err != nil {
		t.Fatalf("SaveIdentity: %v", err)
	}
	loaded, err := LoadIdentity(cfgDir, vault, nil)
	if err != nil {
		t.Fatalf("LoadIdentity: %v", err)
	}
	defer loaded.Zero()
	if loaded.Fingerprint != alice.Fingerprint {
		t.Fatalf("loaded identity fingerprint mismatch")
	}
}

func TestSSHM2EnvelopeMultiRecipientAndTamperRejection(t *testing.T) {
	alice, _ := GenerateIdentity("alice")
	bob, _ := GenerateIdentity("bob")
	carol, _ := GenerateIdentity("carol")
	mallory, _ := GenerateIdentity("mallory")
	defer alice.Zero()
	defer bob.Zero()
	defer carol.Zero()
	defer mallory.Zero()

	bobTrust, _ := LoadTrustStore(t.TempDir())
	aliceCard, _ := alice.PublicCard()
	if _, err := bobTrust.Add(aliceCard, "alice", aliceCard.Fingerprint); err != nil {
		t.Fatalf("pin alice: %v", err)
	}

	plaintext := []byte(`{"secret":"top-secret-ssh-creds"}`)
	now := time.Now().UTC().Truncate(time.Second)

	// Encrypt to Bob and Carol simultaneously (multi-recipient Passbolt-style).
	blob, bid, err := SealAsymmetric(alice, []TrustedPeer{bob.ToTrustedPeer(), carol.ToTrustedPeer()}, plaintext, "", now, 24*time.Hour)
	if err != nil {
		t.Fatalf("SealAsymmetric: %v", err)
	}

	// Both Bob and Carol decrypt cleanly.
	for name, recip := range map[string]*IdentityKeypair{"bob": bob, "carol": carol} {
		opened, err := OpenEnvelope(blob, recip, bobTrust, OpenOptions{Now: now.Add(time.Minute)})
		if err != nil {
			t.Fatalf("%s OpenEnvelope failed: %v", name, err)
		}
		if !bytes.Equal(opened.Plaintext, plaintext) {
			t.Fatalf("%s plaintext mismatch: got %q", name, opened.Plaintext)
		}
		if opened.BundleID != bid || !opened.Signed || opened.SenderFingerprint != alice.Fingerprint {
			t.Fatalf("%s unexpected metadata: %+v", name, opened)
		}
		ZeroBytes(opened.Plaintext)
	}

	// Mallory (not a recipient) fails cleanly.
	if _, err := OpenEnvelope(blob, mallory, bobTrust, OpenOptions{Now: now}); err == nil {
		t.Fatalf("expected non-recipient mallory to fail opening bundle")
	}

	// Untrusted sender fails BEFORE decryption.
	emptyTrust, _ := LoadTrustStore(t.TempDir())
	if _, err := OpenEnvelope(blob, bob, emptyTrust, OpenOptions{Now: now}); err == nil || !strings.Contains(err.Error(), "untrusted sender") {
		t.Fatalf("expected untrusted sender rejection, got %v", err)
	}

	// Expired bundle rejected unless AllowExpired=true.
	if _, err := OpenEnvelope(blob, bob, bobTrust, OpenOptions{Now: now.Add(25 * time.Hour)}); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expected expiry rejection, got %v", err)
	}

	// Tampering with sender_label (header field) MUST fail signature verification BEFORE decrypt.
	var env SSHM2Envelope
	if err := json.Unmarshal(blob, &env); err != nil {
		t.Fatalf("unmarshal env: %v", err)
	}
	env.SenderLabel = "evil-spoof"
	tampered, _ := json.Marshal(env)
	if _, err := OpenEnvelope(tampered, bob, bobTrust, OpenOptions{Now: now}); err == nil || !strings.Contains(err.Error(), "signature verification FAILED") {
		t.Fatalf("expected signature failure on tampered header, got %v", err)
	}

	// Signed passphrase cold-backup round-trip.
	passBlob, _, err := SealPassphrase([]byte("cold-backup-pass"), alice, plaintext, "", now, time.Hour)
	if err != nil {
		t.Fatalf("SealPassphrase: %v", err)
	}
	openedPass, err := OpenEnvelope(passBlob, nil, bobTrust, OpenOptions{
		Now:          now,
		PassphraseFn: func() ([]byte, error) { return []byte("cold-backup-pass"), nil },
	})
	if err != nil {
		t.Fatalf("OpenEnvelope passphrase failed: %v", err)
	}
	if !openedPass.Signed || !bytes.Equal(openedPass.Plaintext, plaintext) {
		t.Fatalf("unexpected signed passphrase open result")
	}
	ZeroBytes(openedPass.Plaintext)
}

func TestVaultStoreCloseAndBatch(t *testing.T) {
	dir := t.TempDir()
	calls := 0
	s := NewVaultStore(dir, func() ([]byte, error) {
		calls++
		return []byte("batch-pass"), nil
	})
	batch := map[string][]byte{
		"sshm:A": []byte("pw-a"),
		"sshm:B": []byte("pw-b"),
		"sshm:C": []byte("pw-c"),
	}
	if err := SetBatch(s, batch); err != nil {
		t.Fatalf("SetBatch: %v", err)
	}
	got, err := GetBatch(s, []string{"sshm:A", "sshm:C", "sshm:MISSING"})
	if err != nil {
		t.Fatalf("GetBatch: %v", err)
	}
	defer ZeroMap(got)
	if len(got) != 2 || string(got["sshm:A"]) != "pw-a" || string(got["sshm:C"]) != "pw-c" {
		t.Fatalf("unexpected GetBatch result: %+v", got)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if len(s.cachedPass) != 0 {
		t.Fatalf("expected cachedPass cleared on Close")
	}
	if calls != 1 {
		t.Fatalf("expected passphraseFn called once, got %d", calls)
	}
}
