package sshclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- matches OpenSSH hashed known_hosts format in test
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/oktaaa17/sshm/internal/config"
	"github.com/oktaaa17/sshm/internal/credstore"
	"golang.org/x/crypto/ssh"
)

type mockSSHServer struct {
	addr     string
	host     string
	port     int
	listener net.Listener
	hostKey  ssh.Signer
}

func startMockSSHServer(t *testing.T, expectedUser, expectedPass string) *mockSSHServer {
	t.Helper()

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate host key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("new signer: %v", err)
	}

	serverCfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == expectedUser && string(pass) == expectedPass {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("rejected auth for %s", c.User())
		},
	}
	serverCfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	go func() {
		for {
			nConn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleMockSSHConn(nConn, serverCfg)
		}
	}()

	t.Cleanup(func() { _ = ln.Close() })
	return &mockSSHServer{
		addr:     ln.Addr().String(),
		host:     host,
		port:     port,
		listener: ln,
		hostKey:  signer,
	}
}

func handleMockSSHConn(nConn net.Conn, cfg *ssh.ServerConfig) {
	defer nConn.Close()
	_, chans, reqs, err := ssh.NewServerConn(nConn, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)

	for newChan := range chans {
		switch newChan.ChannelType() {
		case "session":
			ch, requests, err := newChan.Accept()
			if err != nil {
				continue
			}
			go func(c ssh.Channel, in <-chan *ssh.Request) {
				defer c.Close()
				for req := range in {
					switch req.Type {
					case "exec":
						if len(req.Payload) >= 4 {
							cmdLen := binary.BigEndian.Uint32(req.Payload[:4])
							cmd := string(req.Payload[4 : 4+cmdLen])
							_ = req.Reply(true, nil)
							_, _ = fmt.Fprintf(c, "echo:%s\n", cmd)
							_, _ = c.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
							return
						}
					default:
						if req.WantReply {
							_ = req.Reply(true, nil)
						}
					}
				}
			}(ch, requests)

		case "direct-tcpip":
			// Support ProxyJump & local port forwarding in mock server!
			var payload struct {
				DestAddr   string
				DestPort   uint32
				OriginAddr string
				OriginPort uint32
			}
			if err := ssh.Unmarshal(newChan.ExtraData(), &payload); err != nil {
				_ = newChan.Reject(ssh.Prohibited, "bad payload")
				continue
			}
			target := net.JoinHostPort(payload.DestAddr, strconv.Itoa(int(payload.DestPort)))
			remote, err := net.Dial("tcp", target)
			if err != nil {
				_ = newChan.Reject(ssh.ConnectionFailed, err.Error())
				continue
			}
			ch, reqs, err := newChan.Accept()
			if err != nil {
				_ = remote.Close()
				continue
			}
			go ssh.DiscardRequests(reqs)
			go func() {
				defer ch.Close()
				defer remote.Close()
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(remote, ch); done <- struct{}{} }()
				go func() { _, _ = io.Copy(ch, remote); done <- struct{}{} }()
				<-done
			}()

		default:
			_ = newChan.Reject(ssh.UnknownChannelType, "unsupported")
		}
	}
}

func TestConnectDefaultSavePasswordAndExec(t *testing.T) {
	srv := startMockSSHServer(t, "alice", "hunter2")

	dir := t.TempDir()
	mgr, err := config.Load(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	mgr.Config.General.KnownHostsPath = filepath.Join(dir, "known_hosts")
	mgr.Config.General.StrictHostKeyChecking = "ask"

	store := credstore.NewVaultStore(dir, func() ([]byte, error) { return []byte("test-vault"), nil })

	saved, err := mgr.UpsertHost(config.Host{
		Alias:    "mock-box",
		Group:    "dev",
		Hostname: srv.host,
		Port:     srv.port,
		User:     "alice",
		Auth:     "password",
	})
	if err != nil {
		t.Fatalf("UpsertHost: %v", err)
	}

	// First connect: no saved password yet -> prompt supplies password -> TOFU accepts host key -> password saved automatically!
	promptCalls := 0
	var errOut bytes.Buffer
	conn1, err := Connect(context.Background(), ConnectOptions{
		Manager:   mgr,
		CredStore: store,
		Host:      mgr.ResolveHost(saved),
		In:        strings.NewReader("yes\n"),
		ErrOut:    &errOut,
		PromptSecret: func(prompt string) ([]byte, error) {
			promptCalls++
			return []byte("hunter2"), nil
		},
	})
	if err != nil {
		t.Fatalf("first Connect failed: %v", err)
	}

	var stdout, stderr bytes.Buffer
	if err := Exec(context.Background(), conn1.Client, "hello-world", &stdout, &stderr); err != nil {
		t.Fatalf("Exec failed: %v", err)
	}
	if strings.TrimSpace(stdout.String()) != "echo:hello-world" {
		t.Fatalf("unexpected Exec output: %q", stdout.String())
	}
	_ = conn1.Close()

	if promptCalls != 1 {
		t.Fatalf("expected 1 prompt call on first connect, got %d", promptCalls)
	}

	// Second connect: should reuse saved password + known_hosts WITHOUT prompting!
	conn2, err := Connect(context.Background(), ConnectOptions{
		Manager:   mgr,
		CredStore: store,
		Host:      mgr.ResolveHost(saved),
		ErrOut:    &errOut,
		PromptSecret: func(prompt string) ([]byte, error) {
			t.Fatalf("unexpected password prompt on second connect: %s", prompt)
			return nil, nil
		},
	})
	if err != nil {
		t.Fatalf("second Connect with saved password failed: %v", err)
	}
	_ = conn2.Close()
}

func TestProxyJumpAndKnownHostsMismatch(t *testing.T) {
	bastion := startMockSSHServer(t, "jumpuser", "jumppass")
	target := startMockSSHServer(t, "appuser", "apppass")

	dir := t.TempDir()
	mgr, err := config.Load(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	mgr.Config.General.KnownHostsPath = filepath.Join(dir, "known_hosts")
	mgr.Config.General.StrictHostKeyChecking = "no"

	store := credstore.NewVaultStore(dir, func() ([]byte, error) { return []byte("vpass"), nil })

	bHost, err := mgr.UpsertHost(config.Host{
		Alias:    "bastion",
		Group:    "prod",
		Hostname: bastion.host,
		Port:     bastion.port,
		User:     "jumpuser",
	})
	if err != nil {
		t.Fatalf("upsert bastion: %v", err)
	}
	_ = store.Set(bHost.CredentialRef, []byte("jumppass"))

	tHost, err := mgr.UpsertHost(config.Host{
		Alias:    "internal-app",
		Group:    "prod",
		Hostname: target.host,
		Port:     target.port,
		User:     "appuser",
		JumpHost: "bastion",
	})
	if err != nil {
		t.Fatalf("upsert target: %v", err)
	}
	_ = store.Set(tHost.CredentialRef, []byte("apppass"))

	conn, err := Connect(context.Background(), ConnectOptions{
		Manager:   mgr,
		CredStore: store,
		Host:      mgr.ResolveHost(tHost),
	})
	if err != nil {
		t.Fatalf("ProxyJump Connect failed: %v", err)
	}
	defer conn.Close()

	var stdout, stderr bytes.Buffer
	if err := Exec(context.Background(), conn.Client, "via-bastion", &stdout, &stderr); err != nil {
		t.Fatalf("Exec over ProxyJump failed: %v", err)
	}
	if strings.TrimSpace(stdout.String()) != "echo:via-bastion" {
		t.Fatalf("unexpected ProxyJump exec output: %q", stdout.String())
	}

	// Verify known_hosts mismatch detection
	khPath := filepath.Join(dir, "strict_known_hosts")
	// Seed known_hosts with bastion's key under target's address to simulate MITM key change.
	if err := appendKnownHost(khPath, target.addr, bastion.hostKey.PublicKey()); err != nil {
		t.Fatalf("appendKnownHost: %v", err)
	}
	cb, err := BuildHostKeyCallback(khPath, "ask", "internal-app", strings.NewReader("yes\n"), &bytes.Buffer{})
	if err != nil {
		t.Fatalf("BuildHostKeyCallback: %v", err)
	}
	remoteAddr := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: target.port}
	if err := cb(target.addr, remoteAddr, target.hostKey.PublicKey()); err == nil || !strings.Contains(err.Error(), "HAS CHANGED") {
		t.Fatalf("expected MITM key change warning, got: %v", err)
	}
}

func TestKeyboardInteractiveMFA(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	signer, _ := ssh.NewSignerFromKey(priv)
	srvCfg := &ssh.ServerConfig{
		KeyboardInteractiveCallback: func(c ssh.ConnMetadata, client ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			answers, err := client(c.User(), "2FA required", []string{"Password: ", "Verification code (OTP): "}, []bool{false, true})
			if err != nil {
				return nil, err
			}
			if len(answers) != 2 || answers[0] != "saved-pw" || answers[1] != "123456" {
				return nil, fmt.Errorf("unexpected MFA answers: %v", answers)
			}
			return &ssh.Permissions{}, nil
		},
	}
	srvCfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _, _, _ = ssh.NewServerConn(conn, srvCfg)
	}()

	otpPrompts := 0
	method := keyboardInteractiveAuth([]byte("saved-pw"), func(prompt string) ([]byte, error) {
		otpPrompts++
		return []byte("123456"), nil
	})
	cc, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{
		User:            "ops",
		Auth:            []ssh.AuthMethod{method},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), // #nosec G106 -- loopback unit test server
	})
	if err != nil {
		t.Fatalf("MFA dial failed: %v", err)
	}
	_ = cc.Close()
	if otpPrompts != 1 {
		t.Fatalf("expected exactly 1 OTP prompt, got %d", otpPrompts)
	}
}

func TestHashedKnownHostsRemovalAndMergeConflict(t *testing.T) {
	_, priv1, _ := ed25519.GenerateKey(rand.Reader)
	_, priv2, _ := ed25519.GenerateKey(rand.Reader)
	s1, _ := ssh.NewSignerFromKey(priv1)
	s2, _ := ssh.NewSignerFromKey(priv2)
	pub1 := s1.PublicKey()
	pub2 := s2.PublicKey()

	khPath := filepath.Join(t.TempDir(), "known_hosts")
	// Add a plain entry first and merge a matching key (idempotent skip) and conflicting key (MITM error).
	if err := appendKnownHost(khPath, "10.0.1.9:22", pub1); err != nil {
		t.Fatalf("appendKnownHost: %v", err)
	}
	added, skipped, _, err := MergeKnownHosts(khPath, []KnownHostEntry{
		{Host: "10.0.1.9", Port: 22, Line: "10.0.1.9 " + string(ssh.MarshalAuthorizedKey(pub1))},
	}, false, false)
	if err != nil || added != 0 || skipped != 1 {
		t.Fatalf("expected idempotent skip, got added=%d skipped=%d err=%v", added, skipped, err)
	}
	if _, _, _, err := MergeKnownHosts(khPath, []KnownHostEntry{
		{Host: "10.0.1.9", Port: 22, Line: "10.0.1.9 " + string(ssh.MarshalAuthorizedKey(pub2))},
	}, false, false); err == nil || !strings.Contains(err.Error(), "MITM conflict") {
		t.Fatalf("expected MITM conflict error, got %v", err)
	}

	// Test hashed |1|salt|hash removal (P-03).
	salt := []byte("01234567890123456789")
	if err := writeHashedKnownHost(khPath, "hashed.example.com", salt, pub1); err != nil {
		t.Fatalf("writeHashedKnownHost: %v", err)
	}
	removed, err := RemoveHostKey(khPath, "hashed.example.com", 22)
	if err != nil || removed != 1 {
		t.Fatalf("expected 1 hashed entry removed, got %d (err=%v)", removed, err)
	}
}

func writeHashedKnownHost(path, host string, salt []byte, key ssh.PublicKey) error {
	mac := hmac.New(sha1.New, salt) // #nosec G401 -- OpenSSH hashed known_hosts format mandates HMAC-SHA1
	_, _ = mac.Write([]byte(host))
	line := fmt.Sprintf("|1|%s|%s %s",
		base64.StdEncoding.EncodeToString(salt),
		base64.StdEncoding.EncodeToString(mac.Sum(nil)),
		strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))))
	raw, _ := os.ReadFile(filepath.Clean(path)) // #nosec G304 -- temp test file path
	return config.WriteFileAtomic(path, []byte(string(raw)+line+"\n"), 0o600)
}
