package sshclient

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha1" // #nosec G505 -- OpenSSH known_hosts hashed hostnames mandate HMAC-SHA1 per RFC/OpenSSH format
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/oktaaa17/sshm/internal/config"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

var knownHostsMu sync.Mutex

// KnownHostEntry represents a verified OpenSSH known_hosts line safe for portable bundle transfer.
type KnownHostEntry struct {
	Host string `json:"host"`
	Port int    `json:"port,omitempty"`
	Line string `json:"line"`
}

// BuildHostKeyCallback constructs an OpenSSH-compatible known_hosts verifier with TOFU support.
func BuildHostKeyCallback(knownHostsPath, mode, alias string, in io.Reader, out io.Writer) (ssh.HostKeyCallback, error) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "no" {
		return ssh.InsecureIgnoreHostKey(), nil // #nosec G106 -- explicit user opt-in via strict_host_key_checking=no (default is "ask")
	}

	path := config.ExpandPath(knownHostsPath)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("failed to create known_hosts directory: %w", err)
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		if err := config.WriteFileAtomic(path, []byte{}, 0o600); err != nil {
			return nil, fmt.Errorf("failed to initialize known_hosts file: %w", err)
		}
	}

	cb, err := knownhosts.New(path)
	if err != nil {
		return nil, fmt.Errorf("failed to load known_hosts (%s): %w", path, err)
	}

	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		err := cb(hostname, remote, key)
		if err == nil {
			return nil
		}

		var keyErr *knownhosts.KeyError
		if !errors.As(err, &keyErr) {
			return err
		}

		fp := ssh.FingerprintSHA256(key)

		// Host key CHANGED -> potential MITM attack!
		if len(keyErr.Want) > 0 {
			hint := alias
			if hint == "" {
				hint = hostname
			}
			return fmt.Errorf(
				"WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED for %s!\n"+
					"  Presented %s key fingerprint: %s\n"+
					"  This could indicate a man-in-the-middle attack or a reinstalled server.\n"+
					"  To remove the old key, run: sshm hostkey remove %s",
				hostname, key.Type(), fp, hint,
			)
		}

		// Host not found in known_hosts -> strict rejects, ask prompts TOFU.
		if mode == "yes" {
			return fmt.Errorf("host key for %s (%s) not found in %s (strict_host_key_checking=yes)", hostname, fp, path)
		}

		if in == nil || out == nil {
			return fmt.Errorf("unknown host key for %s (%s) and non-interactive session", hostname, fp)
		}

		fmt.Fprintf(out, "The authenticity of host '%s' (%s) can't be established.\n", hostname, remote.String())
		fmt.Fprintf(out, "%s key fingerprint is %s.\n", key.Type(), fp)
		fmt.Fprintf(out, "Are you sure you want to continue connecting (yes/no)? ")

		reader := bufio.NewReader(in)
		line, rerr := reader.ReadString('\n')
		if rerr != nil && !errors.Is(rerr, io.EOF) {
			return fmt.Errorf("failed reading host key confirmation: %w", rerr)
		}
		ans := strings.ToLower(strings.TrimSpace(line))
		if ans != "yes" && ans != "y" {
			return errors.New("host key verification rejected by user")
		}

		if err := appendKnownHost(path, hostname, key); err != nil {
			return fmt.Errorf("failed to persist host key: %w", err)
		}
		fmt.Fprintf(out, "Permanently added '%s' (%s) to %s.\n", hostname, key.Type(), path)
		return nil
	}, nil
}

func appendKnownHost(path, hostname string, key ssh.PublicKey) error {
	knownHostsMu.Lock()
	defer knownHostsMu.Unlock()

	p := filepath.Clean(path)
	raw, err := os.ReadFile(p) // #nosec G304 -- user-configured known_hosts path
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	norm := knownhosts.Normalize(hostname)
	line := knownhosts.Line([]string{norm}, key)
	content := string(raw)
	if content != "" && !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	content += line + "\n"
	return config.WriteFileAtomic(p, []byte(content), 0o600)
}

func buildHostTargets(hostname string, port int) map[string]struct{} {
	targets := map[string]struct{}{}
	h := strings.ToLower(strings.TrimSpace(hostname))
	if h == "" {
		return targets
	}
	targets[h] = struct{}{}
	if port <= 0 {
		port = 22
	}
	targets[strings.ToLower(fmt.Sprintf("[%s]:%d", h, port))] = struct{}{}
	if port == 22 {
		targets[strings.ToLower(knownhosts.Normalize(h))] = struct{}{}
	} else {
		targets[strings.ToLower(knownhosts.Normalize(net.JoinHostPort(h, fmt.Sprintf("%d", port))))] = struct{}{}
	}
	return targets
}

// matchHashedHost checks OpenSSH "|1|<b64-salt>|<b64-hmac-sha1>" entries per OpenSSH known_hosts spec.
func matchHashedHost(entryHost string, targets map[string]struct{}) bool {
	if !strings.HasPrefix(entryHost, "|1|") {
		return false
	}
	parts := strings.SplitN(entryHost, "|", 4)
	if len(parts) != 4 {
		return false
	}
	salt, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil || len(salt) == 0 {
		return false
	}
	expected, err := base64.StdEncoding.DecodeString(parts[3])
	if err != nil || len(expected) == 0 {
		return false
	}
	for target := range targets {
		mac := hmac.New(sha1.New, salt) // #nosec G401 -- OpenSSH hashed known_hosts format mandates HMAC-SHA1
		_, _ = mac.Write([]byte(target))
		if hmac.Equal(mac.Sum(nil), expected) {
			return true
		}
	}
	return false
}

func lineMatchesTargets(hostField string, targets map[string]struct{}) bool {
	for _, h := range strings.Split(hostField, ",") {
		tok := strings.TrimSpace(h)
		if tok == "" {
			continue
		}
		if _, ok := targets[strings.ToLower(tok)]; ok {
			return true
		}
		if matchHashedHost(tok, targets) {
			return true
		}
	}
	return false
}

// RemoveHostKey removes plain and OpenSSH-hashed (|1|...) entries matching hostname[:port] atomically.
func RemoveHostKey(knownHostsPath, hostname string, port int) (int, error) {
	knownHostsMu.Lock()
	defer knownHostsMu.Unlock()

	path := filepath.Clean(config.ExpandPath(knownHostsPath))
	raw, err := os.ReadFile(path) // #nosec G304 -- user-configured known_hosts path
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}

	targets := buildHostTargets(hostname, port)
	lines := strings.Split(string(raw), "\n")
	kept := make([]string, 0, len(lines))
	removed := 0

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			kept = append(kept, line)
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 3 {
			kept = append(kept, line)
			continue
		}
		if lineMatchesTargets(fields[0], targets) {
			removed++
			continue
		}
		kept = append(kept, line)
	}

	if removed > 0 {
		out := strings.Join(kept, "\n")
		if err := config.WriteFileAtomic(path, []byte(out), 0o600); err != nil {
			return 0, err
		}
	}
	return removed, nil
}

// ListKnownHosts returns non-empty, non-comment summary entries from known_hosts (with SHA-256 fingerprints).
func ListKnownHosts(knownHostsPath string) ([]string, error) {
	knownHostsMu.Lock()
	defer knownHostsMu.Unlock()

	path := filepath.Clean(config.ExpandPath(knownHostsPath))
	raw, err := os.ReadFile(path) // #nosec G304 -- user-configured known_hosts path
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}

	var out []string
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		_, hosts, pubKey, _, _, err := ssh.ParseKnownHosts([]byte(trimmed))
		if err != nil || pubKey == nil {
			continue
		}
		label := strings.Join(hosts, ",")
		if strings.HasPrefix(label, "|1|") {
			label = "<hashed>"
		}
		out = append(out, fmt.Sprintf("%s\t%s\t%s", label, pubKey.Type(), ssh.FingerprintSHA256(pubKey)))
	}
	return out, nil
}

// ExtractKnownHostsForHosts collects verified known_hosts lines matching any exported host (plain or hashed).
func ExtractKnownHostsForHosts(knownHostsPath string, hosts []config.ResolvedHost) ([]KnownHostEntry, error) {
	knownHostsMu.Lock()
	defer knownHostsMu.Unlock()

	path := filepath.Clean(config.ExpandPath(knownHostsPath))
	raw, err := os.ReadFile(path) // #nosec G304 -- user-configured known_hosts path
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}

	type targetSpec struct {
		host    string
		port    int
		targets map[string]struct{}
	}
	specs := make([]targetSpec, 0, len(hosts))
	for _, h := range hosts {
		p := h.EffectivePort
		if p <= 0 {
			p = 22
		}
		specs = append(specs, targetSpec{
			host:    h.Hostname,
			port:    p,
			targets: buildHostTargets(h.Hostname, p),
		})
	}

	seen := map[string]struct{}{}
	var entries []KnownHostEntry
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 3 {
			continue
		}
		_, _, pubKey, _, _, perr := ssh.ParseKnownHosts([]byte(trimmed))
		if perr != nil || pubKey == nil {
			continue
		}
		for _, sp := range specs {
			if !lineMatchesTargets(fields[0], sp.targets) {
				continue
			}
			// Emit canonical non-hashed normalized line so recipient can match & verify conflicts unambiguously.
			addr := sp.host
			if sp.port != 22 {
				addr = net.JoinHostPort(sp.host, fmt.Sprintf("%d", sp.port))
			}
			norm := knownhosts.Normalize(addr)
			canon := knownhosts.Line([]string{norm}, pubKey)
			if _, dup := seen[canon]; dup {
				continue
			}
			seen[canon] = struct{}{}
			entries = append(entries, KnownHostEntry{
				Host: sp.host,
				Port: sp.port,
				Line: canon,
			})
		}
	}
	return entries, nil
}

// MergeKnownHosts validates and atomically merges portable known_hosts entries.
// Existing identical keys are skipped; existing DIFFERENT keys trigger a hard MITM conflict error
// (or are skipped with a conflict report when skipConflicts is true).
func MergeKnownHosts(knownHostsPath string, entries []KnownHostEntry, skipConflicts, dryRun bool) (added, skipped int, conflicts []string, err error) {
	if len(entries) == 0 {
		return 0, 0, nil, nil
	}
	knownHostsMu.Lock()
	defer knownHostsMu.Unlock()

	path := filepath.Clean(config.ExpandPath(knownHostsPath))
	raw, rerr := os.ReadFile(path) // #nosec G304 -- user-configured known_hosts path
	if rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
		return 0, 0, nil, rerr
	}

	type existingKey struct {
		hostField string
		keyType   string
		fp        string
	}
	var existing []existingKey
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 3 {
			continue
		}
		_, _, pubKey, _, _, perr := ssh.ParseKnownHosts([]byte(trimmed))
		if perr != nil || pubKey == nil {
			continue
		}
		existing = append(existing, existingKey{
			hostField: fields[0],
			keyType:   pubKey.Type(),
			fp:        ssh.FingerprintSHA256(pubKey),
		})
	}

	var toAppend []string
	for _, entry := range entries {
		line := strings.TrimSpace(entry.Line)
		if line == "" {
			continue
		}
		_, parsedHosts, pubKey, _, _, perr := ssh.ParseKnownHosts([]byte(line))
		if perr != nil || pubKey == nil || len(parsedHosts) == 0 {
			return added, skipped, conflicts, fmt.Errorf("invalid known_hosts entry for %q", entry.Host)
		}
		port := entry.Port
		if port <= 0 {
			port = 22
		}
		targets := buildHostTargets(entry.Host, port)
		for _, ph := range parsedHosts {
			targets[strings.ToLower(strings.TrimSpace(ph))] = struct{}{}
		}
		newFP := ssh.FingerprintSHA256(pubKey)
		newType := pubKey.Type()

		exactMatch := false
		conflictMsg := ""
		for _, ex := range existing {
			if !lineMatchesTargets(ex.hostField, targets) {
				continue
			}
			if ex.fp == newFP {
				exactMatch = true
				break
			}
			// Different key of same algorithm (or any changed key) flags MITM conflict!
			if ex.keyType == newType || conflictMsg == "" {
				conflictMsg = fmt.Sprintf("MITM conflict for %s:%d: local %s (%s) != bundle %s (%s)",
					entry.Host, port, ex.keyType, ex.fp, newType, newFP)
			}
		}

		if exactMatch {
			skipped++
			continue
		}
		if conflictMsg != "" {
			conflicts = append(conflicts, conflictMsg)
			if !skipConflicts {
				return added, skipped, conflicts, errors.New(conflictMsg)
			}
			skipped++
			continue
		}

		addr := entry.Host
		if port != 22 {
			addr = net.JoinHostPort(entry.Host, fmt.Sprintf("%d", port))
		}
		canon := knownhosts.Line([]string{knownhosts.Normalize(addr)}, pubKey)
		toAppend = append(toAppend, canon)
		existing = append(existing, existingKey{
			hostField: knownhosts.Normalize(addr),
			keyType:   newType,
			fp:        newFP,
		})
		added++
	}

	if dryRun || len(toAppend) == 0 {
		return added, skipped, conflicts, nil
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return added, skipped, conflicts, err
	}
	content := string(raw)
	if content != "" && !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	content += strings.Join(toAppend, "\n") + "\n"
	if err := config.WriteFileAtomic(path, []byte(content), 0o600); err != nil {
		return added, skipped, conflicts, err
	}
	_ = config.RestrictPathToCurrentUser(path)
	return added, skipped, conflicts, nil
}
