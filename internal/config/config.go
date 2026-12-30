package config

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/pelletier/go-toml/v2"
)

const (
	DefaultGroupName = "default"
	DefaultPort      = 22
	AppPublisher     = "Oktanetflow"
	AppCopyright     = "Copyright © 2026 Oktanetflow"
)

// sanitizeField strips control characters (including NUL bytes) and surrounding whitespace.
func sanitizeField(s string) string {
	cleaned := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s)
	return strings.TrimSpace(cleaned)
}

// AppConfig represents global settings in config.toml.
type AppConfig struct {
	General GeneralConfig `toml:"general"`
	SSH     SSHConfig     `toml:"ssh"`
	UI      UIConfig      `toml:"ui"`
}

type GeneralConfig struct {
	DefaultGroup          string `toml:"default_group"`
	SavePasswordByDefault bool   `toml:"save_password_by_default"`
	CredentialBackend     string `toml:"credential_backend"` // "wincred" | "dpapi" | "vault"
	KnownHostsPath        string `toml:"known_hosts_path"`
	StrictHostKeyChecking string `toml:"strict_host_key_checking"` // "ask" | "yes" | "no"
}

type SSHConfig struct {
	ConnectTimeoutSec    int  `toml:"connect_timeout_sec"`
	KeepaliveIntervalSec int  `toml:"keepalive_interval_sec"`
	KeepaliveCountMax    int  `toml:"keepalive_count_max"`
	UseSSHAgent          bool `toml:"use_ssh_agent"`
}

type UIConfig struct {
	Theme                   string `toml:"theme"` // "minimal-dark" | "minimal-light" | "mono"
	ShowLastConnected       bool   `toml:"show_last_connected"`
	CollapseGroupsByDefault bool   `toml:"collapse_groups_by_default"`
	AutoProbeOnStart        bool   `toml:"auto_probe_on_start"`
	ReturnToTUIOnExit       bool   `toml:"return_to_tui_on_exit"`
	SetTerminalTitle        bool   `toml:"set_terminal_title"`
}

// PortableConfigSubset holds OS-independent settings safe to export/import across devices.
// Local paths and credential backends (credential_backend, known_hosts_path) are excluded intentionally.
type PortableConfigSubset struct {
	DefaultGroup            string `json:"default_group,omitempty"`
	SavePasswordByDefault   *bool  `json:"save_password_by_default,omitempty"`
	StrictHostKeyChecking   string `json:"strict_host_key_checking,omitempty"`
	ConnectTimeoutSec       int    `json:"connect_timeout_sec,omitempty"`
	KeepaliveIntervalSec    int    `json:"keepalive_interval_sec,omitempty"`
	KeepaliveCountMax       int    `json:"keepalive_count_max,omitempty"`
	UseSSHAgent             *bool  `json:"use_ssh_agent,omitempty"`
	Theme                   string `json:"theme,omitempty"`
	ShowLastConnected       *bool  `json:"show_last_connected,omitempty"`
	CollapseGroupsByDefault *bool  `json:"collapse_groups_by_default,omitempty"`
	AutoProbeOnStart        *bool  `json:"auto_probe_on_start,omitempty"`
	ReturnToTUIOnExit       *bool  `json:"return_to_tui_on_exit,omitempty"`
	SetTerminalTitle        *bool  `json:"set_terminal_title,omitempty"`
}

// Group defines a logical group of hosts with optional inheritable defaults.
type Group struct {
	Color               string `toml:"color,omitempty"`
	DefaultUser         string `toml:"default_user,omitempty"`
	DefaultPort         int    `toml:"default_port,omitempty"`
	DefaultIdentityFile string `toml:"default_identity_file,omitempty"`
	DefaultJump         string `toml:"default_jump,omitempty"`
}

// PortForward defines a local, remote, or dynamic SOCKS5 tunnel.
type PortForward struct {
	Type   string `toml:"type"` // "local" | "remote" | "dynamic"
	Bind   string `toml:"bind"`
	Target string `toml:"target,omitempty"`
}

// Host represents a saved SSH host profile. Never stores plaintext passwords.
type Host struct {
	ID            string        `toml:"id"`
	Alias         string        `toml:"alias"`
	Group         string        `toml:"group"`
	Hostname      string        `toml:"hostname"`
	Port          int           `toml:"port,omitempty"`
	User          string        `toml:"user,omitempty"`
	Auth          string        `toml:"auth,omitempty"` // "password" | "key" | "agent" | "auto"
	CredentialRef string        `toml:"credential_ref,omitempty"`
	SavePassword  *bool         `toml:"save_password,omitempty"`
	IdentityFile  string        `toml:"identity_file,omitempty"`
	JumpHost      string        `toml:"jump_host,omitempty"`
	Tags          []string      `toml:"tags,omitempty"`
	Notes         string        `toml:"notes,omitempty"`
	Pinned        bool          `toml:"pinned,omitempty"`
	LastConnected string        `toml:"last_connected,omitempty"`
	Forwards      []PortForward `toml:"forwards,omitempty"`
}

// HostsFile represents hosts.toml.
type HostsFile struct {
	Groups map[string]Group `toml:"groups"`
	Hosts  []Host           `toml:"hosts"`
}

// ResolvedHost is a Host with group inheritance and global defaults applied.
type ResolvedHost struct {
	Host
	EffectivePort         int
	EffectiveUser         string
	EffectiveIdentityFile string
	EffectiveJumpHost     string
	EffectiveSavePassword bool
	GroupColor            string
}

// Manager handles loading, resolving, and persisting config.toml and hosts.toml.
type Manager struct {
	mu        sync.Mutex
	Dir       string
	Config    AppConfig
	HostsFile HostsFile
}

// DefaultAppConfig returns sensible Windows-first defaults.
func DefaultAppConfig() AppConfig {
	return AppConfig{
		General: GeneralConfig{
			DefaultGroup:          DefaultGroupName,
			SavePasswordByDefault: true,
			CredentialBackend:     defaultBackendForOS(),
			KnownHostsPath:        "~/.ssh/known_hosts",
			StrictHostKeyChecking: "ask",
		},
		SSH: SSHConfig{
			ConnectTimeoutSec:    10,
			KeepaliveIntervalSec: 30,
			KeepaliveCountMax:    3,
			UseSSHAgent:          true,
		},
		UI: UIConfig{
			Theme:                   "minimal-dark",
			ShowLastConnected:       true,
			CollapseGroupsByDefault: false,
			AutoProbeOnStart:        true,
			ReturnToTUIOnExit:       false,
			SetTerminalTitle:        true,
		},
	}
}

func defaultBackendForOS() string {
	if os.PathSeparator == '\\' {
		return "wincred"
	}
	return "vault"
}

// ResolveConfigDir returns the directory for sshm config files.
// Respects SSHM_CONFIG_DIR if set; otherwise uses %APPDATA%\sshm (Windows) or user config dir.
func ResolveConfigDir() (string, error) {
	if env := strings.TrimSpace(os.Getenv("SSHM_CONFIG_DIR")); env != "" {
		return env, nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		home, herr := os.UserHomeDir()
		if herr != nil {
			return "", fmt.Errorf("cannot determine config directory: %w", err)
		}
		return filepath.Join(home, ".sshm"), nil
	}
	return filepath.Join(base, "sshm"), nil
}

// ExpandPath expands leading ~ to the current user's home directory.
func ExpandPath(p string) string {
	if p == "" {
		return ""
	}
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		if home, err := os.UserHomeDir(); err == nil {
			if p == "~" {
				return home
			}
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

// GenerateID generates a sortable, unique 20-char Crockford-like uppercase ID.
func GenerateID() string {
	var buf [12]byte
	ms := time.Now().UnixMilli()
	if ms < 0 {
		ms = 0
	}
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(ms))
	copy(buf[:6], ts[2:])
	_, _ = rand.Read(buf[6:])
	enc := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(buf[:])
	return enc
}

// BoolPtr returns a pointer to b.
func BoolPtr(b bool) *bool {
	return &b
}

// Load loads config.toml and hosts.toml from dir (or default dir if empty), creating defaults if absent.
func Load(dir string) (*Manager, error) {
	if dir == "" {
		var err error
		dir, err = ResolveConfigDir()
		if err != nil {
			return nil, err
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("failed to create config dir %s: %w", dir, err)
	}
	_ = RestrictDirToCurrentUser(dir)

	m := &Manager{
		Dir:    dir,
		Config: DefaultAppConfig(),
		HostsFile: HostsFile{
			Groups: map[string]Group{},
			Hosts:  []Host{},
		},
	}

	cfgPath := filepath.Clean(m.ConfigPath())
	if data, err := os.ReadFile(cfgPath); err == nil { // #nosec G304 -- config file inside resolved sshm config directory
		if err := toml.Unmarshal(data, &m.Config); err != nil {
			return nil, fmt.Errorf("failed to parse %s: %w", cfgPath, err)
		}
		// Fill zero-values with safe defaults.
		if m.Config.General.DefaultGroup == "" {
			m.Config.General.DefaultGroup = DefaultGroupName
		}
		if m.Config.General.CredentialBackend == "" {
			m.Config.General.CredentialBackend = defaultBackendForOS()
		}
		if m.Config.General.KnownHostsPath == "" {
			m.Config.General.KnownHostsPath = "~/.ssh/known_hosts"
		}
		if m.Config.General.StrictHostKeyChecking == "" {
			m.Config.General.StrictHostKeyChecking = "ask"
		}
		if m.Config.SSH.ConnectTimeoutSec <= 0 {
			m.Config.SSH.ConnectTimeoutSec = 10
		}
		if m.Config.SSH.KeepaliveIntervalSec < 0 {
			m.Config.SSH.KeepaliveIntervalSec = 30
		}
		if m.Config.SSH.KeepaliveCountMax <= 0 {
			m.Config.SSH.KeepaliveCountMax = 3
		}
		if m.Config.UI.Theme == "" {
			m.Config.UI.Theme = "minimal-dark"
		}
	} else if errors.Is(err, os.ErrNotExist) {
		if err := m.SaveConfig(); err != nil {
			return nil, err
		}
	} else {
		return nil, err
	}

	hostsPath := filepath.Clean(m.HostsPath())
	if data, err := os.ReadFile(hostsPath); err == nil { // #nosec G304 -- hosts file inside resolved sshm config directory
		if err := toml.Unmarshal(data, &m.HostsFile); err != nil {
			return nil, fmt.Errorf("failed to parse %s: %w", hostsPath, err)
		}
		if m.HostsFile.Groups == nil {
			m.HostsFile.Groups = map[string]Group{}
		}
		for i := range m.HostsFile.Hosts {
			m.HostsFile.Hosts[i].Alias = sanitizeField(m.HostsFile.Hosts[i].Alias)
			m.HostsFile.Hosts[i].Hostname = sanitizeField(m.HostsFile.Hosts[i].Hostname)
			m.HostsFile.Hosts[i].User = sanitizeField(m.HostsFile.Hosts[i].User)
			m.HostsFile.Hosts[i].Group = sanitizeField(m.HostsFile.Hosts[i].Group)
			m.HostsFile.Hosts[i].JumpHost = sanitizeField(m.HostsFile.Hosts[i].JumpHost)
			m.HostsFile.Hosts[i].IdentityFile = sanitizeField(m.HostsFile.Hosts[i].IdentityFile)
			m.HostsFile.Hosts[i].Notes = sanitizeField(m.HostsFile.Hosts[i].Notes)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	return m, nil
}

func (m *Manager) ConfigPath() string {
	return filepath.Join(m.Dir, "config.toml")
}

func (m *Manager) HostsPath() string {
	return filepath.Join(m.Dir, "hosts.toml")
}

func (m *Manager) SaveConfig() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.saveConfigLocked()
}

func (m *Manager) saveConfigLocked() error {
	data, err := toml.Marshal(&m.Config)
	if err != nil {
		return err
	}
	return WriteFileAtomic(m.ConfigPath(), data, 0o600)
}

func (m *Manager) SaveHosts() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.saveHostsLocked()
}

func (m *Manager) saveHostsLocked() error {
	data, err := toml.Marshal(&m.HostsFile)
	if err != nil {
		return err
	}
	return WriteFileAtomic(m.HostsPath(), data, 0o600)
}

// WriteFileAtomic writes data to a unique temporary file in the same directory and atomically replaces path.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmpFile, err := os.CreateTemp(dir, ".sshm-tmp-*")
	if err != nil {
		return err
	}
	tmp := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()

	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	_ = os.Chmod(tmp, perm)

	if err := os.Rename(tmp, path); err != nil {
		// On Windows, os.Rename may fail if destination exists on older filesystems; fallback.
		_ = os.Remove(path)
		if err2 := os.Rename(tmp, path); err2 != nil {
			return err2
		}
	}
	cleanup = false
	return nil
}

// ResolveHost applies group defaults and global settings to a host.
func (m *Manager) ResolveHost(h Host) ResolvedHost {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.resolveHostLocked(h)
}

func (m *Manager) resolveHostLocked(h Host) ResolvedHost {
	groupName := h.Group
	if groupName == "" {
		groupName = m.Config.General.DefaultGroup
	}
	grp := m.HostsFile.Groups[groupName]

	effPort := h.Port
	if effPort <= 0 {
		if grp.DefaultPort > 0 {
			effPort = grp.DefaultPort
		} else {
			effPort = DefaultPort
		}
	}

	effUser := h.User
	if effUser == "" {
		effUser = grp.DefaultUser
	}
	if effUser == "" {
		effUser = currentOSUser()
	}

	effKey := h.IdentityFile
	if effKey == "" {
		effKey = grp.DefaultIdentityFile
	}

	effJump := h.JumpHost
	if effJump == "" {
		effJump = grp.DefaultJump
	}

	effSave := m.Config.General.SavePasswordByDefault
	if h.SavePassword != nil {
		effSave = *h.SavePassword
	}

	resolved := ResolvedHost{
		Host:                  h,
		EffectivePort:         effPort,
		EffectiveUser:         effUser,
		EffectiveIdentityFile: ExpandPath(effKey),
		EffectiveJumpHost:     effJump,
		EffectiveSavePassword: effSave,
		GroupColor:            grp.Color,
	}
	if resolved.Group == "" {
		resolved.Group = groupName
	}
	return resolved
}

func currentOSUser() string {
	for _, k := range []string{"USERNAME", "USER"} {
		if v := os.Getenv(k); v != "" {
			return v
		}
	}
	return "root"
}

// FindHost looks up a host by alias (case-insensitive fallback).
func (m *Manager) FindHost(alias string) (Host, int, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.findHostLocked(alias)
}

func (m *Manager) findHostLocked(alias string) (Host, int, bool) {
	for i, h := range m.HostsFile.Hosts {
		if h.Alias == alias {
			return h, i, true
		}
	}
	for i, h := range m.HostsFile.Hosts {
		if strings.EqualFold(h.Alias, alias) {
			return h, i, true
		}
	}
	return Host{}, -1, false
}

// UpsertHost adds or updates a host by ID or Alias.
func (m *Manager) UpsertHost(h Host) (Host, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	h.Alias = sanitizeField(h.Alias)
	h.Hostname = sanitizeField(h.Hostname)
	h.User = sanitizeField(h.User)
	h.Group = sanitizeField(h.Group)
	h.JumpHost = sanitizeField(h.JumpHost)
	h.IdentityFile = sanitizeField(h.IdentityFile)
	h.Notes = sanitizeField(h.Notes)
	if len(h.Tags) > 0 {
		cleanTags := make([]string, 0, len(h.Tags))
		for _, t := range h.Tags {
			if ct := sanitizeField(t); ct != "" {
				cleanTags = append(cleanTags, ct)
			}
		}
		h.Tags = cleanTags
	}
	if h.Alias == "" {
		return h, errors.New("host alias is required")
	}
	if h.Hostname == "" {
		return h, errors.New("hostname is required")
	}
	if h.Group == "" {
		h.Group = m.Config.General.DefaultGroup
	}

	// Match existing host BEFORE generating a new ID/CredentialRef so existing credentials are never orphaned.
	existingIdx := -1
	for i, existing := range m.HostsFile.Hosts {
		if (h.ID != "" && existing.ID == h.ID) || strings.EqualFold(existing.Alias, h.Alias) {
			existingIdx = i
			break
		}
	}
	if existingIdx >= 0 {
		existing := m.HostsFile.Hosts[existingIdx]
		h.ID = existing.ID
		if h.CredentialRef == "" {
			h.CredentialRef = existing.CredentialRef
		}
		if h.LastConnected == "" {
			h.LastConnected = existing.LastConnected
		}
	}

	if h.ID == "" {
		h.ID = GenerateID()
	}
	if h.CredentialRef == "" {
		h.CredentialRef = "sshm:" + h.ID
	}
	if h.Auth == "" {
		if h.IdentityFile != "" {
			h.Auth = "key"
		} else {
			h.Auth = "password"
		}
	}
	if h.SavePassword == nil {
		h.SavePassword = BoolPtr(m.Config.General.SavePasswordByDefault)
	}

	if _, exists := m.HostsFile.Groups[h.Group]; !exists {
		m.HostsFile.Groups[h.Group] = Group{}
	}

	if existingIdx >= 0 {
		m.HostsFile.Hosts[existingIdx] = h
	} else {
		m.HostsFile.Hosts = append(m.HostsFile.Hosts, h)
	}
	return h, m.saveHostsLocked()
}

// DeleteHost removes a host by alias and returns the deleted Host.
func (m *Manager) DeleteHost(alias string) (Host, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	h, idx, ok := m.findHostLocked(alias)
	if !ok {
		return Host{}, fmt.Errorf("host %q not found", alias)
	}
	m.HostsFile.Hosts = append(m.HostsFile.Hosts[:idx], m.HostsFile.Hosts[idx+1:]...)
	return h, m.saveHostsLocked()
}

// TouchLastConnected updates the host's last_connected timestamp safely across concurrent goroutines.
func (m *Manager) TouchLastConnected(alias string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	_, idx, ok := m.findHostLocked(alias)
	if !ok {
		return nil
	}
	m.HostsFile.Hosts[idx].LastConnected = time.Now().UTC().Format(time.RFC3339)
	return m.saveHostsLocked()
}

// AllGroupNames returns sorted group names across declared groups and host references.
func (m *Manager) AllGroupNames() []string {
	m.mu.Lock()
	defer m.mu.Unlock()

	set := map[string]struct{}{}
	for name := range m.HostsFile.Groups {
		set[name] = struct{}{}
	}
	for _, h := range m.HostsFile.Hosts {
		g := h.Group
		if g == "" {
			g = m.Config.General.DefaultGroup
		}
		set[g] = struct{}{}
	}
	names := make([]string, 0, len(set))
	for name := range set {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// HostsInGroup returns all hosts belonging to groupName (or all hosts if groupName is "").
func (m *Manager) HostsInGroup(groupName string) []ResolvedHost {
	m.mu.Lock()
	defer m.mu.Unlock()

	var out []ResolvedHost
	for _, h := range m.HostsFile.Hosts {
		r := m.resolveHostLocked(h)
		if groupName == "" || strings.EqualFold(r.Group, groupName) {
			out = append(out, r)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Pinned != out[j].Pinned {
			return out[i].Pinned
		}
		return strings.ToLower(out[i].Alias) < strings.ToLower(out[j].Alias)
	})
	return out
}

// CreateOrUpdateGroup creates or updates group metadata.
func (m *Manager) CreateOrUpdateGroup(name string, g Group) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New("group name is required")
	}
	m.HostsFile.Groups[name] = g
	return m.saveHostsLocked()
}

// RenameGroup renames a group and updates all hosts belonging to it.
func (m *Manager) RenameGroup(oldName, newName string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	oldName = strings.TrimSpace(oldName)
	newName = strings.TrimSpace(newName)
	if oldName == "" || newName == "" {
		return errors.New("both old and new group names are required")
	}
	g, ok := m.HostsFile.Groups[oldName]
	hasHosts := false
	for i := range m.HostsFile.Hosts {
		if m.HostsFile.Hosts[i].Group == oldName {
			m.HostsFile.Hosts[i].Group = newName
			hasHosts = true
		}
	}
	if !ok && !hasHosts {
		return fmt.Errorf("group %q not found", oldName)
	}
	delete(m.HostsFile.Groups, oldName)
	m.HostsFile.Groups[newName] = g
	return m.saveHostsLocked()
}

// DeleteGroup deletes a group. If deleteHosts is true, returns deleted hosts; otherwise moves hosts to default group.
func (m *Manager) DeleteGroup(name string, deleteHosts bool) ([]Host, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("group name is required")
	}
	delete(m.HostsFile.Groups, name)
	var removed []Host
	kept := make([]Host, 0, len(m.HostsFile.Hosts))
	for _, h := range m.HostsFile.Hosts {
		if strings.EqualFold(h.Group, name) {
			if deleteHosts {
				removed = append(removed, h)
				continue
			}
			h.Group = m.Config.General.DefaultGroup
		}
		kept = append(kept, h)
	}
	m.HostsFile.Hosts = kept
	return removed, m.saveHostsLocked()
}

// BatchImportResult summarizes an atomic batch import into hosts.toml.
type BatchImportResult struct {
	Inserted int
	Updated  int
	Skipped  int
	RefRemap map[string]string // old bundle credential/key ref -> destination credential/key ref
	HostIDs  map[string]string // old bundle host ID -> destination host ID
	Warnings []string
}

// SnapshotHosts returns a mutex-safe deep copy of AppConfig, Groups, and Hosts for export or rollback.
func (m *Manager) SnapshotHosts() (AppConfig, HostsFile) {
	m.mu.Lock()
	defer m.mu.Unlock()

	cfgCopy := m.Config
	groupsCopy := make(map[string]Group, len(m.HostsFile.Groups))
	for k, v := range m.HostsFile.Groups {
		groupsCopy[k] = v
	}
	hostsCopy := make([]Host, len(m.HostsFile.Hosts))
	for i, h := range m.HostsFile.Hosts {
		hc := h
		if h.Tags != nil {
			hc.Tags = append([]string(nil), h.Tags...)
		}
		if h.Forwards != nil {
			hc.Forwards = append([]PortForward(nil), h.Forwards...)
		}
		if h.SavePassword != nil {
			hc.SavePassword = BoolPtr(*h.SavePassword)
		}
		hostsCopy[i] = hc
	}
	return cfgCopy, HostsFile{Groups: groupsCopy, Hosts: hostsCopy}
}

// RestoreHosts replaces Groups and Hosts atomically (used for rollback on failed import).
func (m *Manager) RestoreHosts(hf HostsFile) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if hf.Groups == nil {
		hf.Groups = map[string]Group{}
	}
	m.HostsFile = hf
	return m.saveHostsLocked()
}

// ExtractPortableConfig exports safe OS-independent configuration settings.
func (m *Manager) ExtractPortableConfig() *PortableConfigSubset {
	m.mu.Lock()
	defer m.mu.Unlock()
	return &PortableConfigSubset{
		DefaultGroup:            m.Config.General.DefaultGroup,
		SavePasswordByDefault:   BoolPtr(m.Config.General.SavePasswordByDefault),
		StrictHostKeyChecking:   m.Config.General.StrictHostKeyChecking,
		ConnectTimeoutSec:       m.Config.SSH.ConnectTimeoutSec,
		KeepaliveIntervalSec:    m.Config.SSH.KeepaliveIntervalSec,
		KeepaliveCountMax:       m.Config.SSH.KeepaliveCountMax,
		UseSSHAgent:             BoolPtr(m.Config.SSH.UseSSHAgent),
		Theme:                   m.Config.UI.Theme,
		ShowLastConnected:       BoolPtr(m.Config.UI.ShowLastConnected),
		CollapseGroupsByDefault: BoolPtr(m.Config.UI.CollapseGroupsByDefault),
		AutoProbeOnStart:        BoolPtr(m.Config.UI.AutoProbeOnStart),
		ReturnToTUIOnExit:       BoolPtr(m.Config.UI.ReturnToTUIOnExit),
		SetTerminalTitle:        BoolPtr(m.Config.UI.SetTerminalTitle),
	}
}

// ApplyPortableConfig merges validated OS-independent settings without touching local backend/paths.
// Downgrading strict_host_key_checking to "no" is rejected with a warning.
func (m *Manager) ApplyPortableConfig(pc *PortableConfigSubset, persist bool) ([]string, error) {
	if pc == nil {
		return nil, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	var warnings []string
	if v := sanitizeField(pc.DefaultGroup); v != "" {
		m.Config.General.DefaultGroup = v
	}
	if pc.SavePasswordByDefault != nil {
		m.Config.General.SavePasswordByDefault = *pc.SavePasswordByDefault
	}
	if v := strings.ToLower(strings.TrimSpace(pc.StrictHostKeyChecking)); v != "" {
		switch v {
		case "ask", "yes":
			m.Config.General.StrictHostKeyChecking = v
		case "no":
			warnings = append(warnings, "ignored strict_host_key_checking='no' from imported bundle to prevent host-key downgrade")
		default:
			warnings = append(warnings, fmt.Sprintf("ignored invalid strict_host_key_checking=%q from imported bundle", v))
		}
	}
	if pc.ConnectTimeoutSec > 0 && pc.ConnectTimeoutSec <= 300 {
		m.Config.SSH.ConnectTimeoutSec = pc.ConnectTimeoutSec
	}
	if pc.KeepaliveIntervalSec >= 0 && pc.KeepaliveIntervalSec <= 3600 {
		m.Config.SSH.KeepaliveIntervalSec = pc.KeepaliveIntervalSec
	}
	if pc.KeepaliveCountMax > 0 && pc.KeepaliveCountMax <= 100 {
		m.Config.SSH.KeepaliveCountMax = pc.KeepaliveCountMax
	}
	if pc.UseSSHAgent != nil {
		m.Config.SSH.UseSSHAgent = *pc.UseSSHAgent
	}
	if v := strings.ToLower(strings.TrimSpace(pc.Theme)); v != "" {
		switch v {
		case "minimal-dark", "minimal-light", "mono":
			m.Config.UI.Theme = v
		default:
			warnings = append(warnings, fmt.Sprintf("ignored unknown theme=%q from imported bundle", v))
		}
	}
	if pc.ShowLastConnected != nil {
		m.Config.UI.ShowLastConnected = *pc.ShowLastConnected
	}
	if pc.CollapseGroupsByDefault != nil {
		m.Config.UI.CollapseGroupsByDefault = *pc.CollapseGroupsByDefault
	}
	if pc.AutoProbeOnStart != nil {
		m.Config.UI.AutoProbeOnStart = *pc.AutoProbeOnStart
	}
	if pc.ReturnToTUIOnExit != nil {
		m.Config.UI.ReturnToTUIOnExit = *pc.ReturnToTUIOnExit
	}
	if pc.SetTerminalTitle != nil {
		m.Config.UI.SetTerminalTitle = *pc.SetTerminalTitle
	}
	if !persist {
		return warnings, nil
	}
	return warnings, m.saveConfigLocked()
}

// ValidateHost checks imported or edited host fields for safety and well-formedness.
func ValidateHost(h Host) error {
	if sanitizeField(h.Alias) == "" {
		return errors.New("host alias is required")
	}
	if sanitizeField(h.Hostname) == "" {
		return errors.New("hostname is required")
	}
	if h.Port < 0 || h.Port > 65535 {
		return fmt.Errorf("invalid port %d for host %q (must be 0..65535)", h.Port, h.Alias)
	}
	switch strings.ToLower(strings.TrimSpace(h.Auth)) {
	case "", "password", "key", "agent", "auto":
	default:
		return fmt.Errorf("invalid auth mode %q for host %q", h.Auth, h.Alias)
	}
	for _, f := range h.Forwards {
		switch strings.ToLower(strings.TrimSpace(f.Type)) {
		case "local", "remote", "dynamic":
		default:
			return fmt.Errorf("invalid forward type %q on host %q", f.Type, h.Alias)
		}
		if strings.TrimSpace(f.Bind) == "" {
			return fmt.Errorf("empty forward bind address on host %q", h.Alias)
		}
	}
	return nil
}

// UpsertHostsBatch merges groups and hosts in O(N) time with a single atomic write/fsync,
// returning explicit credential reference remaps so alias/ID collisions never orphan secrets.
// When overwrite is false (merge mode), existing group definitions and host metadata are preserved
// while still mapping bundle credential refs onto the existing destination host IDs.
// When dryRun is true, computes the full result without mutating state or disk.
func (m *Manager) UpsertHostsBatch(groups map[string]Group, hosts []Host, overwrite, dryRun bool) (BatchImportResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	res := BatchImportResult{
		RefRemap: make(map[string]string, len(hosts)*2),
		HostIDs:  make(map[string]string, len(hosts)),
	}

	// Work on copies so validation errors or dry-run never partially mutate state.
	newGroups := make(map[string]Group, len(m.HostsFile.Groups)+len(groups))
	for k, v := range m.HostsFile.Groups {
		newGroups[k] = v
	}
	for gName, g := range groups {
		gn := sanitizeField(gName)
		if gn == "" {
			continue
		}
		if g.DefaultPort < 0 || g.DefaultPort > 65535 {
			return res, fmt.Errorf("invalid default_port %d in group %q", g.DefaultPort, gn)
		}
		g.Color = sanitizeField(g.Color)
		g.DefaultUser = sanitizeField(g.DefaultUser)
		g.DefaultIdentityFile = sanitizeField(g.DefaultIdentityFile)
		g.DefaultJump = sanitizeField(g.DefaultJump)
		if _, exists := newGroups[gn]; !exists || overwrite {
			newGroups[gn] = g
		}
	}

	newHosts := make([]Host, len(m.HostsFile.Hosts), len(m.HostsFile.Hosts)+len(hosts))
	copy(newHosts, m.HostsFile.Hosts)

	idIdx := make(map[string]int, len(newHosts)+len(hosts))
	aliasIdx := make(map[string]int, len(newHosts)+len(hosts))
	for i, existing := range newHosts {
		if existing.ID != "" {
			idIdx[existing.ID] = i
		}
		if existing.Alias != "" {
			aliasIdx[strings.ToLower(existing.Alias)] = i
		}
	}

	for _, raw := range hosts {
		h := raw
		h.Alias = sanitizeField(h.Alias)
		h.Hostname = sanitizeField(h.Hostname)
		h.User = sanitizeField(h.User)
		h.Group = sanitizeField(h.Group)
		h.JumpHost = sanitizeField(h.JumpHost)
		h.IdentityFile = sanitizeField(h.IdentityFile)
		h.Notes = sanitizeField(h.Notes)
		h.Auth = strings.ToLower(sanitizeField(h.Auth))
		if len(h.Tags) > 0 {
			cleanTags := make([]string, 0, len(h.Tags))
			for _, t := range h.Tags {
				if ct := sanitizeField(t); ct != "" {
					cleanTags = append(cleanTags, ct)
				}
			}
			h.Tags = cleanTags
		}
		if err := ValidateHost(h); err != nil {
			return res, err
		}
		if h.Group == "" {
			h.Group = m.Config.General.DefaultGroup
		}
		if _, exists := newGroups[h.Group]; !exists {
			newGroups[h.Group] = Group{}
		}

		origID := raw.ID
		origCredRef := raw.CredentialRef
		aliasKey := strings.ToLower(h.Alias)

		matchIdx := -1
		if idx, ok := aliasIdx[aliasKey]; ok {
			matchIdx = idx
		} else if h.ID != "" {
			if idx, ok := idIdx[h.ID]; ok {
				matchIdx = idx
			}
		}

		if matchIdx >= 0 {
			existing := newHosts[matchIdx]
			destID := existing.ID
			destCredRef := existing.CredentialRef
			if destCredRef == "" {
				destCredRef = "sshm:" + destID
			}
			if origID != "" {
				res.HostIDs[origID] = destID
				res.RefRemap["sshm:key:"+origID] = "sshm:key:" + destID
			}
			if origCredRef != "" {
				res.RefRemap[origCredRef] = destCredRef
			}
			if origID != "" && origCredRef == "" {
				res.RefRemap["sshm:"+origID] = destCredRef
			}

			if !overwrite && strings.EqualFold(existing.Alias, h.Alias) {
				res.Skipped++
				continue
			}

			// Overwrite: preserve destination ID, CredentialRef, and LastConnected if omitted.
			h.ID = destID
			h.CredentialRef = destCredRef
			if h.LastConnected == "" {
				h.LastConnected = existing.LastConnected
			}
			if h.Auth == "" {
				if h.IdentityFile != "" {
					h.Auth = "key"
				} else {
					h.Auth = existing.Auth
				}
			}
			if h.SavePassword == nil {
				h.SavePassword = existing.SavePassword
				if h.SavePassword == nil {
					h.SavePassword = BoolPtr(m.Config.General.SavePasswordByDefault)
				}
			}
			if oldAliasKey := strings.ToLower(existing.Alias); oldAliasKey != aliasKey {
				delete(aliasIdx, oldAliasKey)
			}
			newHosts[matchIdx] = h
			aliasIdx[aliasKey] = matchIdx
			idIdx[destID] = matchIdx
			res.Updated++
			continue
		}

		// New host: preserve ID if free, else allocate a fresh ID and remap refs.
		destID := h.ID
		if destID == "" {
			destID = GenerateID()
		} else if _, taken := idIdx[destID]; taken {
			destID = GenerateID()
		}
		destCredRef := "sshm:" + destID
		if origID != "" {
			res.HostIDs[origID] = destID
			res.RefRemap["sshm:key:"+origID] = "sshm:key:" + destID
		}
		if origCredRef != "" {
			res.RefRemap[origCredRef] = destCredRef
		}
		if origID != "" && origCredRef == "" {
			res.RefRemap["sshm:"+origID] = destCredRef
		}

		h.ID = destID
		h.CredentialRef = destCredRef
		if h.Auth == "" {
			if h.IdentityFile != "" {
				h.Auth = "key"
			} else {
				h.Auth = "password"
			}
		}
		if h.SavePassword == nil {
			h.SavePassword = BoolPtr(m.Config.General.SavePasswordByDefault)
		}
		idx := len(newHosts)
		newHosts = append(newHosts, h)
		idIdx[destID] = idx
		aliasIdx[aliasKey] = idx
		res.Inserted++
	}

	if dryRun {
		return res, nil
	}

	m.HostsFile = HostsFile{
		Groups: newGroups,
		Hosts:  newHosts,
	}
	return res, m.saveHostsLocked()
}
