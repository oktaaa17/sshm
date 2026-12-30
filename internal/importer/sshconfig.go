package importer

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/oktaaa17/sshm/internal/config"
	"github.com/oktaaa17/sshm/internal/sshclient"
)

type sshCfgBlock struct {
	aliases  []string
	opts     map[string]string
	forwards []config.PortForward
}

// ImportSSHConfig parses an OpenSSH client config file (~/.ssh/config) into sshm Host records,
// supporting recursive Include directives (cycle-safe), Host * defaults, and port forwards (P-07).
func ImportSSHConfig(path, defaultGroup string) ([]config.Host, error) {
	if defaultGroup == "" {
		defaultGroup = config.DefaultGroupName
	}
	visited := map[string]bool{}
	var blocks []sshCfgBlock
	if err := parseSSHConfigFile(path, visited, &blocks); err != nil {
		return nil, err
	}

	// Collect Host * wildcard defaults (first-match-wins per OpenSSH rules).
	defaults := map[string]string{}
	for _, blk := range blocks {
		for _, alias := range blk.aliases {
			if alias == "*" {
				for k, v := range blk.opts {
					if _, exists := defaults[k]; !exists {
						defaults[k] = v
					}
				}
			}
		}
	}

	var hosts []config.Host
	for _, blk := range blocks {
		for _, alias := range blk.aliases {
			if alias == "" || strings.ContainsAny(alias, "*?!") {
				continue
			}
			getOpt := func(k string) string {
				if v := blk.opts[k]; v != "" {
					return v
				}
				return defaults[k]
			}
			hostname := getOpt("hostname")
			if hostname == "" {
				hostname = alias
			}
			port := 0
			if pv := getOpt("port"); pv != "" {
				if n, err := strconv.Atoi(pv); err == nil && n > 0 && n <= 65535 {
					port = n
				}
			}
			identity := getOpt("identityfile")
			auth := "auto"
			if identity != "" {
				auth = "key"
			}
			var fwds []config.PortForward
			if len(blk.forwards) > 0 {
				fwds = append([]config.PortForward(nil), blk.forwards...)
			}
			hosts = append(hosts, config.Host{
				Alias:        alias,
				Group:        defaultGroup,
				Hostname:     hostname,
				Port:         port,
				User:         getOpt("user"),
				Auth:         auth,
				IdentityFile: identity,
				JumpHost:     getOpt("proxyjump"),
				Forwards:     fwds,
			})
		}
	}
	return hosts, nil
}

func parseSSHConfigFile(path string, visited map[string]bool, blocks *[]sshCfgBlock) error {
	p := filepath.Clean(config.ExpandPath(path))
	abs, err := filepath.Abs(p)
	if err == nil {
		p = abs
	}
	keyPath := strings.ToLower(p)
	if visited[keyPath] {
		return nil // Cycle guard
	}
	visited[keyPath] = true

	f, err := os.Open(p) // #nosec G304 -- OpenSSH config path specified by user
	if err != nil {
		return fmt.Errorf("failed to open %s: %w", p, err)
	}
	defer f.Close()

	baseDir := filepath.Dir(p)
	var current *sshCfgBlock
	flush := func() {
		if current != nil && len(current.aliases) > 0 {
			*blocks = append(*blocks, *current)
		}
		current = nil
	}

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.Index(line, " #"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		key, val := splitSSHConfigDirective(line)
		if key == "" {
			continue
		}
		switch strings.ToLower(key) {
		case "include":
			flush()
			for _, pattern := range strings.Fields(val) {
				pat := config.ExpandPath(strings.Trim(pattern, `"'`))
				if !filepath.IsAbs(pat) {
					pat = filepath.Join(baseDir, pat)
				}
				matches, gerr := filepath.Glob(pat)
				if gerr != nil {
					continue
				}
				for _, m := range matches {
					_ = parseSSHConfigFile(m, visited, blocks)
				}
			}
		case "host":
			flush()
			current = &sshCfgBlock{
				aliases: strings.Fields(val),
				opts:    map[string]string{},
			}
		case "hostname", "user", "port", "identityfile", "proxyjump":
			if current == nil {
				continue
			}
			k := strings.ToLower(key)
			if _, exists := current.opts[k]; !exists {
				current.opts[k] = strings.Trim(val, `"'`)
			}
		case "localforward", "remoteforward":
			if current == nil {
				continue
			}
			if pf, perr := parseSSHConfigForward(strings.ToLower(key), val); perr == nil {
				current.forwards = append(current.forwards, pf)
			}
		case "dynamicforward":
			if current == nil {
				continue
			}
			if pf, perr := sshclient.ParseDynamicSpec(strings.Trim(val, `"'`)); perr == nil {
				current.forwards = append(current.forwards, pf)
			}
		}
	}
	flush()
	return scanner.Err()
}

// parseSSHConfigForward parses OpenSSH "[bind:]port host:hostport" syntax.
func parseSSHConfigForward(directive, val string) (config.PortForward, error) {
	parts := strings.Fields(val)
	if len(parts) != 2 {
		return config.PortForward{}, fmt.Errorf("invalid %s directive %q", directive, val)
	}
	specType := "local"
	if directive == "remoteforward" {
		specType = "remote"
	}
	return sshclient.ParseLocalOrRemoteSpec(specType, parts[0]+":"+parts[1])
}

func splitSSHConfigDirective(line string) (string, string) {
	if idx := strings.IndexAny(line, " \t="); idx > 0 {
		key := strings.TrimSpace(line[:idx])
		val := strings.TrimSpace(strings.TrimLeft(line[idx:], " \t="))
		return key, val
	}
	return "", ""
}
