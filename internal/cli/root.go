package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/oktaaa17/sshm/internal/config"
	"github.com/oktaaa17/sshm/internal/credstore"
	"github.com/oktaaa17/sshm/internal/sshclient"
	"github.com/oktaaa17/sshm/internal/termwin"
	"github.com/oktaaa17/sshm/internal/tui"
	"github.com/spf13/cobra"
)

var (
	flagConfigDir string
	flagLocalFwd  []string
	flagRemoteFwd []string
	flagDynFwd    []string
	flagReturnTUI bool
)

// Version is overridden at build time via -ldflags.
var Version = "1.1.0"

// Execute runs the root CLI command.
func Execute() error {
	tui.AppVersion = Version
	root := newRootCmd()
	return root.Execute()
}

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:               "sshm [alias | user@host]",
		Short:             "Minimalist CLI/TUI SSH client with first-class Windows support",
		Long:              "sshm — Minimalist, fast CLI & TUI SSH client for Windows with server grouping, Passbolt-style encrypted credential sharing, and secure default password saving.\n" + config.AppCopyright,
		Version:           Version,
		Args:              cobra.MaximumNArgs(1),
		SilenceUsage:      true,
		ValidArgsFunction: completeHostAliases,
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, store, err := loadRuntime()
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()

			if len(args) == 0 {
				lastStatus := ""
				for {
					res, err := tui.Run(mgr, store, lastStatus)
					if err != nil {
						return err
					}
					if res == nil || res.ConnectAlias == "" {
						return nil
					}
					err = connectByTarget(cmd.Context(), mgr, store, res.ConnectAlias, flagLocalFwd, flagRemoteFwd, flagDynFwd)
					if err != nil {
						fmt.Fprintf(os.Stderr, "\nConnection failed: %v\n", err)
						if termwin.IsTerminal() {
							fmt.Fprint(os.Stderr, "Press Enter to return to sshm...")
							_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
						}
						lastStatus = fmt.Sprintf("Failed connecting to %s: %v", res.ConnectAlias, err)
						continue
					}
					if flagReturnTUI || mgr.Config.UI.ReturnToTUIOnExit {
						lastStatus = fmt.Sprintf("Disconnected from %s", res.ConnectAlias)
						continue
					}
					return nil
				}
			}
			return connectByTarget(cmd.Context(), mgr, store, args[0], flagLocalFwd, flagRemoteFwd, flagDynFwd)
		},
	}

	root.SetVersionTemplate(fmt.Sprintf("sshm version {{.Version}}\n%s\n", config.AppCopyright))

	root.PersistentFlags().StringVar(&flagConfigDir, "config-dir", "", "Override config directory (default: %APPDATA%\\sshm)")
	root.Flags().StringArrayVarP(&flagLocalFwd, "local-forward", "L", nil, "Local port forward [bind:]port:host:port")
	root.Flags().StringArrayVarP(&flagRemoteFwd, "remote-forward", "R", nil, "Remote port forward [bind:]port:host:port")
	root.Flags().StringArrayVarP(&flagDynFwd, "dynamic-forward", "D", nil, "Dynamic SOCKS5 proxy [bind:]port")
	root.Flags().BoolVar(&flagReturnTUI, "return-tui", false, "Return to TUI after disconnecting cleanly")

	root.AddCommand(
		newConnectCmd(),
		newListCmd(),
		newAddCmd(),
		newEditCmd(),
		newRemoveCmd(),
		newGroupCmd(),
		newExecCmd(),
		newCopyCmd(),
		newIdentityCmd(),
		newTrustCmd(),
		newImportCmd(),
		newExportCmd(),
		newHostKeyCmd(),
		newConfigCmd(),
	)

	return root
}

func loadRuntime() (*config.Manager, credstore.Store, error) {
	mgr, err := config.Load(flagConfigDir)
	if err != nil {
		return nil, nil, err
	}
	store, err := credstore.New(mgr.Config.General.CredentialBackend, mgr.Dir, func() ([]byte, error) {
		return promptSecret("Vault passphrase: ")
	})
	if err != nil {
		return nil, nil, err
	}
	return mgr, store, nil
}

func promptSecret(prompt string) ([]byte, error) {
	fmt.Fprint(os.Stderr, prompt)
	if termwin.IsTerminal() {
		pw, err := termwin.ReadPassword()
		fmt.Fprintln(os.Stderr)
		return pw, err
	}
	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return []byte(strings.TrimRight(line, "\r\n")), nil
}

// promptSecretConfirmed asks twice when running interactively to prevent unrecoverable typo backups (S-10).
func promptSecretConfirmed(prompt, confirmPrompt string) ([]byte, error) {
	p1, err := promptSecret(prompt)
	if err != nil {
		return nil, err
	}
	if len(p1) == 0 {
		return nil, errors.New("passphrase cannot be empty")
	}
	if !termwin.IsTerminal() {
		return p1, nil
	}
	p2, err := promptSecret(confirmPrompt)
	if err != nil {
		credstore.ZeroBytes(p1)
		return nil, err
	}
	defer credstore.ZeroBytes(p2)
	if string(p1) != string(p2) {
		credstore.ZeroBytes(p1)
		return nil, errors.New("passphrases did not match")
	}
	return p1, nil
}

func promptLine(prompt, defaultVal string) (string, error) {
	if defaultVal != "" {
		fmt.Fprintf(os.Stderr, "%s [%s]: ", prompt, defaultVal)
	} else {
		fmt.Fprintf(os.Stderr, "%s: ", prompt)
	}
	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	val := strings.TrimSpace(line)
	if val == "" {
		return defaultVal, nil
	}
	return val, nil
}

func completeHostAliases(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	if len(args) > 0 {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	mgr, err := config.Load(flagConfigDir)
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	var out []string
	for _, h := range mgr.HostsFile.Hosts {
		if strings.HasPrefix(strings.ToLower(h.Alias), strings.ToLower(toComplete)) {
			out = append(out, fmt.Sprintf("%s\t%s@%s [%s]", h.Alias, h.User, h.Hostname, h.Group))
		}
	}
	return out, cobra.ShellCompDirectiveNoFileComp
}

func completeAliasesOrGroups(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	if len(args) > 0 {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	mgr, err := config.Load(flagConfigDir)
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	var out []string
	for _, g := range mgr.AllGroupNames() {
		tok := "@" + g
		if strings.HasPrefix(strings.ToLower(tok), strings.ToLower(toComplete)) {
			out = append(out, tok+"\tGroup")
		}
	}
	for _, h := range mgr.HostsFile.Hosts {
		if strings.HasPrefix(strings.ToLower(h.Alias), strings.ToLower(toComplete)) {
			out = append(out, h.Alias+"\tHost")
		}
	}
	return out, cobra.ShellCompDirectiveNoFileComp
}

func parseForwardFlags(localSpecs, remoteSpecs, dynSpecs []string) ([]config.PortForward, error) {
	var fwds []config.PortForward
	for _, s := range localSpecs {
		f, err := sshclient.ParseLocalOrRemoteSpec("local", s)
		if err != nil {
			return nil, err
		}
		fwds = append(fwds, f)
	}
	for _, s := range remoteSpecs {
		f, err := sshclient.ParseLocalOrRemoteSpec("remote", s)
		if err != nil {
			return nil, err
		}
		fwds = append(fwds, f)
	}
	for _, s := range dynSpecs {
		f, err := sshclient.ParseDynamicSpec(s)
		if err != nil {
			return nil, err
		}
		fwds = append(fwds, f)
	}
	return fwds, nil
}

func resolveTargetHost(mgr *config.Manager, target string) (config.ResolvedHost, bool) {
	if h, _, ok := mgr.FindHost(target); ok {
		return mgr.ResolveHost(h), true
	}

	// Ad-hoc user@host[:port] or user@[ipv6]:port
	user := ""
	hostPort := target
	if idx := strings.LastIndex(target, "@"); idx >= 0 {
		user = target[:idx]
		hostPort = target[idx+1:]
	}
	hostname := hostPort
	port := 22
	if h, pStr, err := net.SplitHostPort(hostPort); err == nil {
		if p, perr := strconv.Atoi(pStr); perr == nil && p > 0 && p <= 65535 {
			hostname = h
			port = p
		}
	} else if strings.HasPrefix(hostPort, "[") && strings.HasSuffix(hostPort, "]") {
		hostname = strings.TrimSuffix(strings.TrimPrefix(hostPort, "["), "]")
	}

	adhoc := config.Host{
		Hostname:     hostname,
		Port:         port,
		User:         user,
		Group:        mgr.Config.General.DefaultGroup,
		Auth:         "auto",
		SavePassword: config.BoolPtr(mgr.Config.General.SavePasswordByDefault),
	}
	return mgr.ResolveHost(adhoc), false
}

func connectByTarget(ctx context.Context, mgr *config.Manager, store credstore.Store, target string, lFwds, rFwds, dFwds []string) error {
	extraForwards, err := parseForwardFlags(lFwds, rFwds, dFwds)
	if err != nil {
		return err
	}

	resolved, isSaved := resolveTargetHost(mgr, target)
	fmt.Fprintf(os.Stderr, "Connecting to %s@%s:%d...\n", resolved.EffectiveUser, resolved.Hostname, resolved.EffectivePort)

	var capturedPW []byte
	promptFn := func(p string) ([]byte, error) {
		sec, err := promptSecret(p)
		if err == nil && !isSaved && strings.Contains(strings.ToLower(p), "password") {
			capturedPW = make([]byte, len(sec))
			copy(capturedPW, sec)
		}
		return sec, err
	}
	defer func() {
		if len(capturedPW) > 0 {
			credstore.ZeroBytes(capturedPW)
		}
	}()

	conn, err := sshclient.Connect(ctx, sshclient.ConnectOptions{
		Manager:       mgr,
		CredStore:     store,
		Host:          resolved,
		PromptSecret:  promptFn,
		ExtraForwards: extraForwards,
	})
	if err != nil {
		return err
	}
	defer conn.Close()

	if !isSaved && termwin.IsTerminal() && mgr.Config.General.SavePasswordByDefault {
		ans, _ := promptLine(fmt.Sprintf("Save host %s@%s to sshm (password saved by default)? [Y/n]", resolved.EffectiveUser, resolved.Hostname), "Y")
		if strings.ToLower(strings.TrimSpace(ans)) == "y" || strings.ToLower(strings.TrimSpace(ans)) == "yes" {
			alias, _ := promptLine("Alias", resolved.Hostname)
			grp, _ := promptLine("Group", mgr.Config.General.DefaultGroup)
			saved, serr := mgr.UpsertHost(config.Host{
				Alias:        alias,
				Group:        grp,
				Hostname:     resolved.Hostname,
				Port:         resolved.EffectivePort,
				User:         resolved.EffectiveUser,
				Auth:         "password",
				SavePassword: config.BoolPtr(true),
			})
			if serr == nil && len(capturedPW) > 0 {
				_ = store.Set(saved.CredentialRef, capturedPW)
				fmt.Fprintf(os.Stderr, "Saved %q (password stored in %s).\n", saved.Alias, store.BackendName())
			}
		}
	}

	if mgr.Config.UI.SetTerminalTitle {
		label := resolved.Alias
		if label == "" {
			label = resolved.EffectiveUser + "@" + resolved.Hostname
		}
		termwin.SetTitle("sshm — " + label)
		defer termwin.SetTitle("sshm")
	}

	return sshclient.StartShell(ctx, conn.Client)
}

func newConnectCmd() *cobra.Command {
	var lFwds, rFwds, dFwds []string
	cmd := &cobra.Command{
		Use:               "connect <alias | user@host>",
		Aliases:           []string{"c", "ssh"},
		Short:             "Connect to a saved host or user@host",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeHostAliases,
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, store, err := loadRuntime()
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()
			return connectByTarget(cmd.Context(), mgr, store, args[0], lFwds, rFwds, dFwds)
		},
	}
	cmd.Flags().StringArrayVarP(&lFwds, "local-forward", "L", nil, "Local port forward [bind:]port:host:port")
	cmd.Flags().StringArrayVarP(&rFwds, "remote-forward", "R", nil, "Remote port forward [bind:]port:host:port")
	cmd.Flags().StringArrayVarP(&dFwds, "dynamic-forward", "D", nil, "Dynamic SOCKS5 proxy [bind:]port")
	return cmd
}

func newConfigCmd() *cobra.Command {
	cfgCmd := &cobra.Command{
		Use:   "config",
		Short: "Inspect or update sshm global settings",
	}

	pathCmd := &cobra.Command{
		Use:   "path",
		Short: "Print config directory and file paths",
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, store, err := loadRuntime()
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()
			fmt.Printf("Directory : %s\nConfig    : %s\nHosts     : %s\nIdentity  : %s\n",
				mgr.Dir, mgr.ConfigPath(), mgr.HostsPath(), credstore.IdentityPath(mgr.Dir))
			return nil
		},
	}

	showCmd := &cobra.Command{
		Use:   "show",
		Short: "Show current config.toml contents",
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, store, err := loadRuntime()
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()
			data, err := os.ReadFile(mgr.ConfigPath())
			if err != nil {
				return err
			}
			fmt.Print(string(data))
			return nil
		},
	}

	setCmd := &cobra.Command{
		Use:   "set <key> <value>",
		Short: "Update a config setting (save_password_by_default, credential_backend, theme, strict_host_key_checking, auto_probe_on_start, return_to_tui_on_exit, set_terminal_title)",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, store, err := loadRuntime()
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()
			key, val := strings.ToLower(args[0]), strings.TrimSpace(args[1])
			if err := applyConfigSetting(mgr, key, val); err != nil {
				return err
			}
			if err := mgr.SaveConfig(); err != nil {
				return err
			}
			fmt.Printf("Updated %s = %s\n", key, val)
			return nil
		},
	}

	cfgCmd.AddCommand(pathCmd, showCmd, setCmd)
	return cfgCmd
}

func applyConfigSetting(mgr *config.Manager, key, val string) error {
	switch key {
	case "save_password_by_default":
		b, err := strconv.ParseBool(val)
		if err != nil {
			return fmt.Errorf("invalid boolean for %s: %w", key, err)
		}
		mgr.Config.General.SavePasswordByDefault = b
	case "credential_backend":
		v := strings.ToLower(val)
		switch v {
		case "wincred", "dpapi", "vault":
			mgr.Config.General.CredentialBackend = v
		default:
			return fmt.Errorf("invalid credential_backend %q (must be one of: wincred, dpapi, vault)", val)
		}
	case "default_group":
		if val == "" {
			return errors.New("default_group cannot be empty")
		}
		mgr.Config.General.DefaultGroup = val
	case "strict_host_key_checking":
		v := strings.ToLower(val)
		switch v {
		case "ask", "yes", "no":
			mgr.Config.General.StrictHostKeyChecking = v
		default:
			return fmt.Errorf("invalid strict_host_key_checking %q (must be one of: ask, yes, no)", val)
		}
	case "theme":
		v := strings.ToLower(val)
		switch v {
		case "minimal-dark", "minimal-light", "mono":
			mgr.Config.UI.Theme = v
		default:
			return fmt.Errorf("invalid theme %q (must be one of: minimal-dark, minimal-light, mono)", val)
		}
	case "auto_probe_on_start":
		b, err := strconv.ParseBool(val)
		if err != nil {
			return fmt.Errorf("invalid boolean for %s: %w", key, err)
		}
		mgr.Config.UI.AutoProbeOnStart = b
	case "return_to_tui_on_exit":
		b, err := strconv.ParseBool(val)
		if err != nil {
			return fmt.Errorf("invalid boolean for %s: %w", key, err)
		}
		mgr.Config.UI.ReturnToTUIOnExit = b
	case "set_terminal_title":
		b, err := strconv.ParseBool(val)
		if err != nil {
			return fmt.Errorf("invalid boolean for %s: %w", key, err)
		}
		mgr.Config.UI.SetTerminalTitle = b
	case "use_ssh_agent":
		b, err := strconv.ParseBool(val)
		if err != nil {
			return fmt.Errorf("invalid boolean for %s: %w", key, err)
		}
		mgr.Config.SSH.UseSSHAgent = b
	case "keepalive_interval_sec":
		n, err := strconv.Atoi(val)
		if err != nil || n < 0 {
			return fmt.Errorf("keepalive_interval_sec must be a non-negative integer, got %q", val)
		}
		mgr.Config.SSH.KeepaliveIntervalSec = n
	default:
		return fmt.Errorf("unknown config key %q", key)
	}
	return nil
}
