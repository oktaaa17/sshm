package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"github.com/oktaaa17/sshm/internal/config"
	"github.com/oktaaa17/sshm/internal/sshclient"
	"github.com/spf13/cobra"
)

func newExecCmd() *cobra.Command {
	var parallel bool
	cmd := &cobra.Command{
		Use:               "exec <alias | @group> <command>",
		Short:             "Run a remote command on a single host or an entire @group",
		Args:              cobra.MinimumNArgs(2),
		ValidArgsFunction: completeAliasesOrGroups,
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, store, err := loadRuntime()
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()
			target := args[0]
			remoteCmd := strings.Join(args[1:], " ")

			var hosts []config.ResolvedHost
			if strings.HasPrefix(target, "@") {
				hosts = mgr.HostsInGroup(strings.TrimPrefix(target, "@"))
				if len(hosts) == 0 {
					return fmt.Errorf("no hosts found in group %q", strings.TrimPrefix(target, "@"))
				}
			} else {
				r, _ := resolveTargetHost(mgr, target)
				hosts = []config.ResolvedHost{r}
			}

			runOne := func(h config.ResolvedHost, prefix bool) error {
				conn, err := sshclient.Connect(cmd.Context(), sshclient.ConnectOptions{
					Manager:      mgr,
					CredStore:    store,
					Host:         h,
					PromptSecret: promptSecret,
				})
				if err != nil {
					return fmt.Errorf("[%s] %w", h.Alias, err)
				}
				defer conn.Close()

				var outW, errW io.Writer = os.Stdout, os.Stderr
				if prefix {
					outW = &prefixWriter{prefix: fmt.Sprintf("[%s] ", h.Alias), w: os.Stdout}
					errW = &prefixWriter{prefix: fmt.Sprintf("[%s] ", h.Alias), w: os.Stderr}
				}
				return sshclient.Exec(cmd.Context(), conn.Client, remoteCmd, outW, errW)
			}

			multi := len(hosts) > 1
			if !parallel || !multi {
				for _, h := range hosts {
					if err := runOne(h, multi); err != nil {
						fmt.Fprintln(os.Stderr, err)
					}
				}
				return nil
			}

			var wg sync.WaitGroup
			for _, h := range hosts {
				wg.Add(1)
				go func(rh config.ResolvedHost) {
					defer wg.Done()
					if err := runOne(rh, true); err != nil {
						fmt.Fprintln(os.Stderr, err)
					}
				}(h)
			}
			wg.Wait()
			return nil
		},
	}
	cmd.Flags().BoolVar(&parallel, "parallel", false, "Run across group hosts concurrently")
	return cmd
}

type prefixWriter struct {
	mu     sync.Mutex
	prefix string
	w      io.Writer
}

func (p *prefixWriter) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	lines := strings.Split(string(b), "\n")
	for i, line := range lines {
		if i == len(lines)-1 && line == "" {
			continue
		}
		if _, err := fmt.Fprintf(p.w, "%s%s\n", p.prefix, line); err != nil {
			return 0, err
		}
	}
	return len(b), nil
}

func newCopyCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "cp <src> <dst>",
		Short: "Copy files to or from a saved host over SFTP (e.g. sshm cp ./app.zip prod:/tmp/)",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, store, err := loadRuntime()
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()
			srcAlias, srcRemote, srcIsRemote := parseRemotePath(args[0])
			dstAlias, dstRemote, dstIsRemote := parseRemotePath(args[1])

			if srcIsRemote == dstIsRemote {
				return errors.New("exactly one of <src> or <dst> must be a remote path (alias:/path)")
			}

			alias := srcAlias
			if dstIsRemote {
				alias = dstAlias
			}
			resolved, _ := resolveTargetHost(mgr, alias)
			conn, err := sshclient.Connect(cmd.Context(), sshclient.ConnectOptions{
				Manager:      mgr,
				CredStore:    store,
				Host:         resolved,
				PromptSecret: promptSecret,
			})
			if err != nil {
				return err
			}
			defer conn.Close()

			if dstIsRemote {
				n, err := sshclient.UploadFileContext(cmd.Context(), conn.Client, args[0], dstRemote)
				if err != nil {
					return err
				}
				fmt.Printf("Uploaded %d bytes -> %s:%s\n", n, alias, dstRemote)
			} else {
				n, err := sshclient.DownloadFileContext(cmd.Context(), conn.Client, srcRemote, args[1])
				if err != nil {
					return err
				}
				fmt.Printf("Downloaded %d bytes <- %s:%s\n", n, alias, srcRemote)
			}
			return nil
		},
	}
}

// parseRemotePath distinguishes "alias:/remote/path" from Windows drive paths like "C:\foo\bar".
func parseRemotePath(spec string) (alias, remotePath string, isRemote bool) {
	idx := strings.Index(spec, ":")
	if idx <= 1 {
		return "", "", false
	}
	return spec[:idx], spec[idx+1:], true
}

func newHostKeyCmd() *cobra.Command {
	hkCmd := &cobra.Command{
		Use:   "hostkey",
		Short: "Manage known_hosts entries",
	}

	lsCmd := &cobra.Command{
		Use:     "ls",
		Aliases: []string{"list"},
		Short:   "List entries and SHA-256 fingerprints in known_hosts",
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, store, err := loadRuntime()
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()
			entries, err := sshclient.ListKnownHosts(mgr.Config.General.KnownHostsPath)
			if err != nil {
				return err
			}
			if len(entries) == 0 {
				fmt.Println("No entries found in known_hosts.")
				return nil
			}
			for _, line := range entries {
				fmt.Println(line)
			}
			return nil
		},
	}

	rmCmd := &cobra.Command{
		Use:               "remove <alias | hostname>",
		Short:             "Remove plain or hashed (|1|...) host keys from known_hosts",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeHostAliases,
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, store, err := loadRuntime()
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()
			hostname := args[0]
			port := 22
			if h, _, ok := mgr.FindHost(args[0]); ok {
				r := mgr.ResolveHost(h)
				hostname = r.Hostname
				port = r.EffectivePort
			}
			n, err := sshclient.RemoveHostKey(mgr.Config.General.KnownHostsPath, hostname, port)
			if err != nil {
				return err
			}
			fmt.Printf("Removed %d known_hosts entry/entries for %s.\n", n, hostname)
			return nil
		},
	}
	hkCmd.AddCommand(lsCmd, rmCmd)
	return hkCmd
}
