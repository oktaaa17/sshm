package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/oktaaa17/sshm/internal/config"
	"github.com/oktaaa17/sshm/internal/credstore"
	"github.com/oktaaa17/sshm/internal/termwin"
	"github.com/spf13/cobra"
)

func newListCmd() *cobra.Command {
	var group string
	var flat bool
	var asJSON bool

	cmd := &cobra.Command{
		Use:     "ls",
		Aliases: []string{"list"},
		Short:   "List saved SSH hosts grouped by category",
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, store, err := loadRuntime()
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()
			hosts := mgr.HostsInGroup(group)
			if asJSON {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(hosts)
			}
			if len(hosts) == 0 {
				fmt.Println("No saved hosts found. Run `sshm add` or `sshm` to add one.")
				return nil
			}

			tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
			if flat {
				fmt.Fprintln(tw, "ALIAS\tGROUP\tTARGET\tAUTH\tJUMP")
				for _, h := range hosts {
					fmt.Fprintf(tw, "%s\t%s\t%s@%s:%d\t%s\t%s\n", h.Alias, h.Group, h.EffectiveUser, h.Hostname, h.EffectivePort, h.Auth, h.EffectiveJumpHost)
				}
				return tw.Flush()
			}

			groups := mgr.AllGroupNames()
			if group != "" {
				groups = []string{group}
			}
			for _, g := range groups {
				gh := mgr.HostsInGroup(g)
				if len(gh) == 0 {
					continue
				}
				fmt.Fprintf(tw, "[%s] (%d)\n", g, len(gh))
				for _, h := range gh {
					pin := " "
					if h.Pinned {
						pin = "*"
					}
					jump := ""
					if h.EffectiveJumpHost != "" {
						jump = "via " + h.EffectiveJumpHost
					}
					fmt.Fprintf(tw, "  %s %s\t%s@%s:%d\t[%s]\t%s\n", pin, h.Alias, h.EffectiveUser, h.Hostname, h.EffectivePort, h.Auth, jump)
				}
				fmt.Fprintln(tw)
			}
			return tw.Flush()
		},
	}

	cmd.Flags().StringVarP(&group, "group", "g", "", "Filter by group name")
	cmd.Flags().BoolVar(&flat, "flat", false, "Display flat table without group headers")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output hosts as JSON")
	return cmd
}

func newAddCmd() *cobra.Command {
	var hostName, user, group, keyPath, auth, jump string
	var port int
	var tags []string
	var pin, noSavePassword, passwordStdin bool

	cmd := &cobra.Command{
		Use:   "add [alias]",
		Short: "Add a new SSH host (saves password by default)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, store, err := loadRuntime()
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()

			alias := ""
			if len(args) == 1 {
				alias = args[0]
			}

			interactive := hostName == ""
			if interactive {
				if alias == "" {
					alias, err = promptLine("Alias", "")
					if err != nil {
						return err
					}
				}
				hostName, err = promptLine("Host / IP", "")
				if err != nil {
					return err
				}
				portStr, err := promptLine("Port", "22")
				if err != nil {
					return err
				}
				if p, perr := strconv.Atoi(portStr); perr == nil && p > 0 {
					port = p
				}
				user, err = promptLine("User", "root")
				if err != nil {
					return err
				}
				group, err = promptLine("Group", mgr.Config.General.DefaultGroup)
				if err != nil {
					return err
				}
				if keyPath == "" && auth == "" {
					auth, err = promptLine("Auth (password/key/agent)", "password")
					if err != nil {
						return err
					}
					if strings.EqualFold(auth, "key") {
						keyPath, err = promptLine("Identity file path", "~/.ssh/id_ed25519")
						if err != nil {
							return err
						}
					}
				}
				if jump == "" {
					jump, err = promptLine("Jump host alias (optional)", "")
					if err != nil {
						return err
					}
				}
			}

			if alias == "" {
				alias = hostName
			}
			if group == "" {
				group = mgr.Config.General.DefaultGroup
			}
			if auth == "" {
				if keyPath != "" {
					auth = "key"
				} else {
					auth = "password"
				}
			}

			savePW := mgr.Config.General.SavePasswordByDefault
			if noSavePassword {
				savePW = false
			}

			saved, err := mgr.UpsertHost(config.Host{
				Alias:        alias,
				Group:        group,
				Hostname:     hostName,
				Port:         port,
				User:         user,
				Auth:         auth,
				IdentityFile: keyPath,
				JumpHost:     jump,
				Tags:         tags,
				Pinned:       pin,
				SavePassword: config.BoolPtr(savePW),
			})
			if err != nil {
				return err
			}

			if savePW && (strings.EqualFold(auth, "password") || passwordStdin) {
				var pw []byte
				if passwordStdin {
					raw, rerr := io.ReadAll(os.Stdin)
					if rerr != nil {
						return rerr
					}
					pw = []byte(strings.TrimRight(string(raw), "\r\n"))
				} else if termwin.IsTerminal() {
					pw, err = promptSecret("Password (leave blank to prompt on first connect): ")
					if err != nil {
						return err
					}
				}
				if len(pw) > 0 {
					defer credstore.ZeroBytes(pw)
					if err := store.Set(saved.CredentialRef, pw); err != nil {
						return fmt.Errorf("host saved, but failed saving password: %w", err)
					}
					fmt.Printf("Added host %q in group %q (password saved to %s).\n", saved.Alias, saved.Group, store.BackendName())
					return nil
				}
			}

			fmt.Printf("Added host %q in group %q.\n", saved.Alias, saved.Group)
			return nil
		},
	}

	cmd.Flags().StringVar(&hostName, "host", "", "Hostname or IP address")
	cmd.Flags().IntVarP(&port, "port", "p", 0, "SSH port (inherits group default or 22)")
	cmd.Flags().StringVarP(&user, "user", "u", "", "SSH username")
	cmd.Flags().StringVarP(&group, "group", "g", "", "Group name")
	cmd.Flags().StringVarP(&keyPath, "key", "i", "", "Path to SSH private key")
	cmd.Flags().StringVar(&auth, "auth", "", "Auth method: password, key, agent, auto")
	cmd.Flags().StringVarP(&jump, "jump", "J", "", "Jump host alias")
	cmd.Flags().StringSliceVar(&tags, "tags", nil, "Comma-separated tags")
	cmd.Flags().BoolVar(&pin, "pin", false, "Pin host to top of group")
	cmd.Flags().BoolVar(&noSavePassword, "no-save-password", false, "Disable default password saving for this host")
	cmd.Flags().BoolVar(&passwordStdin, "password-stdin", false, "Read password from stdin (avoids shell history)")
	return cmd
}

func newEditCmd() *cobra.Command {
	var hostName, user, group, keyPath, auth, jump string
	var port int
	var updatePassword bool

	cmd := &cobra.Command{
		Use:               "edit <alias>",
		Short:             "Edit an existing host profile",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeHostAliases,
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, store, err := loadRuntime()
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()
			h, _, ok := mgr.FindHost(args[0])
			if !ok {
				return fmt.Errorf("host %q not found", args[0])
			}

			if !cmd.Flags().Changed("host") && !cmd.Flags().Changed("user") && !cmd.Flags().Changed("port") &&
				!cmd.Flags().Changed("group") && !cmd.Flags().Changed("key") && !cmd.Flags().Changed("auth") &&
				!cmd.Flags().Changed("jump") && !updatePassword {
				h.Hostname, _ = promptLine("Host / IP", h.Hostname)
				pStr, _ := promptLine("Port", strconv.Itoa(h.Port))
				if p, perr := strconv.Atoi(pStr); perr == nil && p > 0 {
					h.Port = p
				}
				h.User, _ = promptLine("User", h.User)
				h.Group, _ = promptLine("Group", h.Group)
				h.Auth, _ = promptLine("Auth (password/key/agent)", h.Auth)
				if h.Auth == "key" {
					h.IdentityFile, _ = promptLine("Identity file", h.IdentityFile)
				}
				h.JumpHost, _ = promptLine("Jump host", h.JumpHost)
				ans, _ := promptLine("Update saved password? [y/N]", "N")
				updatePassword = strings.EqualFold(ans, "y") || strings.EqualFold(ans, "yes")
			} else {
				if cmd.Flags().Changed("host") {
					h.Hostname = hostName
				}
				if cmd.Flags().Changed("port") {
					h.Port = port
				}
				if cmd.Flags().Changed("user") {
					h.User = user
				}
				if cmd.Flags().Changed("group") {
					h.Group = group
				}
				if cmd.Flags().Changed("key") {
					h.IdentityFile = keyPath
				}
				if cmd.Flags().Changed("auth") {
					h.Auth = auth
				}
				if cmd.Flags().Changed("jump") {
					h.JumpHost = jump
				}
			}

			saved, err := mgr.UpsertHost(h)
			if err != nil {
				return err
			}
			if updatePassword {
				pw, err := promptSecret("New password: ")
				if err != nil {
					return err
				}
				defer credstore.ZeroBytes(pw)
				if err := store.Set(saved.CredentialRef, pw); err != nil {
					return err
				}
			}
			fmt.Printf("Updated host %q.\n", saved.Alias)
			return nil
		},
	}

	cmd.Flags().StringVar(&hostName, "host", "", "Hostname or IP")
	cmd.Flags().IntVarP(&port, "port", "p", 0, "Port")
	cmd.Flags().StringVarP(&user, "user", "u", "", "Username")
	cmd.Flags().StringVarP(&group, "group", "g", "", "Group name")
	cmd.Flags().StringVarP(&keyPath, "key", "i", "", "Identity file")
	cmd.Flags().StringVar(&auth, "auth", "", "Auth method")
	cmd.Flags().StringVarP(&jump, "jump", "J", "", "Jump host")
	cmd.Flags().BoolVar(&updatePassword, "update-password", false, "Prompt for a new saved password")
	return cmd
}

func newRemoveCmd() *cobra.Command {
	var force bool
	cmd := &cobra.Command{
		Use:               "rm <alias>",
		Aliases:           []string{"del", "delete", "remove"},
		Short:             "Delete a saved host and its stored credentials",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: completeHostAliases,
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, store, err := loadRuntime()
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()
			if !force && termwin.IsTerminal() {
				ans, _ := promptLine(fmt.Sprintf("Delete host %q and its saved password? [y/N]", args[0]), "N")
				if !strings.EqualFold(ans, "y") && !strings.EqualFold(ans, "yes") {
					fmt.Println("Cancelled.")
					return nil
				}
			}
			deleted, err := mgr.DeleteHost(args[0])
			if err != nil {
				return err
			}
			if deleted.CredentialRef != "" {
				_ = store.Delete(deleted.CredentialRef)
				_ = store.Delete(credstore.KeyPassphraseRef(deleted.ID))
			}
			fmt.Printf("Deleted host %q.\n", deleted.Alias)
			return nil
		},
	}
	cmd.Flags().BoolVarP(&force, "force", "f", false, "Delete without confirmation")
	return cmd
}

func newGroupCmd() *cobra.Command {
	grpCmd := &cobra.Command{
		Use:   "group",
		Short: "Manage server groups and group defaults",
	}

	lsCmd := &cobra.Command{
		Use:     "ls",
		Aliases: []string{"list"},
		Short:   "List all groups",
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, store, err := loadRuntime()
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()
			tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "GROUP\tHOSTS\tCOLOR\tDEFAULT USER\tDEFAULT PORT\tDEFAULT JUMP")
			for _, name := range mgr.AllGroupNames() {
				g := mgr.HostsFile.Groups[name]
				count := len(mgr.HostsInGroup(name))
				portStr := "-"
				if g.DefaultPort > 0 {
					portStr = strconv.Itoa(g.DefaultPort)
				}
				fmt.Fprintf(tw, "%s\t%d\t%s\t%s\t%s\t%s\n", name, count, g.Color, g.DefaultUser, portStr, g.DefaultJump)
			}
			return tw.Flush()
		},
	}

	var color, defUser, defKey, defJump string
	var defPort int
	createCmd := &cobra.Command{
		Use:   "create <name>",
		Short: "Create or update a group with optional inherited defaults",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, store, err := loadRuntime()
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()
			err = mgr.CreateOrUpdateGroup(args[0], config.Group{
				Color:               color,
				DefaultUser:         defUser,
				DefaultPort:         defPort,
				DefaultIdentityFile: defKey,
				DefaultJump:         defJump,
			})
			if err != nil {
				return err
			}
			fmt.Printf("Saved group %q.\n", args[0])
			return nil
		},
	}
	createCmd.Flags().StringVar(&color, "color", "", "Badge color (red, yellow, green, blue, cyan, magenta)")
	createCmd.Flags().StringVar(&defUser, "default-user", "", "Default SSH user for hosts in this group")
	createCmd.Flags().IntVar(&defPort, "default-port", 0, "Default SSH port for hosts in this group")
	createCmd.Flags().StringVar(&defKey, "default-key", "", "Default identity file for hosts in this group")
	createCmd.Flags().StringVar(&defJump, "default-jump", "", "Default jump host alias for hosts in this group")

	renameCmd := &cobra.Command{
		Use:   "rename <old> <new>",
		Short: "Rename a group and reassign its hosts",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, store, err := loadRuntime()
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()
			if err := mgr.RenameGroup(args[0], args[1]); err != nil {
				return err
			}
			fmt.Printf("Renamed group %q to %q.\n", args[0], args[1])
			return nil
		},
	}

	var deleteHosts bool
	rmCmd := &cobra.Command{
		Use:     "rm <name>",
		Aliases: []string{"delete"},
		Short:   "Remove a group (moves hosts to default unless --delete-hosts)",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, store, err := loadRuntime()
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()
			removed, err := mgr.DeleteGroup(args[0], deleteHosts)
			if err != nil {
				return err
			}
			for _, h := range removed {
				if h.CredentialRef != "" {
					_ = store.Delete(h.CredentialRef)
				}
				if h.ID != "" {
					_ = store.Delete(credstore.KeyPassphraseRef(h.ID))
				}
			}
			if deleteHosts {
				fmt.Printf("Deleted group %q and %d host(s).\n", args[0], len(removed))
			} else {
				fmt.Printf("Deleted group %q (hosts moved to %q).\n", args[0], mgr.Config.General.DefaultGroup)
			}
			return nil
		},
	}
	rmCmd.Flags().BoolVar(&deleteHosts, "delete-hosts", false, "Also delete all hosts in the group")

	grpCmd.AddCommand(lsCmd, createCmd, renameCmd, rmCmd)
	return grpCmd
}
