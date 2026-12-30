package cli

import (
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/oktaaa17/sshm/internal/credstore"
	"github.com/oktaaa17/sshm/internal/termwin"
	"github.com/spf13/cobra"
)

func newIdentityCmd() *cobra.Command {
	idCmd := &cobra.Command{
		Use:   "identity",
		Short: "Manage this device's Passbolt-style X25519 + Ed25519 identity keypair",
	}

	var label string
	var rotate, usePassphrase bool
	initCmd := &cobra.Command{
		Use:   "init",
		Short: "Generate a local Ed25519 + X25519 identity keypair for SSHM2 sharing",
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, store, err := loadRuntime()
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()

			if !rotate {
				if _, err := os.Stat(credstore.IdentityPath(mgr.Dir)); err == nil {
					return fmt.Errorf("identity already exists at %s (pass --rotate to replace)", credstore.IdentityPath(mgr.Dir))
				}
			}

			var pass []byte
			if usePassphrase {
				pass, err = promptSecretConfirmed("Identity passphrase: ", "Confirm identity passphrase: ")
				if err != nil {
					return err
				}
				defer credstore.ZeroBytes(pass)
			}

			id, err := credstore.GenerateIdentity(label)
			if err != nil {
				return err
			}
			defer id.Zero()

			if err := credstore.SaveIdentity(mgr.Dir, store, id, pass); err != nil {
				return err
			}
			fmt.Printf("Created SSHM2 identity %q\n", id.Label)
			fmt.Printf("Fingerprint : %s\n", credstore.FormatFingerprint(id.Fingerprint))
			fmt.Printf("Short ID    : %s\n", credstore.FormatFingerprint(id.Fingerprint[:16]))
			fmt.Printf("Stored at   : %s\n", credstore.IdentityPath(mgr.Dir))
			return nil
		},
	}
	initCmd.Flags().StringVar(&label, "label", "", "Human-readable label for this user/device")
	initCmd.Flags().BoolVar(&rotate, "rotate", false, "Overwrite existing local identity keypair")
	initCmd.Flags().BoolVar(&usePassphrase, "passphrase", false, "Protect identity private keys with a passphrase instead of the OS credstore")

	showCmd := &cobra.Command{
		Use:   "show",
		Short: "Display this device's identity label and SHA-256 fingerprint",
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, store, err := loadRuntime()
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()

			id, err := credstore.LoadIdentity(mgr.Dir, store, func() ([]byte, error) {
				return promptSecret("Identity passphrase: ")
			})
			if err != nil {
				return err
			}
			defer id.Zero()

			fmt.Printf("Label       : %s\n", id.Label)
			fmt.Printf("Created At  : %s\n", id.CreatedAt)
			fmt.Printf("Fingerprint : %s\n", credstore.FormatFingerprint(id.Fingerprint))
			fmt.Printf("Short ID    : %s\n", credstore.FormatFingerprint(id.Fingerprint[:16]))
			fmt.Printf("File        : %s\n", credstore.IdentityPath(mgr.Dir))
			return nil
		},
	}

	var outPath string
	exportCmd := &cobra.Command{
		Use:   "export",
		Short: "Export this device's self-signed public identity card (*.sshm-pub.json)",
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, store, err := loadRuntime()
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()

			id, err := credstore.LoadIdentity(mgr.Dir, store, func() ([]byte, error) {
				return promptSecret("Identity passphrase: ")
			})
			if err != nil {
				return err
			}
			defer id.Zero()

			card, err := id.PublicCard()
			if err != nil {
				return err
			}
			if outPath == "" {
				outPath = strings.ReplaceAll(strings.ToLower(id.Label), " ", "-") + ".sshm-pub.json"
			}
			if err := credstore.ExportIdentityCardFile(card, outPath); err != nil {
				return err
			}
			fmt.Printf("Exported public identity card to %s\n", outPath)
			fmt.Printf("Share this fingerprint out-of-band to prevent MITM attacks:\n  %s\n", credstore.FormatFingerprint(card.Fingerprint))
			return nil
		},
	}
	exportCmd.Flags().StringVar(&outPath, "out", "", "Output path for public identity card")

	idCmd.AddCommand(initCmd, showCmd, exportCmd)
	return idCmd
}

func newTrustCmd() *cobra.Command {
	trustCmd := &cobra.Command{
		Use:   "trust",
		Short: "Pin and manage trusted peer/device public keys (anti-MITM verification)",
	}

	var label, fingerprint string
	addCmd := &cobra.Command{
		Use:   "add <identity-card.sshm-pub.json>",
		Short: "Verify out-of-band SHA-256 fingerprint and pin a peer/device public key",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, store, err := loadRuntime()
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()

			card, err := credstore.ImportIdentityCardFile(args[0])
			if err != nil {
				return err
			}
			ts, err := credstore.LoadTrustStore(mgr.Dir)
			if err != nil {
				return err
			}

			fpConfirm := fingerprint
			if fpConfirm == "" {
				if !termwin.IsTerminal() {
					return fmt.Errorf("non-interactive mode requires --fingerprint <full-64-hex-sha256> for anti-MITM verification")
				}
				fmt.Fprintf(os.Stderr, "Peer label  : %s\n", card.Label)
				fmt.Fprintf(os.Stderr, "Fingerprint : %s\n", credstore.FormatFingerprint(card.Fingerprint))
				ans, err := promptLine("Verify this matches out-of-band! Type FULL fingerprint (or 'yes' after checking)", "")
				if err != nil {
					return err
				}
				if strings.EqualFold(strings.TrimSpace(ans), "yes") {
					fpConfirm = card.Fingerprint
				} else {
					fpConfirm = ans
				}
			}

			peer, err := ts.Add(card, label, fpConfirm)
			if err != nil {
				return err
			}
			fmt.Printf("Pinned trusted peer %q (%s).\n", peer.Label, credstore.FormatFingerprint(peer.Fingerprint))
			return nil
		},
	}
	addCmd.Flags().StringVar(&label, "label", "", "Local alias label for this peer/device")
	addCmd.Flags().StringVar(&fingerprint, "fingerprint", "", "Out-of-band verified full 64-hex SHA-256 fingerprint")

	lsCmd := &cobra.Command{
		Use:     "ls",
		Aliases: []string{"list"},
		Short:   "List pinned trusted peers and devices",
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, store, err := loadRuntime()
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()

			ts, err := credstore.LoadTrustStore(mgr.Dir)
			if err != nil {
				return err
			}
			peers := ts.List()
			if len(peers) == 0 {
				fmt.Println("No trusted peers pinned yet. Run `sshm trust add <card.sshm-pub.json>`.")
				return nil
			}
			tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "LABEL\tSHORT ID\tADDED\tFINGERPRINT")
			for _, p := range peers {
				short := p.Fingerprint
				if len(short) > 16 {
					short = short[:16]
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", p.Label, credstore.FormatFingerprint(short), p.AddedAt, credstore.FormatFingerprint(p.Fingerprint))
			}
			return tw.Flush()
		},
	}

	rmCmd := &cobra.Command{
		Use:     "rm <label | fingerprint>",
		Aliases: []string{"remove", "delete"},
		Short:   "Remove a pinned trusted peer/device key",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, store, err := loadRuntime()
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()

			ts, err := credstore.LoadTrustStore(mgr.Dir)
			if err != nil {
				return err
			}
			removed, err := ts.Remove(args[0])
			if err != nil {
				return err
			}
			fmt.Printf("Removed trusted peer %q (%s).\n", removed.Label, credstore.FormatFingerprint(removed.Fingerprint[:16]))
			return nil
		},
	}

	trustCmd.AddCommand(addCmd, lsCmd, rmCmd)
	return trustCmd
}
