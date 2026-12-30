package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/oktaaa17/sshm/internal/config"
	"github.com/oktaaa17/sshm/internal/credstore"
	"github.com/oktaaa17/sshm/internal/importer"
	"github.com/spf13/cobra"
)

func newImportCmd() *cobra.Command {
	var sshCfg, putty bool
	var sshCfgPath, backupFile, bundleFile, group string
	var overwrite, dryRun, allowExpired, allowReplay, allowUnsigned bool
	var skipHostKeyConflicts, skipSSHKeys, skipConfig bool

	cmd := &cobra.Command{
		Use:   "import",
		Short: "Import hosts, credentials, and pinned host keys from an SSHM2 bundle, legacy backup, ~/.ssh/config, or PuTTY",
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, store, err := loadRuntime()
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()

			if bundleFile != "" {
				f, rerr := os.Open(filepath.Clean(bundleFile)) // #nosec G304 -- bundle path specified by user
				if rerr != nil {
					return rerr
				}
				rawHead, rerr := io.ReadAll(io.LimitReader(f, 256))
				_ = f.Close()
				if rerr != nil {
					return rerr
				}
				mode := credstore.PeekEnvelopeMode(rawHead)
				if mode == "SSHM1" {
					pass, err := promptSecret("Legacy backup passphrase: ")
					if err != nil {
						return err
					}
					defer credstore.ZeroBytes(pass)
					hCount, cCount, err := importer.ImportEncrypted(mgr, store, pass, bundleFile)
					if err != nil {
						return err
					}
					fmt.Printf("Imported %d host(s) and %d credential(s) from legacy SSHM1 backup %s.\n", hCount, cCount, bundleFile)
					return nil
				}

				trust, err := credstore.LoadTrustStore(mgr.Dir)
				if err != nil {
					return err
				}
				var recip *credstore.IdentityKeypair
				if mode == "SSHM2:asymmetric" {
					recip, err = credstore.LoadIdentity(mgr.Dir, store, func() ([]byte, error) {
						return promptSecret("Identity passphrase: ")
					})
					if err != nil {
						return err
					}
					defer recip.Zero()
				}

				rep, err := importer.ImportSSHM2(mgr, store, recip, trust, importer.ImportSSHM2Options{
					Overwrite:            overwrite,
					DryRun:               dryRun,
					AllowExpired:         allowExpired,
					AllowReplay:          allowReplay,
					AllowUnsigned:        allowUnsigned,
					SkipHostKeyConflicts: skipHostKeyConflicts,
					SkipSSHKeys:          skipSSHKeys,
					SkipConfig:           skipConfig,
					PassphraseFn: func() ([]byte, error) {
						return promptSecret("Bundle passphrase: ")
					},
				}, bundleFile)
				if err != nil {
					return err
				}

				verb := "Imported"
				if rep.DryRun {
					verb = "Dry-run preview"
				}
				fmt.Printf("%s from %s (mode: %s, signed: %v)\n", verb, bundleFile, rep.Mode, rep.Signed)
				if rep.SenderFingerprint != "" {
					fmt.Printf("  Sender      : %s (%s)\n", rep.SenderLabel, credstore.FormatFingerprint(rep.SenderFingerprint[:16]))
				}
				fmt.Printf("  Hosts       : +%d inserted, ~%d updated, =%d skipped\n", rep.HostsInserted, rep.HostsUpdated, rep.HostsSkipped)
				fmt.Printf("  Credentials : %d saved to %s\n", rep.CredentialsSaved, store.BackendName())
				fmt.Printf("  known_hosts : +%d added, =%d skipped\n", rep.KnownHostsAdded, rep.KnownHostsSkipped)
				if rep.SSHKeysInstalled > 0 {
					fmt.Printf("  SSH keys    : %d installed (sandboxed in ~/.ssh/sshm-imported)\n", rep.SSHKeysInstalled)
				}
				for _, c := range rep.HostKeyConflicts {
					fmt.Fprintf(os.Stderr, "  CONFLICT: %s\n", c)
				}
				for _, w := range rep.Warnings {
					fmt.Fprintf(os.Stderr, "  WARNING: %s\n", w)
				}
				return nil
			}

			if backupFile != "" {
				pass, err := promptSecret("Backup passphrase: ")
				if err != nil {
					return err
				}
				defer credstore.ZeroBytes(pass)
				hCount, cCount, err := importer.ImportEncrypted(mgr, store, pass, backupFile)
				if err != nil {
					return err
				}
				fmt.Printf("Imported %d host(s) and %d credential(s) from %s.\n", hCount, cCount, backupFile)
				return nil
			}

			if !sshCfg && !putty {
				return errors.New("specify one of --bundle <file>, --backup <file>, --ssh-config, or --putty")
			}

			var imported []config.Host
			if sshCfg {
				hs, err := importer.ImportSSHConfig(sshCfgPath, group)
				if err != nil {
					return err
				}
				imported = append(imported, hs...)
			}
			if putty {
				hs, err := importer.ImportPuTTYSessions(group)
				if err != nil {
					return err
				}
				imported = append(imported, hs...)
			}

			res, err := mgr.UpsertHostsBatch(nil, imported, true, dryRun)
			if err != nil {
				return err
			}
			fmt.Printf("Imported %d host(s) (inserted: %d, updated: %d).\n", res.Inserted+res.Updated, res.Inserted, res.Updated)
			return nil
		},
	}

	cmd.Flags().StringVar(&bundleFile, "bundle", "", "Import Passbolt-style signed/encrypted .sshm.bundle file (also accepts legacy SSHM1)")
	cmd.Flags().BoolVar(&overwrite, "overwrite", false, "Overwrite existing host/group metadata on alias match")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Verify signature, conflicts, and preview changes without writing")
	cmd.Flags().BoolVar(&allowExpired, "allow-expired", false, "Allow importing an expired SSHM2 bundle")
	cmd.Flags().BoolVar(&allowReplay, "allow-replay", false, "Allow re-importing a previously seen bundle_id")
	cmd.Flags().BoolVar(&allowUnsigned, "allow-unsigned", false, "Allow unsigned passphrase-mode cold backup")
	cmd.Flags().BoolVar(&skipHostKeyConflicts, "skip-hostkey-conflicts", false, "Skip conflicting known_hosts entries instead of aborting")
	cmd.Flags().BoolVar(&skipSSHKeys, "skip-ssh-keys", false, "Skip installing any bundled SSH private keys")
	cmd.Flags().BoolVar(&skipConfig, "skip-config", false, "Do not merge portable SSH/UI config settings")

	cmd.Flags().BoolVar(&sshCfg, "ssh-config", false, "Import hosts from OpenSSH config")
	cmd.Flags().StringVar(&sshCfgPath, "ssh-config-path", "~/.ssh/config", "Path to OpenSSH config file")
	cmd.Flags().BoolVar(&putty, "putty", false, "Import sessions from PuTTY Windows Registry")
	cmd.Flags().StringVar(&backupFile, "backup", "", "Import legacy encrypted .sshm.enc backup file")
	cmd.Flags().StringVarP(&group, "group", "g", "", "Target group for imported hosts")
	return cmd
}

func newExportCmd() *cobra.Command {
	var withPasswords, includeKnownHosts, includeKeys, includeConfig bool
	var passphraseMode, signBackup, legacyMode, force bool
	var recipients []string
	var group, expiresStr string

	cmd := &cobra.Command{
		Use:   "export <output-file>",
		Short: "Export credentials & config as a Passbolt-style signed SSHM2 bundle (or cold passphrase backup)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			mgr, store, err := loadRuntime()
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()

			outPath := args[0]

			if legacyMode {
				if !force {
					if _, err := os.Stat(filepath.Clean(outPath)); err == nil {
						return fmt.Errorf("output file %s already exists (use --force to overwrite)", outPath)
					}
				}
				pass, err := promptSecretConfirmed("Legacy export passphrase: ", "Confirm passphrase: ")
				if err != nil {
					return err
				}
				defer credstore.ZeroBytes(pass)
				if err := importer.ExportEncrypted(mgr, store, withPasswords, pass, outPath); err != nil {
					return err
				}
				fmt.Printf("Exported legacy SSHM1 backup to %s (passwords included: %v).\n", outPath, withPasswords)
				return nil
			}

			var ttl time.Duration
			if strings.TrimSpace(expiresStr) != "" {
				ttl, err = time.ParseDuration(strings.TrimSpace(expiresStr))
				if err != nil || ttl <= 0 {
					return fmt.Errorf("invalid --expires duration %q (e.g. 24h, 72h)", expiresStr)
				}
			}

			opts := importer.ExportSSHM2Options{
				Group:             group,
				IncludePasswords:  withPasswords,
				IncludeKnownHosts: includeKnownHosts,
				IncludeKeys:       includeKeys,
				IncludeConfig:     includeConfig,
				TTL:               ttl,
				ForceOverwrite:    force,
			}

			var sender *credstore.IdentityKeypair
			var targetPeers []credstore.TrustedPeer

			if passphraseMode || len(recipients) == 0 {
				if !passphraseMode && len(recipients) == 0 {
					return errors.New("specify at least one recipient with --to <peer|self> (recommended) or use --passphrase for cold backup")
				}
				pass, err := promptSecretConfirmed("Export passphrase: ", "Confirm export passphrase: ")
				if err != nil {
					return err
				}
				defer credstore.ZeroBytes(pass)
				opts.Passphrase = pass
				if signBackup {
					sender, err = credstore.LoadIdentity(mgr.Dir, store, func() ([]byte, error) {
						return promptSecret("Identity passphrase: ")
					})
					if err != nil {
						return err
					}
					defer sender.Zero()
				}
			} else {
				sender, err = credstore.LoadIdentity(mgr.Dir, store, func() ([]byte, error) {
					return promptSecret("Identity passphrase: ")
				})
				if err != nil {
					return err
				}
				defer sender.Zero()

				trust, err := credstore.LoadTrustStore(mgr.Dir)
				if err != nil {
					return err
				}
				for _, ref := range recipients {
					r := strings.TrimSpace(ref)
					if strings.EqualFold(r, "self") {
						targetPeers = append(targetPeers, sender.ToTrustedPeer())
						continue
					}
					if p, ok := trust.FindByLabel(r); ok {
						targetPeers = append(targetPeers, p)
						continue
					}
					if p, ok := trust.FindByFingerprint(r); ok {
						targetPeers = append(targetPeers, p)
						continue
					}
					return fmt.Errorf("recipient %q is not in trusted_keys.toml (verify fingerprint and run `sshm trust add`)", r)
				}
			}

			rep, err := importer.ExportSSHM2(mgr, store, sender, targetPeers, opts, outPath)
			if err != nil {
				return err
			}
			fmt.Printf("Exported SSHM2 bundle to %s (%d bytes, mode: %s)\n", rep.OutputPath, rep.BytesWritten, rep.Mode)
			fmt.Printf("  Bundle ID   : %s\n", rep.BundleID)
			fmt.Printf("  Hosts       : %d across %d group(s)\n", rep.Hosts, rep.Groups)
			fmt.Printf("  Credentials : %d\n", rep.Credentials)
			fmt.Printf("  known_hosts : %d\n", rep.KnownHosts)
			if rep.SSHKeys > 0 {
				fmt.Printf("  SSH keys    : %d (opt-in bundled)\n", rep.SSHKeys)
			}
			if rep.Recipients > 0 {
				fmt.Printf("  Recipients  : %d (signed by %s)\n", rep.Recipients, rep.SignedByLabel)
			}
			return nil
		},
	}

	cmd.Flags().StringArrayVar(&recipients, "to", nil, "Trusted recipient label, full fingerprint, or 'self' (repeatable)")
	cmd.Flags().BoolVar(&passphraseMode, "passphrase", false, "Use Argon2id passphrase mode for offline cold backups")
	cmd.Flags().BoolVar(&signBackup, "sign", true, "Sign passphrase-mode bundles with local Ed25519 identity")
	cmd.Flags().BoolVar(&legacyMode, "legacy", false, "Export legacy SSHM1 .sshm.enc format")
	cmd.Flags().StringVarP(&group, "group", "g", "", "Export only hosts in a single group")
	cmd.Flags().StringVar(&expiresStr, "expires", "72h", "Bundle expiration TTL (e.g. 24h, 168h; empty for no expiry)")
	cmd.Flags().BoolVar(&withPasswords, "with-passwords", true, "Include saved passwords and key passphrases")
	cmd.Flags().BoolVar(&includeKnownHosts, "include-known-hosts", true, "Include pinned SSH known_hosts entries (prevents first-connect MITM)")
	cmd.Flags().BoolVar(&includeKeys, "include-keys", false, "Opt-in: embed referenced SSH private keys (restored sandboxed)")
	cmd.Flags().BoolVar(&includeConfig, "include-config", true, "Include safe OS-independent SSH/UI settings")
	cmd.Flags().BoolVarP(&force, "force", "f", false, "Allow overwriting an existing output file")
	return cmd
}
