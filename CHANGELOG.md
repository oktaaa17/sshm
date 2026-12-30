# Changelog

All notable changes to **sshm** by **Oktanetflow** are documented in this file.

## [1.1.0] - 2026-12-30

### Security (Zero-CVE Patch Baseline)
- **Upgraded Go baseline to `1.27.5`** (`go.mod`), eliminating all 6 `govulncheck` stdlib findings (`GO-2026-7038` reachable in `encoding/json` plus `GO-2026-7037`, `GO-2026-7039`, `GO-2026-7049`, `GO-2026-7051`, `GO-2026-7052`). Verified: `govulncheck ./...` reports **0 vulnerabilities** and `gosec -severity medium ./...` reports **0 issues** across 29 files (9,892 lines).
- **Hardened `credstore` & Local Identity Files:**
  - Added `Close() error` to `credstore.Store` and deferred `store.Close()` across every CLI command so cached Vault passphrases are zeroed immediately (`P-01`).
  - Added `config.RestrictPathToCurrentUser` to apply protected owner-only Windows NTFS DACLs (`0600` on POSIX) to individual sensitive files (`identity.enc`, `trusted_keys.toml`, exported bundles, imported SSH keys) (`S-07`).
  - Base64-encoded random identity wrapping keys before storing in `credstore` to prevent JSON UTF-8 replacement corruption.
  - Added double-entry confirmation for passphrase exports and overwrite refusal without `--force` (`S-10`).
  - Bounded `sshm import --bundle` header peeking (256 B) and full bundle reads (32 MiB cap) via `io.LimitReader` (`S-05`).
  - `PortableConfigSubset` excludes OS-local `credential_backend`/`known_hosts_path` and rejects `strict_host_key_checking = "no"` (`S-08`).

### Added
- **Passbolt-Style `SSHM2` Portable Credential Export/Import (Zero New Dependencies):**
  - Per-user/per-device **Ed25519 + X25519** identity keypairs (`sshm identity init|show|export`) with SHA-256 fingerprints and self-signed public identity cards (`*.sshm-pub.json`).
  - Explicit out-of-band fingerprint pinning (`sshm trust add|ls|rm`) that **hard-aborts** with a MITM warning on mismatched fingerprints or key substitution (`S-03`).
  - Multi-recipient `SSHM2` encrypted & signed bundles (`sshm export <file> --to <peer|self>`) with ephemeral X25519 ECDH + HKDF-SHA256 + AES-256-GCM DEK wrapping, 4 KiB plaintext bucket padding, domain-separated Ed25519 signatures verified **before** decryption, TTL expiry, and replay protection (`imported_bundles.json`).
  - Automated one-command cross-device import (`sshm import --bundle <file> [--dry-run] [--overwrite]`) restoring hosts, groups, passwords, key passphrases, safe portable settings, pinned `known_hosts` (hard-aborting on key conflicts, `S-09`), and opt-in sandboxed SSH private keys (`--include-keys` → `~/.ssh/sshm-imported/`) (`S-02`).
  - Cold-backup `--passphrase` mode (Argon2id + AES-256-GCM, signed by default) and full backward compatibility with legacy `SSHM1` `.sshm.enc` backups.
- **`sshm hostkey ls`** subcommand and OpenSSH hashed (`|1|...`) entry removal in `sshm hostkey remove` (`P-03`).
- Configurable **`ui.return_to_tui_on_exit`** / `--return-tui` (`P-04`) and **`ui.set_terminal_title`** (`OSC 0`, `P-08`).
- Architecture Decision Record **[ADR-007](docs/decisions/ADR-007-sshm2-passbolt-style-envelope-and-anti-mitm.md)**.

### Performance
- Added `credstore.BatchGetter` / `BatchSetter` (implemented by `VaultStore` and `DPAPIStore`) and O(N) `config.Manager.UpsertHostsBatch` with single atomic write/fsync.
- Measured on `windows/amd64` (i3-10100, Go `1.27.5`):
  - `UpsertHost` 100 hosts: `1,099.6 ms` → **`16.5 ms`** (**66.7× faster**, 7.5× less RAM).
  - `VaultStore.Set` 10 secrets: `3,107.8 ms` (`1.27 GB` alloc) → **`178.0 ms`** (`67.1 MB` alloc, **17.5× faster**, **19× less RAM**).
  - `VaultStore.SetBatch` 500 secrets: **`172.9 ms`** (`67.3 MB` alloc — 1 Argon2id cycle).
  - `SSHM2` Seal+Open (25 recipients, 16 KiB): **`3.59 ms`** (`0.65 MB` alloc).
  - Export+Import Vault (10 hosts): `4,596.8 ms` (`2.75 GB` alloc) → **`187.9 ms`** (**24.5× faster**, **20.4× less RAM**).
  - Export+Import Vault (500 hosts): **`222.0 ms`** (`142.7 MB` alloc).

### Fixed
- **Credential Orphaning on Import (`S-01`):** `UpsertHostsBatch` returns explicit `RefRemap` for both `PasswordRef` and `KeyPassphraseRef` on alias/ID collisions, with `RestoreHosts` rollback on credential store failure.
- **MFA / 2FA `keyboard-interactive` (`P-02`):** Supplies saved password at most once for password-like prompts and delegates OTP/TOTP/2FA prompts interactively.
- **Cursor-Aware TUI Form Editing (`P-05`):** Added `internal/tui/input.go` supporting `Left`/`Right`/`Home`/`End`, `Ctrl+W`/`Ctrl+U`, and paste while stripping Windows NUL runes.
- **SFTP Fidelity (`P-06`):** Added `UploadFileContext`/`DownloadFileContext` surfacing `MkdirAll` errors, preserving mode/mtime, and cleaning partial files on failure/cancel.
- **OpenSSH Config Importer (`P-07`):** Added cycle-safe recursive `Include`, `Host *` defaults, and `LocalForward`/`RemoteForward`/`DynamicForward` import.
- Modularized `internal/cli/root.go` into `cmd_hosts.go`, `cmd_ops.go`, `cmd_identity.go`, and `cmd_interop.go`.

## [1.0.0] - 2026-11-26

### Added
- **Agile TUI Enhancements:**
  - Responsive **Split-Pane Host & Group Inspector** (auto-enabled on terminals ≥ 100 columns, toggleable with `i`).
  - **Async Live TCP Reachability & Latency Probes** with bounded worker pool (`r` to refresh, configurable via `ui.auto_probe_on_start`).
  - **Interactive Port Forward Manager (`f`)** to view, add (`-L`, `-R`, `-D`), and remove tunnels per host in the TUI.
  - **Inline Tags & Notes** fields in the Add/Edit host form, plus **Default Key** in the Group form.
  - **Quick Theme Switcher (`t`)** cycling `minimal-dark`, `minimal-light`, and `mono` with persistence.
  - **Header Summary Stats Bar** showing total hosts, groups, and live online count.
  - Persistent **`Copyright © 2026 Oktanetflow`** watermark across TUI, Help modal, CLI `--version`, Windows PE metadata, and installer.
- **Security & Windows Publisher Hardening:**
  - Owner-only Windows NTFS DACLs on `%APPDATA%\sshm\` (`internal/config/acl_windows.go`).
  - DPAPI buffer zeroing before `LocalFree` and `VaultStore.Close()` passphrase zeroing.
  - SOCKS5 10-second handshake deadline and non-loopback bind security warning.
  - Embedded Win32 PE `VersionInfo` (`Oktanetflow`), `asInvoker` manifest, and app icon via `goversioninfo`.
  - Automated security scan script (`scripts/security-scan.ps1`) and Authenticode signing script (`packaging/windows/sign.ps1`).
- **Distribution & Documentation:**
  - Per-user **Inno Setup 6 Windows EXE Installer** (`packaging/windows/sshm.iss`) with User `PATH` registration and zero UAC prompt.
  - GitHub Actions CI (`ci.yml`) and Release (`release.yml`) workflows with SHA-256 checksums and build provenance attestations.
  - Complete documentation suite (`README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `LICENSE`, `docs/USAGE.md`, `docs/ARCHITECTURE.md`, `docs/WINDOWS_PUBLISHER_GUIDE.md`).

### Fixed
- Preserved `Tags`, `Notes`, `Pinned`, `LastConnected`, `Forwards`, and `CredentialRef` when editing hosts in the TUI.
- Preserved `DefaultIdentityFile` when editing groups in the TUI.
- Fixed `UpsertHost` alias match preserving existing `ID` and `CredentialRef` so saved passwords are never orphaned.
- Added mutex protection and unique-temp atomic file writes to prevent data races during `sshm exec @group --parallel`.
- Cleaned up key passphrases (`KeyPassphraseRef`) during `sshm group rm --delete-hosts`.
- Fixed bracketed IPv6 host and port-forward parsing (`[::1]:2222`).
- Added strict validation to `sshm config set`.
- Fixed TUI header/row padding alignment using `lipgloss.Width`.
