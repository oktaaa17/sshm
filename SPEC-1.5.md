# Spec 1.5: `sshm` by Oktanetflow — Security Patch, Passbolt-Style Portable Export/Import, Performance & Roadmap (`v1.0.0` → `v1.1.0` → `v1.5.0`)

> **Status:** `v1.1.0 IMPLEMENTED & VERIFIED (Zero CVEs, SSHM2, P-01..P-08, S-01..S-10, Batch Perf) — v1.5.0 Continuation Queued`  
> **Baseline Version:** `v1.0.0` (commit `9cb2f8f`, branches `main` & `v1.1` aligned with `origin/main`)  
> **Recommended Immediate Milestone:** `v1.1.0` (Zero-CVE Go `1.27.5` patch + `P-01`–`P-08` & `S-01`–`S-10` hardening + Passbolt-style `SSHM2` Export/Import + Performance Batching)  
> **Full Roadmap Target:** `v1.5.0`  
> **Publisher / Copyright:** `Copyright © 2026 Oktanetflow`  
> **Repository / Module:** `https://github.com/oktaaa17/sshm` (`github.com/oktaaa17/sshm`)  
> **Last Updated:** `2026-12-30` (Spec-Driven Development + Performance Optimization + Security & Hardening)

---

## Assumptions Surfaced Before Implementation

Per Spec-Driven Development discipline, the following assumptions underpin this upgraded specification. **Confirm or correct these before Phase 4 (Implementation & Deployment):**

1. **Zero-CGo Pure-Go Invariant & Zero New Crypto Dependencies:** Every security, key-management, export/import, and performance feature remains 100% pure Go (`CGO_ENABLED=0`) using **only Go stdlib (`crypto/ecdh`, `crypto/ed25519`, `crypto/hkdf`, `crypto/aes`, `crypto/cipher`, `crypto/sha256`, `crypto/rand`) + existing `golang.org/x/crypto`**, avoiding third-party OpenPGP library CVE exposure.
2. **100% Backward Compatibility with `v1.0.0` Data:** Existing `%APPDATA%\sshm\config.toml`, `hosts.toml`, `known_hosts`, Windows Credential Manager entries, DPAPI stores, `vault.enc`, and `SSHM1` `.sshm.enc` backups remain readable without breaking migrations.
3. **Passbolt-Style Asymmetric Trust Without Shared Secrets:** Multi-user and multi-device credential transfer uses **per-user/per-device X25519 + Ed25519 keypairs**, recipient public-key encryption, sender private-key signing, and **explicit out-of-band SHA-256 fingerprint verification** (never silent auto-trust of keys bundled inside untrusted payloads).
4. **Cross-OS Portable Import Without Overwriting Local OS Settings:** Bundles map saved credentials seamlessly into the destination device's native store (`wincred` / `dpapi` / `vault`) and merge safe SSH/UI preferences without overwriting device-local `credential_backend` or `known_hosts_path`.
5. **Opt-In SSH Private Key Bundling:** Hosts, groups, saved passwords, key passphrases, and pinned `known_hosts` entries transfer automatically; referenced SSH private key files (`~/.ssh/id_*`) are **opt-in (`--include-keys`)** and sandboxed to `%USERPROFILE%\.ssh\sshm-imported\` (`0600` + NTFS owner-only DACL) to prevent path traversal and encourage per-device keys.
6. **Baseline Measurements Before Optimization:** Performance work follows `MEASURE → IDENTIFY → FIX → VERIFY → GUARD` with Go benchmarks (`go test -bench`). Cryptographic strength (Argon2id `t=3, m=64 MiB, p=4` for passphrase-mode / vault) is **never weakened** for speed; speed comes from eliminating redundant Argon2id calls and N-fsync loops via batching and asymmetric envelopes.
7. **Deployment Mechanism:** Local tooling lacks `gh` and Inno Setup `ISCC.exe` (`gosec` is installed). Automated deployment executes via pushing to `https://github.com/oktaaa17/sshm` (CI/Release workflows build `amd64`/`arm64` `.exe`, Inno Setup installer, `SHA256SUMS.txt`, provenance attestations, and GitHub Release). **Pushing to `main` or publishing release tags requires explicit user confirmation.**
8. **No Telemetry / No Silent Auto-Updates:** Any update checker (`sshm update --check`) is strictly opt-in/on-demand, verifies `SHA256SUMS.txt`, and never phones home silently or executes unsigned binaries.

---

## 1. Objective

Upgrade **`sshm`** from `v1.0.0` into a **zero-CVE, MITM-resistant, high-throughput, cross-device SSH credential platform** (`v1.1.0` core release → `v1.5.0` full workstation suite):

1. **Zero-CVE Security Patch Baseline (Live Audit 2026-12-30):** Upgrade Go toolchain/CI target from `go1.27.4` to **`go1.27.5`** to eliminate **all 6 `govulncheck` stdlib findings** (`GO-2026-7038` reachable + 5 uncalled stdlib CVEs) while maintaining `0` third-party CVEs and `0` `gosec` issues.
2. **Passbolt-Style Portable Export/Import (`SSHM2`):** Enable users and teams to export **all credentials, host profiles, groups, key passphrases, safe settings, and pinned `known_hosts` (plus opt-in SSH private keys)** into a cryptographically signed, multi-recipient encrypted bundle so **other users or devices import everything automatically with zero manual re-registration** and strong **anti-MITM protection**.
3. **Close `v1.0.0` & Exporter/Importer Audit Debt (`P-01`–`P-08` + `S-01`–`S-10`):** Fix credential ID orphaning on import, `VaultStore.Close()` lifecycle, MFA/2FA `keyboard-interactive`, hashed `known_hosts`, atomic writes, strict validation, and data-race bugs.
4. **Measured Performance Optimization:** Fix O(N²) / N-fsync import bottlenecks (`UpsertHostsBatch`) and N×2 Argon2id re-encryption bottlenecks (`credstore.BatchSetter`), backed by reproducible Go benchmarks and enforceable budgets.
5. **Preserve Full `v1.5.0` Power Suite Roadmap:** Retain SSH Engine 2.0 (multi-hop pooled `ProxyJump`, Agent Forwarding, `-N`/Tunnels, transcripts, reconnect), `keygen`/`copy-id`, SFTP 2.0, Snippets, Agile TUI 2.0, `doctor`/`migrate-store`, and ARM64/Winget/Scoop distribution.

---

## 2. Live Security Audit Baseline (`2026-12-30`)

Actual tool outputs collected on baseline commit `9cb2f8f` (`go version go1.27.4 windows/amd64`):

| Gate | Command | Result | Details |
| :--- | :--- | :--- | :--- |
| **`go vet`** | `go vet ./...` | **PASS** (`0`) | No vet issues |
| **`go test`** | `go test -count=1 ./...` | **PASS*** | All 6 test packages pass (`cli`, `config`, `credstore`, `importer`, `sshclient`, `tui`). *Transient Windows temp-file lock warning on `cli.test.exe` unlink (AV scan window). |
| **`gosec`** | `gosec -severity medium ./...` | **PASS** (`0`) | 21 files, 6,045 lines, 13 `#nosec`, **0 issues** |
| **`govulncheck`** | `go run golang.org/x/vuln/cmd/govulncheck@latest ./...` | **FAIL** (`exit 3`) | **1 reachable stdlib CVE + 5 uncalled stdlib CVEs** (0 CVEs across 29 third-party modules) |
| **Benchmarks** | `Select-String "func Benchmark"` | **NONE** | Zero benchmarks currently exist |

### Exact `govulncheck` Vulnerabilities to Eliminate

| Vuln ID | Reachability | Package / Component | Summary | Found In | Fixed In |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`GO-2026-7038`** | **REACHABLE** (`importer.ExportEncrypted`, `importer.ImportEncrypted`, `cli.newListCmd`) | `encoding/json` | Excessive memory consumption from unused JSON errors in decoding | `go1.27.4` | **`go1.27.5`** |
| **`GO-2026-7052`** | Uncalled (stdlib) | `net/http/httputil` | Excessive CPU usage in `ReverseProxy` forwarding many trailers | `go1.27.4` | **`go1.27.5`** |
| **`GO-2026-7051`** | Uncalled (stdlib) | `net/http` | Excessive CPU consumption in IDNA processing | `go1.27.4` | **`go1.27.5`** |
| **`GO-2026-7049`** | Uncalled (stdlib) | `net/http` | HTTPS proxy HTTP/2 connection pooled under target authority | `go1.27.4` | **`go1.27.5`** |
| **`GO-2026-7039`** | Uncalled (stdlib) | stdlib (`mime` / `Content-Disposition`) | Small field names pin large `Content-Disposition` headers in memory | `go1.27.4` | **`go1.27.5`** |
| **`GO-2026-7037`** | Uncalled (stdlib) | `net/http`, `net/http/httputil` | Excessive allocations in media type parsing | `go1.27.4` | **`go1.27.5`** |

> [!IMPORTANT]
> **Remediation:** Update `go.mod` `go 1.27.5`, update CI/release workflows (`go-version: '1.27.x'` or pinned `1.27.5` minimum), and add a CI check asserting `govulncheck ./...` exits `0` with **0 reachable and 0 module-level vulnerabilities** before every release.

---

## 3. Passbolt-Style Portable Credential Export/Import (`SSHM2`)

This is the flagship upgrade allowing **another user or another device** to import all `sshm` configs, hosts, groups, saved passwords, key passphrases, and pinned SSH host keys **automatically with zero manual re-registration**, while preventing **man-in-the-middle (MITM)**, **key substitution**, **tampering**, **surreptitious forwarding**, and **replay** attacks.

### 3.1 Threat Model & Anti-MITM Defenses

| Threat | How Passbolt-Style `SSHM2` Prevents It |
| :--- | :--- |
| **MITM intercepts transfer channel (email, chat, USB, cloud drive)** | Payload is encrypted with a fresh random 256-bit DEK wrapped via ephemeral **X25519 ECDH + HKDF-SHA256 + AES-256-GCM** exclusively for each trusted recipient's public key. Without the recipient's private key, ciphertext is unreadable. |
| **MITM substitutes sender's bundle with forged/modified bundle** | Canonical `(header \|\| nonce \|\| ciphertext_and_tag)` is signed with the sender's **Ed25519 private key** (`SSHM2-SIG-V1`). Recipient verifies signature against the **pinned** sender public key in `trusted_keys.toml` **before** decrypting or parsing JSON. |
| **MITM swaps recipient's public key during onboarding ("key-substitution MITM")** | `sshm trust add` **requires explicit out-of-band SHA-256 fingerprint confirmation** (`--fingerprint <hex>` or interactive confirmation showing full grouped hex fingerprint). If a trusted label already exists with a different fingerprint, `sshm` **HARD ABORTS** with a `MITM WARNING`. |
| **Surreptitious forwarding (Alice→Bob bundle re-claimed as Mallory→Charlie or forwarded to wrong recipient)** | Both `sender_fingerprint` and the complete `recipient_fingerprints[]` list are bound inside the **signed header**, inside **every recipient wrap's AAD**, and inside the **encrypted inner payload**. Import verifies `inner.sender_fingerprint == header.sender_fingerprint` AND `local_fingerprint ∈ inner.recipient_fingerprints`. |
| **Replay attack (attacker re-sends old stale bundle with revoked passwords)** | Every bundle includes a random 128-bit `bundle_id`, `created_at` (RFC 3339 UTC), and optional `expires_at` (`--expires 24h` default for team shares). Already-imported `bundle_id`s are recorded in `imported_bundles.json` and rejected unless `--allow-replay` is explicitly passed. |
| **First-connect SSH MITM on the new device** | Bundle embeds the sender's verified `known_hosts` entries for exported hosts. Importing merges them automatically (hard-aborting on any conflicting existing key for the same `host:port`) so the new device never relies on blind first-connect TOFU. |
| **Shared-passphrase compromise / brute force** | Normal user-to-user / device-to-device transfers require **zero shared passphrases**. Offline `--passphrase` recovery mode remains available using Argon2id (`t=3, m=64 MiB, p=4`) + AES-256-GCM. |
| **Zip-bomb / Memory-exhaustion DoS / Malicious path traversal** | Strict max bundle size (**32 MiB**), no compression (also avoids CRIME-style length leakage), 4 KiB plaintext bucket padding to mask secret counts, strict schema/port/alias validation, and SSH private keys sandboxed strictly under `~/.ssh/sshm-imported/<sanitized-sha256-name>`. |
| **Local theft of user's `sshm` private identity key** | Private identity keys (`identity.enc`) are **never** stored in plaintext and **never** included inside export bundles. Stored encrypted via the OS `credstore` (or Argon2id + AES-256-GCM) with `0600` + Windows owner-only NTFS DACL. |

### 3.2 Cryptographic Protocol Specification (`SSHM2`)

```mermaid
sequenceDiagram
    participant Alice as Alice (Device A — Sender)
    participant OOB as Out-of-Band Channel (Voice/Chat/QR)
    participant Bob as Bob (Device B — Recipient)

    Note over Alice,Bob: One-time identity setup & anti-MITM key pinning
    Bob->>Bob: sshm identity init (generates Ed25519 + X25519 keypair)
    Bob->>Alice: Sends bob.sshm-pub.json (public keys + label)
    Bob-->>OOB: Shares SHA-256 fingerprint (64 hex chars / grouped)
    Alice->>Alice: sshm trust add bob.sshm-pub.json --label bob --fingerprint <hex>
    Alice->>Bob: Sends alice.sshm-pub.json + Alice's fingerprint via OOB
    Bob->>Bob: sshm trust add alice.sshm-pub.json --label alice --fingerprint <hex>

    Note over Alice,Bob: Export & automated zero-registration import
    Alice->>Alice: sshm export prod.sshm.bundle --to bob [--to laptop2] [--expires 24h]
    Note right of Alice: 1. Build canonical payload (hosts, groups, creds, known_hosts)<br/>2. Pad to 4 KiB bucket; seal with random DEK (AES-256-GCM + header AAD)<br/>3. For each recipient: ephem X25519 ECDH + HKDF-SHA256 + wrap DEK<br/>4. Sign SHA-256(header || nonce || ciphertext) with Alice's Ed25519 privkey
    Alice->>Bob: Transfers prod.sshm.bundle (safe over untrusted network)
    Bob->>Bob: sshm import --bundle prod.sshm.bundle [--dry-run]
    Note left of Bob: 1. Enforce <=32 MiB cap & strict JSON decoding<br/>2. Verify Ed25519 signature against PINNED Alice key BEFORE decrypt<br/>3. Reject expired or replayed bundle_id<br/>4. Unwrap DEK with Bob's X25519 privkey (AAD-bound)<br/>5. Verify inner sender/recipient fingerprints match header<br/>6. Batch validate -> remap CredentialRef -> atomic commit (1 fsync + 1 vault write)
```

#### Canonical Identity & Fingerprint Format
- **Keypair:** `ed25519` (signing, 32 B pub / 64 B seed+pub) + `x25519` (`crypto/ecdh.X25519()`, encryption, 32 B pub / 32 B priv).
- **Fingerprint:** `fp = HEX_UPPER(SHA-256("SSHM2-IDENTITY-V1\x00" || ed25519_pub(32) || x25519_pub(32)))` (64 hex chars, displayed in 4-char blocks: `9F2A 4C11 ...`). Short display ID uses the first 16 hex chars (64-bit collision resistance); trust commands require matching at least the full 64-char fingerprint (or explicit interactive full confirmation).
- **Public Identity Card (`*.sshm-pub.json`):** Contains `format: "sshm-identity-v2"`, `label`, `created_at`, `ed25519_pub` (base64), `x25519_pub` (base64), `fingerprint`, and a **self-signature** (`Ed25519` over canonical card bytes) to prove possession of the signing key.

#### Wire Format (`*.sshm.bundle` — JSON Envelope v2, `SSHM2`)
```json
{
  "magic": "SSHM2",
  "mode": "asymmetric",
  "bundle_id": "<base64url 16 random bytes>",
  "created_at": "2026-12-30T14:30:00Z",
  "expires_at": "2026-12-31T14:30:00Z",
  "sender_label": "alice-workstation",
  "sender_fingerprint": "<64-char uppercase hex>",
  "recipients": [
    {
      "fingerprint": "<64-char uppercase hex>",
      "ephemeral_x25519_pub": "<base64 32 bytes>",
      "hkdf_salt": "<base64 32 bytes>",
      "wrap_nonce": "<base64 12 bytes>",
      "wrapped_dek": "<base64 32+16 bytes>"
    }
  ],
  "payload_nonce": "<base64 12 bytes>",
  "payload_ciphertext": "<base64 padded_plaintext + 16B GCM tag>",
  "signature": "<base64 64B Ed25519 signature over domain-separated SHA-256>"
}
```
- **Deterministic canonicalization:** Both `header_canonical_bytes` (all fields except `payload_nonce`, `payload_ciphertext`, `signature`, with recipients sorted ascending by `fingerprint`) and signing preimage (`"SSHM2-SIG-V1\x00" || SHA-256(header_canonical_bytes || payload_nonce || payload_ciphertext)`) are computed identically on Go across all OSes/architectures.
- **DEK wrap derivation:** `wrap_key = HKDF-SHA256(ikm = X25519(ephem_priv, recip_x25519_pub), salt = hkdf_salt, info = "SSHM2-DEK-WRAP-V1\x00" || ephem_pub || recip_pub, len = 32)`. `wrap_aad = "SSHM2-WRAP-AAD-V1\x00" || bundle_id || sender_fingerprint || recip_fingerprint`.
- **Payload encryption:** `payload_aad = header_canonical_bytes`. Plaintext JSON is length-prefixed (`uint32 BE`) and zero-padded to the next `4096`-byte boundary before `AES-256-GCM` sealing.
- **Memory zeroing:** `DEK`, `wrap_key`, `ephem_priv`, `sender_ed25519_priv`, `recip_x25519_priv`, decrypted plaintext JSON, and every credential slice are zeroed via `credstore.ZeroBytes` in `defer`.

#### Inner Payload Schema (Version 2)
```go
type BundlePayloadV2 struct {
    SchemaVersion         int                     `json:"schema_version"` // 2
    BundleID              string                  `json:"bundle_id"`
    CreatedAt             string                  `json:"created_at"`
    ExpiresAt             string                  `json:"expires_at,omitempty"`
    SenderFingerprint     string                  `json:"sender_fingerprint"`
    RecipientFingerprints []string                `json:"recipient_fingerprints"`
    PortableConfig        *PortableConfigSubset   `json:"portable_config,omitempty"` // safe cross-OS keys only
    Groups                map[string]config.Group `json:"groups,omitempty"`
    Hosts                 []config.Host           `json:"hosts"`
    Credentials           map[string]string       `json:"credentials,omitempty"` // keyed by bundle host ID refs
    SSHKeys               []BundledSSHKey         `json:"ssh_keys,omitempty"`    // opt-in via --include-keys
    KnownHosts            []KnownHostEntry        `json:"known_hosts,omitempty"` // host, port, authorized-key line
    Snippets              []config.Snippet        `json:"snippets,omitempty"`    // v1.5 optional
}
```
> [!NOTE]
> `PortableConfigSubset` intentionally **excludes** OS-specific fields (`credential_backend`, `known_hosts_path`, `session_log_dir`), transferring only portable settings (`default_group`, `save_password_by_default`, `strict_host_key_checking`, `ssh.*`, `ui.theme`, `ui.auto_probe_on_start`). Also, importing `strict_host_key_checking = "no"` is **refused/ignored with a warning** so a bundle cannot silently downgrade host-key verification!

### 3.3 CLI UX & Automated Cross-Device Workflow

```powershell
# 1. Identity lifecycle (one-time per user/device)
sshm identity init [--label "alice-laptop"] [--rotate]
sshm identity show                                       # Shows label + full SHA-256 fingerprint
sshm identity export --out alice.sshm-pub.json           # Exports signed public identity card

# 2. Explicit out-of-band trust management (anti-MITM pinning)
sshm trust add bob.sshm-pub.json --label bob --fingerprint "9F2A 4C11 ..."
sshm trust ls                                            # Lists pinned peers/devices + fingerprints
sshm trust rm bob                                        # Revokes a peer/device key

# 3. Export (multi-recipient Passbolt-style; supports self-device + teammates!)
sshm export prod-team.sshm.bundle --to bob --to alice-desktop --expires 48h
sshm export prod-only.sshm.bundle --to bob --group prod --include-known-hosts=true --include-keys=false
sshm export recovery.sshm.bundle --passphrase [--sign]   # Cold backup mode (Argon2id + AES-256-GCM)

# 4. Automated import on another user's device (zero manual re-registration!)
sshm import --bundle prod-team.sshm.bundle --dry-run     # Preview hosts, creds, known_hosts, conflicts
sshm import --bundle prod-team.sshm.bundle               # Default: --merge (keeps non-conflicting local hosts)
sshm import --bundle prod-team.sshm.bundle --overwrite   # Explicitly update matching aliases & rotate creds
sshm import --bundle legacy.sshm.enc --backup            # Backward-compatible SSHM1 import (with S-01 fix!)
```

### 3.4 Import Conflict & Remapping Semantics (Fixes `S-01`)

When importing `bundleHost` into a device that already has hosts:
1. **Alias match (`--merge`):** Preserves existing host metadata (unless `--overwrite`), keeps existing `destID`, and **remaps** `bundleHost.CredentialRef` → `destHost.CredentialRef` and `KeyPassphraseRef(bundleHost.ID)` → `KeyPassphraseRef(destID)` before calling `store.SetBatch(...)`!
2. **New host:** Preserves `bundleHost.ID` (if not colliding with another host's ID; otherwise regenerates a fresh ID and remaps refs consistently!) and maps `CredentialRef = credstore.PasswordRef(destID)`.
3. **`known_hosts` conflict:** For each imported `KnownHostEntry`:
   - Identical key already present → skip (idempotent).
   - Host not present → append atomically (1 write).
   - **Different key already present → HARD ABORT that entry (or entire import unless `--skip-hostkey-conflicts`) with loud `MITM WARNING`!** Never silently overwrite a pinned SSH host key.
4. **SSH private key (`--include-keys` opt-in):**
   - Ignores raw absolute paths from sender; writes to `filepath.Join(home, ".ssh", "sshm-imported", safeBaseName + "-" + sha256Prefix8)` with `0600` + NTFS owner-only DACL (refuses symlink targets and validates resolved path stays inside `sshm-imported`).
   - Automatically updates `host.IdentityFile` to the new local destination path!

---

## 4. Complete Patch & Hardening Backlog (`v1.0.0` + `importer`/`credstore` Audit)

### 4.1 New Security & Correctness Findings (`S-01`–`S-10`) — Target `v1.1.0`

| ID | Area / Source Reference | Current `v1.0.0` Defect | Required Fix |
| :--- | :--- | :--- | :--- |
| **`S-01`** | `internal/importer/backup.go:81-97` | **Credential orphaning bug:** `ImportEncrypted` calls `mgr.UpsertHost(h)` (which keeps destination `existing.ID` on alias collision), then writes `bundle.Credentials` using the **old bundle `ref`**, silently stranding passwords and key passphrases! | Build an explicit `refRemap[oldRef] = newRef` map during upsert (both `PasswordRef` and `KeyPassphraseRef`) and commit credentials with remapped refs. |
| **`S-02`** | `internal/importer/backup.go:29-43` | Does not export `known_hosts` entries or optional SSH private keys; other devices must manually copy keys and blindly TOFU every host (MITM window). | Add `KnownHosts` (default on) + opt-in sandboxed `SSHKeys` (`--include-keys`) to `SSHM2` payload. |
| **`S-03`** | `internal/importer/backup.go:19-55`, `internal/credstore/vault.go` | Symmetric-only `SSHM1` lacks sender signature, recipient public-key wrapping, fingerprint pinning, expiry, and replay defense. | Implement `SSHM2` X25519 + Ed25519 envelope + `trusted_keys.toml` + `imported_bundles.json`. Keep `SSHM1` read-only for backward compatibility. |
| **`S-04`** | `internal/importer/backup.go:55` | `os.WriteFile(outPath, enc, 0o600)` is **non-atomic** and does not enforce NTFS owner-only DACL on Windows. | Use `config.WriteFileAtomic` + `config.RestrictFileToCurrentUser` (or parent dir DACL check). |
| **`S-05`** | `internal/importer/backup.go:60-97` | Unbounded `os.ReadFile(inPath)` (OOM DoS), no `bundle.Version` validation, mutates `mgr.HostsFile.Groups` **without holding `mgr.mu`** (data race!), ignores `store.Set` errors silently, ignores `store.Get` errors other than `ErrNotFound`, no `dry-run` / rollback. | Cap reads at 32 MiB (`io.LimitReader`), validate schema & fields strictly (`strict_host_key_checking != "no"`, valid ports/aliases/forwards), lock via `Manager.ImportBatch`, surface all non-`ErrNotFound` credential errors, support `--dry-run`. |
| **`S-06`** | `go.mod`, `.github/workflows/*.yml` | `go1.27.4` has **1 reachable CVE (`GO-2026-7038`) + 5 uncalled stdlib CVEs**. | Upgrade to **`go1.27.5`** in `go.mod` and CI/Release workflows; confirm `govulncheck ./...` returns `0` findings. |
| **`S-07`** | `internal/config/acl_windows.go` | `RestrictDirToCurrentUser` exists for directories, but individual exported bundles/keys written outside `%APPDATA%\sshm\` need explicit owner-only NTFS file DACLs. | Export `RestrictPathToCurrentUser(path)` (no `SUB_CONTAINERS_AND_OBJECTS_INHERIT` for files) and apply to `identity.enc`, exported bundles, and imported private keys. |
| **`S-08`** | `internal/importer/backup.go:25`, `config.go` | `ExportEncrypted` silently ignores `bundle.Config` on import; if blindly applied, it would overwrite device-local `credential_backend` / `known_hosts_path`. | Define `PortableConfigSubset` allowlist excluding OS-specific paths/backends and refusing `strict_host_key_checking = "no"`. |
| **`S-09`** | `internal/sshclient/knownhosts.go:100-108` | `appendKnownHost` appends non-atomically without deduplication or mutex guard across concurrent operations. | Add package mutex + batch atomic merge helper `MergeKnownHosts(path, entries, onConflict)` rejecting key mismatches. |
| **`S-10`** | `internal/importer/backup.go` + `internal/cli/root.go` | `sshm export` overwrites existing files without warning and accepts a single passphrase prompt with no confirmation prompt (typo = permanently unrecoverable backup!). | Require double-entry confirmation on interactive `--passphrase` export and refuse overwriting existing output file unless `--force` is specified. |

### 4.2 Existing `v1.0.0` Codebase Patches (`P-01`–`P-08`) — Target `v1.1.0`

| ID | Area / Source Reference | Current `v1.0.0` Gap | Patch Requirement |
| :--- | :--- | :--- | :--- |
| **`P-01`** | `internal/credstore/store.go`, `internal/cli/root.go` | `VaultStore.Close()` exists, but `credstore.Store` interface lacks `Close() error` and `cli/root.go` never defers closing the store. | Add `Close() error` to `credstore.Store` and `defer store.Close()` in all CLI entrypoints. |
| **`P-02`** | `internal/sshclient/client.go` (`keyboardInteractivePassword`) | Replies to every `keyboard-interactive` question with the saved password, breaking PAM 2FA / TOTP / Duo / YubiKey OTP challenges. | Supply saved password at most once for password-like prompts; delegate OTP/2FA/subsequent prompts to `opts.PromptSecret`. |
| **`P-03`** | `internal/sshclient/knownhosts.go` (`RemoveHostKey`) | Cannot remove OpenSSH hashed entries (`\|1\|salt\|hash`) and lacks `hostkey ls`/`scan`. | Match `knownhosts.HashHostname` when removing entries; add `sshm hostkey ls` + `sshm hostkey scan <alias>`. |
| **`P-04`** | `internal/cli/root.go` (TUI connect loop) | Terminates immediately on clean SSH exit instead of allowing return to TUI. | Add `ui.return_to_tui_on_exit` (`bool`, default `false`) and `--return-tui`. |
| **`P-05`** | `internal/tui/model.go` | Form inputs lack cursor movement (`Left`/`Right`/`Home`/`End`), `Ctrl+W`/`Ctrl+U`, and bracketed paste sanitization. | Add lightweight cursor-aware `internal/tui/input.go` preserving Windows NUL-rune stripping. |
| **`P-06`** | `internal/sshclient/sftp.go` | `UploadFile` ignores `sc.MkdirAll(dir)` errors, drops mode/mtime, and lacks `context.Context`. | Surface `MkdirAll` errors, preserve POSIX mode/mtime, accept `ctx`, clean partial files on cancel. |
| **`P-07`** | `internal/importer/sshconfig.go` | Ignores `Include`, `Host *` defaults, `LocalForward`/`RemoteForward`/`DynamicForward`, and `ForwardAgent`. | Support recursive `Include` (with cycle guard), `Host *` defaults, forward specs, and `ForwardAgent`. |
| **`P-08`** | `internal/termwin/term_windows.go` | No terminal window title (`OSC 0`) for active host and no graceful `CTRL_CLOSE_EVENT` cleanup. | Optional `ui.set_terminal_title` (`sshm — <alias>`, restored on exit) + OS signal/cancel propagation. |

---

## 5. Performance Optimization Spec (`/performance-optimization`)

### 5.1 Baseline & Identified Real Bottlenecks (Before Coding)

No benchmark suite exists yet (`0` `Benchmark*` functions). Code inspection already revealed **three concrete algorithmic bottlenecks** in export/import paths:

| Bottleneck | Location | Root Cause | Complexity Today | Fix Strategy |
| :--- | :--- | :--- | :--- | :--- |
| **Import Host Write Amplification** | `internal/importer/backup.go:81` → `config.UpsertHost` | Calls `UpsertHost` per host → linear scan for alias/ID **plus** full TOML marshal + `CreateTemp` + `Sync` + `Rename` per host! | **O(N²) + N fsyncs** (Windows NTFS + AV scan amplifies each rename dramatically) | Add `Manager.UpsertHostsBatch(hosts, policy)` using `map[string]int` index + **1 single atomic write/fsync**. |
| **Vault / DPAPI Re-encryption Storm** | `internal/importer/backup.go:90` → `credstore.Set` | Importing N secrets into `VaultStore` executes **N Argon2id decrypts + N Argon2id encrypts** (`2N × 64 MiB`!). `DPAPIStore` does N JSON writes + N fsyncs. | **O(2N × Argon2id)** — 500 hosts ≈ minutes & tens of GiB churn! | Add optional `credstore.BatchGetter` / `credstore.BatchSetter` interfaces. Load/decrypt **once**, read/update map in memory, encrypt/fsync **once**! |
| **Argon2id Overhead on Routine Sharing** | `internal/importer/backup.go:51` | Every `SSHM1` export/import pays full 64 MiB Argon2id derivation even when users have asymmetric keys. | ~150–400 ms + 64 MiB alloc per op | `SSHM2` asymmetric mode uses **X25519 + HKDF-SHA256 + Ed25519** (< 1 ms, ~64 KiB alloc!), reserving Argon2id strictly for Vault unlock & passphrase recovery mode. |

### 5.2 Quantitative Performance Budgets (Measured on Windows `amd64`)

| Operation / Metric | Target Budget (p95 / Benchmark) | Measurement Method |
| :--- | :--- | :--- |
| **`SSHM2` Seal / Open (100 hosts, 1 recipient, excl. credstore)** | **≤ 5 ms** (≤ 2 MiB heap alloc) | `BenchmarkSSHM2EnvelopeSeal_100Hosts` |
| **`SSHM2` Seal (100 hosts, 25 recipients)** | **≤ 15 ms** | `BenchmarkSSHM2EnvelopeSeal_25Recipients` |
| **`SSHM2` Export / Import end-to-end (500 hosts + 500 creds, Vault backend)** | **≤ 1,500 ms** (dominated by exactly **1** Argon2id decrypt + **1** encrypt — **≥ 50× faster** than unbatched!) | `BenchmarkExportImportVault_500Hosts` |
| **`UpsertHostsBatch` (500 hosts)** | **≤ 50 ms** (1 atomic write/fsync, O(N)) | `BenchmarkUpsertHostsBatch_500` |
| **`VaultStore.SetBatch` (500 creds)** | **≤ 800 ms** (1 decrypt + 1 encrypt, zero redundant Argon2id!) | `BenchmarkVaultSetBatch_500` |
| **Argon2id single derivation (`t=3, m=64 MiB, p=4`)** | Record exact baseline; **do NOT weaken parameters** | `BenchmarkArgon2id` |
| **Cold CLI start (`sshm --version`)** | **≤ 50 ms** | PowerShell `Measure-Command` |
| **Binary size (`sshm.exe`, `CGO_ENABLED=0`, `-trimpath -ldflags "-s -w"`)** | **≤ 12 MB** (currently ~10.7 MB; zero new deps!) | `(Get-Item dist\sshm.exe).Length` |
| **Bundle max size guard** | **32 MiB hard cap** (`io.LimitReader`) | Unit test with oversized file |

### 5.3 Optimization Workflow & Regression Guard
1. **Step 1 (Measure):** Add `Benchmark*` suite first and run `go test -bench=. -benchmem ./internal/config ./internal/credstore ./internal/importer` on baseline code — record exact `ns/op`, `B/op`, `allocs/op`.
2. **Step 2 (Fix):** Implement `UpsertHostsBatch`, `credstore.BatchGetter`/`BatchSetter`, `MergeKnownHosts`, and `SSHM2` envelope.
3. **Step 3 (Verify):** Re-run the exact same benchmark command and record **before vs. after** table in PR / `CHANGELOG.md`.
4. **Step 4 (Guard):** Add `TestBatchImportSingleWrite` (verifies single vault write / single `hosts.toml` replace) and check binary size in CI (`<= 12 MB`).

---

## 6. Tech Stack & Executable Commands

### Tech Stack Policy
- **Go:** **`1.27.5`** (upgraded from `1.27.4` to fix all 6 `govulncheck` CVEs).
- **Direct Dependencies:** Unchanged from `v1.0.0` (`go-winio`, `bubbletea`, `lipgloss`, `go-toml/v2`, `pkg/sftp`, `cobra`, `golang.org/x/crypto`, `golang.org/x/sys`, `golang.org/x/term`). **Zero new dependencies** for `v1.1.0` `SSHM2`!

### Full Executable Commands

```powershell
# 1. Regenerate Win32 PE VersionInfo + asInvoker manifest
go generate ./cmd/sshm

# 2. Run unit, race (where gcc present) & coverage tests
go test -race -coverprofile=coverage.out ./...
go tool cover -func=coverage.out

# 3. Run performance benchmarks (baseline & post-fix)
go test -run=^$ -bench=. -benchmem -count=3 ./internal/config ./internal/credstore ./internal/importer

# 4. Full security & quality gate (must exit 0 with ZERO CVEs!)
go vet ./...
go run golang.org/x/vuln/cmd/govulncheck@latest ./...
gosec -severity medium ./...
# Or wrapper:
powershell -ExecutionPolicy Bypass -File scripts/security-scan.ps1

# 5. Reproducible zero-CGo Windows builds (NO UPX!)
$env:CGO_ENABLED="0"; $env:GOOS="windows"; $env:GOARCH="amd64"
go build -trimpath -ldflags "-s -w -X github.com/oktaaa17/sshm/internal/cli.Version=1.1.0" -o dist/sshm.exe ./cmd/sshm
$env:GOARCH="arm64"
go build -trimpath -ldflags "-s -w -X github.com/oktaaa17/sshm/internal/cli.Version=1.1.0" -o dist/sshm-1.1.0-windows-arm64.exe ./cmd/sshm

# 6. End-to-end release build & docs verification
powershell -ExecutionPolicy Bypass -File scripts/build-release.ps1 -Version 1.1.0
powershell -ExecutionPolicy Bypass -File docs/scripts/verify-docs.ps1
```

---

## 7. Project Structure (Additions for `v1.1.0` → `v1.5.0`)

```text
internal/
├── cli/
│   ├── root.go              # Lean entrypoint, defer store.Close(), return-to-TUI option
│   ├── cmd_identity.go      # NEW (v1.1): identity init/show/export/rotate, trust add/ls/rm
│   ├── cmd_interop.go       # NEW (v1.1): export (--to/--passphrase/--group/--include-keys), import (--bundle/--backup/--dry-run/--overwrite)
│   ├── cmd_hosts.go         # Split out (v1.1): ls, add, edit, rm, group
│   ├── cmd_ops.go           # v1.1/v1.5: exec (jump pool), cp (-r/--resume), sftp, tunnel
│   ├── cmd_keys.go          # v1.5: keygen, copy-id, hostkey ls/scan/remove
│   ├── cmd_snippets.go      # v1.5: snippet ls/add/rm/run
│   └── cmd_doctor.go        # v1.5: doctor, migrate-store, update --check, wt
├── config/
│   ├── config.go            # Add UpsertHostsBatch, PortableConfigSubset, P-04 fields
│   ├── acl_windows.go       # Add RestrictPathToCurrentUser for individual files (S-07)
│   ├── acl_other.go         # 0600 chmod helper matching Windows API
│   └── snippets.go          # v1.5: snippets.toml store
├── credstore/
│   ├── store.go             # Add Close() error (P-01), BatchGetter & BatchSetter interfaces
│   ├── vault.go             # Implement GetBatch / SetBatch (1 Argon2id cycle!)
│   ├── wincred_windows.go   # DPAPIStore GetBatch/SetBatch + WinCredStore Close()
│   ├── wincred_other.go     # Non-Windows stubs
│   ├── identity.go          # NEW (v1.1): X25519+Ed25519 keypair, fingerprint, encrypted local storage, trusted_keys.toml
│   ├── envelope.go          # NEW (v1.1): SSHM2 multi-recipient seal/open, AAD binding, padding, Ed25519 sign/verify
│   └── migrate.go           # v1.5: atomic cross-backend credential migrator
├── importer/
│   ├── backup.go            # SSHM2 export/import + hardened SSHM1 legacy import (S-01..S-10)
│   ├── replay.go            # NEW (v1.1): imported_bundles.json replay tracker (bounded/TTL)
│   ├── sshconfig.go         # P-07: Include, Host *, forwards, ForwardAgent
│   └── bench_test.go        # NEW (v1.1): export/import/envelope benchmarks
├── sshclient/
│   ├── client.go            # P-02 MFA keyboard-interactive; v1.5 multi-hop pool, agent fwd, reconnect
│   ├── knownhosts.go        # P-03 hashed removal + S-09 atomic MergeKnownHosts
│   ├── sftp.go              # P-06 + v1.5 recursive/resume SFTP
│   └── keygen.go            # v1.5: pure-Go keygen & copy-id
├── termwin/                 # P-08 OSC 0 title & graceful cleanup
└── tui/
    ├── input.go             # P-05 cursor-aware input helper
    └── ...                  # v1.5: snippets, creds modal, tunnels dashboard, SFTP browser, wt.exe
docs/decisions/
├── ADR-007-sshm2-passbolt-style-envelope-and-anti-mitm.md   # NEW (v1.1)
├── ADR-008-multihop-jump-pooling-and-agent-forwarding.md    # v1.5
├── ADR-009-native-keygen-copyid-and-sftp-browser.md         # v1.5
├── ADR-010-snippets-and-windows-terminal-integration.md     # v1.5
└── ADR-011-diagnostics-store-migration-and-winget.md        # v1.5
```

---

## 8. Code Style & Reference Snippets

Follow existing repository idioms: `gofmt`, `%w` error wrapping, `CGO_ENABLED=0`, Windows-safe build tags, mutex + atomic temp-file writes, and `credstore.ZeroBytes` on every secret.

```go
// Canonical SSHM2 signing preimage — domain-separated, deterministic, covers header + nonce + ciphertext.
func computeSignatureDigest(headerCanonical, nonce, ciphertext []byte) [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte("SSHM2-SIG-V1\x00"))
	_, _ = h.Write(headerCanonical)
	_, _ = h.Write(nonce)
	_, _ = h.Write(ciphertext)
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum
}

// BatchSetter avoids N×2 Argon2id derivations (Vault) or N fsyncs (DPAPI) during credential import.
type BatchSetter interface {
	SetBatch(entries map[string][]byte) error
}

// BatchGetter avoids N Argon2id decryptions (Vault) during credential export.
type BatchGetter interface {
	GetBatch(refs []string) (map[string][]byte, error)
}
```

---

## 9. Testing Strategy

- **Cryptographic & Anti-MITM Security Tests (`internal/credstore`, `internal/importer`):**
  - Identity generation, deterministic fingerprint, self-signature verification, tamper rejection on `*.sshm-pub.json`.
  - `trusted_keys.toml` pin enforcement: mismatched fingerprint triggers hard MITM abort; missing fingerprint confirmation rejected.
  - `SSHM2` seal/open round-trip for 1 recipient and 5 recipients; wrong recipient cannot decrypt; tampered header, recipient wrap, nonce, ciphertext, or signature **all fail before decryption/JSON parse**.
  - Surreptitious forwarding attack test (re-wrapping/altering header `sender_fingerprint` or omitting recipient from inner payload rejected).
  - Expiry rejection (`expires_at < now`) and replay rejection (`bundle_id` seen twice).
  - Oversized bundle (> 32 MiB) rejected before buffering full payload.
  - Path-traversal SSH key entry (`../../evil`, `C:\Windows\System32\x`, symlink) rejected or strictly sandboxed to `~/.ssh/sshm-imported/`.
  - `strict_host_key_checking = "no"` inside imported `PortableConfigSubset` refused/ignored.
  - **S-01 regression test:** Importing into a device with an existing alias collision remaps BOTH `PasswordRef` and `KeyPassphraseRef` cleanly with zero orphaned credentials!
  - **S-09 regression test:** `MergeKnownHosts` appends new keys, skips identical keys, and hard-aborts on changed key mismatch (MITM!).
  - Legacy `SSHM1` `.sshm.enc` round-trip backward compatibility test.
  - `dry-run` verifies zero disk writes and zero credential mutations.
- **Patch Regression Tests (`P-01`–`P-08`):**
  - `Store.Close()` zeroes cached vault passphrase.
  - 2-step `keyboard-interactive` password + TOTP server test.
  - Hashed `|1|...` `known_hosts` removal test.
  - `ImportSSHConfig` `Include` recursion + cycle guard + `Host *` + forwards + `ForwardAgent`.
  - TUI cursor-aware `input.go` movement/paste/NUL-filtering tests.
- **Performance Benchmarks:**
  - `go test -run=^$ -bench=. -benchmem ./internal/config ./internal/credstore ./internal/importer` (before AND after batch optimization).
- **Coverage Target:** ≥ 80% line coverage across new `identity.go`, `envelope.go`, `replay.go`, and `backup.go`.
- **Mandatory Zero-CVE Gate:** `go vet ./...`, `go test -race ./...` (CI), `govulncheck ./...` (**0 reachable AND 0 module-level vulns**), `gosec -severity medium ./...` (**0 issues**).

---

## 10. Boundaries

- **Always do:**
  - Upgrade to and stay on a `govulncheck`-clean Go patch release (`go1.27.5+`).
  - Verify Ed25519 signature against a pinned trusted public key **before** decrypting `SSHM2` bundles.
  - Zero private keys, DEKs, wrap keys, passwords, and decrypted plaintext slices in memory.
  - Apply owner-only NTFS DACLs (`0600` on POSIX) to `identity.enc`, exported bundles, and imported private keys.
  - Measure baseline benchmarks before performance optimizations and report before/after numbers.
  - Run `go vet ./...`, `go test ./...`, `govulncheck ./...`, and `gosec -severity medium ./...` before release.
  - Preserve `Copyright © 2026 Oktanetflow` across UI, CLI, PE metadata, docs, and installer.
- **Ask first:**
  - Pushing commits to `main`, creating/pushing release tags (`v1.1.0` / `v1.5.0`), or publishing GitHub Releases on `https://github.com/oktaaa17/sshm`.
  - Adding any new third-party Go module to `go.mod` (e.g., `gopenpgp`, `age`, `bubbles`).
  - Changing default security postures (`--include-keys` default, `strict_host_key_checking`, `default_forward_agent`).
  - Installing system tools locally (`gh`, Inno Setup `ISCC.exe`, Go toolchain upgrade if `1.27.5` isn't installed yet).
- **Never do:**
  - Never export local `identity.enc` private keys inside a transfer bundle.
  - Never auto-trust an unverified sender public key embedded inside an incoming bundle.
  - Never downgrade Argon2id parameters to improve benchmark speed.
  - Never pack binaries with UPX, request UAC elevation, or instruct users to disable Defender/SmartScreen.
  - Never commit private keys, `.pfx` certificates, passwords, `identity.enc`, or `*.sshm.bundle` / `*.sshm.enc` backups to git.

---

## 11. Implementation Plan & Tasks (`v1.1.0` Immediate Release + `v1.5.0` Continuation)

### Milestone Flow

```mermaid
flowchart TD
    M0["Phase A: Zero-CVE Patch & Baseline Benchmarks<br/>(Go 1.27.5, go.mod/CI, Benchmark* baseline)"]
    M1["Phase B: Core Hardening & Batch APIs<br/>(P-01..P-08, S-07/S-09, Store.Close, BatchGetter/Setter, UpsertHostsBatch)"]
    M2["Phase C: Passbolt-Style SSHM2 Engine<br/>(identity.go, envelope.go, replay.go, backup.go, S-01..S-10)"]
    M3["Phase D: CLI UX, Docs, ADR-007 & Verify<br/>(cmd_identity, cmd_interop, cmd_hosts split, README/USAGE/SECURITY, zero-CVE gate)"]
    M4["Phase E: Deploy v1.1.0 to GitHub<br/>(commit, push, tag v1.1.0 -> Actions CI + Release + SHA256SUMS + Attestation)"]
    M5["Phase F (Optional v1.5.0 Continuation)<br/>(Multi-hop Pool, Agent Fwd, keygen/copy-id, SFTP 2.0, Snippets, TUI 2.0, doctor, ARM64)"]

    M0 --> M1 --> M2 --> M3 --> M4 -.-> M5
```

### Actionable Tasks — `v1.1.0` (Zero-CVE + Passbolt-Style Export/Import + Performance + Patches)

- [ ] **Task 1.1 (S-06): Upgrade Go baseline to `1.27.5` & update CI/Release workflows**
  - Acceptance: `go.mod` specifies `go 1.27.5`; CI & release workflows target `1.27.5` / `1.27.x`; `govulncheck ./...` exits `0` with **0 reachable and 0 module-level vulnerabilities** (requires `go1.27.5` available locally or verified in CI).
  - Verify: `go run golang.org/x/vuln/cmd/govulncheck@latest ./...`
  - Files: `go.mod`, `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `scripts/security-scan.ps1`

- [ ] **Task 1.2 (Perf Step 1): Add baseline benchmark suite (before optimizing)**
  - Acceptance: Reproducible `Benchmark*` tests added and baseline numbers recorded for `UpsertHost` (500), `VaultStore.Set` (500), `Argon2id`, and `Export/Import` (100/500).
  - Verify: `go test -run=^$ -bench=. -benchmem ./internal/config ./internal/credstore ./internal/importer`
  - Files: `internal/importer/bench_test.go`, `internal/config/bench_test.go`, `internal/credstore/bench_test.go`

- [ ] **Task 1.3 (P-01, Perf): Add `Store.Close()`, `BatchGetter`, `BatchSetter` & `UpsertHostsBatch`**
  - Acceptance: All `credstore.Store` implementations implement `Close() error`; `VaultStore` & `DPAPIStore` batch reads/writes with 1 decrypt/encrypt/fsync; `config.Manager.UpsertHostsBatch` merges in O(N) with 1 atomic write; all CLI commands defer `store.Close()`.
  - Verify: `go test -count=1 ./internal/config/... ./internal/credstore/...` + re-run benchmarks
  - Files: `internal/credstore/store.go`, `internal/credstore/vault.go`, `internal/credstore/wincred_windows.go`, `internal/credstore/wincred_other.go`, `internal/config/config.go`

- [ ] **Task 1.4 (S-07, S-09, P-03): File NTFS DACL helper, `MergeKnownHosts` & hashed `known_hosts` removal**
  - Acceptance: `RestrictPathToCurrentUser` locks individual files; `MergeKnownHosts` merges atomically and hard-aborts on key mismatch; `RemoveHostKey` removes `|1|...` hashed entries.
  - Verify: `go test -count=1 ./internal/config/... ./internal/sshclient/...`
  - Files: `internal/config/acl_windows.go`, `internal/config/acl_other.go`, `internal/sshclient/knownhosts.go`, `internal/sshclient/client_test.go`

- [ ] **Task 1.5 (S-03): Implement Passbolt-style Identity, Trust Store & `SSHM2` Envelope**
  - Acceptance: `identity.go` manages X25519+Ed25519 keys, SHA-256 fingerprint, self-signed pub cards, encrypted `identity.enc`, and pinned `trusted_keys.toml` with hard MITM abort on mismatch; `envelope.go` implements canonical multi-recipient seal/open, AAD binding, 4 KiB padding, and Ed25519 sign-then-verify; all secrets zeroed.
  - Verify: `go test -count=1 -v ./internal/credstore/...`
  - Files: `internal/credstore/identity.go`, `internal/credstore/envelope.go`, `internal/credstore/envelope_test.go`

- [ ] **Task 1.6 (S-01..S-05, S-08, S-10): Upgrade `internal/importer/backup.go` & add replay tracker**
  - Acceptance: `ExportSSHM2` / `ImportSSHM2` support multi-recipient sharing, credential ID remapping (`S-01`), `known_hosts` merge, opt-in sandboxed SSH keys, `PortableConfigSubset`, 32 MiB cap, `--dry-run`, `--merge`/`--overwrite`, expiry, replay protection (`replay.go`), atomic file writes + DACL, double-confirm passphrase export, and legacy `SSHM1` backward compatibility.
  - Verify: `go test -count=1 -v ./internal/importer/...` + benchmark comparison (confirm ≥ 50× faster batch vault import!)
  - Files: `internal/importer/backup.go`, `internal/importer/replay.go`, `internal/importer/importer_test.go`

- [ ] **Task 1.7 (P-02, P-04..P-08): Land remaining `v1.0.0` audit patches**
  - Acceptance: MFA `keyboard-interactive`, `return_to_tui_on_exit`, cursor-aware TUI `input.go`, SFTP `MkdirAll`/ctx/mtime, OpenSSH `Include`/`Host *`/forwards, and terminal title management all pass unit tests.
  - Verify: `go test -count=1 ./...`
  - Files: `internal/sshclient/client.go`, `internal/sshclient/sftp.go`, `internal/tui/input.go`, `internal/tui/model.go`, `internal/importer/sshconfig.go`, `internal/termwin/term_windows.go`, `internal/termwin/term_other.go`

- [ ] **Task 1.8: Modularize CLI & wire `sshm identity`, `sshm trust`, `sshm export`, `sshm import`, `sshm hostkey ls`**
  - Acceptance: Split `root.go` cleanly into `cmd_hosts.go`, `cmd_identity.go`, `cmd_interop.go`, `cmd_ops.go`; add `.gitignore` entries for `*.sshm.bundle`, `*.sshm-pub.json`, `identity.enc`; full CLI help & integration tests pass.
  - Verify: `go test -count=1 ./internal/cli/...`
  - Files: `internal/cli/root.go`, `internal/cli/cmd_hosts.go`, `internal/cli/cmd_identity.go`, `internal/cli/cmd_interop.go`, `internal/cli/cmd_ops.go`, `internal/cli/root_test.go`, `.gitignore`

- [ ] **Task 1.9: Author `ADR-007`, update Docs (`README.md`, `USAGE.md`, `SECURITY.md`, `CHANGELOG.md`) & verify**
  - Acceptance: Complete user guide for cross-device Passbolt-style onboarding, threat model, benchmark before/after results, and `docs/scripts/verify-docs.ps1` passing with zero broken links.
  - Verify: `powershell -ExecutionPolicy Bypass -File docs/scripts/verify-docs.ps1`
  - Files: `docs/decisions/ADR-007-sshm2-passbolt-style-envelope-and-anti-mitm.md`, `docs/decisions/README.md`, `README.md`, `docs/USAGE.md`, `SECURITY.md`, `CHANGELOG.md`, `SPEC.md`

- [ ] **Task 1.10: Final Zero-CVE Security Gate & GitHub Deployment (`oktaaa17/sshm`)**
  - Acceptance: `go vet`, `go test` (and `-race` in CI), `govulncheck` (**0 vulns**), `gosec` (**0 issues**), Windows PE metadata verified, binary ≤ 12 MB; pushed to GitHub & release tag triggers `.github/workflows/release.yml` publishing `sshm-setup-<ver>-amd64.exe`, `amd64`/`arm64` binaries, `SHA256SUMS.txt`, and provenance attestations.
  - Verify: Inspect GitHub Actions run & Release assets on `https://github.com/oktaaa17/sshm/releases`.

### Backlog Continuation — `v1.5.0` Full Workstation Suite
All remaining `v1.5.0` items from the previous roadmap remain queued after `v1.1.0` lands:
- Multi-hop comma-separated `ProxyJump` & bastion connection pooling (`internal/sshclient/pool.go`)
- Native SSH Agent Forwarding (`-A` / `forward_agent`)
- Tunnel-only mode (`-N`), atomic TX/RX metrics & `sshm tunnel up/down/ls`
- Session audit transcript logger & exponential-backoff `--reconnect`
- Pure-Go `sshm keygen` & idempotent `sshm copy-id`
- Recursive SFTP (`sshm cp -r --resume`) & dual-pane TUI SFTP browser
- Reusable Command Snippets (`snippets.toml` + `[x]`), multi-select bulk actions, Windows Terminal launcher (`wt.exe`), host clone (`[c]`), creds modal (`[k]`), Live Tunnel Dashboard (`[T]`)
- `sshm doctor`, `sshm migrate-store`, `sshm export --ssh-config`, MobaXterm/CSV/WT importers, opt-in `sshm update --check`
- Windows `arm64` Inno Setup installer, Winget & Scoop manifests, SPDX SBOM, and `ADR-008`–`ADR-011`

---

## 12. Success Criteria (Definition of Done)

1. **Zero CVEs & Zero High/Med Static Issues:** `govulncheck ./...` reports **0 reachable and 0 module-level vulnerabilities** (Go `1.27.5+`); `gosec -severity medium ./...` reports **0 issues**; `go vet ./...` and `go test -race ./...` (CI) pass 100%.
2. **Passbolt-Style Anti-MITM Export/Import Works End-to-End:**
   - User A exports a multi-recipient `SSHM2` bundle containing hosts, groups, saved passwords, key passphrases, safe settings, and pinned `known_hosts` (and optional `--include-keys`).
   - User B / Device B imports the bundle with **one command** and connects immediately with **zero manual re-registration**.
   - Tampering with any byte, forging sender identity, omitting recipient binding, substituting a trusted key fingerprint, replaying an imported bundle, using an expired bundle, or injecting a conflicting SSH `known_hosts` key **all hard-fail**.
3. **Zero Orphaned Credentials:** Alias-collision import test verifies 100% of passwords and key passphrases remain accessible after import.
4. **Measured Performance Improvement:** Benchmark table shows before/after numbers; 500-host Vault import performs **1** Argon2id decrypt + **1** encrypt and **1** atomic `hosts.toml` write (≥ 50× faster than unbatched `v1.0.0`); `SSHM2` seal/open runs in ≤ 5 ms for 100 hosts; `sshm.exe` ≤ 12 MB.
5. **Clean Deployment:** Approved branch/tag pushed to `https://github.com/oktaaa17/sshm`; GitHub Actions CI (`windows-latest` + `ubuntu-latest`) passes green; Release workflow publishes installers, `SHA256SUMS.txt`, and provenance attestations.

---

## 13. Open Questions (Confirm Before Phase 4 Implementation)

1. **Cryptographic Format:** Pure-Go **`SSHM2` (X25519 + HKDF-SHA256 + Ed25519 + AES-256-GCM, zero new deps)** vs. **OpenPGP (`gopenpgp/v3`, exact Passbolt wire compatibility)** vs. **`age` + Ed25519**?
2. **SSH Private Keys in Bundle:** Keep `--include-keys` **opt-in (default `false`)** with sandboxed restore to `~/.ssh/sshm-imported/`, or include referenced private keys by default?
3. **Release Scope Now:** Ship focused **`v1.1.0`** first (Zero-CVE Go `1.27.5` patch + `P-01`–`P-08` + `S-01`–`S-10` + `SSHM2` Export/Import + Performance Batching), or attempt the entire `v1.5.0` workstation suite in one pass?
4. **GitHub Deployment Action:** Push to branch `v1.1` (for PR review) OR fast-forward `main` + push release tag (`v1.1.0`) to trigger automated GitHub Release build & deployment?
