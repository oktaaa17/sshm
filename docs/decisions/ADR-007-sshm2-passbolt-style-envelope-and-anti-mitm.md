# ADR-007: Passbolt-Style `SSHM2` Asymmetric Credential Bundles & Anti-MITM Pinning

## Status
Accepted

## Date
2026-12-30

- **Authors:** Oktanetflow Engineering
- **Extends:** [ADR-002](ADR-002-save-password-by-default-and-credstore.md) (retains `SSHM1` legacy read support)

---

## Context

`sshm` `v1.0.0` shipped symmetric passphrase-encrypted `.sshm.enc` backups (`SSHM1`: Argon2id + AES-256-GCM). While adequate for single-user cold backups, `SSHM1` had three architectural weaknesses when sharing configurations across **multiple users or devices**:

1. **Shared Secret & MITM Risk:** Both sender and recipient had to share a static passphrase out-of-band, with no sender digital signature, no recipient public-key wrapping, no expiry, and no replay tracking.
2. **Manual Post-Import Registration:** `SSHM1` did not carry pinned SSH `known_hosts` entries (forcing blind first-connect TOFU on new devices — a classic SSH MITM window) or optional SSH private keys, and had a credential-ID orphaning bug on alias collisions (`S-01`).
3. **Performance Amplification:** Sequential `UpsertHost` and `VaultStore.Set` calls performed `N` fsyncs and `2N` 64 MiB Argon2id derivations during import (3.1 s and 1.27 GB allocated for just 10 Vault secrets on Windows `amd64`).

Additionally, the `2026-12-30` `govulncheck` audit found 6 Go stdlib CVEs in `go1.27.4` (`GO-2026-7038` reachable in `encoding/json` plus 5 uncalled `net/http`/MIME stdlib findings), all fixed in **`go1.27.5`**.

---

## Decision

1. **Upgrade Minimum Go Toolchain to `go1.27.5`:** Eliminates all 6 stdlib vulnerabilities (`govulncheck` reports 0 reachable and 0 module-level vulnerabilities).
2. **Introduce Pure-Go `SSHM2` Envelope Format (Zero New Dependencies):**
   - Each user/device holds an **Ed25519** signing keypair and an **X25519** encryption keypair (`internal/credstore/identity.go`), stored encrypted locally in `identity.enc` (OS `credstore` wrap key or Argon2id passphrase) with owner-only Windows NTFS DACLs (`0600` on POSIX).
   - Multi-recipient exports generate a fresh 256-bit DEK wrapped per recipient via ephemeral **X25519 ECDH + HKDF-SHA256 + AES-256-GCM** with AAD bound to `bundle_id`, `sender_fingerprint`, and `recipient_fingerprint`.
   - Plaintext payloads are length-prefixed, padded to 4 KiB buckets (no compression, avoiding length-oracle side channels), sealed with `AES-256-GCM` using canonical header JSON as AAD, and signed externally with **Ed25519** (`SSHM2-SIG-V1\x00` domain separator).
   - Incoming bundles verify the Ed25519 signature against a **pinned** peer key in `trusted_keys.toml` **before** decryption or JSON decoding.
3. **Anti-MITM Verification Controls:**
   - `sshm trust add` requires full 64-hex out-of-band SHA-256 fingerprint confirmation and **hard-aborts** on key substitution under an existing label.
   - Inner payload binds `bundle_id`, `sender_fingerprint`, and `recipient_fingerprints[]` to prevent surreptitious forwarding.
   - `imported_bundles.json` enforces replay protection (bounded to 500 recent IDs) and `expires_at` enforces TTL.
   - Pinned SSH `known_hosts` entries transfer by default and merge via `MergeKnownHosts` (hard-aborting on conflicting server keys).
   - Referenced SSH private keys are **opt-in (`--include-keys`)**, size-capped, symlink-rejected, and sandboxed strictly under `~/.ssh/sshm-imported/`.
   - `PortableConfigSubset` excludes device-local `credential_backend` / `known_hosts_path` and rejects `strict_host_key_checking = "no"`.
4. **Batched Persistence & Credential Remapping:**
   - Added `credstore.Store.Close() error`, optional `BatchGetter` / `BatchSetter` interfaces (implemented by `VaultStore` and `DPAPIStore`), and `config.Manager.UpsertHostsBatch` with explicit `RefRemap` (fixing `S-01` credential orphaning and reducing import writes to O(N) + 1 fsync + 1 Argon2id cycle).

---

## Alternatives Considered

1. **OpenPGP via `github.com/ProtonMail/gopenpgp/v3`:** Provides exact Passbolt wire compatibility, but introduces a large third-party dependency tree, legacy OpenPGP parsing complexity, and ongoing CVE maintenance overhead. Rejected for `sshm`'s zero-dependency security posture.
2. **`filippo.io/age` + Detached Ed25519 Signature:** Clean modern cryptography, but still adds an external module and requires composing a custom signature wrapper for sender authentication. Rejected because Go stdlib already ships `crypto/ecdh`, `crypto/ed25519`, `crypto/hkdf`, `crypto/aes`, and `crypto/cipher`.
3. **Shared Passphrase-Only `SSHM1`:** Lacks sender authentication, per-recipient revocation, and expiry/replay defense. Retained strictly for backward-compatible reading and opt-in cold backups (`--passphrase`, optionally signed).

---

## Consequences

### Positive
- **Zero new Go dependencies** and **zero `govulncheck` CVEs** (`go1.27.5`).
- Users and teams onboard new devices with one command (`sshm import --bundle ...`) without manual re-registration or blind SSH first-connect TOFU.
- Eliminates credential orphaning (`S-01`), replay, surreptitious forwarding, key substitution, and path traversal vectors.
- Cuts Vault batch import/export cost from `2N` Argon2id derivations & `N` fsyncs to a single cycle.

### Trade-offs
- Not wire-compatible with OpenPGP/Passbolt browser extensions (users manage peers via `sshm identity` / `sshm trust`).
- Initial peer onboarding requires one-time out-of-band fingerprint exchange — an intentional anti-MITM friction point.
