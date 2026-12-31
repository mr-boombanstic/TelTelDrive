# Changelog

All notable changes to **TelTelDrive** are documented here.

## [0.1.0] — 2026-12-31
Initial clean-slate rewrite in **Rust + grammers + fuser/winfsp + Tauri v2**.

### Security & Architecture
- Implemented `telteldrive-core`:
  - Mandatory `XChaCha20-Poly1305` chunked AEAD (`TTDV1`, 256 KiB chunks, fresh 24-byte random nonce per chunk, 50-byte structural AAD).
  - `Argon2id` vault wrapping (64 MiB, `t=3`, `p=1`) with anti-DoS parameter bounds.
  - Domain-separated per-file keys via `HKDF-SHA256`.
  - Checksum-verified Base32 Recovery Kit (`TTD1-...`).
  - Automatic memory wiping via `zeroize` (`ZeroizeOnDrop`) and redacted `Debug` implementations.
  - Strict virtual path sanitization (traversal, null-byte, control-char, Windows reserved names).
  - Encrypted `VirtualIndex` with soft-delete Trash bin, atomic `0o600` persistence, `.bak` recovery, and conflict-preserving 3-way merge.
  - Conservative `RateLimiter` (`Safe` default profile) with `FLOOD_WAIT` backoff and session quota warnings.
  - Secret-scrubbing log sanitizer (`sanitize_log_line`).
- Implemented `telteldrive-tg`:
  - Pure-Rust `grammers-client v0.12` MTProto backend.
  - In-memory `EncryptedSession` serialized strictly encrypted inside `vault.json` (zero plaintext SQLite session files).
  - Single private Telegram channel (`TelTelDrive Vault`) + opaque `<hex>.ttd` filenames (zero metadata leakage).
  - Shared `DriveEngine` with O(1) seekable chunk reads, SHA-256 verification, 3-way sync, and read-only `fsck`.
  - Deterministic `MockStorage` for full-stack tamper/sync/trash tests.
- Implemented `telteldrive-fs`:
  - Direct Linux/macOS kernel FUSE driver (`fuser 0.23`, Owner-only ACL, `nodev`/`nosuid`/`noexec`, soft-delete `unlink`, read-only safe mode).
  - Windows `winfsp 0.13` adapter (`#[cfg(windows)]`).
- Implemented `telteldrive-cli` (`telteldrive`) with hidden prompts and dry-run-by-default `trash purge`.
- Implemented `src-tauri` + `ui/` Tauri v2 Desktop & Android app with strict CSP (`connect-src 'none'`), zero external CDNs, XSS-safe DOM rendering, and mandatory risk acknowledgment gate.
- Added **Cloud Vault Recovery, Auto-Sync & Encrypted Backup (`.ttdbak`)**:
  - Deterministic `vault_id` derived from `MasterKey` (`SHA-256`) so a `TTD1-...` Recovery Kit alone can locate and decrypt the pinned `vault-state.ttd` index snapshot in Telegram.
  - Automatic `pull_remote_index` on fresh installs / empty local indexes when connecting to Telegram.
  - Automatic encrypted index sync to Telegram after uploads, folder creation, renames, soft-deletes, Trash restores, and Trash purges.
  - Portable encrypted `.ttdbak` backup export/import (`vault.json` + encrypted `index.ttd`) in both the Tauri UI (Desktop & Android) and `telteldrive` CLI (`restore-from-kit`, `backup export`, `backup import`).
- Added comprehensive security docs: `README.md`, `SECURITY.md`, `THREAT-MODEL.md`, `RISK-AND-PRECAUTIONS.md`, `ARCHITECTURE.md`, `BUILDING.md`, `CONTRIBUTING.md`.
