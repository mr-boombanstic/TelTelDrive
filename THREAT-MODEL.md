# Threat Model (STRIDE Analysis)

This document maps every realistic threat against **TelTelDrive**, what the codebase does to minimize it, and the **residual risk** that users must actively manage.

## Scope & Assets to Protect

1. **User's Telegram Account** (identity, chats, contacts, phone number, reputation).
2. **Confidentiality of Stored Files & Metadata** (file contents, filenames, folder hierarchy, MIME types).
3. **Integrity & Availability of Stored Files** (bit-rot, silent tampering, ransomware, accidental deletion, sync conflicts).
4. **Secrets** (`api_id`, `api_hash`, MTProto auth keys/session JSON, Vault Password, Master Key, Recovery Kit).
5. **Host Device Security** (Linux, Windows, macOS, Android).

---

## Threat Matrix

| ID | Category | Threat Scenario | Mitigation in TelTelDrive | Residual Risk & User Action |
|---|---|---|---|---|
| **T1** | **Denial of Service / Abuse** | Telegram flags or permanently bans the account for automated MTProto storage use. | Single private channel (no channel spam); `Safe` default rate limiter (2 concurrent, 350 ms gap); honors exact `FLOOD_WAIT` + safety margin; pauses automatically on waits > 300 s; soft daily upload/download quota warnings. | **HIGH (Irreducible).** Always use a **dedicated secondary account** and maintain external backups. |
| **T2** | **Information Disclosure** | Telegram servers or someone peeking at the Telegram mobile app sees filenames, folders, or documents. | Mandatory `XChaCha20-Poly1305` chunked AEAD; opaque `<hex>.ttd` filenames; empty captions; `application/octet-stream` MIME; encrypted index JSON; folder tree stored ONLY inside encrypted index. | **LOW.** Telegram still sees blob sizes, timestamps, IP address, and account ID. |
| **T3** | **Tampering / Spoofing** | Modified, swapped, truncated, or cross-file-spliced ciphertext chunks on Telegram. | Poly1305 128-bit auth tag per 256 KiB chunk; AAD binds `TTDV1`, `file_id`, `chunk_index`, `is_last`, and `plain_len`; full plaintext SHA-256 verified on download. | **LOW.** Tampering causes immediate hard decryption error rather than silent corruption. |
| **T4** | **Cryptographic Failure** | Nonce reuse across chunk edits or upload retries (catastrophic in CTR/GCM/ChaCha). | Fresh OS-CSPRNG **192-bit (24-byte)** random nonce generated per chunk encryption; unique per-file key via `HKDF-SHA256` with random 32-byte salt. | **NEGLIGIBLE.** |
| **T5** | **Information Disclosure** | Attacker steals `vault.json` or app data directory from disk/USB/cloud backup. | **Zero plaintext SQLite sessions**; `api_id`, `api_hash`, and MTProto session JSON are encrypted inside `vault.json` under `Argon2id` (64 MiB, `t=3`, `p=1`) + `XChaCha20-Poly1305`. No co-located `chave-local.bin`! | **LOW–MEDIUM.** Depends on password entropy. Weak passwords can be offline-brute-forced. Use 12+ char unique passphrase. |
| **T6** | **Denial of Service (Parser)** | Maliciously modified `vault.json` sets `Argon2id` `memory_kib = u32::MAX` to crash the host. | `VaultKdfParams::validate()` enforces strict bounds (`8–512 MiB`, `1–20` iterations, `1–16` lanes) before calling Argon2. | **LOW.** |
| **T7** | **Elevation / Local Snooping** | Another OS user or process reads decrypted files or loopback WebDAV tokens. | Zero WebDAV server / loopback HTTP ports / `rclone` tokens; FUSE mounts enforce `SessionACL::Owner`, `nodev`, `nosuid`, `noexec`; local files saved with `0o600` (`0o700` dirs). | **MEDIUM.** Malware running as the *same* OS user while vault is unlocked can read mounted files or process memory. |
| **T8** | **Path Traversal / Injection** | Crafted filename (`../../etc/cron.d`, `CON.txt`, `\0`, control chars) escapes mount or breaks OS. | `sanitize_virtual_path()` rejects `..`, `\0`, control chars, Windows reserved names, trailing dots/spaces, and oversized components. Re-validated on decrypting remote indexes! | **LOW.** |
| **T9** | **Data Loss (Accidental / Ransomware)** | User or malware deletes files on mounted drive, or two PCs overwrite each other. | `unlink()` **soft-deletes to Trash**; permanent Telegram purge requires double confirmation (`--apply` on CLI); **Read-Only Safe Mode** blocks all writes; **3-way merge** preserves both copies on conflict (`.conflict-<dev>-<ts>`); `vault.json.bak` and `index.ttd.bak` backups. | **MEDIUM.** If a user empties Trash, deletes the Telegram channel on their phone, or gets hit while unlocked + writable, data can be lost. |
| **T10** | **Data Loss (Forgotten Password)** | User forgets Vault Password. | One-time checksummed Recovery Kit (`TTD1-...`) generated at initialization allows password rotation without re-uploading files. | **HIGH if skipped.** If both password and Recovery Kit are lost, recovery is mathematically impossible. |
| **T11** | **Account Takeover (Shared API Key)** | Embedded `api_id`/`api_hash` gets leaked, abused, and blocked by Telegram. | **Zero embedded API keys.** Every user registers and supplies their own credentials from `my.telegram.org`. | **LOW.** Do not reuse official Telegram Desktop/Android keys or share your `api_hash`. |
| **T12** | **Supply Chain / WebView XSS** | Malicious filename triggers JS inside Tauri WebView or tampered binary steals credentials. | Strict CSP (`connect-src 'none'`), zero third-party JS/CDN libraries, zero `innerHTML` on untrusted strings, minimal capabilities (no shell/fs plugin). | **MEDIUM.** Unsigned side-loaded APKs or modified forks must be verified against official repo & SHA-256 checksums. |
| **T13** | **Secret Leakage in Logs** | Passwords, `api_hash`, phone numbers, or Recovery Kits printed into logs/terminal history. | `rpassword` hidden prompts; `Zeroizing<T>` wrappers; redacted `Debug` impls on keys/secrets; `sanitize_log_line()` scrubs hex secrets, phone numbers, Bearer tokens, and `TTD1-` kits. | **LOW.** Never run terminal commands with secrets passed directly as CLI arguments. |
| **T14** | **Memory Extraction / Dump** | Unlocked `MasterKey` lingers in RAM after locking vault or signing out. | `MasterKey`, `FileKey`, `TelegramSecrets`, and password buffers implement `ZeroizeOnDrop`; locking the vault drops all keys and disconnects MTProto. | **MEDIUM.** OS swap/hibernation or cold-boot dumps could theoretically capture RAM while unlocked. Use full-disk encryption (BitLocker / LUKS / FileVault). |
| **T15** | **Android Storage Extraction** | Stolen Android phone or ADB backup reads app-private storage. | All secrets and indexes in `app_data_dir()` are Argon2id + XChaCha20-Poly1305 encrypted; lock vault when finished. | **LOW–MEDIUM.** Use a strong device lock screen and keep the vault locked when idle. |

---

## Trust Assumptions

1. **You trust the hardware & OS** running TelTelDrive while the vault is unlocked.
2. **You trust the Telegram MTProto server infrastructure** solely for encrypted blob availability (not confidentiality or integrity — AEAD enforces both).
3. **You trust the compiled binary** you installed (ideally built from source or verified by SHA-256 checksum).
