<div align="center">

<img src="src-tauri/icons/icon.png" width="112" alt="TelTelDrive Logo" />

# TelTelDrive

**A security-first, encrypted virtual drive & file manager powered by Telegram MTProto — built from scratch in Rust + Tauri v2.**

[![Rust](https://img.shields.io/badge/Rust-1.92%2B-orange?style=for-the-badge&logo=rust)](https://www.rust-lang.org/)
[![Tauri v2](https://img.shields.io/badge/Tauri-v2-24C8DB?style=for-the-badge&logo=tauri)](https://v2.tauri.app/)
[![Encryption](https://img.shields.io/badge/AEAD-XChaCha20--Poly1305-2dd4bf?style=for-the-badge)](#cryptographic-guarantees)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue?style=for-the-badge)](LICENSE)
[![Platforms](https://img.shields.io/badge/Platforms-Linux%20%7C%20Windows%20%7C%20macOS%20%7C%20Android-334155?style=for-the-badge)](#platform-support)

[Features](#why-telteldrive) • [Architecture](#architecture) • [Quick Start](#quick-start) • [Security & Threat Model](THREAT-MODEL.md) • [Risks & Precautions](RISK-AND-PRECAUTIONS.md) • [Build Guide](BUILDING.md) • [Buy Me a Coffee](#-buy-me-a-coffee)

</div>

---

> [!CAUTION]
> **READ BEFORE CONNECTING ANY TELEGRAM ACCOUNT**
>
> **Telegram is a messaging service, NOT a backup provider.** No software or encryption stack can eliminate Telegram's Terms of Service / anti-abuse policies.
>
> 1. **Use a dedicated secondary Telegram account.** Heavy automated uploads can trigger `FLOOD_WAIT` or **permanent account termination**, which destroys everything stored in that account.
> 2. **Full-session access:** Signing in grants TelTelDrive a full MTProto user session, **not** a restricted drive-only token.
> 3. **Encryption is irreversible:** If you lose **both** your Vault Password **and** your offline Recovery Kit (`TTD1-...`), **nobody can ever decrypt your files** — not even the developers.
> 4. **Always follow the 3-2-1 backup rule.** Never keep the only copy of irreplaceable family photos, legal documents, or work files inside Telegram.
>
> 👉 **Read the complete plain-English safety guide: [RISK-AND-PRECAUTIONS.md](RISK-AND-PRECAUTIONS.md)**

---

## Why TelTelDrive?

Previous Telegram drive tools (such as Electron + GramJS + WebDAV + `rclone` wrappers) suffer from heavy idle RAM (~200–300 MB), 5-hop local HTTP/WebDAV I/O overhead, plaintext storage by default, unauthenticated CTR encryption, embedded/shared `api_id`/`api_hash` keys, and co-located local key files.

**TelTelDrive** is a clean-slate rewrite designed to minimize every technical threat:

| Capability | Legacy Electron + WebDAV Stack | **TelTelDrive (Rust + Tauri v2)** |
|---|---|---|
| **Runtime & Memory** | Electron / Chromium (~200 MB+ idle) | Native Rust + OS WebView (~20–40 MB) |
| **I/O Pipeline** | 5 hops (`OS → WinFsp → rclone → WebDAV → Node → Telegram`) | Direct in-process (`OS → fuser/winfsp → Rust → grammers → Telegram`) |
| **Encryption by Default** | Off by default (`AES-256-CTR`, unauthenticated) | **Mandatory ON** (`XChaCha20-Poly1305` per 256 KiB chunk, fresh 192-bit nonce) |
| **Key Derivation** | scrypt | **Argon2id** (64 MiB, t=3, p=1) with anti-DoS bounds + `HKDF-SHA256` per file |
| **Filename & Folder Privacy** | Plaintext names & 1 channel per folder | **Encrypted index** + **1 single private channel** + random `<hex>.ttd` names |
| **API Credentials** | Personal builds embed shared XOR key | **Zero embedded keys** — user provides own `my.telegram.org` key |
| **Session Storage** | SQLite / DPAPI with plaintext key-file fallback | **In-memory `EncryptedSession`** stored AEAD-encrypted inside `vault.json` |
| **Deletion Safety** | Immediate Telegram deletion | **Soft-delete Trash Bin** + double confirmation + **Read-Only Safe Mode** |
| **Sync Conflicts** | Merge rules | **Conflict-preserving 3-way merge** (never silently drops edits) |
| **Third-Party Binaries** | Bundles `rclone.exe` + `winfsp.msi` | Zero bundled `rclone`; zero WebDAV server; zero loopback ports |
| **WebView Hardening** | Node IPC bridge | Strict CSP **`connect-src 'none'`**, zero shell/fs plugin permissions, XSS-safe DOM |
| **Anti-Ban Pacing** | Retries on `FLOOD_WAIT` | Conservative **`Safe` profile default** (2 concurrent, 350 ms gap, daily quota warnings) |
| **Telemetry** | None | **None** — connects strictly to Telegram MTProto servers |

---

## Architecture

```mermaid
flowchart LR
    subgraph Desktop["Desktop (Linux / macOS / Windows)"]
        OS["OS File Manager"]
        FUSE["fuser (Linux/macOS)\nwinfsp (Windows)"]
        OS <--> FUSE
    end

    subgraph App["Tauri v2 UI (Strict CSP: connect-src 'none')"]
        UI["HTML/CSS/JS Frontend\n(Desktop & Android)"]
    end

    subgraph Core["Shared Pure-Rust Workspace"]
        ENG["DriveEngine\n(telteldrive-tg)"]
        CRYPTO["XChaCha20-Poly1305\nArgon2id • HKDF • Zeroize\n(telteldrive-core)"]
        IDX["Encrypted VirtualIndex\nSoft-Delete Trash • 3-Way Merge"]
        RL["RateLimiter & FLOOD_WAIT Gate\n(Safe Default Profile)"]
        SESS["EncryptedSession\n(No plaintext SQLite!)"]
        ENG <--> CRYPTO
        ENG <--> IDX
        ENG <--> RL
        ENG <--> SESS
    end

    TG["Single Private Telegram Channel\n(Opaque <hex>.ttd blobs only)"]

    FUSE <--> ENG
    UI <-->|"Least-Privilege Tauri IPC"| ENG
    ENG <-->|"MTProto (grammers-client)"| TG
```

Read the byte-level cryptographic specification and crate map in [ARCHITECTURE.md](ARCHITECTURE.md).

---

## Platform Support

| Platform | Interface | Virtual Drive Mount | Status |
|---|---|---|---|
| **Linux** (`x86_64`) | Tauri v2 Desktop App + CLI | Native `fuser` (FUSE3, Owner-only ACL, `nosuid`/`nodev`/`noexec`) | `.deb` (3.6 MiB) + CLI (5.6 MiB) built; 22 unit/integration tests pass; live Telegram/FUSE mount untested without credentials |
| **Android** (`arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86`) | Tauri v2 Mobile App (APK) | Built-in Encrypted File Manager *(Android forbids unrooted FUSE)* | Release APKs built & v2/v3 signed for all 4 ABIs (`allowBackup=false`, `usesCleartextTraffic=false`); untested on a physical device |
| **Windows** (`x86_64`) | Tauri v2 Desktop App + CLI | `winfsp` 2.x adapter (`crates/telteldrive-fs/src/winfsp_fs.rs`) | Partial adapter (open/read/rename/soft-delete); `read_directory`, `create`/`write`, and Windows compile/runtime verification require a Windows host with WinFsp 2.x |
| **macOS** (`arm64` / `x86_64`) | Tauri v2 Desktop App + CLI | `fuser` (macFUSE / FSKit) | Supported via shared `fuse_fs.rs`; requires macOS runner for `.dmg` |

> [!NOTE]
> **Why doesn't Android mount a drive letter / folder?**
> Android's Linux sandbox denies unprivileged apps access to `/dev/fuse`. On Android, TelTelDrive provides a touch-friendly **encrypted mobile file manager** using the exact same Rust `XChaCha20-Poly1305` engine, so files uploaded on Desktop can be decrypted, verified (SHA-256), and downloaded seamlessly on your phone.

---

## Cryptographic Guarantees

Every file, folder listing, API credential, and MTProto session is protected with audited RustCrypto primitives:

- **Master Key:** 256-bit OS CSPRNG (`getrandom`). Zeroized on drop via `zeroize` (`ZeroizeOnDrop`).
- **Vault Wrapping:** `Argon2id` (64 MiB memory, `t=3`, `p=1`, bounded anti-DoS validation) + `XChaCha20-Poly1305` with AAD binding (`version`, `vault_id`, `salt`, `kdf_params`).
- **Per-File Keys:** `HKDF-SHA256(master_key, file_salt, "telteldrive:file-key-v1" || file_id)`.
- **Chunked AEAD (`TTDV1`):** Each 256 KiB plaintext chunk is encrypted independently with a **fresh random 24-byte nonce** (192-bit, zero nonce-reuse risk even across rewrites/retries). AAD binds `magic || file_id || chunk_index || is_last || plain_len`.
- **O(1) Seeking:** Fixed wire stride (`262,184` bytes per full chunk) enables video seeking & byte-range reads without downloading whole files.
- **Recovery Kit (`TTD1-...`):** Base32-encoded 256-bit master key with a 32-bit SHA-256 checksum to catch transcription typos.
- **Full-File Verification:** Plaintext SHA-256 digest checked on every full download.

---

## Quick Start

### 1. Register Your Own Telegram API Key
1. Go to [my.telegram.org](https://my.telegram.org) using your **dedicated secondary Telegram account**.
2. Open **API development tools** and create an application.
3. Copy your `api_id` and `api_hash`. **Never share your `api_hash` or commit it to Git.**

### 2. Using the Desktop or Android App
1. Install the binary (Linux `.deb`/`.AppImage`) or APK for your device architecture.
2. Read and explicitly accept the **Safety & Account-Risk Notice**.
3. Create a strong **Vault Password** (10+ chars; unique passphrase recommended).
4. **Immediately print or write down your one-time `TTD1-...` Recovery Kit offline.**
5. Open the **Telegram** tab → paste your own `api_id` & `api_hash` → sign in with **QR Code** (recommended) or Phone + Code + 2FA.
6. Upload, organize, sync, and audit your encrypted files safely!

### 3. Using the Headless CLI (`telteldrive`)

```bash
# 1. Initialize encrypted vault (prints one-time TTD1-... Recovery Kit)
telteldrive init

# 2. Store your own my.telegram.org API credentials (hidden prompt, encrypted in vault.json)
telteldrive configure-api

# 3. Sign in via terminal QR code (or `login-phone`)
telteldrive login-qr

# 4. Upload (encrypts + splits into opaque <hex>.ttd chunks) & sync index
telteldrive put ./notes.pdf /docs/notes.pdf

# 5. List, download (SHA-256 verified), or mount directly via FUSE/WinFsp
telteldrive ls /docs
telteldrive get /docs/notes.pdf ./restored.pdf
telteldrive mount ~/TelTelDrive --read-only

# 6. Soft-delete (moves to Trash; Telegram objects stay untouched!)
telteldrive rm /docs/notes.pdf
telteldrive trash list
telteldrive trash restore <TRASH_ID>

# 7. Permanent deletion (dry-run by default — requires explicit --apply!)
telteldrive trash purge <TRASH_ID>
telteldrive trash purge <TRASH_ID> --apply

# 8. Read-only integrity & orphan audit
telteldrive fsck

# 9. Restore on a fresh device/reinstall or export/import encrypted .ttdbak backups
telteldrive restore-from-kit
telteldrive backup export ./my-vault.ttdbak
telteldrive backup import ./my-vault.ttdbak
```

### 4. Cloud Vault Recovery & Encrypted Backup (`.ttdbak`)
- **Automatic Cloud Index Sync:** Every upload, folder creation, rename, and Trash change automatically syncs the encrypted `vault-state.ttd` index snapshot to your private Telegram channel when connected.
- **Reinstall / New Device Recovery (`TTD1-...`):** Vaults derive a deterministic `vault_id` from your Master Key (`SHA-256`). If you uninstall the app or switch devices, click **Restore Vault with Recovery Kit** (or run `telteldrive restore-from-kit`), enter your `TTD1-...` Recovery Kit and set a new local password, then connect Telegram — TelTelDrive automatically locates your private channel and pulls your encrypted file index.
- **Offline `.ttdbak` Backup Bundles:** Export a portable encrypted `.ttdbak` bundle (`vault.json` + encrypted `index.ttd`) via **Safety & Mount → Export Encrypted Backup** (`telteldrive backup export`) and import it anytime on the Unlock screen (`telteldrive backup import`). `.ttdbak` bundles remain encrypted with your Vault Password.

---

## Documentation Index

| Document | What It Covers |
|---|---|
| **[RISK-AND-PRECAUTIONS.md](RISK-AND-PRECAUTIONS.md)** | Plain-English guide: what can damage your data or Telegram account, and exact precautions to follow |
| **[THREAT-MODEL.md](THREAT-MODEL.md)** | STRIDE threat analysis, attack vectors, mitigations, and irreducible residual risks |
| **[SECURITY.md](SECURITY.md)** | Security policy, reporting vulnerabilities, hardening guarantees, and audit checklist |
| **[ARCHITECTURE.md](ARCHITECTURE.md)** | Workspace design, `TTDV1` wire format, chunk math, 3-way merge, and session encryption |
| **[BUILDING.md](BUILDING.md)** | How to build Linux, Windows, macOS, and Android APK artifacts from source |
| **[CONTRIBUTING.md](CONTRIBUTING.md)** | Contribution workflow and mandatory security review rules |
| **[CHANGELOG.md](CHANGELOG.md)** | Release history |

---

## ☕ Buy Me a Coffee

If **TelTelDrive** saved you time, protected your privacy, or helped you learn secure Rust + Tauri v2 development, consider supporting future development and maintenance!

<div align="center">

[![Buy Me A Coffee](https://img.shields.io/badge/Buy%20Me%20a%20Coffee-Support%20TelTelDrive-FFDD00?style=for-the-badge&logo=buy-me-a-coffee&logoColor=000000)](https://buymeacoffee.com/YOUR_USERNAME)

<sub>*Maintainer note: replace <code>YOUR_USERNAME</code> with your real Buy Me a Coffee handle in <code>README.md</code> before publishing.*</sub>

</div>

Every coffee helps cover development time, testing hardware across platforms, and keeping the project free, open-source, and ad-free.

---

## License & Disclaimer

Released under the [MIT License](LICENSE).
TelTelDrive is an independent open-source project and is **not affiliated with, endorsed by, or sponsored by Telegram Messenger Inc.** Use responsibly and at your own risk.
