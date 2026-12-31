# Architecture Specification

TelTelDrive is structured as a modular **Rust Cargo workspace** + **Tauri v2** frontend so that every platform (Linux, Windows, macOS, Android, CLI) shares the exact same audited cryptography, index, sync, and MTProto engine.

## Workspace Layout

```text
TelTelDrive/
├── crates/
│   ├── telteldrive-core/    # Pure Rust: AEAD crypto, Argon2id, HKDF, Recovery Kit,
│   │                        #   VirtualIndex, 3-way merge, Trash, path sanitization,
│   │                        #   RateLimiter, VaultStore, log sanitizer
│   ├── telteldrive-tg/      # grammers-client MTProto backend, EncryptedSession (no SQLite!),
│   │                        #   StorageBackend trait, MockStorage, shared DriveEngine
│   ├── telteldrive-fs/      # Platform-scoped kernel filesystem drivers:
│   │                        #   - Linux/macOS: fuser 0.23 (Owner ACL, nodev/nosuid/noexec)
│   │                        #   - Windows: winfsp 0.13 (requires WinFsp 2.x)
│   │                        #   - Android/iOS: explicit unsupported stub
│   └── telteldrive-cli/     # Hardened CLI (hidden prompts, dry-run purge, QR login, mount)
├── src-tauri/               # Tauri v2 backend (desktop + Android mobile_entry_point)
└── ui/                      # Zero-CDN, strict-CSP, XSS-safe vanilla HTML/CSS/JS frontend
```

## Cryptographic Wire Format (`TTDV1`)

### Vault Header (`vault.json`)
- `master_key`: 32 random bytes (`getrandom`)
- `salt`: 16 random bytes
- `kdf`: `Argon2id` (`V0x13`), default `memory_kib = 65536`, `iterations = 3`, `parallelism = 1`
  - Bounds validated before execution (`8–512 MiB`, `1–20` iterations, `1–16` lanes)
- `wrapped_key`: `XChaCha20-Poly1305` (24-byte random nonce, 16-byte tag)
- `AAD`: `"telteldrive:vault-v1" || version_u32_le || vault_id_len_u32_le || vault_id || salt || mem || iter || par`

### Encrypted Secrets Blob (`secrets_blob_b64` inside `vault.json`)
Contains JSON `{ api_id, api_hash, session_json, account_user_id }` encrypted under `master_key` with `XChaCha20-Poly1305` and AAD `"telteldrive:secrets-v1" || vault_id`.
- **Zero unencrypted SQLite `.session` files** ever touch disk.
- **Zero co-located plaintext key files** ever touch disk.

### Per-File Key Derivation
```text
file_key = HKDF-SHA256(
    ikm  = master_key,
    salt = file_salt (32 random bytes per file),
    info = "telteldrive:file-key-v1" || file_id (32 random bytes per file)
)
```

### Chunked AEAD Format (O(1) Seekable)
- `CHUNK_PLAIN_SIZE` = `262,144` bytes (256 KiB)
- `NONCE_SIZE` = `24` bytes (192-bit random XChaCha20 nonce per chunk encryption)
- `TAG_SIZE` = `16` bytes (Poly1305 tag)
- `CHUNK_WIRE_SIZE` = `262,184` bytes (overhead ≈ `0.015%`)

Each chunk on the wire is:
```text
[24-byte random nonce][ciphertext (len == plain_len)][16-byte Poly1305 tag]
```

Associated Data (50 bytes):
```text
[0..5]   "TTDV1"
[5..37]  file_id (32 bytes)
[37..45] chunk_index (u64 LE)
[45]     is_last (0 or 1)
[46..50] plain_len (u32 LE)
```

### Multi-Part Splitting
- `MAX_PART_CHUNKS` = `7,200`
- Plaintext per Telegram part: `1,887,436,800` bytes (~1.76 GiB)
- Wire bytes per Telegram part: `1,887,724,800` bytes (~1.76 GiB)
- Safely below Telegram's 2 GiB non-Premium file limit, and **chunks never straddle part boundaries**.

### O(1) Byte-Range Read Math
For logical read `[offset, offset + len)`:
1. `first_chunk = offset / 262_144`
2. `last_chunk  = (min(offset + len, size) - 1) / 262_144`
3. For each chunk `c` in `first_chunk..=last_chunk`:
   - Locate `FilePart` where `first_chunk <= c < first_chunk + chunk_count`
   - `wire_offset = (c - part.first_chunk) * 262_184`
   - Fetch only those wire bytes via Telegram `iter_download` aligned to 4096 bytes
   - Decrypt & verify Poly1305 tag + 50-byte AAD
   - Cache up to 128 decrypted chunks (32 MiB) strictly in RAM

## Single Private Channel & Opaque Storage
- TelTelDrive creates **one private broadcast channel** (`TelTelDrive Vault`) tagged in its description with `#ttd-<first 12 hex chars of SHA-256("telteldrive:chan-tag-v1:" || vault_id)>`.
- Documents are uploaded with randomized `<32 hex>.ttd` filenames, **no caption**, and MIME type `application/octet-stream`.
- The folder tree lives **exclusively inside the encrypted `VirtualIndex`** (`vault-state.ttd`, pinned in the channel).

## 3-Way Conflict-Preserving Merge
When `sync_index()` runs:
1. Fetches the pinned encrypted index snapshot from Telegram and decrypts/verifies it (rejecting mismatched `vault_id` or invalid paths).
2. Compares `(base, local, remote)` per virtual path:
   - Unchanged on one side, edited on the other → takes the edited version.
   - Concurrently modified on both sides → **preserves both!** Local keeps `<path>`, remote is saved beside it as `<stem>.conflict-<device6>-<ts><ext>`.
   - Deleted on one side while edited on the other → keeps the edited version (never drops data).
   - Trash bins are unioned so recoverable files survive across devices.
3. Uploads & pins the merged encrypted snapshot and updates `last_base_index`.

## Why Direct Rust Beats Legacy Electron + WebDAV
```text
Legacy:   Explorer -> WinFsp -> rclone.exe -> HTTP/WebDAV (127.0.0.1) -> Node/GramJS -> Telegram
New:      Explorer -> winfsp/fuser -> DriveEngine (in-process Rust) -> grammers -> Telegram
```
No loopback port, no bearer tokens, no XML marshaling, no bundled Chromium, and no bundled `rclone.exe`.
