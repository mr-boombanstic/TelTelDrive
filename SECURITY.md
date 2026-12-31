# Security Policy

## Supported Versions

| Version | Supported | Notes |
|---|---|---|
| `0.1.x` | Yes | Initial security-hardened Rust + Tauri v2 release |

## Reporting a Vulnerability

**Please do NOT open public GitHub issues for security vulnerabilities** (such as key leakage, authentication bypass, AEAD failure, path traversal, or XSS).

Instead:
1. Open a **GitHub Private Security Advisory** on this repository (`Security → Advisories → Report a vulnerability`), or
2. Contact the repository maintainer directly with a minimal proof of concept, affected crate/file, and expected vs actual behavior.

Do **not** include real `api_id`, `api_hash`, phone numbers, session strings, vault passwords, or Recovery Kits in any report.

## Built-In Security Guarantees

- **Mandatory Authenticated Encryption:** Plaintext files, filenames, folder paths, API keys, and Telegram sessions are encrypted client-side with `XChaCha20-Poly1305` (per-chunk random 192-bit nonce + strict structural AAD). There is no "disable encryption" toggle.
- **No Plaintext Key Fallback:** Unlike tools that drop an unencrypted local key file next to config JSON, TelTelDrive wraps all secrets (`api_id`, `api_hash`, MTProto session JSON) under the `Argon2id`-protected Vault Master Key.
- **No Embedded API Keys:** Zero `api_id`/`api_hash` values exist anywhere in source code or compiled releases.
- **No Local HTTP/WebDAV Server:** Eliminates loopback sniffing, bearer token exposure, CORS, and SSRF risks entirely.
- **Hardened Tauri v2 WebView:**
  - CSP: `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`
  - Zero shell-exec plugin, zero unrestricted filesystem plugin.
  - Zero `innerHTML` usage with untrusted filenames or messages.
- **Owner-Only Mount ACL (Linux/macOS):** FUSE mounts use `SessionACL::Owner`, `nodev`, `nosuid`, and `noexec`.
- **Release Binary Hardening:** `[profile.release]` enables `overflow-checks = true`, `lto = "thin"`, `strip = "symbols"`, and `panic = "abort"`.
- **Log Redaction:** `sanitize_log_line` strips 32+ char hex secrets, phone numbers, Bearer tokens, and `TTD1-` Recovery Kits.

## What TelTelDrive Does NOT Protect Against

- **Malware / Keyloggers on an unlocked device:** If your OS is compromised while the vault is unlocked, an attacker can read memory, capture your password, or access mounted files.
- **Telegram Account Termination or Outages:** Telegram controls server-side account access and message retention.
- **Physical Coercion or Lost Password + Recovery Kit:** Nobody can recover your encrypted data if both secrets are lost.
- **Traffic Analysis by Telegram:** Telegram still observes your IP address, account ID, upload/download timestamps, and approximate encrypted blob sizes (though never filenames, folder trees, or plaintext bytes).
- **Unsigned Beta APK / Binaries:** Always verify SHA-256 checksums when installing side-loaded APKs or desktop binaries; never install builds from third-party mirrors.

## Recommended Verification Before Running

```bash
# Run unit & tamper-detection test suite
cargo test --workspace

# Inspect dependencies for known advisories (if cargo-audit is installed)
cargo audit

# Verify strict static checks
cargo clippy --workspace --all-targets -- -D warnings
```
