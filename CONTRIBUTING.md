# Contributing to TelTelDrive

Thank you for helping improve TelTelDrive! Because this project handles users' Telegram sessions and encrypted personal data, **every pull request is reviewed with a security-first mindset.**

## Before Opening a PR

1. Run formatting, linting, and tests:
   ```bash
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   ```
2. Complete this **Security Checklist**:
   - [ ] **No hardcoded secrets** (`api_id`, `api_hash`, tokens, keystores, `.session` files).
   - [ ] **No plaintext fallbacks** — never write decrypted keys, sessions, or filenames to disk.
   - [ ] **No unauthenticated encryption** — all new ciphertext formats must use AEAD with random 192-bit nonces or rigorously proven unique nonces + domain-separated AAD.
   - [ ] **No direct deletion shortcuts** — filesystem delete operations must soft-delete to Trash; permanent deletion requires explicit opt-in (`--apply` / double confirm).
   - [ ] **No `innerHTML` with untrusted strings** in `ui/`. Keep strict CSP (`connect-src 'none'`).
   - [ ] **No `allow_other` FUSE mounts** by default; maintain `SessionACL::Owner`, `nodev`, `nosuid`, `noexec`.
   - [ ] **No silent `FLOOD_WAIT` storms** — route every Telegram RPC call through `RateLimiter`.
   - [ ] **Docs updated** — update `THREAT-MODEL.md` and `RISK-AND-PRECAUTIONS.md` if your change alters user risk or cryptographic behavior.

## Platform Notes
- Keep platform-specific dependencies gated behind `[target.'cfg(...)'.dependencies]` so Android builds stay free of desktop FUSE/WinFsp dependencies.
- Never claim a platform was tested unless you actually built and ran it there.
