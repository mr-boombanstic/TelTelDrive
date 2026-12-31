# Risks & Precautions Guide

**Please read this entire guide before connecting a Telegram account or uploading anything important.**

TelTelDrive does everything possible in code to encrypt your files and protect your account — **but certain risks cannot be solved by software alone.**

---

## 1. What Can Damage Your Data or Telegram Account

### A. Permanent Telegram Account Suspension (HIGH RISK)
- Telegram's servers are built for messaging, not bulk cloud storage.
- Creating many channels, uploading tens of gigabytes rapidly, or making thousands of requests on a **new or VoIP phone number** can trigger:
  - Temporary `FLOOD_WAIT` cooldowns (minutes to hours),
  - Account limitations, or
  - **Permanent ban** — which immediately wipes **every message and file** stored in your `TelTelDrive Vault` channel.

### B. Full-Account Session Access (HIGH RISK if leaked)
- Telegram does **not** offer a "drive-only" OAuth scope.
- When you log in to TelTelDrive via QR code or phone, Telegram creates a **full user session** capable of reading chats, sending messages, and managing channels.
- If malware steals your unlocked device or guesses a weak Vault Password, the attacker can control that Telegram account.

### C. Irreversible Encryption Lockout (HIGH RISK)
- Encryption in TelTelDrive is **mandatory and always ON**.
- Neither Telegram nor the TelTelDrive developers have a "Forgot Password" reset server.
- **If you lose BOTH your Vault Password AND your `TTD1-...` Recovery Kit, your data is permanently gone.**

### D. Deleting the Storage Channel on Your Phone (HIGH RISK)
- On your Telegram mobile app, you will see a private channel called **`TelTelDrive Vault`** containing files named like `9f4a21c8e0b3...ttd`.
- **DO NOT delete, clear history, or edit pinned messages in that channel from your phone.** Deleting the channel permanently destroys every uploaded file and the encrypted index snapshot.

### E. Using TelTelDrive as Your Only Backup (HIGH RISK)
- Beta software bugs, Telegram policy changes, deleted accounts, or corrupted pinned indexes can cause permanent data loss.

---

## 2. Exact Precautions to Take (Checklist)

### Before First Login
- [ ] **Create/use a dedicated secondary Telegram account** — never connect your primary personal, family, or business Telegram account.
- [ ] **Enable Telegram 2FA (Two-Step Verification)** on that account (`Settings → Privacy and Security → Two-Step Verification`).
- [ ] **Register your own `api_id` and `api_hash`** at [my.telegram.org](https://my.telegram.org). Never paste someone else's API keys or official Telegram client keys.
- [ ] **Enable Full-Disk Encryption** on your PC/laptop (LUKS on Linux, BitLocker on Windows, FileVault on macOS) and lock-screen encryption on Android.

### When Creating Your Vault
- [ ] **Use a strong unique passphrase** (minimum 10 characters; **16+ characters recommended**, e.g. 4–5 random words + symbols). Never reuse your Telegram password or email password.
- [ ] **Save your `TTD1-...` Recovery Kit offline immediately** (print on paper or store in a dedicated password manager like KeePassXC/Bitwarden stored separately from Telegram!).
- [ ] **Clear your clipboard** after copying your Recovery Kit or `api_hash`.

### While Using TelTelDrive Day-to-Day
- [ ] **Keep the Safety Profile on `Safe`** (default: max 2 concurrent operations, 350 ms gap between requests).
- [ ] **Respect daily quota warnings** — avoid dumping 50–100 GB in a single burst. Upload gradually over days if moving large archives.
- [ ] **Turn on `Read-Only Safe Mode`** whenever you only need to browse/stream existing files. This prevents accidental deletes or ransomware encryption from modifying your vault.
- [ ] **Lock the vault** (`Lock Vault` button) when stepping away from a shared or portable device so keys are zeroized from RAM.
- [ ] **Prefer Soft-Delete (Trash)** — only run `trash purge --apply` or double-confirmed permanent deletion when you are 100% certain you have another copy.
- [ ] **Run `telteldrive fsck` periodically** (read-only audit) to catch missing Telegram objects early.
- [ ] **Never store unencrypted sensitive databases/live game installs** directly inside the drive — TelTelDrive is designed for storing documents, archives, and media backups.

### Backup Rule (3-2-1)
For anything you cannot afford to lose:
1. **3** total copies of your data,
2. **2** different storage media (e.g., internal SSD + external HDD/cloud),
3. **1** copy stored off-site outside Telegram.

---

## 3. Warning Signs & What to Do

| Warning Sign | Likely Cause | Immediate Action |
|---|---|---|
| Repeated `FLOOD_WAIT` errors | Uploading/downloading too fast | Stop transfers for 24 hours; verify Safety Profile is set to `Safe`. |
| App refuses to decrypt a chunk (`AuthenticationFailed`) | Corrupted/tampered Telegram object or partial download | Do **not** overwrite the file. Retry download later; run `fsck`; restore from your non-Telegram backup if Telegram lost the blob. |
| Unknown device appears in `Telegram → Settings → Devices` | Potential session compromise | Immediately terminate that session in Telegram, change your Telegram 2FA password, and rotate your TelTelDrive Vault Password (or create a fresh vault). |
| Lost phone or stolen laptop | Physical compromise | From another device: `Telegram → Settings → Devices → Terminate` the lost device's session immediately. |
| Sync reports `.conflict-<device>-<ts>` files | Two devices edited the same file offline | Open both files locally, merge changes manually, keep the winner, and move the extra copy to Trash. |
| Forgot Vault Password | Memory lapse | Use `Recover with Recovery Kit` (`telteldrive recover`) with your offline `TTD1-...` code. |
| Uninstalled app or switched devices | Fresh install / lost local `vault.json` | Use **Restore Vault with Recovery Kit** (`telteldrive restore-from-kit`) and reconnect Telegram (auto-pulls your encrypted index), or import your `.ttdbak` encrypted backup. |

---

## 4. What to Do If You Store Legal / Work / Medical Data

Do **not** rely solely on Telegram for regulated, confidential, or mission-critical records (medical records, tax filings, contracts, client data). Even with strong client-side encryption, Telegram's retention/availability guarantees are unsuitable for compliance or archival storage. Consider encrypted S3-compatible object storage (`rclone crypt` + Backblaze B2 / Cloudflare R2 / Wasabi) instead.
