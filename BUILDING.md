# Building TelTelDrive from Source

## Prerequisites (All Platforms)
- **Rust 1.92+** (`rustup update stable`)
- **Git**
- **Tauri CLI v2** (for desktop bundles & Android APKs): `cargo install tauri-cli --version "^2.13" --locked`

> TelTelDrive ships **zero embedded Telegram API keys**. You do **not** need to configure any `api_id`/`api_hash` at build time — users enter their own credentials at runtime.

---

## 1. Linux (`x86_64`)

Install system libraries (Ubuntu / Debian):
```bash
sudo apt-get update
sudo apt-get install -y \
  libfuse3-dev fuse3 \
  libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev \
  librsvg2-dev libssl-dev libdbus-1-dev patchelf file xdg-utils pkg-config
```

Build & test:
```bash
cargo test --workspace
cargo build --release -p telteldrive-cli
cargo tauri build
```

Outputs:
- CLI binary: `target/release/telteldrive`
- Desktop binary: `target/release/telteldrive-app`
- Bundles: `target/release/bundle/deb/*.deb` and `target/release/bundle/appimage/*.AppImage`

---

## 2. Android APK (All Supported Architectures)

Supported ABIs:
- `arm64-v8a` (`aarch64-linux-android`) — modern 64-bit phones/tablets
- `armeabi-v7a` (`armv7-linux-androideabi`) — older 32-bit Android phones
- `x86_64` (`x86_64-linux-android`) — emulators / Chromebooks
- `x86` (`i686-linux-android`) — 32-bit emulators

Setup:
```bash
export ANDROID_HOME=/path/to/android-sdk
export NDK_HOME=$ANDROID_HOME/ndk/27.2.12479018
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android i686-linux-android
```

Initialize and build release APKs (Tauri v2):
```bash
cargo tauri android init --ci
cargo tauri android build --apk --split-per-abi
```

Outputs:
- `src-tauri/gen/android/app/build/outputs/apk/universal/release/` (universal APK for any device)
- Per-ABI APKs (`arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86`) when `--split-per-abi` is used.

> [!IMPORTANT]
> **Signing APKs for Production Distribution**
> Unsigned APKs cannot be installed directly on Android without signing. For local/testing builds, Android requires at least a debug or self-signed release keystore (`keytool -genkeypair`). **Never commit `.jks` / `.keystore` / `keystore.properties` files to Git.** (Already excluded in `.gitignore`.)

---

## 3. Windows (`x86_64`)

1. Install **Visual Studio Build Tools** (Desktop development with C++).
2. Install **WinFsp 2.x** (including developer headers/DLLs) from [winfsp.dev](https://winfsp.dev/).
3. Run:
   ```powershell
   cargo test --workspace
   cargo build --release -p telteldrive-cli
   cargo tauri build
   ```

Note: `crates/telteldrive-fs/build.rs` automatically configures `winfsp::build::winfsp_link_delayload()`.

---

## 4. macOS (`arm64` / `x86_64`)

1. Install Xcode Command Line Tools (`xcode-select --install`).
2. Install macFUSE (or use FSKit backend supported by `fuser 0.23`).
3. Run:
   ```bash
   cargo test --workspace
   cargo tauri build
   ```
