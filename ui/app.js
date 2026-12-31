"use strict";

// Zero external libraries, zero innerHTML with untrusted data (XSS-safe DOM creation).
const invoke = (cmd, args = {}) => window.__TAURI__.core.invoke(cmd, args);

const $ = (id) => document.getElementById(id);
let currentPath = "/";
let toastTimer = null;

function notify(msg, isError = false) {
  const el = $("toast");
  el.textContent = String(msg);
  el.classList.toggle("error", isError);
  el.classList.remove("hidden");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add("hidden"), 4500);
}

function formatBytes(n) {
  if (!Number.isFinite(n) || n <= 0) return "0 B";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(i === 0 ? 0 : 2)} ${units[i]}`;
}

function showView(viewId) {
  for (const id of ["view-init", "view-recovery-display", "view-unlock", "view-main"]) {
    $(id).classList.toggle("hidden", id !== viewId);
  }
}

async function refreshStatus() {
  try {
    const st = await invoke("get_app_status");
    const vaultPill = $("pill-vault");
    const tgPill = $("pill-tg");

    vaultPill.textContent = st.unlocked
      ? `Vault: Unlocked${st.read_only ? " (RO)" : ""}`
      : st.initialized
        ? "Vault: Locked"
        : "Vault: Not Set Up";
    vaultPill.classList.toggle("pill-ok", st.unlocked);
    vaultPill.classList.toggle("pill-muted", !st.unlocked);

    tgPill.textContent = st.telegram_connected
      ? "Telegram: Connected"
      : "Telegram: Disconnected";
    tgPill.classList.toggle("pill-ok", st.telegram_connected);
    tgPill.classList.toggle("pill-muted", !st.telegram_connected);

    $("btn-lock").classList.toggle("hidden", !st.unlocked);
    $("btn-tg-signout").classList.toggle("hidden", !st.telegram_connected);
    $("trash-count").textContent = String(st.trash_files);

    $("stat-files").textContent = String(st.live_files);
    $("stat-size").textContent = formatBytes(st.total_bytes);
    $("stat-up").textContent = formatBytes(st.uploaded_session_bytes);
    $("stat-down").textContent = formatBytes(st.downloaded_session_bytes);
    $("stat-flood").textContent = String(st.flood_waits_hit);
    $("stat-platform").textContent = st.platform;

    $("setting-profile").value = st.safety_profile;
    $("setting-ro").checked = Boolean(st.read_only);

    if (st.mount_supported) {
      $("mount-hint").textContent =
        "Mounts directly through kernel FUSE (Linux/macOS) or WinFsp (Windows) with zero WebDAV or rclone middleman.";
      $("mount-controls").classList.remove("hidden");
      $("btn-mount").classList.toggle("hidden", Boolean(st.mounted_at));
      $("btn-unmount").classList.toggle("hidden", !st.mounted_at);
      $("mounted-status").textContent = st.mounted_at
        ? `Currently mounted at: ${st.mounted_at}`
        : "Not currently mounted.";
    } else {
      $("mount-hint").textContent =
        "Android/iOS prohibit unrooted FUSE/WinFsp mounts. Use the encrypted Files tab directly.";
      $("mount-controls").classList.add("hidden");
      $("mounted-status").textContent = "";
    }

    if (!st.initialized) {
      showView("view-init");
    } else if (!st.unlocked) {
      $("unlock-fingerprint").textContent = st.key_fingerprint || "—";
      showView("view-unlock");
    } else {
      // Keep recovery kit screen open until user confirms saving it.
      if ($("view-recovery-display").classList.contains("hidden")) {
        showView("view-main");
        await Promise.all([loadDir(currentPath), loadTrash()]);
      }
    }
  } catch (err) {
    notify(err, true);
  }
}

async function loadDir(path) {
  currentPath = path || "/";
  $("current-path").textContent = currentPath;
  const listEl = $("files-list");
  listEl.replaceChildren();

  try {
    const items = await invoke("list_dir", { path: currentPath });
    if (items.length === 0) {
      const empty = document.createElement("p");
      empty.className = "muted";
      empty.textContent = "This folder is empty. Upload an encrypted file or create a folder.";
      listEl.appendChild(empty);
      return;
    }

    for (const item of items) {
      const row = document.createElement("div");
      row.className = "list-item";

      const meta = document.createElement("div");
      meta.className = "item-meta";
      const name = document.createElement("span");
      name.className = "item-name";
      name.textContent = item.kind === "dir" ? `📁 ${item.name}` : `🔒 ${item.name}`;
      const sub = document.createElement("span");
      sub.className = "item-sub";
      sub.textContent =
        item.kind === "dir"
          ? "Encrypted folder"
          : `${formatBytes(item.size)} • ${item.parts} opaque part(s)`;
      meta.appendChild(name);
      meta.appendChild(sub);

      const actions = document.createElement("div");
      actions.className = "item-actions";

      if (item.kind === "dir") {
        const openBtn = makeBtn("Open", "btn btn-secondary btn-sm", () => loadDir(item.path));
        actions.appendChild(openBtn);
      } else {
        const dlBtn = makeBtn("Download", "btn btn-secondary btn-sm", () => handleDownload(item.path));
        const rmBtn = makeBtn("Move to Trash", "btn btn-danger btn-sm", () => handleSoftDelete(item.path));
        actions.appendChild(dlBtn);
        actions.appendChild(rmBtn);
      }

      const mvBtn = makeBtn("Rename", "btn btn-ghost btn-sm", () => handleRename(item.path));
      actions.appendChild(mvBtn);

      row.appendChild(meta);
      row.appendChild(actions);
      listEl.appendChild(row);
    }
  } catch (err) {
    notify(err, true);
  }
}

async function loadTrash() {
  const listEl = $("trash-list");
  listEl.replaceChildren();
  try {
    const items = await invoke("list_trash");
    $("trash-count").textContent = String(items.length);
    if (items.length === 0) {
      const p = document.createElement("p");
      p.className = "muted";
      p.textContent = "Trash is empty.";
      listEl.appendChild(p);
      return;
    }
    for (const item of items) {
      const row = document.createElement("div");
      row.className = "list-item";
      const meta = document.createElement("div");
      meta.className = "item-meta";
      const name = document.createElement("span");
      name.className = "item-name";
      name.textContent = item.original_path;
      const sub = document.createElement("span");
      sub.className = "item-sub";
      sub.textContent = `${formatBytes(item.size)} • ${item.parts} Telegram part(s)`;
      meta.appendChild(name);
      meta.appendChild(sub);

      const actions = document.createElement("div");
      actions.className = "item-actions";
      actions.appendChild(
        makeBtn("Restore", "btn btn-primary btn-sm", async () => {
          try {
            const p = await invoke("restore_trash", { trashId: item.trash_id });
            notify(`Restored to ${p}`);
            await refreshStatus();
          } catch (e) {
            notify(e, true);
          }
        }),
      );
      actions.appendChild(
        makeBtn("Purge Permanently", "btn btn-danger btn-sm", async () => {
          if (!confirm(`PERMANENTLY delete "${item.original_path}" from Telegram? This CANNOT be undone.`)) {
            return;
          }
          if (!confirm("Second confirmation: erase the underlying encrypted Telegram message(s)?")) {
            return;
          }
          try {
            await invoke("purge_trash", { trashId: item.trash_id, confirmed: true });
            notify("Permanently purged.");
            await refreshStatus();
          } catch (e) {
            notify(e, true);
          }
        }),
      );
      row.appendChild(meta);
      row.appendChild(actions);
      listEl.appendChild(row);
    }
  } catch (err) {
    notify(err, true);
  }
}

function makeBtn(label, cls, onClick) {
  const b = document.createElement("button");
  b.type = "button";
  b.className = cls;
  b.textContent = label;
  b.addEventListener("click", onClick);
  return b;
}

async function handleDownload(path) {
  try {
    notify("Decrypting & verifying SHA-256...");
    const res = await invoke("download_file_base64", { virtualPath: path });
    const bin = atob(res.content_base64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    const blob = new Blob([bytes], { type: "application/octet-stream" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = res.filename;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
    notify(`Verified & saved ${res.filename}`);
  } catch (err) {
    notify(err, true);
  }
}

async function handleSoftDelete(path) {
  try {
    await invoke("soft_delete", { path });
    notify(`Moved ${path} to Trash (Telegram data preserved).`);
    await refreshStatus();
  } catch (err) {
    notify(err, true);
  }
}

async function handleRename(src) {
  const dst = prompt("Enter new virtual path:", src);
  if (!dst || dst === src) return;
  try {
    await invoke("rename_entry", { src, dst });
    notify("Renamed (zero re-upload).");
    await loadDir(currentPath);
  } catch (err) {
    notify(err, true);
  }
}

function arrayBufferToBase64(buf) {
  const bytes = new Uint8Array(buf);
  let bin = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

// ---- Wire Events ----

$("form-init").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!$("chk-risks").checked) {
    notify("Please confirm that you understand the risks first.", true);
    return;
  }
  const pw1 = $("init-pw1").value;
  const pw2 = $("init-pw2").value;
  if (pw1 !== pw2) {
    notify("Passwords do not match.", true);
    return;
  }
  try {
    const res = await invoke("init_vault", { password: pw1, acknowledgedRisks: true });
    $("init-pw1").value = "";
    $("init-pw2").value = "";
    $("recovery-kit-output").textContent = res.recovery_kit;
    $("recovery-fingerprint").textContent = res.key_fingerprint;
    showView("view-recovery-display");
  } catch (err) {
    notify(err, true);
  }
});

$("form-restore-kit").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!$("chk-risks").checked) {
    notify("Please check the risk acknowledgment box above first.", true);
    return;
  }
  try {
    const fp = await invoke("restore_vault_from_kit", {
      recoveryKit: $("restore-kit-input").value,
      newPassword: $("restore-kit-pw").value,
      acknowledgedRisks: true,
    });
    $("restore-kit-input").value = "";
    $("restore-kit-pw").value = "";
    notify(`Vault ${fp} restored! Now connect Telegram to pull your files.`);
    await refreshStatus();
  } catch (err) {
    notify(err, true);
  }
});

$("input-import-backup").addEventListener("change", async (e) => {
  const file = e.target.files?.[0];
  e.target.value = "";
  if (!file) return;
  try {
    const buf = await file.arrayBuffer();
    const b64 = arrayBufferToBase64(buf);
    const fp = await invoke("import_vault_backup", { contentBase64: b64 });
    notify(`Backup imported (fingerprint ${fp}). Unlock with your Vault Password.`);
    await refreshStatus();
  } catch (err) {
    notify(err, true);
  }
});

$("btn-export-backup").addEventListener("click", async () => {
  try {
    const res = await invoke("export_vault_backup");
    const bin = atob(res.content_base64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    const blob = new Blob([bytes], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = res.filename;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
    notify(`Saved encrypted backup ${res.filename}`);
  } catch (err) {
    notify(err, true);
  }
});

$("btn-copy-kit").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText($("recovery-kit-output").textContent);
    notify("Recovery Kit copied — store it offline and clear your clipboard.");
  } catch {
    notify("Copy manually from the dashed box above.", true);
  }
});

$("btn-kit-saved").addEventListener("click", async () => {
  $("recovery-kit-output").textContent = "";
  showView("view-main");
  await refreshStatus();
});

$("form-unlock").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await invoke("unlock_vault", { password: $("unlock-pw").value });
    $("unlock-pw").value = "";
    notify("Vault unlocked.");
    await refreshStatus();
  } catch (err) {
    notify(err, true);
  }
});

$("form-recover").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await invoke("recover_vault", {
      recoveryKit: $("recover-kit").value,
      newPassword: $("recover-new-pw").value,
    });
    $("recover-kit").value = "";
    $("recover-new-pw").value = "";
    notify("Password reset! Unlock with your new password.");
    await refreshStatus();
  } catch (err) {
    notify(err, true);
  }
});

$("btn-lock").addEventListener("click", async () => {
  await invoke("lock_vault");
  notify("Vault locked and keys cleared from memory.");
  await refreshStatus();
});

for (const tab of document.querySelectorAll(".tab")) {
  tab.addEventListener("click", () => {
    const target = tab.dataset.tab;
    for (const t of document.querySelectorAll(".tab")) {
      t.classList.toggle("active", t === tab);
    }
    for (const p of document.querySelectorAll(".tab-panel")) {
      p.classList.toggle("hidden", p.id !== `tab-${target}`);
    }
  });
}

$("btn-up").addEventListener("click", () => {
  if (currentPath === "/") return;
  const idx = currentPath.lastIndexOf("/");
  loadDir(idx <= 0 ? "/" : currentPath.slice(0, idx));
});

$("btn-mkdir").addEventListener("click", async () => {
  const name = prompt("New folder name:");
  if (!name) return;
  const full = currentPath === "/" ? `/${name}` : `${currentPath}/${name}`;
  try {
    await invoke("mkdir", { path: full });
    notify(`Created ${full}`);
    await loadDir(currentPath);
  } catch (err) {
    notify(err, true);
  }
});

$("input-upload").addEventListener("change", async (e) => {
  const file = e.target.files?.[0];
  e.target.value = "";
  if (!file) return;
  if (file.size > 64 * 1024 * 1024) {
    notify("In-app upload limit is 64 MiB to protect memory. Use desktop CLI/FUSE mount for larger files.", true);
    return;
  }
  const target = currentPath === "/" ? `/${file.name}` : `${currentPath}/${file.name}`;
  try {
    notify(`Encrypting & uploading ${file.name}...`);
    const buf = await file.arrayBuffer();
    const b64 = arrayBufferToBase64(buf);
    await invoke("upload_file_base64", { virtualPath: target, contentBase64: b64 });
    notify(`Uploaded encrypted ${target}`);
    await refreshStatus();
  } catch (err) {
    notify(err, true);
  }
});

$("btn-sync").addEventListener("click", async () => {
  try {
    const rep = await invoke("sync_now");
    notify(`Synced (gen ${rep.generation}, conflicts preserved: ${rep.conflicts.length})`);
    await refreshStatus();
  } catch (err) {
    notify(err, true);
  }
});

$("btn-fsck").addEventListener("click", async () => {
  try {
    const rep = await invoke("run_fsck");
    const box = $("fsck-output");
    box.classList.remove("hidden");
    box.textContent =
      `FSCK Audit (read-only)\n` +
      `Live files: ${rep.live_files}\n` +
      `Trash files: ${rep.trash_files}\n` +
      `Missing Telegram objects: ${rep.missing_msg_ids.length}\n` +
      `Orphan Telegram objects: ${rep.orphan_msg_ids.length}`;
  } catch (err) {
    notify(err, true);
  }
});

$("form-api").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await invoke("configure_api", {
      apiId: $("api-id").value,
      apiHash: $("api-hash").value,
    });
    $("api-hash").value = "";
    notify("API credentials encrypted and saved.");
    await refreshStatus();
  } catch (err) {
    notify(err, true);
  }
});

$("btn-qr").addEventListener("click", async () => {
  try {
    const res = await invoke("tg_start_qr");
    if (res.status === "authorized") {
      $("qr-container").classList.add("hidden");
      notify("Signed in to Telegram via QR!");
      await refreshStatus();
    } else if (res.status === "needs_2fa") {
      $("form-2fa").classList.remove("hidden");
      notify("Enter your Telegram 2FA cloud password.");
    } else if (res.svg) {
      const box = $("qr-container");
      box.replaceChildren();
      const img = document.createElement("img");
      img.src = res.svg;
      img.alt = "Telegram Login QR Code";
      box.appendChild(img);
      box.classList.remove("hidden");
      notify("Scan the QR code, then tap Generate / Poll QR Code again.");
    }
  } catch (err) {
    notify(err, true);
  }
});

$("form-phone").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await invoke("tg_request_code", { phone: $("tg-phone").value });
    $("form-code").classList.remove("hidden");
    notify("Code requested from Telegram.");
  } catch (err) {
    notify(err, true);
  }
});

$("form-code").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const status = await invoke("tg_submit_code", { code: $("tg-code").value });
    $("tg-code").value = "";
    if (status === "authorized") {
      notify("Signed in to Telegram!");
      await refreshStatus();
    } else {
      $("form-2fa").classList.remove("hidden");
      notify("Enter your Telegram 2FA cloud password.");
    }
  } catch (err) {
    notify(err, true);
  }
});

$("form-2fa").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await invoke("tg_submit_2fa", { password: $("tg-2fa").value });
    $("tg-2fa").value = "";
    $("form-2fa").classList.add("hidden");
    notify("Signed in to Telegram with 2FA!");
    await refreshStatus();
  } catch (err) {
    notify(err, true);
  }
});

$("btn-tg-signout").addEventListener("click", async () => {
  if (!confirm("Sign out of Telegram? Your encrypted vault & files remain safe in your channel.")) return;
  try {
    await invoke("tg_sign_out");
    notify("Signed out.");
    await refreshStatus();
  } catch (err) {
    notify(err, true);
  }
});

$("form-settings").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await invoke("update_settings", {
      settings: {
        safety_profile: $("setting-profile").value,
        read_only: $("setting-ro").checked,
      },
    });
    notify("Safety settings saved.");
    await refreshStatus();
  } catch (err) {
    notify(err, true);
  }
});

$("btn-mount").addEventListener("click", async () => {
  const mp = $("mount-path").value.trim();
  if (!mp) {
    notify("Enter a mount directory or Windows drive letter.", true);
    return;
  }
  try {
    const mounted = await invoke("mount_virtual_drive", { mountpoint: mp });
    notify(`Mounted encrypted drive at ${mounted}`);
    await refreshStatus();
  } catch (err) {
    notify(err, true);
  }
});

$("btn-unmount").addEventListener("click", async () => {
  try {
    await invoke("unmount_virtual_drive");
    notify("Drive unmounted and encrypted index saved.");
    await refreshStatus();
  } catch (err) {
    notify(err, true);
  }
});

refreshStatus();
