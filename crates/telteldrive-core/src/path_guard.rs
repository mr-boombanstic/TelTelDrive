//! Strict virtual path sanitization to prevent path traversal, null-byte injection,
//! Windows reserved device name collisions, and control-character spoofing.

use thiserror::Error;

const MAX_PATH_BYTES: usize = 4096;
const MAX_COMPONENT_BYTES: usize = 255;

const WINDOWS_RESERVED: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PathError {
    #[error("Path contains a null byte")]
    NullByte,
    #[error("Path contains an unsafe control character")]
    ControlChar,
    #[error("Path contains parent-directory traversal ('..')")]
    Traversal,
    #[error("Path exceeds maximum allowed length ({MAX_PATH_BYTES} bytes)")]
    TooLong,
    #[error("Path component exceeds 255 bytes: '{0}'")]
    ComponentTooLong(String),
    #[error("Path component uses a reserved device name: '{0}'")]
    ReservedName(String),
    #[error("Path component ends with a trailing space or dot: '{0}'")]
    TrailingInvalid(String),
}

/// Normalizes and validates a virtual POSIX-style path inside the TelTelDrive index.
///
/// - Rejects `\0`, ASCII control chars (`< 0x20`, `0x7F`), `..`, reserved Windows device names.
/// - Converts `\` separators to `/` (defensive against Windows/mixed-client inputs).
/// - Collapses duplicate slashes and `.` segments.
/// - Always returns `"/"` for root or `"/a/b/c"` with no trailing slash.
pub fn sanitize_virtual_path(raw: &str) -> Result<String, PathError> {
    if raw.len() > MAX_PATH_BYTES {
        return Err(PathError::TooLong);
    }
    if raw.contains('\0') {
        return Err(PathError::NullByte);
    }
    if raw.chars().any(|c| (c as u32) < 0x20 || c == '\x7f') {
        return Err(PathError::ControlChar);
    }

    let unified = raw.replace('\\', "/");
    let mut parts = Vec::new();
    for seg in unified.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(PathError::Traversal);
        }
        if seg.len() > MAX_COMPONENT_BYTES {
            return Err(PathError::ComponentTooLong(seg.chars().take(32).collect()));
        }
        if seg.ends_with(' ') || seg.ends_with('.') {
            return Err(PathError::TrailingInvalid(seg.to_string()));
        }
        // Check Windows reserved device names (e.g. "CON", "con.txt", "NUL.tar.gz").
        let stem = seg.split('.').next().unwrap_or(seg).to_ascii_uppercase();
        if WINDOWS_RESERVED.contains(&stem.as_str()) {
            return Err(PathError::ReservedName(seg.to_string()));
        }
        parts.push(seg);
    }

    if parts.is_empty() {
        Ok("/".to_string())
    } else {
        Ok(format!("/{}", parts.join("/")))
    }
}

/// Validates a single filename component (no `/` or `\` allowed).
pub fn sanitize_component(name: &str) -> Result<String, PathError> {
    if name.contains('/') || name.contains('\\') {
        return Err(PathError::Traversal);
    }
    let normalized = sanitize_virtual_path(name)?;
    if normalized == "/" {
        return Err(PathError::TrailingInvalid(name.to_string()));
    }
    Ok(normalized.trim_start_matches('/').to_string())
}

/// Returns the parent directory of a normalized virtual path (`parent_path("/a/b") == "/a"`, `parent_path("/") == "/"`).
pub fn parent_path(normalized: &str) -> String {
    let trimmed = normalized.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "/" {
        return "/".to_string();
    }
    match trimmed.rfind('/') {
        Some(0) | None => "/".to_string(),
        Some(idx) => trimmed[..idx].to_string(),
    }
}

/// Returns the basename of a normalized virtual path (`base_name("/a/b.txt") == "b.txt"`, `base_name("/") == ""`).
pub fn base_name(normalized: &str) -> &str {
    let trimmed = normalized.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "/" {
        return "";
    }
    match trimmed.rfind('/') {
        Some(idx) => &trimmed[idx + 1..],
        None => trimmed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_valid_paths() {
        assert_eq!(sanitize_virtual_path("").unwrap(), "/");
        assert_eq!(sanitize_virtual_path("/").unwrap(), "/");
        assert_eq!(
            sanitize_virtual_path("//docs///notes.txt").unwrap(),
            "/docs/notes.txt"
        );
        assert_eq!(
            sanitize_virtual_path("photos\\2026\\pic.jpg").unwrap(),
            "/photos/2026/pic.jpg"
        );
        assert_eq!(sanitize_virtual_path("/./a/./b/").unwrap(), "/a/b");
    }

    #[test]
    fn rejects_dangerous_paths() {
        assert_eq!(sanitize_virtual_path("/a/../b"), Err(PathError::Traversal));
        assert_eq!(
            sanitize_virtual_path("..\\secret"),
            Err(PathError::Traversal)
        );
        assert_eq!(sanitize_virtual_path("/a\0b"), Err(PathError::NullByte));
        assert_eq!(sanitize_virtual_path("/a\nb"), Err(PathError::ControlChar));
        assert_eq!(
            sanitize_virtual_path("/docs/CON.txt"),
            Err(PathError::ReservedName("CON.txt".into()))
        );
        assert_eq!(
            sanitize_virtual_path("/docs/nul"),
            Err(PathError::ReservedName("nul".into()))
        );
        assert_eq!(
            sanitize_virtual_path("/docs/bad."),
            Err(PathError::TrailingInvalid("bad.".into()))
        );
    }

    #[test]
    fn parent_and_base_work() {
        assert_eq!(parent_path("/"), "/");
        assert_eq!(parent_path("/a"), "/");
        assert_eq!(parent_path("/a/b/c.txt"), "/a/b");
        assert_eq!(base_name("/a/b/c.txt"), "c.txt");
        assert_eq!(base_name("/"), "");
    }
}
