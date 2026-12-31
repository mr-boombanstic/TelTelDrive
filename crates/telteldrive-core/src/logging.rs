//! Redacted secret wrapper and log-line sanitizer to ensure credentials,
//! session strings, API hashes, phone numbers, and keys never leak into logs.

use std::fmt;

/// Wrapper that suppresses accidental secret formatting via `Debug` or `Display`.
#[derive(Clone, PartialEq, Eq)]
pub struct Redacted<T>(pub T);

impl<T> fmt::Debug for Redacted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl<T> fmt::Display for Redacted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Scrubs likely secrets (32-char hex API hashes, bearer tokens, long digit sequences
/// resembling phone numbers, and Recovery Kits) from a log line before persistence.
pub fn sanitize_log_line(line: &str) -> String {
    let mut out = line.to_string();

    // Redact Recovery Kit strings if accidentally included.
    if let Some(pos) = out.find("TTD1-") {
        out.replace_range(pos.., "TTD1-[REDACTED-RECOVERY-KIT]");
    }

    // Redact Bearer tokens.
    let lower = out.to_ascii_lowercase();
    if let Some(pos) = lower.find("bearer ") {
        let start = pos + 7;
        let end = out[start..]
            .find(|c: char| c.is_whitespace())
            .map(|rel| start + rel)
            .unwrap_or(out.len());
        out.replace_range(start..end, "[REDACTED]");
    }

    // Redact 32+ char hex tokens (API hashes, raw keys, file salts) and phone numbers,
    // including inside `key=value` pairs.
    let mut result = Vec::new();
    for word in out.split_whitespace() {
        if let Some((k, v)) = word.split_once('=') {
            let clean_v = sanitize_token(v);
            result.push(format!("{k}={clean_v}"));
        } else {
            result.push(sanitize_token(word));
        }
    }
    result.join(" ")
}

fn sanitize_token(word: &str) -> String {
    let trimmed =
        word.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | ':' | '(' | ')'));
    if trimmed.len() >= 32 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        "[REDACTED-HEX]".to_string()
    } else if trimmed.starts_with('+')
        && trimmed.len() >= 8
        && trimmed[1..].chars().all(|c| c.is_ascii_digit())
    {
        "[REDACTED-PHONE]".to_string()
    } else {
        word.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_sensitive_tokens() {
        let raw =
            "Connecting hash=0123456789abcdef0123456789abcdef phone +919876543210 bearer abcdef";
        let clean = sanitize_log_line(raw);
        assert!(!clean.contains("9876543210"));
        assert!(!clean.contains("abcdef"));
        assert!(clean.contains("[REDACTED-PHONE]"));
        assert!(clean.contains("[REDACTED]"));
    }

    #[test]
    fn redacts_recovery_kit_and_wrapper() {
        assert_eq!(format!("{:?}", Redacted("secret")), "[REDACTED]");
        let clean = sanitize_log_line("kit is TTD1-ABCD-EFGH-IJKL");
        assert!(!clean.contains("ABCD"));
        assert!(clean.contains("TTD1-[REDACTED-RECOVERY-KIT]"));
    }
}
