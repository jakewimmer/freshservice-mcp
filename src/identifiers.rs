// pattern: Functional Core
//! Identifier and name validation shared by the tool layer and the HTTP
//! client. Every value that becomes part of a URL path, a file name, or a
//! query value passes through one of these validators first.

use crate::error::Error;
use crate::limits::{MAX_ATTACHMENT_NAME_LEN, MAX_ID, MAX_PATH_SEGMENT_LEN};

/// Validate a literal tenant path segment.
///
/// Accepted segments are 1 to 128 characters of ASCII letters, digits,
/// hyphens, and underscores. Dots, separators, percent signs, and everything
/// else are rejected, so a segment can never introduce traversal, an encoded
/// escape, or a second authority into a tenant URL.
pub fn validate_path_segment<'a>(name: &'static str, value: &'a str) -> Result<&'a str, Error> {
    if value.is_empty() {
        return Err(Error::InvalidParameter {
            name,
            reason: "the value must not be empty".to_owned(),
        });
    }
    if value.len() > MAX_PATH_SEGMENT_LEN {
        return Err(Error::InvalidParameter {
            name,
            reason: format!("the value is longer than the {MAX_PATH_SEGMENT_LEN} character limit"),
        });
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(Error::InvalidParameter {
            name,
            reason: format!(
                "{value:?} must contain only ASCII letters, digits, hyphens, and underscores"
            ),
        });
    }
    Ok(value)
}

/// Validate a positive Freshservice integer ID within the JSON-safe range.
pub fn validate_positive_id(name: &'static str, value: u64) -> Result<u64, Error> {
    if value == 0 || value > MAX_ID {
        return Err(Error::InvalidParameter {
            name,
            reason: format!("{value} is outside the supported ID range 1..={MAX_ID}"),
        });
    }
    Ok(value)
}

/// Sanitize an untrusted file name into a single safe path component.
///
/// The result keeps the readable stem and extension of the input, strips
/// directory components and separators, rejects traversal and control
/// characters, truncates to the component limit, and never yields an empty or
/// Windows-reserved name. Callers still generate their own unique final names;
/// this sanitizes the human-readable prefix.
pub fn sanitize_file_name(raw: &str) -> Result<String, Error> {
    if raw.trim().is_empty() {
        return Err(Error::ExchangeName {
            name: String::new(),
        });
    }
    let truncated: String = raw
        .chars()
        .map(|c| if c.is_control() { '_' } else { c })
        .collect();
    // Keep only the final component the caller meant, then drop separators
    // entirely so nothing can carry path syntax.
    let last_component = truncated
        .rsplit(['/', '\\'])
        .find(|part| !part.trim().is_empty())
        .unwrap_or("attachment");
    let mut cleaned: String = last_component
        .chars()
        .map(|c| match c {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '.' | '-' | '_' | '(' | ')' | ' ' => c,
            _ => '_',
        })
        .collect();
    cleaned = cleaned.trim().to_owned();
    // Reject traversal-shaped components outright.
    if cleaned == "." || cleaned == ".." || cleaned.contains("..") {
        return Err(Error::ExchangeName {
            name: crate::error::sanitize_text(raw, 80),
        });
    }
    // Strip leading dots so the result is never hidden or ambiguous.
    let trimmed_leading = cleaned.trim_start_matches('.');
    let mut result = if trimmed_leading.is_empty() {
        "attachment".to_owned()
    } else {
        trimmed_leading.to_owned()
    };
    // Trim trailing dots and spaces, which Windows discards ambiguously.
    let trimmed_end = result.trim_end_matches(['.', ' ']).to_owned();
    if !trimmed_end.is_empty() {
        result = trimmed_end;
    }
    if is_windows_reserved(&result.to_ascii_uppercase()) {
        result = format!("_{result}");
    }
    if result.len() > MAX_ATTACHMENT_NAME_LEN {
        let cut = result
            .char_indices()
            .map(|(i, _)| i)
            .nth(MAX_ATTACHMENT_NAME_LEN)
            .unwrap_or(result.len());
        result.truncate(cut);
    }
    if result.is_empty() {
        return Err(Error::ExchangeName {
            name: crate::error::sanitize_text(raw, 80),
        });
    }
    Ok(result)
}

/// Reserved Windows device names, rejected in every case variant so staged
/// names stay portable across development and deployment hosts.
fn is_windows_reserved(upper: &str) -> bool {
    const RESERVED: [&str; 22] = [
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
        "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    // Windows reserves device names with or without an extension, so the
    // base name before the first dot is what matters.
    let base = upper.split('.').next().unwrap_or(upper);
    RESERVED.contains(&base)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_segments_accept_literal_values_only() {
        assert_eq!(validate_path_segment("id", "12345").unwrap(), "12345");
        assert_eq!(
            validate_path_segment("resource", "service_catalog").unwrap(),
            "service_catalog"
        );
        assert_eq!(validate_path_segment("key", "a-b_C9").unwrap(), "a-b_C9");
        for hostile in [
            "",
            "..",
            ".",
            "a/b",
            "a\\b",
            "%2e",
            "a b",
            "a:b",
            "a@b",
            "a?b",
            "a#b",
            "a.b",
            "ticket\n",
            "ünïcode",
            "a+b",
        ] {
            assert!(
                validate_path_segment("value", hostile).is_err(),
                "expected rejection of {hostile:?}"
            );
        }
        let long = "a".repeat(MAX_PATH_SEGMENT_LEN + 1);
        assert!(validate_path_segment("value", &long).is_err());
    }

    #[test]
    fn positive_ids_bounded() {
        assert_eq!(validate_positive_id("id", 1).unwrap(), 1);
        assert_eq!(validate_positive_id("id", 42).unwrap(), 42);
        assert!(validate_positive_id("id", 0).is_err());
        assert!(validate_positive_id("id", MAX_ID + 1).is_err());
    }

    #[test]
    fn file_names_sanitize_to_safe_components() {
        assert_eq!(sanitize_file_name("report.pdf").unwrap(), "report.pdf");
        assert_eq!(sanitize_file_name("../../etc/passwd").unwrap(), "passwd");
        assert_eq!(sanitize_file_name("..\\..\\win.ini").unwrap(), "win.ini");
        assert_eq!(
            sanitize_file_name("/abs/path/file name (1).txt").unwrap(),
            "file name (1).txt"
        );
        assert_eq!(sanitize_file_name("com1.txt").unwrap(), "_com1.txt");
        assert_eq!(sanitize_file_name("CON").unwrap(), "_CON");
        assert_eq!(sanitize_file_name("hidden.log").unwrap(), "hidden.log");
        // Leading dots are stripped, control characters replaced.
        assert_eq!(sanitize_file_name(".hidden").unwrap(), "hidden");
        assert_eq!(sanitize_file_name("bad\u{1}name").unwrap(), "bad_name");
        // Traversal-shaped names are rejected outright.
        assert!(sanitize_file_name("..").is_err());
        assert!(sanitize_file_name("a..b").is_err());
        assert!(sanitize_file_name("").is_err());
        assert!(sanitize_file_name("   ").is_err());
        // Separator-only names fall back to the neutral stem.
        assert_eq!(sanitize_file_name("///").unwrap(), "attachment");
    }
}
