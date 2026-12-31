// pattern: Functional Core
//! Error types shared by the configuration, validation, transport, exchange,
//! and result-budget layers.
//!
//! Redaction property: no variant ever carries credential values, raw response
//! bodies, credential-bearing URLs, or signed links. Free-form fragments that
//! originate from tenant responses pass through [`sanitize_text`] first and
//! are bounded. Messages are lowercase sentence fragments.

/// Rate-limit metadata captured from upstream response headers.
///
/// Header values are retained only in bounded numeric forms; absent headers
/// are `None` and must never be interpreted as an unlimited budget. Names
/// follow the documented Freshservice v2 headers (`X-RateLimit-Total`,
/// `X-RateLimit-Remaining`, `X-RateLimit-Used-CurrentRequest`, `Retry-After`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateLimitInfo {
    pub total: Option<String>,
    pub remaining: Option<String>,
    pub used: Option<String>,
    pub retry_after: Option<String>,
}

impl RateLimitInfo {
    pub fn is_empty(&self) -> bool {
        self.total.is_none()
            && self.remaining.is_none()
            && self.used.is_none()
            && self.retry_after.is_none()
    }
}

/// Which kind of response body hit its size limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyKind {
    Json,
    Binary,
}

impl std::fmt::Display for BodyKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BodyKind::Json => f.write_str("json"),
            BodyKind::Binary => f.write_str("binary"),
        }
    }
}

/// One upstream field-level validation failure, sanitized and bounded.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct FieldError {
    pub field: String,
    pub message: String,
    /// Machine-readable upstream error code, when supplied (HTTP 400 only).
    pub code: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    // Configuration (startup). Fails before serving or networking.
    #[error("missing required environment variable {variable}")]
    MissingEnv { variable: &'static str },

    #[error("invalid FRESHSERVICE_DOMAIN: {reason}")]
    InvalidDomain { reason: String },

    #[error("invalid FRESHSERVICE_API_KEY: {reason}")]
    InvalidApiKey { reason: String },

    #[error("invalid --categories: {reason}")]
    InvalidCategories { reason: String },

    #[error("invalid --workspace-id: {reason}")]
    InvalidWorkspace { reason: String },

    #[error("invalid --attachment-dir: {reason}")]
    InvalidAttachmentDir { reason: String },

    #[error("invalid --max-response-bytes: {reason}")]
    InvalidResponseBudget { reason: String },

    // Tool input validation (caller-supplied values are safe to echo).
    #[error("missing required parameter {name}")]
    MissingParameter { name: &'static str },

    #[error("invalid parameter {name}: {reason}")]
    InvalidParameter { name: &'static str, reason: String },

    // HTTP transport and upstream failures.
    #[error("failed to initialize the HTTP client")]
    ClientInit,

    #[error("failed to connect to or read from the Freshservice API")]
    Connect,

    #[error("failed reading the upstream response body")]
    Body,

    #[error("operation exceeded the per-operation deadline")]
    Timeout,

    #[error(
        "upstream responded with an unexpected redirect (HTTP {status}); redirects are disabled"
    )]
    UnexpectedRedirect { status: u16 },

    #[error("upstream rejected the credentials (HTTP 401)")]
    Unauthorized,

    #[error("upstream denied access (HTTP 403)")]
    Forbidden,

    #[error("not found upstream (HTTP 404): {kind}")]
    NotFound { kind: &'static str },

    #[error("rate limited upstream (HTTP 429){}", rate_limit_suffix(.info))]
    RateLimited { info: Option<RateLimitInfo> },

    #[error("upstream error (HTTP {status})")]
    Upstream { status: u16 },

    /// An item-level upstream rejection (HTTP 400/404/409/422 on a write)
    /// with sanitized validation details.
    #[error("upstream rejected the request (HTTP {status}){}", validation_suffix(.details))]
    ValidationFailed {
        status: u16,
        details: Vec<FieldError>,
    },

    #[error("{kind} response exceeded the {limit_bytes} byte limit")]
    BodyTooLarge { kind: BodyKind, limit_bytes: usize },

    #[error("upstream returned malformed JSON")]
    MalformedJson,

    #[error("unexpected upstream response shape: {detail}")]
    Schema { detail: String },

    // Attachment exchange directory.
    #[error("failed to prepare the attachment exchange directory: {reason}")]
    ExchangeInit { reason: String },

    #[error("rejected unsafe file name in the exchange directory: {name}")]
    ExchangeName { name: String },

    #[error("rejected path outside the exchange directory: {reason}")]
    ExchangeEscape { reason: String },

    #[error("failed to publish an exchange file: {reason}")]
    ExchangePublish { reason: String },

    #[error("failed to read an exchange file: {reason}")]
    ExchangeRead { reason: String },

    #[error("rejected nonregular file in the exchange directory: {name}")]
    ExchangeNotRegular { name: String },

    // Result budget / spill.
    #[error("failed to save the oversized response: {reason}")]
    SpillFailed { reason: String },

    // Attachment download destinations.
    #[error("attachment destination is not allowed: {reason}")]
    DestinationNotAllowed { reason: String },

    #[error("DNS answers for the attachment host were rejected: {reason}")]
    DnsRejected { reason: String },
}

impl Error {
    /// Rate-limit metadata carried by a rate-limited error, if any.
    pub fn rate_limit(&self) -> Option<&RateLimitInfo> {
        match self {
            Error::RateLimited { info } => info.as_ref(),
            _ => None,
        }
    }
}

/// Render rate-limit metadata for the rate-limited error message.
fn rate_limit_suffix(info: &Option<RateLimitInfo>) -> String {
    let Some(info) = info else {
        return String::new();
    };
    let mut detail = String::new();
    let mut part = |label: &str, value: &Option<String>| {
        if let Some(value) = value {
            use std::fmt::Write as _;
            let _ = write!(detail, "; {label}={value}");
        }
    };
    part("total", &info.total);
    part("remaining", &info.remaining);
    part("used", &info.used);
    part("retry_after", &info.retry_after);
    detail
}

/// Render field-level validation details for the validation-failed message.
fn validation_suffix(details: &[FieldError]) -> String {
    if details.is_empty() {
        return String::new();
    }
    let mut rendered = String::new();
    for detail in details.iter().take(8) {
        use std::fmt::Write as _;
        let _ = write!(rendered, "; field {}", detail.field);
        if let Some(code) = &detail.code {
            let _ = write!(rendered, " [{code}]");
        }
        let _ = write!(rendered, ": {}", detail.message);
    }
    rendered
}

/// Sanitize a fragment that originates from tenant content before it may enter
/// an error message: strip control characters and bound the length to at most
/// `max_len` bytes without ever splitting a multibyte character.
pub fn sanitize_text(raw: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_len * 2));
    for ch in raw.chars() {
        if out.len() + ch.len_utf8() > max_len {
            break;
        }
        if ch.is_control() {
            // Control characters are single-byte or wider; a one-byte space
            // replacement never grows the output.
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out.trim().to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_text_strips_control_chars_and_bounds_length() {
        let raw = "validation failed:\n\u{1}status must be set  \t<x>";
        let clean = sanitize_text(raw, 200);
        assert_eq!(clean, "validation failed:  status must be set   <x>");
        let long = "a".repeat(1000);
        let bounded = sanitize_text(&long, 200);
        assert_eq!(bounded.len(), 200);
        // Multibyte characters are never split, whatever their width, and the
        // byte bound never panics on a non-boundary truncation.
        let multibyte = "é".repeat(500);
        let bounded = sanitize_text(&multibyte, 200);
        assert!(bounded.chars().all(|c| c == 'é'));
        assert_eq!(bounded.len(), 200);
        let emoji = "🚀".repeat(500);
        let bounded = sanitize_text(&emoji, 200);
        assert!(bounded.chars().all(|c| c == '🚀'));
        assert_eq!(bounded.len(), 200);
        // Mixed-width text landing exactly on the boundary.
        let mixed = format!("{}é🚀a", "a".repeat(195));
        let bounded = sanitize_text(&mixed, 200);
        assert!(bounded.is_char_boundary(bounded.len()));
        assert!(bounded.len() <= 200);
        // A character that would straddle the bound is dropped whole.
        let mixed = format!("{}é", "a".repeat(199));
        let bounded = sanitize_text(&mixed, 200);
        assert_eq!(bounded, "a".repeat(199));
    }

    #[test]
    fn rate_limit_suffix_renders_only_present_values() {
        let empty = None;
        assert_eq!(rate_limit_suffix(&empty), "");
        let info = Some(RateLimitInfo {
            total: Some("100".to_owned()),
            remaining: None,
            used: None,
            retry_after: Some("30".to_owned()),
        });
        assert_eq!(rate_limit_suffix(&info), "; total=100; retry_after=30");
    }

    #[test]
    fn validation_suffix_renders_bounded_details() {
        assert_eq!(validation_suffix(&[]), "");
        let details = vec![FieldError {
            field: "status".to_owned(),
            message: "is invalid".to_owned(),
            code: Some("invalid_value".to_owned()),
        }];
        assert_eq!(
            validation_suffix(&details),
            "; field status [invalid_value]: is invalid"
        );
    }
}
