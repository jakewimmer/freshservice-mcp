// pattern: Functional Core
//! Centralized sanitization of tool outputs, mutation receipts, spill
//! payloads, and error fragments.
//!
//! One pure entry point, [`value`], walks a JSON tree and applies two rule
//! families:
//!
//! 1. Removal: object fields named `attachment_url` and `cloud_files` are
//!    removed wherever they appear (any nesting, inside arrays), with all
//!    unrelated sibling content preserved. Removal is by key at each object
//!    level, so a nested object also named `attachment_url` under a removed
//!    parent disappears whole, deterministically.
//! 2. Redaction, applied to every string value anywhere in the tree:
//!    - Any http(s) URL bearing a recognized signature or token marker is
//!      replaced with `[redacted-url]`. The marker list
//!      ([`SIGNED_URL_MARKERS`]) is explicit and bounded; there is no
//!      heuristic "looks secret" detection, and a URL without a listed
//!      marker (for example `https://example.com/a.png`) passes through
//!      unchanged.
//!    - Every occurrence of the configured API key or of the full Basic
//!      authorization header value is replaced with `[redacted]`
//!      (case-sensitive substring replacement; the key is case-sensitive
//!      material).
//!
//! URL detection covers plain URLs, URLs embedded in HTML text and
//! attributes (`href="..."`, `src="..."`, `url(...)`, bare links in text),
//! query separators escaped once as an HTML entity (`&amp;`), and URLs
//! percent-encoded exactly once (`https%3A%2F%2F...`). Documented limits,
//! by design: multiple encoding layers, HTML entities escaped more than
//! once, and URLs nested inside another URL's query parameters without a
//! marker on the outer query are not detected.
//!
//! Binary payloads (attachment bytes) never pass through this module; only
//! JSON values and text fragments do. Secret material is supplied
//! explicitly through [`Secrets`]; no function here reads configuration or
//! the environment, and none of them is ever given the secret material to
//! log or echo.

use serde_json::Value;

/// Replacement for a redacted signed or credential-bearing URL.
pub(crate) const REDACTED_URL: &str = "[redacted-url]";

/// Replacement for a redacted secret-equivalent.
const REDACTED_SECRET: &str = "[redacted]";

/// Query parameter names, compared case-insensitively, that mark an http(s)
/// URL as signed or credential-bearing.
///
/// The list is explicit, bounded, and deliberately conservative in both
/// directions: extending it is a documented decision that must update the
/// documenting test, and no heuristic "looks secret" detection exists
/// anywhere in this module.
///
/// - `x-amz-signature`, `x-amz-credential`, `x-amz-security-token`: AWS
///   SigV4 presigned URLs and temporary credentials.
/// - `signature`, `sig`, `token`, `access_token`: common signed-link and
///   bearer-token schemes.
/// - `key`, `sas`, `se`: Azure SAS tokens and credential-bearing `key=`
///   parameters. `key` is included knowing it can over-redact a plain URL
///   that happens to carry a `key` parameter; missing a credential is the
///   worse failure mode.
pub(crate) const SIGNED_URL_MARKERS: [&str; 10] = [
    "x-amz-signature",
    "x-amz-credential",
    "x-amz-security-token",
    "signature",
    "sig",
    "token",
    "access_token",
    "key",
    "sas",
    "se",
];

/// The secret material a sanitizer run redacts from outputs.
///
/// Built once from the configured API key; the Basic header value is
/// precomputed here so every sanitizing layer redacts the identical string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Secrets {
    api_key: String,
    basic_header: String,
}

impl Secrets {
    /// Build from the configured API key: the Freshservice v2 scheme uses
    /// the key as the Basic username with a fixed "X" password.
    pub fn from_api_key(api_key: &str) -> Self {
        use base64::Engine as _;
        let credentials = format!("{api_key}:X");
        let encoded = base64::engine::general_purpose::STANDARD.encode(credentials);
        Self {
            api_key: api_key.to_owned(),
            basic_header: format!("Basic {encoded}"),
        }
    }

    /// The configured API key value.
    pub fn api_key(&self) -> &str {
        &self.api_key
    }

    /// The full Basic authorization header value ("Basic <base64>").
    pub fn basic_header(&self) -> &str {
        &self.basic_header
    }
}

/// Sanitize one externally rendered diagnostic, including URLs and configured secrets.
pub fn text(raw: &str, secrets: &Secrets) -> String {
    crate::error::sanitize_text(&redact(raw, secrets), crate::limits::MAX_SANITIZED_TEXT)
}

/// Sanitize one JSON value in place: remove signed-link fields, then redact
/// marker-bearing URLs and secret material in every string value.
pub fn value(target: &mut Value, secrets: &Secrets) {
    match target {
        Value::Object(map) => {
            map.remove("attachment_url");
            map.remove("cloud_files");
            for (_, child) in map.iter_mut() {
                value(child, secrets);
            }
        }
        Value::Array(items) => {
            for item in items {
                value(item, secrets);
            }
        }
        Value::String(text) => {
            *text = redact(text, secrets);
        }
        _ => {}
    }
}

/// Redact one string: marker-bearing URLs become `[redacted-url]`, then
/// secret material becomes `[redacted]`.
fn redact(raw: &str, secrets: &Secrets) -> String {
    let without_urls = redact_signed_urls(raw);
    let without_key = replace_secret(&without_urls, secrets.api_key());
    replace_secret(&without_key, secrets.basic_header())
}

/// Replace every case-sensitive occurrence of one secret with
/// `[redacted]`; empty secret material never matches.
fn replace_secret(text: &str, secret: &str) -> String {
    if secret.is_empty() || !text.contains(secret) {
        text.to_owned()
    } else {
        text.replace(secret, REDACTED_SECRET)
    }
}

/// Marker-only URL redaction for one text fragment (used by the error
/// paths): every embedded http(s) URL, including HTML-attribute and
/// once-percent-encoded forms, that bears a listed marker is replaced with
/// `[redacted-url]`. Secret material is not touched here.
pub(crate) fn redact_signed_urls(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut position = 0;
    while position < raw.len() {
        if let Some(end) = url_end(raw, position) {
            let candidate = &raw[position..end];
            if url_bears_marker(candidate) {
                out.push_str(REDACTED_URL);
            } else {
                out.push_str(candidate);
            }
            position = end;
        } else {
            let step = raw[position..]
                .chars()
                .next()
                .expect("a char starts at a char boundary")
                .len_utf8();
            out.push_str(&raw[position..position + step]);
            position += step;
        }
    }
    out
}

/// Characters that terminate a URL substring in free text, HTML
/// attributes, and `url(...)` contexts.
fn is_url_delimiter(ch: char) -> bool {
    ch.is_whitespace() || matches!(ch, '"' | '\'' | '<' | '>' | ')')
}

/// If a plain or once-percent-encoded http(s) URL starts at byte
/// `position`, return the index just past its end.
fn url_end(raw: &str, position: usize) -> Option<usize> {
    let after_prefix = position + scheme_prefix_len(raw, position)?;
    let mut end = after_prefix;
    for ch in raw[after_prefix..].chars() {
        if is_url_delimiter(ch) {
            break;
        }
        end += ch.len_utf8();
    }
    Some(end)
}

/// Length of the URL prefix at `position`: "http(s)://" or its
/// exactly-once percent-encoded form, in any letter case.
fn scheme_prefix_len(raw: &str, position: usize) -> Option<usize> {
    let after_scheme = match_prefix_ci(raw, position, "https")
        .or_else(|| match_prefix_ci(raw, position, "http"))?;
    let scheme_len = after_scheme - position;
    if match_prefix_ci(raw, after_scheme, "://").is_some() {
        return Some(scheme_len + 3);
    }
    encoded_delimiter_len(raw, after_scheme).map(|len| scheme_len + len)
}

/// Length of the once-percent-encoded "://" form ("%3a%2f%2f", any hex
/// case) starting at `position`.
fn encoded_delimiter_len(raw: &str, position: usize) -> Option<usize> {
    const ENCODED: &[u8] = b"%3a%2f%2f";
    raw.as_bytes()
        .get(position..position + ENCODED.len())
        .filter(|chunk| chunk.eq_ignore_ascii_case(ENCODED))
        .map(|_| ENCODED.len())
}

/// Case-insensitive ASCII prefix match returning the end offset.
fn match_prefix_ci(raw: &str, at: usize, prefix: &str) -> Option<usize> {
    let bytes = prefix.as_bytes();
    raw.as_bytes()
        .get(at..at + bytes.len())
        .filter(|chunk| chunk.eq_ignore_ascii_case(bytes))
        .map(|_| at + bytes.len())
}

/// Whether one URL candidate (plain or once-percent-encoded) carries a
/// listed marker in its query string.
fn url_bears_marker(candidate: &str) -> bool {
    // An encoded candidate carries no literal "://"; decode exactly one
    // layer before analyzing the query. The decoded text is used only for
    // marker analysis, never echoed.
    let decoded;
    let analyzed = if candidate.contains("://") {
        candidate
    } else {
        decoded = percent_decode_once(candidate);
        decoded.as_str()
    };
    analyzed
        .find('?')
        .is_some_and(|query_at| query_bears_marker(&analyzed[query_at + 1..]))
}

/// Whether any `name=value` pair of a query string names a listed marker.
/// Pairs are separated by `&` or by a once-HTML-escaped `&amp;`.
fn query_bears_marker(query: &str) -> bool {
    query.split('&').any(|piece| {
        let piece = strip_html_escape(piece);
        let name = piece.split('=').next().unwrap_or("");
        let lowered = name.to_ascii_lowercase();
        SIGNED_URL_MARKERS.contains(&lowered.as_str())
    })
}

/// Strip one HTML-escape layer ("amp;", any case) left by splitting an
/// `&amp;`-separated query.
fn strip_html_escape(piece: &str) -> &str {
    const ESCAPE: &[u8] = b"amp;";
    if piece
        .as_bytes()
        .get(..ESCAPE.len())
        .is_some_and(|chunk| chunk.eq_ignore_ascii_case(ESCAPE))
    {
        &piece[ESCAPE.len()..]
    } else {
        piece
    }
}

/// Decode `%XX` sequences once, leaving anything else (including invalid
/// escapes and multibyte UTF-8) untouched. Decoding is byte-oriented: the
/// result is used only for marker analysis, never echoed.
fn percent_decode_once(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && let (Some(high), Some(low)) = (
                bytes.get(index + 1).and_then(|byte| hex_value(*byte)),
                bytes.get(index + 2).and_then(|byte| hex_value(*byte)),
            )
        {
            out.push((high << 4 | low) as char);
            index += 3;
        } else {
            let step = raw[index..]
                .chars()
                .next()
                .expect("a char starts at a char boundary")
                .len_utf8();
            out.push_str(&raw[index..index + step]);
            index += step;
        }
    }
    out
}

/// Hex digit value of one ASCII byte.
fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn secrets() -> Secrets {
        Secrets::from_api_key("synthetic-key")
    }

    #[test]
    fn basic_header_is_precomputed_from_the_key() {
        let material = secrets();
        assert_eq!(material.api_key(), "synthetic-key");
        // base64("synthetic-key:X"), computed independently of the module.
        assert_eq!(material.basic_header(), "Basic c3ludGhldGljLWtleTpY");
    }

    #[test]
    fn removed_fields_disappear_wherever_they_appear() {
        let mut document = json!({
            "ticket": {
                "id": 7,
                "attachments": [
                    {"id": 1, "name": "a.png", "attachment_url": "https://s3.amazonaws.com/signed?sig=1"},
                    {"id": 2, "name": "b.png", "attachment_url": "https://s3.amazonaws.com/signed2"}
                ],
                "cloud_files": [{"url": "https://dropbox.example/x"}],
                "conversation": {"attachments": [{"id": 3, "attachment_url": "https://s3/x"}]}
            }
        });
        value(&mut document, &secrets());
        let attachments = document["ticket"]["attachments"].as_array().unwrap();
        assert!(
            attachments
                .iter()
                .all(|a| a.get("attachment_url").is_none())
        );
        // Unrelated sibling content survives.
        assert_eq!(attachments[0]["name"], json!("a.png"));
        assert_eq!(document["ticket"]["id"], json!(7));
        assert!(document["ticket"].get("cloud_files").is_none());
        assert!(
            document["ticket"]["conversation"]["attachments"][0]
                .get("attachment_url")
                .is_none()
        );
    }

    #[test]
    fn key_collision_removal_is_deterministic() {
        // A nested object also named attachment_url under a removed parent
        // disappears whole: removal is by key at each object level.
        let mut document = json!({
            "attachment_url": {
                "id": 9,
                "attachment_url": "https://s3/inner",
                "note": "gone with the parent"
            },
            "survivor": {"attachment_url": "https://s3/other", "id": 4}
        });
        value(&mut document, &secrets());
        assert!(document.get("attachment_url").is_none());
        assert!(document["survivor"].get("attachment_url").is_none());
        assert_eq!(document["survivor"]["id"], json!(4));
    }

    #[test]
    fn signed_url_under_an_arbitrary_key_is_redacted_and_siblings_survive() {
        let mut document = json!({
            "mirror_url": "https://s3.amazonaws.com/bucket/obj?X-Amz-Signature=abc&X-Amz-Expires=600",
            "subject": "kept",
            "nested": [
                "https://cdn.example.com/file.png?sig=zz",
                "https://example.com/plain.png"
            ]
        });
        value(&mut document, &secrets());
        assert_eq!(document["mirror_url"], json!("[redacted-url]"));
        assert_eq!(document["subject"], json!("kept"));
        assert_eq!(document["nested"][0], json!("[redacted-url]"));
        // A URL without a listed marker stays.
        assert_eq!(
            document["nested"][1],
            json!("https://example.com/plain.png")
        );
    }

    #[test]
    fn plain_unsigned_urls_and_queries_without_markers_stay() {
        let mut document = json!({
            "link": "https://example.com/a.png",
            "paged": "https://example.com/list?page=2&per_page=30",
            "bare": "https://example.com",
            "empty": "",
            "number": 5,
            "flag": true,
            "nothing": null
        });
        let original = document.clone();
        value(&mut document, &secrets());
        assert_eq!(document, original);
    }

    #[test]
    fn html_attributes_and_escaped_separators_are_redacted_in_place() {
        let html = "<p>See <a href=\"https://cdn.example.com/x?token=secret&amp;user=1\">the file</a> \
                    and <img src=\"https://cdn.example.com/y.png?X-Amz-Signature=abc\"> \
                    <span style=\"background: url(https://cdn.example.com/z?sig=1)\">bg</span> \
                    plain https://cdn.example.com/w?access_token=t in text.</p>";
        let mut document = json!({"description": html, "subject": "kept"});
        value(&mut document, &secrets());
        let clean = document["description"].as_str().unwrap();
        assert!(!clean.contains("://"), "no URL may survive: {clean}");
        assert!(
            clean.contains("[redacted-url]"),
            "marker URLs must be replaced in place: {clean}"
        );
        // The surrounding HTML structure and unrelated text survive.
        assert!(clean.contains("<a href=\"[redacted-url]\">the file</a>"));
        assert!(clean.contains("url([redacted-url])"));
        assert!(clean.contains("plain [redacted-url] in text."));
        assert!(clean.contains("user=1") || clean.contains("[redacted-url]"));
        assert_eq!(document["subject"], json!("kept"));
    }

    #[test]
    fn once_percent_encoded_urls_are_redacted_whole_and_embedded() {
        let mut document = json!({
            "redirect": "https%3A%2F%2Fs3.amazonaws.com%2Fbucket%2Fobj%3FX-Amz-Signature%3Dabc",
            "note": "see https%3A%2F%2Fcdn.example.com%2Ffile%3Fsig%3D1 for detail",
            "encoded_plain": "https%3A%2F%2Fexample.com%2Fplain.png"
        });
        value(&mut document, &secrets());
        assert_eq!(document["redirect"], json!("[redacted-url]"));
        assert_eq!(document["note"], json!("see [redacted-url] for detail"));
        // An encoded URL without a marker stays.
        assert_eq!(
            document["encoded_plain"],
            json!("https%3A%2F%2Fexample.com%2Fplain.png")
        );
    }

    #[test]
    fn doubly_encoded_urls_are_documented_as_undetected() {
        // Two encoding layers are beyond the documented detection limit:
        // the sanitizer must not claim coverage it does not have.
        let mut document = json!("https%253A%252F%252Fs3.amazonaws.com%252Fobj%253Fsig%253D1");
        let original = document.clone();
        value(&mut document, &secrets());
        assert_eq!(document, original);
    }

    #[test]
    fn api_key_and_basic_header_are_redacted_case_sensitively() {
        let material = secrets();
        let mut document = json!({
            "echo": "auth failed for key synthetic-key at 10:00",
            "header": format!("sent Authorization: {}", material.basic_header()),
            "case": "SYNTHETIC-KEY stays: the key is case-sensitive material",
            "nested": [format!("{} twice", material.basic_header())]
        });
        value(&mut document, &material);
        assert_eq!(
            document["echo"],
            json!("auth failed for key [redacted] at 10:00")
        );
        assert_eq!(document["header"], json!("sent Authorization: [redacted]"));
        assert_eq!(
            document["case"],
            json!("SYNTHETIC-KEY stays: the key is case-sensitive material")
        );
        assert_eq!(document["nested"][0], json!("[redacted] twice"));
    }

    #[test]
    fn every_listed_marker_triggers_redaction() {
        for marker in SIGNED_URL_MARKERS {
            let url = format!("https://example.com/path?{marker}=value");
            let mut document = Value::String(url);
            value(&mut document, &secrets());
            assert_eq!(
                document,
                Value::String(REDACTED_URL.to_owned()),
                "marker {marker:?} must redact"
            );
            // Case-insensitive parameter names.
            let url = format!("https://example.com/path?{}=value", marker.to_uppercase());
            let mut document = Value::String(url);
            value(&mut document, &secrets());
            assert_eq!(
                document,
                Value::String(REDACTED_URL.to_owned()),
                "marker {marker:?} must redact case-insensitively"
            );
        }
    }

    #[test]
    fn the_marker_list_is_explicit_and_bounded() {
        // This test is the documentation of the list: adding or removing a
        // marker is a deliberate decision that must touch this test.
        assert_eq!(
            SIGNED_URL_MARKERS,
            [
                "x-amz-signature",
                "x-amz-credential",
                "x-amz-security-token",
                "signature",
                "sig",
                "token",
                "access_token",
                "key",
                "sas",
                "se",
            ]
        );
    }

    #[test]
    fn marker_urls_in_mixed_text_keep_surrounding_content() {
        let mut document = json!("before https://a.example/x?se=2027-01-01&sig=q after");
        value(&mut document, &secrets());
        assert_eq!(document, json!("before [redacted-url] after"));
    }

    #[test]
    fn sanitization_is_idempotent() {
        let mut document = json!({
            "attachment_url": "https://s3/x",
            "cloud_files": [],
            "mirror_url": "https://s3/y?sig=1",
            "note": "see https%3A%2F%2Fz.example%2Ff%3Ftoken%3D1",
            "keep": "https://plain.example/a.png"
        });
        value(&mut document, &secrets());
        let once = document.clone();
        value(&mut document, &secrets());
        assert_eq!(document, once);
    }
}
