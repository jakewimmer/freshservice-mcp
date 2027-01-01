// pattern: Imperative Shell
//! Bounded HTTP transport for the fixed Freshservice v2 tenant surface.
//!
//! Every request targets the fixed `https://<tenant>/api/v2` origin built at
//! startup from the validated domain. Redirects and proxies are disabled so
//! tenant credentials can never leave the origin. Response bodies are streamed
//! under hard size limits, every operation runs under a total deadline with a
//! bounded connection count, and all failures are categorized without raw
//! bodies, credentials, or credential-bearing URLs.

use std::sync::Arc;
use std::time::Duration;

use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue};
use reqwest::redirect::Policy;
use reqwest::{Client, Method, RequestBuilder, Response, Url};
use serde_json::Value;
use tokio::sync::Semaphore;

use crate::config::Config;
use crate::error::{Error, FieldError, RateLimitInfo, sanitize_text};
use crate::identifiers::validate_path_segment;
use crate::limits::{
    BINARY_AGGREGATE_LIMIT, CONNECT_TIMEOUT, JSON_BODY_LIMIT, MAX_FILTER_QUERY_LEN,
    OPERATION_DEADLINE,
};

/// One completed upstream response: status, optional parsed JSON body, rate
/// limit metadata when the upstream supplied it, and a marker for why no
/// parsed data is available when the status was still received (malformed,
/// oversized, truncated, or stalled body). For mutations a received status is
/// definitive; the marker reports the data problem without turning a
/// confirmed write into an error.
#[derive(Debug, Clone)]
pub struct ApiResponse {
    pub status: u16,
    pub value: Option<Value>,
    pub rate_limit: Option<RateLimitInfo>,
    pub data_unavailable: Option<&'static str>,
    /// Whether the documented Link response header advertised rel="next".
    /// Only the boolean fact is retained; the header's target URL is never
    /// kept, surfaced, or fetched.
    pub link_next: bool,
}

impl ApiResponse {
    /// True when the status is a definitive item-level rejection (4xx) that a
    /// batch may record and continue past.
    pub fn is_item_level_rejection(&self) -> bool {
        (400..500).contains(&self.status)
    }
}

/// One completed tenant attachment fetch.
#[derive(Debug, Clone)]
pub struct AttachmentFetch {
    pub status: u16,
    /// Location header of a redirect response, for manual destination
    /// validation. Never logged.
    pub location: Option<String>,
    pub bytes: Option<Vec<u8>>,
}

pub struct TenantClient {
    http: Client,
    api_base: Url,
    auth_header: HeaderValue,
    secrets: crate::sanitize::Secrets,
    deadline: Duration,
    json_limit: usize,
    transfers: Arc<Semaphore>,
}

impl TenantClient {
    /// Build a client against the fixed production origin from configuration.
    pub fn new(config: &Config) -> Result<Self, Error> {
        Self::build(
            api_base_url(config.origin()),
            config.api_key(),
            OPERATION_DEADLINE,
            JSON_BODY_LIMIT,
        )
    }

    /// Build a client against an explicit API base URL and deadline.
    ///
    /// Intended for loopback HTTP test doubles only. The production entry
    /// point never selects a base URL and never overrides the deadline.
    #[doc(hidden)]
    pub fn new_for_testing(
        api_base: Url,
        api_key: &str,
        deadline: Duration,
        json_limit: usize,
    ) -> Result<Self, Error> {
        Self::build(api_base, api_key, deadline, json_limit)
    }

    /// Build a test-only client with reqwest's default pooling behavior.
    #[doc(hidden)]
    pub fn new_for_testing_with_pool(
        api_base: Url,
        api_key: &str,
        deadline: Duration,
        json_limit: usize,
    ) -> Result<Self, Error> {
        Self::build_with_http(
            api_base,
            api_key,
            deadline,
            json_limit,
            client_builder_with_pool()
                .build()
                .map_err(|_| Error::ClientInit)?,
        )
    }

    /// Expose the fixed API base for verification; it contains no credentials.
    #[doc(hidden)]
    pub fn api_base(&self) -> &Url {
        &self.api_base
    }

    /// The secret material this client was built with (API key and the
    /// precomputed Basic header value), for output sanitization. Never
    /// logged or echoed by this module.
    pub(crate) fn secrets(&self) -> &crate::sanitize::Secrets {
        &self.secrets
    }

    fn build(
        api_base: Url,
        api_key: &str,
        deadline: Duration,
        json_limit: usize,
    ) -> Result<Self, Error> {
        let http = client_builder().build().map_err(|_| Error::ClientInit)?;
        Self::build_with_http(api_base, api_key, deadline, json_limit, http)
    }

    fn build_with_http(
        api_base: Url,
        api_key: &str,
        deadline: Duration,
        json_limit: usize,
        http: Client,
    ) -> Result<Self, Error> {
        // Basic auth with the API key as username and a fixed "X" password,
        // per the Freshservice v2 scheme, precomputed once by the
        // sanitization module (the single construction site) and attached
        // per request; never logged or echoed.
        let secrets = crate::sanitize::Secrets::from_api_key(api_key);
        let auth_header =
            HeaderValue::from_str(secrets.basic_header()).map_err(|_| Error::ClientInit)?;
        Ok(Self {
            http,
            api_base,
            auth_header,
            secrets,
            deadline,
            json_limit,
            transfers: Arc::new(Semaphore::new(crate::limits::MAX_CONCURRENT_TRANSFERS)),
        })
    }

    /// Build a fixed-shape URL from validated path segments and query pairs.
    ///
    /// Segments are re-validated here even though callers validate first: no
    /// unvalidated byte can reach URL construction. Query values are encoded
    /// separately from the path by the URL builder.
    pub fn build_url(&self, segments: &[&str], query: &[(String, String)]) -> Result<Url, Error> {
        for segment in segments {
            validate_path_segment("path segment", segment)?;
        }
        let mut url = self.api_base.clone();
        {
            let mut path = url.path_segments_mut().map_err(|_| Error::ClientInit)?;
            for segment in segments {
                path.push(segment);
            }
        }
        for (name, value) in query {
            validate_query_name(name)?;
            if value.len() > MAX_FILTER_QUERY_LEN {
                return Err(Error::InvalidParameter {
                    name: "query value",
                    reason: format!(
                        "the value is longer than the {MAX_FILTER_QUERY_LEN} byte limit"
                    ),
                });
            }
        }
        if !query.is_empty() {
            url.query_pairs_mut()
                .extend_pairs(query.iter().map(|(k, v)| (k.as_str(), v.as_str())));
        }
        Ok(url)
    }

    /// Perform one bounded JSON GET against a fixed path.
    ///
    /// Returns the parsed value, the bounded upstream rate-limit metadata,
    /// and whether the documented Link header advertised rel="next".
    pub async fn get_json(
        &self,
        segments: &[&str],
        query: &[(String, String)],
        not_found_kind: &'static str,
    ) -> Result<(Value, Option<RateLimitInfo>, bool), Error> {
        let url = self.build_url(segments, query)?;
        let api = self.execute(Method::GET, url, None).await?;
        if api.status == 404 {
            return Err(Error::NotFound {
                kind: not_found_kind,
            });
        }
        if api.status == 200 {
            let value = api.value.ok_or(Error::MalformedJson)?;
            return Ok((value, api.rate_limit, api.link_next));
        }
        Err(rejection_error(api.status, api.value))
    }

    /// Send one multipart form request (notes and replies with attachments).
    ///
    /// The same deadline, connection bound, and body limits as JSON writes
    /// apply; field values are plain text and file parts carry caller-supplied
    /// names that were sanitized upstream.
    pub async fn send_multipart(
        &self,
        segments: &[&str],
        query: &[(String, String)],
        form: reqwest::multipart::Form,
    ) -> Result<ApiResponse, Error> {
        let url = self.build_url(segments, query)?;
        let _permit = self
            .transfers
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| Error::ClientInit)?;
        let deadline = self.deadline;
        let started = std::time::Instant::now();
        let future = async {
            let request = self
                .http
                .request(Method::POST, url)
                .header(AUTHORIZATION, &self.auth_header)
                .header(ACCEPT, "application/json")
                .multipart(form);
            let response = request.send().await.map_err(|_| Error::Connect)?;
            match response.status().as_u16() {
                401 => Err(Error::Unauthorized),
                403 => Err(Error::Forbidden),
                429 => Err(Error::RateLimited {
                    info: rate_limit_from(response.headers()),
                }),
                300..=399 => Err(Error::UnexpectedRedirect {
                    status: response.status().as_u16(),
                }),
                _ => {
                    let rate_limit = rate_limit_from(response.headers());
                    let status = response.status().as_u16();
                    let remaining = deadline.checked_sub(started.elapsed()).unwrap_or_default();
                    self.finish(response, status, rate_limit, remaining).await
                }
            }
        };
        tokio::time::timeout(deadline, future)
            .await
            .map_err(|_| Error::Timeout)?
    }

    /// Send one bounded JSON DELETE (write/delete path).
    pub async fn delete_json(
        &self,
        segments: &[&str],
        query: &[(String, String)],
    ) -> Result<ApiResponse, Error> {
        self.send_json(reqwest::Method::DELETE, segments, query, None)
            .await
    }

    /// Perform one bounded JSON write (POST/PUT/PATCH) or DELETE.
    ///
    /// Definitive item-level rejections (4xx) return as `ApiResponse` data so
    /// callers can classify them; auth, throttling, redirect, and systemic
    /// failures return as errors.
    pub async fn send_json(
        &self,
        method: Method,
        segments: &[&str],
        query: &[(String, String)],
        body: Option<&Value>,
    ) -> Result<ApiResponse, Error> {
        let url = self.build_url(segments, query)?;
        let payload =
            body.map(serde_json::to_vec)
                .transpose()
                .map_err(|_| Error::InvalidParameter {
                    name: "body",
                    reason: "the request body could not be serialized".to_owned(),
                })?;
        self.execute(method, url, payload.as_deref()).await
    }

    /// Execute one authenticated request end to end under a single deadline:
    /// connection, response status classification, and the full bounded body
    /// read all complete inside the per-operation deadline. The concurrency
    /// permit is held across the whole operation, bounding simultaneous
    /// transfers. A status received before the deadline is definitive even
    /// when the body is not: body-phase failures mark data unavailable
    /// instead of failing the response.
    async fn execute(
        &self,
        method: Method,
        url: Url,
        body: Option<&[u8]>,
    ) -> Result<ApiResponse, Error> {
        let _permit = self
            .transfers
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| Error::ClientInit)?;
        let started = std::time::Instant::now();
        let deadline = self.deadline;
        // Phase one: send and receive the response head. No status means the
        // dispatch outcome is unknown, so this phase keeps erroring; auth,
        // throttle, and redirect statuses are transport-level stop
        // conditions and stay errors for every caller.
        let response = tokio::time::timeout(deadline, async {
            let request = self.prepare(method, url, body);
            let response = request.send().await.map_err(|_| Error::Connect)?;
            match response.status().as_u16() {
                401 => Err(Error::Unauthorized),
                403 => Err(Error::Forbidden),
                429 => Err(Error::RateLimited {
                    info: rate_limit_from(response.headers()),
                }),
                300..=399 => Err(Error::UnexpectedRedirect {
                    status: response.status().as_u16(),
                }),
                _ => Ok(response),
            }
        })
        .await
        .map_err(|_| Error::Timeout)??;
        let rate_limit = rate_limit_from(response.headers());
        let status = response.status().as_u16();
        // Phase two: the bounded body read under the remaining deadline. A
        // body-phase failure never discards a received status.
        let remaining = deadline.checked_sub(started.elapsed()).unwrap_or_default();
        self.finish(response, status, rate_limit, remaining).await
    }

    /// Read the response body under the JSON limit and parse it when present.
    ///
    /// Non-2xx bodies are read too, but only their sanitized field-level
    /// validation details ever leave this module; raw bodies are dropped.
    /// Body-phase problems (oversized, truncated, stalled past the deadline,
    /// malformed JSON) mark data unavailable and keep the received status.
    async fn finish(
        &self,
        response: Response,
        status: u16,
        rate_limit: Option<RateLimitInfo>,
        remaining: Duration,
    ) -> Result<ApiResponse, Error> {
        // Captured before the body read consumes the response: only the
        // documented rel="next" boolean is kept, never the header's URL.
        let link_next = link_next(response.headers());
        let unavailable = |reason: &'static str, rate_limit: Option<RateLimitInfo>| ApiResponse {
            status,
            value: None,
            rate_limit,
            data_unavailable: Some(reason),
            link_next,
        };
        let bytes = match tokio::time::timeout(
            remaining,
            self.read_limited(response, self.json_limit, crate::error::BodyKind::Json),
        )
        .await
        {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(_)) => {
                return Ok(unavailable(
                    "the response body could not be read",
                    rate_limit,
                ));
            }
            Err(_) => {
                return Ok(unavailable(
                    "the response body was not received before the deadline",
                    rate_limit,
                ));
            }
        };
        let value = if bytes.is_empty() {
            None
        } else {
            match serde_json::from_slice::<Value>(&bytes) {
                Ok(value) => Some(value),
                // Non-JSON error bodies still carry a usable status; success
                // bodies must parse but a malformed body is a data problem,
                // never a lost mutation.
                Err(error) => {
                    tracing::debug!(target: "freshservice_mcp::http",
                        "unparsable response body (HTTP {status}): {error}");
                    return Ok(unavailable(
                        "the response body did not parse as JSON",
                        rate_limit,
                    ));
                }
            }
        };
        Ok(ApiResponse {
            status,
            value,
            rate_limit,
            data_unavailable: None,
            link_next,
        })
    }

    /// Prepare an authenticated request with fixed headers.
    fn prepare(&self, method: Method, url: Url, body: Option<&[u8]>) -> RequestBuilder {
        let mut request = self
            .http
            .request(method, url)
            .header(AUTHORIZATION, &self.auth_header)
            .header(ACCEPT, "application/json");
        if let Some(bytes) = body {
            request = request
                .header(CONTENT_TYPE, "application/json")
                .body(bytes.to_vec());
        }
        request
    }

    /// Stream the response body under a hard size limit, without requiring a
    /// Content-Length header. Oversized bodies fail with no partial result.
    pub async fn read_limited(
        &self,
        response: Response,
        limit: usize,
        kind: crate::error::BodyKind,
    ) -> Result<Vec<u8>, Error> {
        read_body_limited(response, limit, kind).await
    }

    /// Fetch one tenant attachment route.
    ///
    /// HTTP 200 returns bounded bytes. A redirect is returned as data (status
    /// plus Location header) without being followed, so the caller can
    /// validate the destination manually; credentials are never re-sent to
    /// another host because redirects are disabled at the transport and the
    /// redirect body is dropped. Auth, throttling, and systemic failures map
    /// to sanitized errors.
    pub async fn fetch_attachment(
        &self,
        segments: &[&str],
        max_bytes: usize,
    ) -> Result<AttachmentFetch, Error> {
        let url = self.build_url(segments, &[])?;
        let _permit = self
            .transfers
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| Error::ClientInit)?;
        let deadline = self.deadline;
        let future = async {
            let request = self.prepare(Method::GET, url, None);
            let response = request.send().await.map_err(|_| Error::Connect)?;
            let status = response.status().as_u16();
            match status {
                200 => Ok(AttachmentFetch {
                    status,
                    location: None,
                    bytes: Some(
                        read_body_limited(response, max_bytes, crate::error::BodyKind::Binary)
                            .await?,
                    ),
                }),
                401 => Err(Error::Unauthorized),
                403 => Err(Error::Forbidden),
                429 => Err(Error::RateLimited {
                    info: rate_limit_from(response.headers()),
                }),
                404 => Err(Error::NotFound { kind: "attachment" }),
                300..=399 => {
                    // The Location header is kept for destination validation
                    // only; it is never logged or echoed verbatim.
                    let location = response
                        .headers()
                        .get("location")
                        .and_then(|value| value.to_str().ok())
                        .map(str::to_owned);
                    Ok(AttachmentFetch {
                        status,
                        location,
                        bytes: None,
                    })
                }
                _ => Err(Error::Upstream { status }),
            }
        };
        tokio::time::timeout(deadline, future)
            .await
            .map_err(|_| Error::Timeout)?
    }
}

/// Stream a response body under a hard size limit, without requiring a
/// Content-Length header. Oversized bodies fail with no partial result.
/// Shared by the tenant client and attachment storage fetches.
pub(crate) async fn read_body_limited(
    mut response: Response,
    limit: usize,
    kind: crate::error::BodyKind,
) -> Result<Vec<u8>, Error> {
    if let Some(length) = response.content_length()
        && length > limit as u64
    {
        return Err(Error::BodyTooLarge {
            kind,
            limit_bytes: limit,
        });
    }
    let mut body = Vec::with_capacity(64 * 1024);
    while let Some(chunk) = response.chunk().await.map_err(|_| Error::Body)? {
        if body.len().saturating_add(chunk.len()) > limit {
            return Err(Error::BodyTooLarge {
                kind,
                limit_bytes: limit,
            });
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// The aggregate attachment byte budget for one operation.
pub fn binary_aggregate_limit() -> usize {
    BINARY_AGGREGATE_LIMIT
}

/// The client builder shared by the tenant client and attachment fetches.
///
/// No redirects, no proxies, no cookies; TLS via rustls; bounded connect
/// time. The transport configuration is identical everywhere so a hostile
/// upstream can never negotiate a more permissive path.
///
/// Write-replay safety: reqwest retries protocol NACKs by default, and
/// hyper-util's legacy client replays a request canceled before its
/// response on a REUSED pooled connection (retry_canceled_requests defaults
/// to true, with no reqwest pass-through in 0.13.6) — including
/// POST/PUT/PATCH/DELETE. Both are disabled here: `retry(never())` turns
/// off NACK retries, and holding no idle connections removes the
/// reused-connection path the replay rides on, so every request dials its
/// own connection. This is the documented practical mitigation, not a
/// formal guarantee that every conceivable transport replay is off.
pub fn client_builder() -> reqwest::ClientBuilder {
    Client::builder()
        .redirect(Policy::none())
        .no_proxy()
        .connect_timeout(CONNECT_TIMEOUT)
        .retry(reqwest::retry::never())
        .pool_max_idle_per_host(0)
}

fn client_builder_with_pool() -> reqwest::ClientBuilder {
    Client::builder()
        .redirect(Policy::none())
        .no_proxy()
        .connect_timeout(CONNECT_TIMEOUT)
        .retry(reqwest::retry::never())
}

/// Derive the fixed API base URL from a validated tenant origin.
pub fn api_base_url(origin: &Url) -> Url {
    let mut base = origin.clone();
    base.set_path(crate::limits::API_BASE_PATH);
    base.set_query(None);
    base.set_fragment(None);
    base
}

/// Validate one structured query parameter name.
fn validate_query_name(name: &str) -> Result<(), Error> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.');
    if ok {
        Ok(())
    } else {
        Err(Error::InvalidParameter {
            name: "query name",
            reason: format!("{name:?} is not a safe query parameter name"),
        })
    }
}

/// Extract rate-limit metadata from response headers when present.
///
/// Only bounded digit strings are retained, using the documented Freshservice
/// v2 header names; HTTP-date retry-after and malformed values are omitted so
/// hostile text cannot reach errors, and missing values imply nothing about
/// the remaining budget.
/// Longest Link header value inspected for the rel="next" marker.
const MAX_LINK_HEADER_LEN: usize = 2048;

/// Bounded rel="next" detection from the documented Link response header.
///
/// Only parameter segments after a target's closing `>` are inspected for
/// the documented relation, so a target URL that merely contains the text
/// rel=next cannot set the boolean. The target URL itself is never retained,
/// surfaced, or fetched; a missing, oversized, or non-UTF-8 header is treated
/// as absent so hostile values cannot shape behavior beyond the next-page
/// boolean.
fn link_next(headers: &HeaderMap) -> bool {
    let Some(value) = headers.get("link") else {
        return false;
    };
    let Ok(text) = value.to_str() else {
        return false;
    };
    if text.len() > MAX_LINK_HEADER_LEN {
        return false;
    }
    text.split('>').skip(1).any(|params| {
        let params = params.split('<').next().unwrap_or("");
        let lowered = params.to_ascii_lowercase();
        lowered.contains("rel=\"next\"") || lowered.contains("rel=next")
    })
}

pub fn rate_limit_from(headers: &HeaderMap) -> Option<RateLimitInfo> {
    let value = |name: &str, max_len: usize| {
        headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
            .filter(|value| {
                !value.is_empty()
                    && value.len() <= max_len
                    && value.bytes().all(|byte| byte.is_ascii_digit())
            })
            .map(str::to_owned)
    };
    let info = RateLimitInfo {
        total: value("x-ratelimit-total", 19),
        remaining: value("x-ratelimit-remaining", 19),
        used: value("x-ratelimit-used-currentrequest", 19),
        retry_after: value("retry-after", crate::limits::MAX_RETRY_AFTER_DIGITS),
    };
    if info.is_empty() { None } else { Some(info) }
}

/// Map a non-success status to a sanitized error, extracting bounded
/// field-level validation details from the upstream body when available.
pub fn rejection_error(status: u16, body: Option<Value>) -> Error {
    match status {
        401 => Error::Unauthorized,
        403 => Error::Forbidden,
        429 => Error::RateLimited { info: None },
        300..=399 => Error::UnexpectedRedirect { status },
        _ => {
            let details = validation_details(body.as_ref());
            Error::ValidationFailed { status, details }
        }
    }
}

/// Extract sanitized, bounded field-level validation details from an upstream
/// error body of the documented shapes.
///
/// Recognizes `{"description": ..., "errors": [{"field", "message"}, ...]}`
/// and falls back to a top-level `message` or `code` string. All fragments
/// pass through link redaction and sanitization and are bounded; nothing else
/// in the body is retained. URLs are redacted before display so signed or
/// credential-bearing links can never surface in an error message.
pub fn validation_details(body: Option<&Value>) -> Vec<FieldError> {
    let Some(body) = body else {
        return Vec::new();
    };
    let mut details = Vec::new();
    if let Some(description) = body.get("description").and_then(Value::as_str) {
        let clean = sanitize_untrusted(description);
        if !clean.is_empty() {
            details.push(FieldError {
                field: "description".to_owned(),
                message: clean,
                code: None,
            });
        }
    }
    if let Some(errors) = body.get("errors").and_then(Value::as_array) {
        for error in errors.iter().take(8) {
            let field = error
                .get("field")
                .and_then(Value::as_str)
                .map(sanitize_untrusted)
                .unwrap_or_else(|| "field".to_owned());
            let message = error
                .get("message")
                .and_then(Value::as_str)
                .map(sanitize_untrusted)
                .unwrap_or_default();
            let code = error
                .get("code")
                .and_then(Value::as_str)
                .map(|code| {
                    let redacted = crate::sanitize::redact_signed_urls(code);
                    sanitize_text(&redacted, 80)
                })
                .filter(|c| !c.is_empty());
            if !message.is_empty() {
                details.push(FieldError {
                    field,
                    message,
                    code,
                });
            }
        }
    }
    if details.is_empty() {
        for key in ["message", "code"] {
            if let Some(text) = body.get(key).and_then(Value::as_str) {
                let clean = sanitize_untrusted(text);
                if !clean.is_empty() {
                    details.push(FieldError {
                        field: key.to_owned(),
                        message: clean,
                        code: None,
                    });
                    break;
                }
            }
        }
    }
    details
}

/// Sanitize one untrusted upstream text fragment for display: redact any
/// whitespace-delimited token that carries a URL scheme (signed links,
/// credential-bearing URLs), redact marker-bearing URLs that are
/// percent-encoded or embedded inside a token (HTML fragments carry no
/// scheme-delimited whitespace token), then bound the length without
/// splitting multibyte characters.
pub fn sanitize_untrusted(raw: &str) -> String {
    let without_links = raw
        .split_ascii_whitespace()
        .map(|token| {
            if token.contains("://") {
                crate::sanitize::REDACTED_URL.to_owned()
            } else {
                crate::sanitize::redact_signed_urls(token)
            }
        })
        .collect::<Vec<_>>()
        .join(" ");
    sanitize_text(&without_links, crate::limits::MAX_SANITIZED_TEXT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::MAX_PATH_SEGMENT_LEN;
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as B64;

    fn test_client() -> TenantClient {
        let base: Url = "http://127.0.0.1:1/api/v2"
            .parse()
            .expect("test base parses");
        TenantClient::new_for_testing(
            base,
            "synthetic-key",
            Duration::from_secs(5),
            JSON_BODY_LIMIT,
        )
        .unwrap_or_else(|e| panic!("test client must build: {e}"))
    }

    #[test]
    fn api_base_is_derived_from_origin_without_ambient_parts() {
        let origin: Url = "https://mycompany.freshservice.com/"
            .parse()
            .expect("origin parses");
        let base = api_base_url(&origin);
        assert_eq!(base.as_str(), "https://mycompany.freshservice.com/api/v2");
    }

    #[test]
    fn build_url_encodes_path_and_query_separately() {
        let client = test_client();
        let url = client
            .build_url(
                &["tickets", "123", "conversations"],
                &[("page".to_owned(), "2".to_owned())],
            )
            .unwrap_or_else(|e| panic!("url must build: {e}"));
        assert_eq!(
            url.as_str(),
            "http://127.0.0.1:1/api/v2/tickets/123/conversations?page=2"
        );
        // The native filter query is encoded as a single value; its inner
        // double quotes are percent-encoded by the URL builder, never
        // reinterpreted as URL syntax.
        let url = client
            .build_url(
                &["search", "tickets"],
                &[("query".to_owned(), "\"status:2 AND priority:1\"".to_owned())],
            )
            .unwrap_or_else(|e| panic!("url must build: {e}"));
        assert!(
            url.query()
                .is_some_and(|q| q.contains("query=%22status%3A2")),
            "{}",
            url
        );
    }

    #[test]
    fn build_url_rejects_unsafe_segments_and_query_names() {
        let client = test_client();
        for hostile in ["..", "a/b", "a%20b", "a:b", "a.b"] {
            assert!(
                client.build_url(&["tickets", hostile], &[]).is_err(),
                "expected rejection of segment {hostile:?}"
            );
        }
        assert!(
            client
                .build_url(&["tickets"], &[("bad name".to_owned(), "1".to_owned())])
                .is_err(),
            "expected rejection of unsafe query name"
        );
        assert!(
            client
                .build_url(
                    &["tickets"],
                    &[("q".to_owned(), "x".repeat(MAX_FILTER_QUERY_LEN + 1))]
                )
                .is_err(),
            "expected rejection of oversized query value"
        );
        let long = "a".repeat(MAX_PATH_SEGMENT_LEN + 1);
        assert!(client.build_url(&[&long], &[]).is_err());
    }

    #[test]
    fn item_level_rejection_classification() {
        let ok = ApiResponse {
            status: 200,
            value: None,
            rate_limit: None,
            data_unavailable: None,
            link_next: false,
        };
        assert!(!ok.is_item_level_rejection());
        for status in [400, 404, 409, 422] {
            let rejected = ApiResponse {
                status,
                value: None,
                rate_limit: None,
                data_unavailable: None,
                link_next: false,
            };
            assert!(rejected.is_item_level_rejection(), "HTTP {status}");
        }
    }

    #[test]
    fn validation_details_extracts_bounded_fields() {
        let body: Value = serde_json::json!({
            "description": "Validation failed\nwith \u{1}detail",
            "errors": [
                {"field": "status", "message": "is not a valid status"},
                {"field": "category", "message": "can't be blank"},
                {"field": "extra", "message": "ignored beyond eight"}
            ]
        });
        let details = validation_details(Some(&body));
        assert_eq!(details.len(), 4);
        assert_eq!(details[0].message, "Validation failed with  detail");
        assert_eq!(details[1].field, "status");

        // Alternative shape: top-level message.
        let body: Value = serde_json::json!({"message": "cannot delete"});
        let details = validation_details(Some(&body));
        assert_eq!(details[0].field, "message");

        // No body, no details.
        assert!(validation_details(None).is_empty());
    }

    #[test]
    fn validation_details_redact_signed_links_in_every_field() {
        // A signed URL appearing in any accepted field is redacted before it
        // can reach an error message or diagnostic.
        let signed = "https://s3.amazonaws.com/cdn.freshgenie.com/data/helpdesk/attachments/production/1/file.pdf?X-Amz-Signature=abc123&X-Amz-Expires=600";
        let body: Value = serde_json::json!({
            "description": format!("upload failed for {signed}"),
            "errors": [
                {"field": signed, "message": format!("link {signed} rejected")}
            ],
            "message": format!("see {signed} for detail"),
            "code": signed,
        });
        let details = validation_details(Some(&body));
        assert!(!details.is_empty());
        for detail in &details {
            assert!(
                !detail.field.contains("://") && !detail.message.contains("://"),
                "signed URL leaked in {:?}",
                detail
            );
            assert!(
                detail
                    .code
                    .as_deref()
                    .is_none_or(|code| !code.contains("://") && !code.contains("X-Amz-Signature")),
                "signed URL leaked in error code: {:?}",
                detail
            );
            assert!(
                !detail.message.contains("X-Amz-Signature")
                    && !detail.field.contains("X-Amz-Signature"),
                "signature leaked in {:?}",
                detail
            );
        }
        assert!(
            details.iter().any(|d| d.message.contains("[redacted-url]")),
            "redaction marker expected: {details:?}"
        );
    }

    #[test]
    fn validation_details_never_panics_on_multibyte_fragments() {
        // Mixed-width multibyte text at the field-length and message-length
        // boundaries: bounding must never split a character or panic.
        let long_multibyte = "é🚀".repeat(400);
        let body: Value = serde_json::json!({
            "description": long_multibyte,
            "errors": [{"field": long_multibyte, "message": long_multibyte}],
        });
        let details = validation_details(Some(&body));
        for detail in &details {
            assert!(detail.message.is_char_boundary(detail.message.len()));
            assert!(detail.field.is_char_boundary(detail.field.len()));
            assert!(detail.message.len() <= crate::limits::MAX_SANITIZED_TEXT);
            assert!(detail.field.len() <= crate::limits::MAX_SANITIZED_TEXT);
        }
    }

    #[test]
    fn rate_limit_from_accepts_only_bounded_digits() {
        let mut headers = HeaderMap::new();
        headers.insert("x-ratelimit-total", HeaderValue::from_static("100"));
        headers.insert("retry-after", HeaderValue::from_static("30"));
        let info = rate_limit_from(&headers).expect("numeric headers produce info");
        assert_eq!(info.total.as_deref(), Some("100"));
        assert_eq!(info.retry_after.as_deref(), Some("30"));
        headers.insert(
            "retry-after",
            HeaderValue::from_static("Wed, 21 Oct 2026 07:28:00 GMT"),
        );
        let info = rate_limit_from(&headers);
        assert!(info.unwrap().retry_after.is_none());
        // Values longer than the documented numeric bound are dropped whole
        // rather than truncated; with no other bounded header present, no
        // rate-limit metadata remains at all.
        headers.insert(
            "x-ratelimit-total",
            HeaderValue::from_str(&"1".repeat(20)).expect("digit header"),
        );
        assert!(
            rate_limit_from(&headers).is_none(),
            "an oversized numeric header must be dropped, not truncated"
        );
    }

    #[test]
    fn auth_header_is_basic_key_with_x_password() {
        let client = test_client();
        let expected = format!("Basic {}", B64.encode("synthetic-key:X"));
        assert_eq!(client.auth_header.to_str().unwrap(), expected);
    }
}
