// pattern: Functional Core
//! Direct tenant API access: `api_read` performs one bounded, sanitized GET
//! against a tenant-relative path with a structured query.
//!
//! R3 adds `api_write` (POST/PUT/PATCH JSON) and `api_delete` (DELETE) under
//! the same tenant constraints. No arbitrary headers, no binary fetches, no
//! URL input: the origin is fixed and every path segment and query pair is
//! validated before use.

use rmcp::model::JsonObject;
use serde::Deserialize;
use serde_json::Value;

use crate::error::Error;
use crate::identifiers::validate_path_segment;
use crate::limits::MAX_QUERY_PAIRS;
use crate::tools::{ToolContext, ToolDef, parse_args, schema_of};

/// Parameters for api_read.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ApiReadParams {
    /// Tenant-relative path under /api/v2, e.g. "tickets/42" or
    /// "departments". Optional leading slash is accepted; path traversal,
    /// URL syntax, and unsafe segments are rejected.
    pub path: String,
    /// Structured query parameters, applied in order.
    #[serde(default)]
    pub query: Vec<QueryPair>,
}

/// One structured query parameter.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct QueryPair {
    /// Parameter name (letters, digits, underscore, hyphen, dot).
    pub name: String,
    /// Parameter value, encoded separately from the path.
    pub value: String,
}

pub fn tool_defs() -> Vec<ToolDef> {
    vec![ToolDef {
        name: "api_read",
        category: crate::config::Category::ApiRead,
        description: "Perform one GET against the fixed Freshservice v2 API using a tenant-relative \
             path (for example \"tickets/42\" or \"products\") and an optional structured \
             query. Returns the native JSON response. No arbitrary HTTP headers, binary \
             downloads, or absolute URLs are accepted; path segments and query values are \
             validated and bounded, and the response is size-capped (oversized responses \
             are saved to the exchange directory with a bounded receipt). This tool reads \
             tenant data through the same credentials as every other tool; it cannot \
             reach any other host.",
        read_only: true,
        destructive: false,
        idempotent: true,
        open_world: true,
        schema: schema_of::<ApiReadParams>(),
    }]
}

/// Dispatch one direct tool call by name.
pub async fn run(
    ctx: &ToolContext<'_>,
    name: &str,
    args: Option<JsonObject>,
) -> Result<Value, Error> {
    match name {
        "api_read" => api_read(ctx, args).await,
        _ => Err(Error::InvalidParameter {
            name: "tool",
            reason: format!("unknown direct tool {name:?}"),
        }),
    }
}

/// Validate the tenant-relative path into literal safe segments.
fn validate_relative_path(path: &str) -> Result<Vec<&str>, Error> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err(Error::InvalidParameter {
            name: "path",
            reason: "the path must not be empty".to_owned(),
        });
    }
    // Optional leading slash; no other slash semantics are accepted.
    let without_leading = trimmed.strip_prefix('/').unwrap_or(trimmed);
    if without_leading.starts_with('/') {
        return Err(Error::InvalidParameter {
            name: "path",
            reason: "the path must be tenant-relative with at most one leading slash".to_owned(),
        });
    }
    if without_leading.ends_with('/') {
        return Err(Error::InvalidParameter {
            name: "path",
            reason: "the path must not end with a slash".to_owned(),
        });
    }
    let segments: Vec<&str> = without_leading.split('/').collect();
    if segments.len() > 8 {
        return Err(Error::InvalidParameter {
            name: "path",
            reason: format!("the path has more than 8 segments: {}", segments.len()),
        });
    }
    for segment in &segments {
        validate_path_segment("path", segment)?;
    }
    Ok(segments)
}

async fn api_read(ctx: &ToolContext<'_>, args: Option<JsonObject>) -> Result<Value, Error> {
    let params: ApiReadParams = parse_args("api_read", args)?;
    let segments = validate_relative_path(&params.path)?;
    if params.query.len() > MAX_QUERY_PAIRS {
        return Err(Error::InvalidParameter {
            name: "query",
            reason: format!("more than {MAX_QUERY_PAIRS} query parameters"),
        });
    }
    let query = params
        .query
        .iter()
        .map(|pair| (pair.name.clone(), pair.value.clone()))
        .collect::<Vec<_>>();
    let (value, _rate_limit) = ctx.client.get_json(&segments, &query, "resource").await?;
    // Native JSON, with one safety redaction: signed attachment links and
    // cloud-file references never appear in results or spill files, whatever
    // the upstream returned. Structure is otherwise untouched.
    let mut clean = value;
    crate::tools::projection::strip_signed_links(&mut clean);
    Ok(clean)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn segments_of(path: &str) -> Vec<String> {
        validate_relative_path(path)
            .unwrap_or_else(|e| panic!("{path:?} must be accepted: {e}"))
            .into_iter()
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn relative_paths_split_into_safe_segments() {
        assert_eq!(segments_of("tickets/42"), vec!["tickets", "42"]);
        assert_eq!(segments_of("/departments"), vec!["departments"]);
        assert_eq!(
            segments_of("service_catalog/items/7"),
            vec!["service_catalog", "items", "7"]
        );
        for hostile in [
            "",
            "  ",
            "/",
            "//tickets",
            "tickets/",
            "tickets//42",
            "../tickets",
            "tickets/..",
            "a/b/c/d/e/f/g/h/i",
            "tickets?id=1",
            "tickets%2F42",
            r"tickets\42",
            "https://evil.test/tickets",
        ] {
            assert!(
                validate_relative_path(hostile).is_err(),
                "expected rejection of {hostile:?}"
            );
        }
    }
}
