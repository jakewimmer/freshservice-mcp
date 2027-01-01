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
use crate::tools::{ToolContext, ToolDef, action_schema, parse_args, schema_of, with_rate_limit};

/// HTTP methods api_write accepts; the input schema documents these as a
/// closed enum (DELETE is a separate tool).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, schemars::JsonSchema)]
#[schemars(inline)]
pub enum ApiWriteMethod {
    #[serde(rename = "POST")]
    Post,
    #[serde(rename = "PUT")]
    Put,
    #[serde(rename = "PATCH")]
    Patch,
}

/// Parameters for api_write.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApiWriteParams {
    /// HTTP method: POST, PUT, or PATCH only.
    pub method: ApiWriteMethod,
    /// Tenant-relative path under /api/v2.
    pub path: String,
    /// JSON request body (object), placed exactly as provided.
    pub body: Value,
    /// Structured query parameters.
    #[serde(default)]
    pub query: Vec<QueryPair>,
}

/// Parameters for api_delete.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApiDeleteParams {
    /// Tenant-relative path under /api/v2.
    pub path: String,
    /// Structured query parameters.
    #[serde(default)]
    pub query: Vec<QueryPair>,
}

/// Parameters for api_read.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
pub struct QueryPair {
    /// Parameter name (letters, digits, underscore, hyphen, dot).
    pub name: String,
    /// Parameter value, encoded separately from the path.
    pub value: String,
}

pub fn tool_defs() -> Vec<ToolDef> {
    vec![
        ToolDef {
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
            schema: action_schema(schema_of::<ApiReadParams>(), &[]),
        },
        ToolDef {
            name: "api_write",
            category: crate::config::Category::ApiWrite,
            description: "Perform one POST, PUT, or PATCH with a JSON body against the fixed \
             Freshservice v2 API using a tenant-relative path. Returns a mutation receipt: \
             success with the native JSON response when it fits the budget, an item-level \
             rejection with sanitized field details, or an unknown outcome the caller must \
             reconcile (read the resource back) before retrying. No multipart or filesystem \
             input; the body is placed exactly as provided. DESTRUCTIVE AND PUBLIC EFFECTS \
             ARE POSSIBLE irrespective of the verb: this can create, modify, or publish \
             tenant data visible to other agents and requesters.",
            read_only: false,
            destructive: true,
            idempotent: false,
            open_world: true,
            schema: action_schema(schema_of::<ApiWriteParams>(), &[]),
        },
        ToolDef {
            name: "api_delete",
            category: crate::config::Category::ApiDelete,
            description: "Perform one DELETE against the fixed Freshservice v2 API using a \
             tenant-relative path. DESTRUCTIVE: deletion is permanent or moves the record \
             to an upstream deleted state depending on the resource. Bounded native JSON is \
             returned when the upstream supplies a body.",
            read_only: false,
            destructive: true,
            idempotent: true,
            open_world: true,
            schema: action_schema(schema_of::<ApiDeleteParams>(), &[]),
        },
    ]
}

/// Dispatch one direct tool call by name.
pub async fn run(
    ctx: &ToolContext<'_>,
    name: &str,
    args: Option<JsonObject>,
) -> Result<Value, Error> {
    match name {
        "api_read" => api_read(ctx, args).await,
        "api_write" => api_write(ctx, args).await,
        "api_delete" => api_delete(ctx, args).await,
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
    let params: ApiReadParams = parse_args("api_read", args, ctx.secrets)?;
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
    let (value, rate_limit, _link_next) =
        ctx.client.get_json(&segments, &query, "resource").await?;
    // Native JSON, with the centralized redactions: signed attachment
    // links, cloud-file references, marker URLs, and secret material never
    // appear in results or spill files, whatever the upstream returned.
    // Structure is otherwise untouched; bounded upstream rate-limit
    // metadata is added when the upstream supplied it.
    let mut clean = value;
    crate::sanitize::value(&mut clean, ctx.secrets);
    Ok(with_rate_limit(clean, rate_limit))
}

/// Resolve an api_write/api_delete path (shared validation with api_read).
fn write_segments(path: &str) -> Result<Vec<&str>, Error> {
    validate_relative_path(path)
}

async fn api_write(ctx: &ToolContext<'_>, args: Option<JsonObject>) -> Result<Value, Error> {
    let params: ApiWriteParams = parse_args("api_write", args, ctx.secrets)?;
    let method = match params.method {
        ApiWriteMethod::Post => reqwest::Method::POST,
        ApiWriteMethod::Put => reqwest::Method::PUT,
        ApiWriteMethod::Patch => reqwest::Method::PATCH,
    };
    let segments = write_segments(&params.path)?;
    if !params.body.is_object() {
        return Err(Error::InvalidParameter {
            name: "body",
            reason: "the request body must be a JSON object".to_owned(),
        });
    }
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
    let response = ctx
        .client
        .send_json(method, &segments, &query, Some(&params.body))
        .await;
    crate::tools::receipt::single_receipt("api_write", response, ctx.budget, ctx.secrets)
}

async fn api_delete(ctx: &ToolContext<'_>, args: Option<JsonObject>) -> Result<Value, Error> {
    let params: ApiDeleteParams = parse_args("api_delete", args, ctx.secrets)?;
    let segments = write_segments(&params.path)?;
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
    let response = ctx
        .client
        .send_json(reqwest::Method::DELETE, &segments, &query, None)
        .await;
    crate::tools::receipt::single_receipt("api_delete", response, ctx.budget, ctx.secrets)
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
