// pattern: Functional Core
//! People tools: `requester_read`, `agent_read`, and `group_read`.
//!
//! Documented list parameters only; native query filtering is exposed for the
//! endpoints that document it (double-quoted expressions, 512-character cap).

use rmcp::model::JsonObject;
use serde::Deserialize;
use serde_json::Value;

use crate::error::Error;
use crate::sanitize;
use crate::tools::{ToolContext, ToolDef, parse_args, schema_of, validate_page_params};

pub fn tool_defs() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "requester_read",
            category: crate::config::Category::People,
            description: "Read requesters (contacts): list with documented filters (email, phone \
                 numbers, external_id, active) or the native double-quoted query language, \
                 or get one requester by ID. One upstream page per call.",
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: true,
            schema: schema_of::<RequesterReadParams>(),
        },
        ToolDef {
            name: "agent_read",
            category: crate::config::Category::People,
            description: "Read agents: list with documented filters (email, phone numbers, external_id, \
                 state fulltime/occasional, active, has_logged_in) or the native \
                 double-quoted query language, or get one agent by ID.",
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: true,
            schema: schema_of::<AgentReadParams>(),
        },
        ToolDef {
            name: "group_read",
            category: crate::config::Category::People,
            description: "Read groups: list agent groups (GET /groups) or requester groups \
                 (GET /requester_groups), optionally filtered by workspace, or get one \
                 agent group by ID.",
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: true,
            schema: schema_of::<GroupReadParams>(),
        },
    ]
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct RequesterReadParams {
    /// What to read: list or get.
    pub action: String,
    /// Requester ID (get).
    #[serde(default)]
    pub requester_id: Option<u64>,
    /// list: exact email filter.
    #[serde(default)]
    pub email: Option<String>,
    /// list: exact work phone number filter.
    #[serde(default)]
    pub work_phone_number: Option<String>,
    /// list: exact mobile phone number filter.
    #[serde(default)]
    pub mobile_phone_number: Option<String>,
    /// list: exact external ID filter.
    #[serde(default)]
    pub external_id: Option<String>,
    /// list: true for active requesters only, false for deactivated only.
    #[serde(default)]
    pub active: Option<bool>,
    /// list: native double-quoted filter expression (name, job_title, ...),
    /// capped at 512 characters.
    #[serde(default)]
    pub query: Option<String>,
    /// list: include agent records in the requester list.
    #[serde(default)]
    pub include_agents: Option<bool>,
    /// Page number, starting at 1.
    #[serde(default)]
    pub page: Option<u32>,
    /// Page size, 1-100.
    #[serde(default)]
    pub per_page: Option<u32>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct AgentReadParams {
    /// What to read: list or get.
    pub action: String,
    /// Agent ID (get).
    #[serde(default)]
    pub agent_id: Option<u64>,
    /// list: exact email filter.
    #[serde(default)]
    pub email: Option<String>,
    /// list: exact work phone number filter.
    #[serde(default)]
    pub work_phone_number: Option<String>,
    /// list: exact external ID filter.
    #[serde(default)]
    pub external_id: Option<String>,
    /// list: fulltime or occasional.
    #[serde(default)]
    pub state: Option<String>,
    /// list: active filter.
    #[serde(default)]
    pub active: Option<bool>,
    /// list: has-logged-in filter.
    #[serde(default)]
    pub has_logged_in: Option<bool>,
    /// list: native double-quoted filter expression, capped at 512 characters.
    #[serde(default)]
    pub query: Option<String>,
    /// Page number, starting at 1.
    #[serde(default)]
    pub page: Option<u32>,
    /// Page size, 1-100.
    #[serde(default)]
    pub per_page: Option<u32>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct GroupReadParams {
    /// What to read: list or get.
    pub action: String,
    /// Which groups: agent (GET /groups) or requester (GET /requester_groups).
    pub group_type: String,
    /// Workspace ID filter for the list.
    #[serde(default)]
    pub workspace_id: Option<u32>,
    /// Group ID (get; agent groups only).
    #[serde(default)]
    pub group_id: Option<u64>,
    /// Page number, starting at 1.
    #[serde(default)]
    pub page: Option<u32>,
    /// Page size, 1-100.
    #[serde(default)]
    pub per_page: Option<u32>,
}

pub async fn run(
    ctx: &ToolContext<'_>,
    name: &str,
    args: Option<JsonObject>,
) -> Result<Value, Error> {
    match name {
        "requester_read" => requester_read(ctx, args).await,
        "agent_read" => agent_read(ctx, args).await,
        "group_read" => group_read(ctx, args).await,
        _ => Err(Error::InvalidParameter {
            name: "tool",
            reason: format!("unknown people tool {name:?}"),
        }),
    }
}

/// Validate a native query expression: nonempty, bounded at the documented
/// 512 characters, wrapped in double quotes exactly once.
pub(crate) fn prepare_native_query(raw: &str) -> Result<String, Error> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Error::InvalidParameter {
            name: "query",
            reason: "the query must not be empty".to_owned(),
        });
    }
    let unwrapped = if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    };
    if unwrapped.contains('"') {
        return Err(Error::InvalidParameter {
            name: "query",
            reason: "the query expression must not contain double quotes; quote values with \
                     single quotes"
                .to_owned(),
        });
    }
    if unwrapped.len() > 512 {
        return Err(Error::InvalidParameter {
            name: "query",
            reason: format!(
                "the query expression is {} characters; the documented maximum is 512",
                unwrapped.len()
            ),
        });
    }
    Ok(format!("\"{unwrapped}\""))
}

fn check_id(name: &'static str, value: u64) -> Result<u64, Error> {
    if value == 0 || value > crate::limits::MAX_ID {
        return Err(Error::InvalidParameter {
            name,
            reason: format!("{value} is outside the supported ID range"),
        });
    }
    Ok(value)
}

fn list_query(
    params_page: Option<u32>,
    params_per_page: Option<u32>,
    pairs: Vec<(String, String)>,
) -> Result<Vec<(String, String)>, Error> {
    let (page, per_page) = validate_page_params(params_page, params_per_page)?;
    let mut query = pairs;
    query.push(("page".to_owned(), page.to_string()));
    query.push(("per_page".to_owned(), per_page.to_string()));
    Ok(query)
}

async fn requester_read(ctx: &ToolContext<'_>, args: Option<JsonObject>) -> Result<Value, Error> {
    let params: RequesterReadParams = parse_args("requester_read", args, ctx.secrets)?;
    match params.action.as_str() {
        "list" => {
            let mut pairs: Vec<(String, String)> = Vec::new();
            if let Some(email) = &params.email {
                pairs.push(("email".to_owned(), email.clone()));
            }
            if let Some(phone) = &params.work_phone_number {
                pairs.push(("work_phone_number".to_owned(), phone.clone()));
            }
            if let Some(phone) = &params.mobile_phone_number {
                pairs.push(("mobile_phone_number".to_owned(), phone.clone()));
            }
            if let Some(external_id) = &params.external_id {
                pairs.push(("external_id".to_owned(), external_id.clone()));
            }
            if let Some(active) = params.active {
                pairs.push(("active".to_owned(), active.to_string()));
            }
            if let Some(include_agents) = params.include_agents {
                pairs.push(("include_agents".to_owned(), include_agents.to_string()));
            }
            if let Some(raw) = &params.query {
                pairs.push(("query".to_owned(), prepare_native_query(raw)?));
            }
            let query = list_query(params.page, params.per_page, pairs)?;
            let (value, _rate_limit) = ctx
                .client
                .get_json(&["requesters"], &query, "requester list")
                .await?;
            let requesters =
                value
                    .get("requesters")
                    .and_then(Value::as_array)
                    .ok_or(Error::Schema {
                        detail: "requester list response did not carry a requesters array"
                            .to_owned(),
                    })?;
            Ok(serde_json::json!({
                "requesters": requesters,
                "count": requesters.len(),
            }))
        }
        "get" => {
            let requester_id = params.requester_id.ok_or(Error::MissingParameter {
                name: "requester_id",
            })?;
            check_id("requester_id", requester_id)?;
            let (value, _rate_limit) = ctx
                .client
                .get_json(&["requesters", &requester_id.to_string()], &[], "requester")
                .await?;
            Ok(value)
        }
        other => Err(Error::InvalidParameter {
            name: "action",
            reason: format!("{other:?} is not one of list, get"),
        }),
    }
}

async fn agent_read(ctx: &ToolContext<'_>, args: Option<JsonObject>) -> Result<Value, Error> {
    let params: AgentReadParams = parse_args("agent_read", args, ctx.secrets)?;
    match params.action.as_str() {
        "list" => {
            let mut pairs: Vec<(String, String)> = Vec::new();
            if let Some(email) = &params.email {
                pairs.push(("email".to_owned(), email.clone()));
            }
            if let Some(phone) = &params.work_phone_number {
                pairs.push(("work_phone_number".to_owned(), phone.clone()));
            }
            if let Some(external_id) = &params.external_id {
                pairs.push(("external_id".to_owned(), external_id.clone()));
            }
            if let Some(state) = &params.state {
                if state != "fulltime" && state != "occasional" {
                    return Err(Error::InvalidParameter {
                        name: "state",
                        reason: format!("{state:?} is not fulltime or occasional"),
                    });
                }
                pairs.push(("state".to_owned(), state.clone()));
            }
            if let Some(active) = params.active {
                pairs.push(("active".to_owned(), active.to_string()));
            }
            if let Some(has_logged_in) = params.has_logged_in {
                pairs.push(("has_logged_in".to_owned(), has_logged_in.to_string()));
            }
            if let Some(raw) = &params.query {
                pairs.push(("query".to_owned(), prepare_native_query(raw)?));
            }
            let query = list_query(params.page, params.per_page, pairs)?;
            let (value, _rate_limit) = ctx
                .client
                .get_json(&["agents"], &query, "agent list")
                .await?;
            let agents = value
                .get("agents")
                .and_then(Value::as_array)
                .ok_or(Error::Schema {
                    detail: "agent list response did not carry an agents array".to_owned(),
                })?;
            Ok(serde_json::json!({"agents": agents, "count": agents.len()}))
        }
        "get" => {
            let agent_id = params
                .agent_id
                .ok_or(Error::MissingParameter { name: "agent_id" })?;
            check_id("agent_id", agent_id)?;
            let (value, _rate_limit) = ctx
                .client
                .get_json(&["agents", &agent_id.to_string()], &[], "agent")
                .await?;
            Ok(value)
        }
        other => Err(Error::InvalidParameter {
            name: "action",
            reason: format!("{other:?} is not one of list, get"),
        }),
    }
}

async fn group_read(ctx: &ToolContext<'_>, args: Option<JsonObject>) -> Result<Value, Error> {
    let params: GroupReadParams = parse_args("group_read", args, ctx.secrets)?;
    let segments: Vec<String> = match params.group_type.as_str() {
        "agent" => vec!["groups".to_owned()],
        "requester" => vec!["requester_groups".to_owned()],
        other => {
            return Err(Error::InvalidParameter {
                name: "group_type",
                reason: format!("{other:?} is not agent or requester"),
            });
        }
    };
    match params.action.as_str() {
        "list" => {
            let mut pairs: Vec<(String, String)> = Vec::new();
            if let Some(workspace) = params.workspace_id {
                pairs.push(("workspace_id".to_owned(), workspace.to_string()));
            }
            let query = list_query(params.page, params.per_page, pairs)?;
            let segment_refs: Vec<&str> = segments.iter().map(String::as_str).collect();
            let (value, _rate_limit) = ctx
                .client
                .get_json(&segment_refs, &query, "group list")
                .await?;
            let mut clean = value.clone();
            sanitize::value(&mut clean, ctx.secrets);
            Ok(clean)
        }
        "get" => {
            if params.group_type != "agent" {
                return Err(Error::InvalidParameter {
                    name: "action",
                    reason: "get is only documented for agent groups; list requester groups \
                             and match by ID"
                        .to_owned(),
                });
            }
            let group_id = params
                .group_id
                .ok_or(Error::MissingParameter { name: "group_id" })?;
            check_id("group_id", group_id)?;
            let (value, _rate_limit) = ctx
                .client
                .get_json(&["groups", &group_id.to_string()], &[], "group")
                .await?;
            Ok(value)
        }
        other => Err(Error::InvalidParameter {
            name: "action",
            reason: format!("{other:?} is not one of list, get"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_query_is_quoted_exactly_once() {
        assert_eq!(
            prepare_native_query("primary:true").expect("wrap"),
            "\"primary:true\""
        );
        assert_eq!(
            prepare_native_query("\"primary:true\"").expect("keep"),
            "\"primary:true\""
        );
        assert!(prepare_native_query("").is_err());
        assert!(prepare_native_query("a:\"b\"").is_err());
        assert!(prepare_native_query(&"a".repeat(513)).is_err());
    }
}
