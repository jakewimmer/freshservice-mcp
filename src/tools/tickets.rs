// pattern: Functional Core
//! Ticket tools: `ticket_read` (list, get, filter, fields, conversations,
//! requested items), `ticket_task_read` (list, get), and
//! `ticket_attachment_download`.
//!
//! Lists are compact triage projections without bodies; detail views strip
//! description bodies unless explicitly requested; attachment metadata never
//! carries signed links. One upstream page per read with continuation
//! metadata; documented routes, parameter casing, and limits throughout.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use rmcp::model::JsonObject;
use serde::Deserialize;
use serde_json::Value;

use crate::error::Error;
use crate::limits::MAX_ID;
use crate::tools::projection::{compact_conversation, compact_ticket, detail_ticket, pagination};
use crate::tools::{
    ToolContext, ToolDef, action_schema, check_argument_relevance, parse_args, schema_of,
    validate_page_params, with_rate_limit,
};

/// Documented `include` values accepted on the view-ticket endpoint.
const TICKET_INCLUDES: [&str; 12] = [
    "tags",
    "requester",
    "stats",
    "assets",
    "problem",
    "change",
    "related_tickets",
    "requested_for",
    "department",
    "impacted_services",
    "ticket_attachments",
    "skill",
];

/// Which attachments a download may fetch and where their bytes come from.
#[derive(Debug, Clone, PartialEq, Eq)]
enum BytesSource {
    /// The documented tenant route GET /api/v2/attachments/{id}.
    TenantRoute(u64),
    /// The verified metadata's storage URL (conversation attachments).
    StorageUrl(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ResolvedAttachment {
    name: String,
    content_type: Option<String>,
    size: Option<i64>,
    source: BytesSource,
}

/// What ticket_read can read; the input schema documents these as a closed
/// enum so agents discover the exact choices from tools/list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(inline)]
pub enum TicketReadAction {
    List,
    Get,
    Filter,
    Fields,
    Conversations,
    #[serde(rename = "requested_items")]
    RequestedItems,
}

impl TicketReadAction {
    fn as_str(self) -> &'static str {
        match self {
            TicketReadAction::List => "list",
            TicketReadAction::Get => "get",
            TicketReadAction::Filter => "filter",
            TicketReadAction::Fields => "fields",
            TicketReadAction::Conversations => "conversations",
            TicketReadAction::RequestedItems => "requested_items",
        }
    }
}

/// Parameters for ticket_read. Which fields apply depends on `action`.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TicketReadParams {
    /// What to read: list, get, filter, fields, conversations, or
    /// requested_items.
    pub action: TicketReadAction,
    /// Ticket ID (get, conversations, requested_items).
    #[serde(default)]
    pub ticket_id: Option<u64>,
    /// list: restrict to one requester.
    #[serde(default)]
    pub requester_id: Option<u64>,
    /// list: restrict to one requester email.
    #[serde(default)]
    pub email: Option<String>,
    /// list: ISO-8601 datetime; tickets updated since.
    #[serde(default)]
    pub updated_since: Option<String>,
    /// list: restrict to Incident or Service Request.
    #[serde(default)]
    pub ticket_type: Option<String>,
    /// Workspace ID. Explicit input wins; with a configured default
    /// workspace, domain calls that support one receive it when this is
    /// absent. 0 means all workspaces where supported.
    #[serde(default)]
    pub workspace_id: Option<u32>,
    /// list: sort direction (asc or desc; upstream default desc).
    #[serde(default)]
    pub order_type: Option<String>,
    /// Page number, starting at 1.
    #[serde(default)]
    pub page: Option<u32>,
    /// Page size, 1-100.
    #[serde(default)]
    pub per_page: Option<u32>,
    /// get: documented include values (tags, requester, stats, assets,
    /// problem, change, related_tickets, requested_for, department,
    /// impacted_services, ticket_attachments, skill).
    #[serde(default)]
    pub include: Option<Vec<String>>,
    /// get: keep the description and description_text bodies in the output
    /// (default false: bodies are stripped from detail views).
    #[serde(default)]
    pub include_description: Option<bool>,
    /// filter: the native Freshservice filter expression, for example
    /// `status:2 AND priority:3`. It is double-quoted exactly once for the
    /// upstream API; expressions are capped at 512 characters.
    #[serde(default)]
    pub query: Option<String>,
    /// conversations/requested_items: sort key (created_at or updated_at).
    #[serde(default)]
    pub order_by: Option<String>,
    /// conversations: keep the HTML body instead of the plain-text one
    /// (default false).
    #[serde(default)]
    pub include_body_html: Option<bool>,
}

pub fn tool_defs() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "ticket_read",
            category: crate::config::Category::Tickets,
            description: "Read tickets: list (compact triage records, no bodies), get one ticket by ID \
                 (description bodies stripped unless include_description), filter with the \
                 native double-quoted query language, list ticket form fields, page through \
                 a ticket's conversations (plain-text bodies, attachments as metadata), or \
                 list a service request's requested items. One upstream page per call with \
                 continuation metadata; description bodies are never fetched per list item.",
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: true,
            schema: action_schema(
                schema_of::<TicketReadParams>(),
                &[
                    ("get", &["ticket_id"]),
                    ("filter", &["query"]),
                    ("conversations", &["ticket_id"]),
                    ("requested_items", &["ticket_id"]),
                ],
            ),
        },
        ToolDef {
            name: "ticket_task_read",
            category: crate::config::Category::Tickets,
            description: "Read ticket tasks: list all tasks of one ticket or fetch one task by ID. \
                 Task status is numeric (1 Open, 2 In Progress, 3 Completed, 4 Blocked, or \
                 a tenant-defined custom status).",
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: true,
            schema: action_schema(
                schema_of::<TicketTaskReadParams>(),
                &[("get", &["task_id"])],
            ),
        },
        ToolDef {
            name: "ticket_attachment_download",
            category: crate::config::Category::Tickets,
            description: "Download one attachment of a ticket (or of one of its conversations) after \
                 verifying the attachment belongs to the named ticket. Reads tenant data but \
                 writes locally: output is written to a file in the exchange directory by \
                 default (returns the absolute path), so this tool is annotated as not \
                 read-only; inline base64 is available on request only when it fits the \
                 response budget. Ticket attachments are fetched over the documented \
                 authenticated tenant route (a redirect is validated against the strict \
                 storage policy and re-requested without credentials); conversation \
                 attachments use their verified metadata storage URL. Only the documented \
                 storage destination (s3.amazonaws.com under the cdn.freshgenie.com helpdesk \
                 attachments prefix, https, port 443) is accepted, and no credentials ever \
                 leave the tenant origin.",
            read_only: false,
            destructive: false,
            idempotent: true,
            open_world: true,
            schema: action_schema(schema_of::<AttachmentDownloadParams>(), &[]),
        },
    ]
}

/// Parameters for ticket_task_read.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TicketTaskReadParams {
    /// What to read: list or get.
    pub action: TicketTaskReadAction,
    /// Ticket ID.
    pub ticket_id: u64,
    /// Task ID (get).
    #[serde(default)]
    pub task_id: Option<u64>,
}

/// What ticket_task_read can read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(inline)]
pub enum TicketTaskReadAction {
    List,
    Get,
}

impl TicketTaskReadAction {
    fn as_str(self) -> &'static str {
        match self {
            TicketTaskReadAction::List => "list",
            TicketTaskReadAction::Get => "get",
        }
    }
}

/// Parameters for ticket_attachment_download.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AttachmentDownloadParams {
    /// Ticket ID the attachment belongs to.
    pub ticket_id: u64,
    /// Attachment ID from ticket or conversation metadata.
    pub attachment_id: u64,
    /// Conversation ID when the attachment lives on a note or reply.
    #[serde(default)]
    pub conversation_id: Option<u64>,
    /// Output mode: "file" (default; writes into the exchange directory and
    /// returns the absolute path) or "inline" (base64 in the response, only
    /// when it fits the response budget).
    #[serde(default)]
    pub mode: Option<String>,
}

/// Dispatch one tickets tool call by name.
pub async fn run(
    ctx: &ToolContext<'_>,
    name: &str,
    args: Option<JsonObject>,
) -> Result<Value, Error> {
    match name {
        "ticket_read" => ticket_read(ctx, args).await,
        "ticket_task_read" => ticket_task_read(ctx, args).await,
        "ticket_attachment_download" => attachment_download(ctx, args).await,
        _ => Err(Error::InvalidParameter {
            name: "tool",
            reason: format!("unknown tickets tool {name:?}"),
        }),
    }
}

/// Resolve the effective workspace for calls that support one: explicit
/// input wins over the configured default; absent both, no parameter is sent.
fn effective_workspace(ctx: &ToolContext<'_>, explicit: Option<u32>) -> Option<u32> {
    explicit.or(ctx.workspace)
}

/// Positive-ID validation for caller-supplied IDs.
fn check_id(name: &'static str, value: u64) -> Result<u64, Error> {
    if value == 0 || value > MAX_ID {
        return Err(Error::InvalidParameter {
            name,
            reason: format!("{value} is outside the supported ID range 1..={MAX_ID}"),
        });
    }
    Ok(value)
}

/// Wrap the native filter expression in double quotes exactly once. An
/// expression the caller already wrapped is accepted as-is after trimming;
/// embedded double quotes are rejected so the upstream expression can never
/// be reshaped by this layer.
pub fn prepare_filter_query(raw: &str) -> Result<String, Error> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Error::InvalidParameter {
            name: "query",
            reason: "the filter query must not be empty".to_owned(),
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
            reason: "the filter expression must not contain double quotes; quote string \
                     values with single quotes"
                .to_owned(),
        });
    }
    // The documented limit counts characters, not bytes: a multibyte
    // expression of at most 512 characters is accepted even though its
    // UTF-8 encoding is longer.
    if unwrapped.chars().count() > 512 {
        return Err(Error::InvalidParameter {
            name: "query",
            reason: format!(
                "the filter expression is {} characters; the documented maximum is 512",
                unwrapped.chars().count()
            ),
        });
    }
    Ok(format!("\"{unwrapped}\""))
}

/// Validate the get include list against the documented values.
fn validate_includes(raw: &[String]) -> Result<Option<String>, Error> {
    if raw.is_empty() {
        return Ok(None);
    }
    let mut seen = Vec::new();
    for include in raw {
        let include = include.trim();
        if !TICKET_INCLUDES.contains(&include) {
            return Err(Error::InvalidParameter {
                name: "include",
                reason: format!(
                    "{include:?} is not a documented include value; accepted: {}",
                    TICKET_INCLUDES.join(", ")
                ),
            });
        }
        if !seen.contains(&include) {
            seen.push(include);
        }
    }
    Ok(Some(seen.join(",")))
}

fn validate_order_type(raw: &str) -> Result<(), Error> {
    if raw == "asc" || raw == "desc" {
        Ok(())
    } else {
        Err(Error::InvalidParameter {
            name: "order_type",
            reason: format!("{raw:?} is not asc or desc"),
        })
    }
}

fn validate_order_by(raw: &str) -> Result<(), Error> {
    if raw == "created_at" || raw == "updated_at" {
        Ok(())
    } else {
        Err(Error::InvalidParameter {
            name: "order_by",
            reason: format!("{raw:?} is not created_at or updated_at"),
        })
    }
}

/// Wrapper-level argument relevance: an argument belonging to a different
/// action than the one submitted is rejected before any dispatch, never
/// silently ignored.
fn ensure_relevant(params: &TicketReadParams) -> Result<(), Error> {
    let set = [
        ("ticket_id", params.ticket_id.is_some()),
        ("requester_id", params.requester_id.is_some()),
        ("email", params.email.is_some()),
        ("updated_since", params.updated_since.is_some()),
        ("ticket_type", params.ticket_type.is_some()),
        ("workspace_id", params.workspace_id.is_some()),
        ("order_type", params.order_type.is_some()),
        ("page", params.page.is_some()),
        ("per_page", params.per_page.is_some()),
        ("include", params.include.is_some()),
        ("include_description", params.include_description.is_some()),
        ("query", params.query.is_some()),
        ("order_by", params.order_by.is_some()),
        ("include_body_html", params.include_body_html.is_some()),
    ];
    let allowed: &[&str] = match params.action {
        TicketReadAction::List => &[
            "requester_id",
            "email",
            "updated_since",
            "ticket_type",
            "workspace_id",
            "order_type",
            "page",
            "per_page",
        ],
        TicketReadAction::Get => &["ticket_id", "include", "include_description"],
        TicketReadAction::Filter => &["query", "page", "per_page", "workspace_id"],
        TicketReadAction::Fields => &["workspace_id"],
        TicketReadAction::Conversations => &[
            "ticket_id",
            "order_by",
            "order_type",
            "page",
            "per_page",
            "include_body_html",
        ],
        TicketReadAction::RequestedItems => {
            &["ticket_id", "order_by", "order_type", "page", "per_page"]
        }
    };
    check_argument_relevance(&set, allowed, params.action.as_str())
}

async fn ticket_read(ctx: &ToolContext<'_>, args: Option<JsonObject>) -> Result<Value, Error> {
    let params: TicketReadParams = parse_args("ticket_read", args, ctx.secrets)?;
    ensure_relevant(&params)?;
    match params.action {
        TicketReadAction::List => {
            let (page, per_page) = validate_page_params(params.page, params.per_page)?;
            let mut query: Vec<(String, String)> = vec![
                ("page".to_owned(), page.to_string()),
                ("per_page".to_owned(), per_page.to_string()),
            ];
            if let Some(requester_id) = params.requester_id {
                check_id("requester_id", requester_id)?;
                query.push(("requester_id".to_owned(), requester_id.to_string()));
            }
            if let Some(email) = &params.email {
                query.push(("email".to_owned(), email.clone()));
            }
            if let Some(updated_since) = &params.updated_since {
                query.push(("updated_since".to_owned(), updated_since.clone()));
            }
            if let Some(ticket_type) = &params.ticket_type {
                if ticket_type != "Incident" && ticket_type != "Service Request" {
                    return Err(Error::InvalidParameter {
                        name: "ticket_type",
                        reason: format!("{ticket_type:?} is not Incident or Service Request"),
                    });
                }
                query.push(("type".to_owned(), ticket_type.clone()));
            }
            if let Some(order_type) = &params.order_type {
                validate_order_type(order_type)?;
                query.push(("order_type".to_owned(), order_type.clone()));
            }
            if let Some(workspace) = effective_workspace(ctx, params.workspace_id) {
                query.push(("workspace_id".to_owned(), workspace.to_string()));
            }
            let (value, rate_limit, link_next) = ctx
                .client
                .get_json(&["tickets"], &query, "ticket list")
                .await?;
            let tickets = value
                .get("tickets")
                .and_then(Value::as_array)
                .ok_or(Error::Schema {
                    detail: "ticket list response did not carry a tickets array".to_owned(),
                })?;
            let projected: Vec<Value> = tickets
                .iter()
                .filter_map(Value::as_object)
                .map(|record| compact_ticket(record, ctx.secrets))
                .collect();
            Ok(with_rate_limit(
                serde_json::json!({
                    "tickets": projected,
                    "pagination": pagination(page, per_page, projected.len(), None, Some(link_next)),
                }),
                rate_limit,
            ))
        }
        TicketReadAction::Get => {
            let ticket_id = params
                .ticket_id
                .ok_or(Error::MissingParameter { name: "ticket_id" })?;
            check_id("ticket_id", ticket_id)?;
            let includes = validate_includes(params.include.as_deref().unwrap_or(&[]))?;
            let query = includes
                .map(|include| vec![("include".to_owned(), include)])
                .unwrap_or_default();
            let (value, rate_limit, _link_next) = ctx
                .client
                .get_json(&["tickets", &ticket_id.to_string()], &query, "ticket")
                .await?;
            let ticket = value
                .get("ticket")
                .and_then(Value::as_object)
                .ok_or(Error::Schema {
                    detail: "ticket response did not carry a ticket object".to_owned(),
                })?;
            let include_description = params.include_description.unwrap_or(false);
            Ok(with_rate_limit(
                serde_json::json!({
                    "ticket": detail_ticket(ticket, include_description, ctx.secrets),
                }),
                rate_limit,
            ))
        }
        TicketReadAction::Filter => {
            let raw = params
                .query
                .as_deref()
                .ok_or(Error::MissingParameter { name: "query" })?;
            let quoted = prepare_filter_query(raw)?;
            let (page, per_page) = validate_page_params(params.page, params.per_page)?;
            let mut query: Vec<(String, String)> = vec![("query".to_owned(), quoted)];
            query.push(("page".to_owned(), page.to_string()));
            query.push(("per_page".to_owned(), per_page.to_string()));
            if let Some(workspace) = effective_workspace(ctx, params.workspace_id) {
                query.push(("workspace_id".to_owned(), workspace.to_string()));
            }
            let (value, rate_limit, link_next) = ctx
                .client
                .get_json(&["tickets", "filter"], &query, "ticket filter")
                .await?;
            let tickets = value
                .get("tickets")
                .and_then(Value::as_array)
                .ok_or(Error::Schema {
                    detail: "ticket filter response did not carry a tickets array".to_owned(),
                })?;
            let total = value.get("total").and_then(Value::as_i64);
            let projected: Vec<Value> = tickets
                .iter()
                .filter_map(Value::as_object)
                .map(|record| compact_ticket(record, ctx.secrets))
                .collect();
            Ok(with_rate_limit(
                serde_json::json!({
                    "tickets": projected,
                    "pagination": pagination(page, per_page, projected.len(), total, Some(link_next)),
                }),
                rate_limit,
            ))
        }
        TicketReadAction::Fields => {
            let mut query: Vec<(String, String)> = Vec::new();
            if let Some(workspace) = effective_workspace(ctx, params.workspace_id) {
                query.push(("workspace_id".to_owned(), workspace.to_string()));
            }
            let (value, rate_limit, _link_next) = ctx
                .client
                .get_json(&["ticket_form_fields"], &query, "ticket fields")
                .await?;
            // The endpoint returns a bare array; wrap it for a stable shape.
            let fields = value.as_array().ok_or(Error::Schema {
                detail: "ticket fields response was not an array".to_owned(),
            })?;
            Ok(with_rate_limit(
                serde_json::json!({
                    "fields": fields,
                    "count": fields.len(),
                }),
                rate_limit,
            ))
        }
        TicketReadAction::Conversations => {
            let ticket_id = params
                .ticket_id
                .ok_or(Error::MissingParameter { name: "ticket_id" })?;
            check_id("ticket_id", ticket_id)?;
            let (page, per_page) = validate_page_params(params.page, params.per_page)?;
            let mut query: Vec<(String, String)> = vec![
                ("page".to_owned(), page.to_string()),
                ("per_page".to_owned(), per_page.to_string()),
            ];
            if let Some(order_by) = &params.order_by {
                validate_order_by(order_by)?;
                query.push(("order_by".to_owned(), order_by.clone()));
            }
            if let Some(order_type) = &params.order_type {
                validate_order_type(order_type)?;
                query.push(("order_type".to_owned(), order_type.clone()));
            }
            let (value, rate_limit, link_next) = ctx
                .client
                .get_json(
                    &["tickets", &ticket_id.to_string(), "conversations"],
                    &query,
                    "conversations",
                )
                .await?;
            let conversations =
                value
                    .get("conversations")
                    .and_then(Value::as_array)
                    .ok_or(Error::Schema {
                        detail: "conversations response did not carry a conversations array"
                            .to_owned(),
                    })?;
            let include_body_html = params.include_body_html.unwrap_or(false);
            let projected: Vec<Value> = conversations
                .iter()
                .filter_map(Value::as_object)
                .map(|record| compact_conversation(record, include_body_html, ctx.secrets))
                .collect();
            Ok(with_rate_limit(
                serde_json::json!({
                    "conversations": projected,
                    "pagination": pagination(page, per_page, projected.len(), None, Some(link_next)),
                }),
                rate_limit,
            ))
        }
        TicketReadAction::RequestedItems => {
            let ticket_id = params
                .ticket_id
                .ok_or(Error::MissingParameter { name: "ticket_id" })?;
            check_id("ticket_id", ticket_id)?;
            let (page, per_page) = validate_page_params(params.page, params.per_page)?;
            let mut query: Vec<(String, String)> = vec![
                ("page".to_owned(), page.to_string()),
                ("per_page".to_owned(), per_page.to_string()),
            ];
            if let Some(order_by) = &params.order_by {
                validate_order_by(order_by)?;
                query.push(("order_by".to_owned(), order_by.clone()));
            }
            if let Some(order_type) = &params.order_type {
                validate_order_type(order_type)?;
                query.push(("order_type".to_owned(), order_type.clone()));
            }
            let (value, rate_limit, link_next) = ctx
                .client
                .get_json(
                    &["tickets", &ticket_id.to_string(), "requested_items"],
                    &query,
                    "requested items",
                )
                .await?;
            let items = value
                .get("requested_items")
                .and_then(Value::as_array)
                .ok_or(Error::Schema {
                    detail: "requested items response did not carry a requested_items array"
                        .to_owned(),
                })?;
            let projected: Vec<Value> = items
                .iter()
                .map(|item| {
                    let mut clean = item.clone();
                    crate::sanitize::value(&mut clean, ctx.secrets);
                    clean
                })
                .collect();
            Ok(with_rate_limit(
                serde_json::json!({
                    "requested_items": projected,
                    "pagination": pagination(page, per_page, projected.len(), None, Some(link_next)),
                }),
                rate_limit,
            ))
        }
    }
}

async fn ticket_task_read(ctx: &ToolContext<'_>, args: Option<JsonObject>) -> Result<Value, Error> {
    let params: TicketTaskReadParams = parse_args("ticket_task_read", args, ctx.secrets)?;
    check_id("ticket_id", params.ticket_id)?;
    // task_id belongs to the get action only.
    let allowed: &[&str] = match params.action {
        TicketTaskReadAction::List => &[],
        TicketTaskReadAction::Get => &["task_id"],
    };
    check_argument_relevance(
        &[("task_id", params.task_id.is_some())],
        allowed,
        params.action.as_str(),
    )?;
    match params.action {
        TicketTaskReadAction::List => {
            let (value, rate_limit, _link_next) = ctx
                .client
                .get_json(
                    &["tickets", &params.ticket_id.to_string(), "tasks"],
                    &[],
                    "tasks",
                )
                .await?;
            let tasks = value
                .get("tasks")
                .and_then(Value::as_array)
                .ok_or(Error::Schema {
                    detail: "tasks response did not carry a tasks array".to_owned(),
                })?;
            Ok(with_rate_limit(
                serde_json::json!({"tasks": tasks, "count": tasks.len()}),
                rate_limit,
            ))
        }
        TicketTaskReadAction::Get => {
            let task_id = params
                .task_id
                .ok_or(Error::MissingParameter { name: "task_id" })?;
            check_id("task_id", task_id)?;
            let (value, rate_limit, _link_next) = ctx
                .client
                .get_json(
                    &[
                        "tickets",
                        &params.ticket_id.to_string(),
                        "tasks",
                        &task_id.to_string(),
                    ],
                    &[],
                    "task",
                )
                .await?;
            let task = value.get("task").ok_or(Error::Schema {
                detail: "task response did not carry a task object".to_owned(),
            })?;
            Ok(with_rate_limit(
                serde_json::json!({"task": task}),
                rate_limit,
            ))
        }
    }
}

/// Locate the attachment metadata by parentage and classify its byte source.
///
/// Conversation attachments resolve through a page of the ticket's
/// conversations (which also proves the conversation belongs to the ticket);
/// ticket attachments resolve through the ticket detail with the
/// `ticket_attachments` include.
async fn resolve_attachment(
    ctx: &ToolContext<'_>,
    ticket_id: u64,
    conversation_id: Option<u64>,
    attachment_id: u64,
) -> Result<ResolvedAttachment, Error> {
    match conversation_id {
        Some(conversation_id) => {
            check_id("conversation_id", conversation_id)?;
            let mut page = 1u32;
            const PER_PAGE: u32 = 100;
            loop {
                let (value, _rate_limit, _link_next) = ctx
                    .client
                    .get_json(
                        &["tickets", &ticket_id.to_string(), "conversations"],
                        &[
                            ("page".to_owned(), page.to_string()),
                            ("per_page".to_owned(), PER_PAGE.to_string()),
                        ],
                        "conversations",
                    )
                    .await?;
                let conversations =
                    value
                        .get("conversations")
                        .and_then(Value::as_array)
                        .ok_or(Error::Schema {
                            detail: "conversations response did not carry a conversations array"
                                .to_owned(),
                        })?;
                for conversation in conversations {
                    if conversation.get("id").and_then(Value::as_i64)
                        != Some(conversation_id as i64)
                    {
                        continue;
                    }
                    if let Some(found) = find_attachment(conversation, attachment_id, true) {
                        return Ok(found);
                    }
                    return Err(Error::NotFound { kind: "attachment" });
                }
                if (conversations.len() as u32) < PER_PAGE {
                    break;
                }
                page += 1;
                if page > 100 {
                    return Err(Error::NotFound {
                        kind: "conversation",
                    });
                }
            }
            Err(Error::NotFound {
                kind: "conversation",
            })
        }
        None => {
            let (value, _rate_limit, _link_next) = ctx
                .client
                .get_json(
                    &["tickets", &ticket_id.to_string()],
                    &[("include".to_owned(), "ticket_attachments".to_owned())],
                    "ticket",
                )
                .await?;
            let ticket = value.get("ticket").ok_or(Error::Schema {
                detail: "ticket response did not carry a ticket object".to_owned(),
            })?;
            find_attachment(ticket, attachment_id, false)
                .ok_or(Error::NotFound { kind: "attachment" })
        }
    }
}

/// Find one attachment inside an object's attachments arrays, verifying its
/// parent linkage happened upstream. Ticket-level attachments always come
/// back as tenant-route sources (the documented authenticated download route
/// is preferred for ticket files); only conversation attachments carry a
/// metadata storage URL.
fn find_attachment(
    record: &Value,
    attachment_id: u64,
    conversation_scoped: bool,
) -> Option<ResolvedAttachment> {
    for key in ["attachments", "ticket_attachments"] {
        let Some(items) = record.get(key).and_then(Value::as_array) else {
            continue;
        };
        for item in items {
            if item.get("id").and_then(Value::as_i64) != Some(attachment_id as i64) {
                continue;
            }
            let name = item
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("attachment")
                .to_owned();
            let content_type = item
                .get("content_type")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let size = item.get("size").and_then(Value::as_i64);
            let source = if conversation_scoped {
                match item.get("attachment_url").and_then(Value::as_str) {
                    Some(url) => BytesSource::StorageUrl(url.to_owned()),
                    None => BytesSource::TenantRoute(attachment_id),
                }
            } else {
                // Ticket files: the documented tenant route is preferred even
                // when metadata carries a storage URL; a redirect from that
                // route is validated manually before any credential-free
                // storage re-request.
                BytesSource::TenantRoute(attachment_id)
            };
            return Some(ResolvedAttachment {
                name,
                content_type,
                size,
                source,
            });
        }
    }
    None
}

async fn attachment_download(
    ctx: &ToolContext<'_>,
    args: Option<JsonObject>,
) -> Result<Value, Error> {
    let params: AttachmentDownloadParams =
        parse_args("ticket_attachment_download", args, ctx.secrets)?;
    check_id("ticket_id", params.ticket_id)?;
    check_id("attachment_id", params.attachment_id)?;
    let mode = params.mode.as_deref().unwrap_or("file");
    if mode != "file" && mode != "inline" {
        return Err(Error::InvalidParameter {
            name: "mode",
            reason: format!("{mode:?} is not file or inline"),
        });
    }

    let resolved = resolve_attachment(
        ctx,
        params.ticket_id,
        params.conversation_id,
        params.attachment_id,
    )
    .await?;

    // Inline base64 carries a 4/3 size overhead; refuse BEFORE any byte
    // fetch when the verified metadata size already shows the encoded output
    // would exceed the response budget. Metadata sizes are untrusted:
    // negative values are malformed (fail closed) and huge values are
    // handled with checked arithmetic instead of wrapping.
    if mode == "inline"
        && let Some(size) = resolved.size
    {
        let refused = match usize::try_from(size) {
            Err(_) => Some("the attachment metadata carries a negative size".to_owned()),
            Ok(size) => match size.div_ceil(3).checked_mul(4) {
                Some(encoded_size) if encoded_size > ctx.budget => Some(format!(
                    "inline output needs about {encoded_size} bytes and would exceed the response budget ({}); use mode \"file\"",
                    ctx.budget
                )),
                Some(_) => None,
                None => {
                    Some("the attachment metadata size overflows the inline estimate".to_owned())
                }
            },
        };
        if let Some(reason) = refused {
            return Err(Error::InvalidParameter {
                name: "mode",
                reason,
            });
        }
    }

    // Fetch the bytes through the classified source.
    let bytes = match resolved.source {
        BytesSource::TenantRoute(attachment_id) => {
            let fetch = ctx
                .client
                .fetch_attachment(
                    &["attachments", &attachment_id.to_string()],
                    crate::limits::BINARY_AGGREGATE_LIMIT,
                )
                .await?;
            if fetch.status == 200 {
                fetch.bytes.unwrap_or_default()
            } else if (300..400).contains(&fetch.status) {
                // Redirected to storage: validate the target manually and
                // re-request it without tenant credentials.
                let location = fetch.location.ok_or(Error::UnexpectedRedirect {
                    status: fetch.status,
                })?;
                let validated = crate::download::validate_storage_url(&location)?;
                ctx.fetch_storage_bytes(validated, crate::limits::BINARY_AGGREGATE_LIMIT)
                    .await?
            } else {
                return Err(Error::Upstream {
                    status: fetch.status,
                });
            }
        }
        BytesSource::StorageUrl(url) => {
            let validated = crate::download::validate_storage_url(&url)?;
            ctx.fetch_storage_bytes(validated, crate::limits::BINARY_AGGREGATE_LIMIT)
                .await?
        }
    };

    let safe_name = crate::identifiers::sanitize_file_name(&resolved.name)?;
    match mode {
        "file" => {
            let published = ctx.exchange.publish_bytes(&safe_name, &bytes)?;
            Ok(serde_json::json!({
                "mode": "file",
                "ticket_id": params.ticket_id,
                "attachment_id": params.attachment_id,
                "name": resolved.name,
                "content_type": resolved.content_type,
                "byte_size": bytes.len(),
                "file": {
                    "path": published.absolute_path.display().to_string(),
                    "name": published.relative_name,
                    "byte_size": published.byte_size,
                },
            }))
        }
        _ => {
            // Measure the COMPLETE serialized inline result (the same shape
            // the server would send): an inline answer is only returned when
            // the full result fits the budget, never spilled.
            let inline = serde_json::json!({
                "mode": "inline",
                "ticket_id": params.ticket_id,
                "attachment_id": params.attachment_id,
                "name": resolved.name,
                "content_type": resolved.content_type,
                "byte_size": bytes.len(),
                "content_base64": B64.encode(bytes),
            });
            let (_, measured) =
                crate::result_budget::measured_result(&inline).map_err(|error| match error {
                    Error::Schema { detail } => Error::Schema { detail },
                    other => other,
                })?;
            if measured > ctx.budget {
                return Err(Error::InvalidParameter {
                    name: "mode",
                    reason: format!(
                        "inline output serializes to {measured} bytes and would exceed the response budget ({}); use mode \"file\"",
                        ctx.budget
                    ),
                });
            }
            Ok(inline)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_query_is_quoted_exactly_once() {
        assert_eq!(
            prepare_filter_query("status:2 AND priority:3").expect("wrap"),
            "\"status:2 AND priority:3\""
        );
        // Already-quoted input is accepted verbatim (one pair total).
        assert_eq!(
            prepare_filter_query("\"(status:2 OR status:3)\"").expect("keep"),
            "\"(status:2 OR status:3)\""
        );
        assert!(prepare_filter_query("").is_err());
        assert!(prepare_filter_query("   ").is_err());
        // Embedded double quotes are rejected so the expression is never reshaped.
        assert!(prepare_filter_query("subject:\"a b\"").is_err());
        let long = "a".repeat(513);
        assert!(prepare_filter_query(&long).is_err());
        let exactly = "a".repeat(512);
        assert!(prepare_filter_query(&exactly).is_ok());
        // The documented limit counts characters, not bytes.
        let multibyte_512 = "é".repeat(512);
        assert!(prepare_filter_query(&multibyte_512).is_ok());
        let multibyte_513 = "é".repeat(513);
        assert!(prepare_filter_query(&multibyte_513).is_err());
    }

    #[test]
    fn includes_validate_against_documented_values() {
        assert_eq!(validate_includes(&[]).unwrap(), None);
        assert_eq!(
            validate_includes(&["tags".to_owned(), "stats".to_owned()]).unwrap(),
            Some("tags,stats".to_owned())
        );
        assert_eq!(
            validate_includes(&["tags".to_owned(), "tags".to_owned()]).unwrap(),
            Some("tags".to_owned())
        );
        assert!(validate_includes(&["conversations".to_owned()]).is_err());
        assert!(validate_includes(&["description".to_owned()]).is_err());
    }

    #[test]
    fn explicit_workspace_wins_over_default() {
        let client = test_context(None);
        assert_eq!(effective_workspace(&client, Some(7)), Some(7));
        let with_default = test_context(Some(2));
        assert_eq!(effective_workspace(&with_default, None), Some(2));
        assert_eq!(effective_workspace(&with_default, Some(9)), Some(9));
        let none = test_context(None);
        assert_eq!(effective_workspace(&none, None), None);
    }

    fn test_context(workspace: Option<u32>) -> ToolContext<'static> {
        // The context is only used for the workspace decision here; the
        // client and exchange fields are never touched by effective_workspace.
        let client = Box::leak(Box::new({
            let base: reqwest::Url = "http://127.0.0.1:1/api/v2".parse().unwrap();
            crate::http::TenantClient::new_for_testing(
                base,
                "synthetic-key",
                std::time::Duration::from_secs(1),
                crate::limits::JSON_BODY_LIMIT,
            )
            .unwrap_or_else(|e| panic!("client must build: {e}"))
        }));
        let exchange = Box::leak(Box::new(
            crate::exchange::Exchange::open_private().expect("exchange"),
        ));
        let secrets = Box::leak(Box::new(crate::sanitize::Secrets::from_api_key(
            "synthetic-key",
        )));
        ToolContext {
            client,
            exchange,
            secrets,
            workspace,
            budget: 1_000,
            storage_pinned: None,
            storage_root_der: None,
        }
    }

    #[test]
    fn ids_are_positive_and_bounded() {
        assert!(check_id("id", 1).is_ok());
        assert!(check_id("id", MAX_ID).is_ok());
        assert!(check_id("id", 0).is_err());
        assert!(check_id("id", MAX_ID + 1).is_err());
    }
}
