// pattern: Functional Core
//! Ticket mutation tools: `ticket_write` (create, partial update, batch
//! update, add/update requested items), `ticket_delete`, `ticket_note`
//! (private notes, single or batch), `ticket_note_delete` (verified),
//! `ticket_reply` (public), `ticket_task_write`, and `ticket_task_delete`.
//!
//! Every submitted mutation returns a receipt (see `tools::receipt`): a
//! definitive success (with response data when it fits the budget), an
//! item-level rejection, or an unknown outcome the caller must reconcile
//! before retrying. Batch semantics: 1..=25 items, every input prevalidated
//! (including bounded attachment content) before the first dispatch; items
//! execute in order; `continue_on_error` (default true) applies only to
//! item-level upstream rejections — auth, permission, throttling, systemic,
//! and uncertain outcomes always stop. Ordered batch receipts carry index,
//! ticket ID, a flat outcome object, and explicit outcome counts. No
//! rollback, no replay; transport ambiguity is reported as unknown, never
//! as success.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use rmcp::model::JsonObject;
use serde::Deserialize;
use serde_json::{Map, Value};

use crate::error::Error;
use crate::limits::{BINARY_AGGREGATE_LIMIT, INLINE_ATTACHMENT_LIMIT, MAX_BATCH_ITEMS};
use crate::tools::receipt;
use crate::tools::{
    ToolContext, ToolDef, action_schema, check_argument_relevance, parse_args, schema_of,
};

/// One attachment for a note or reply: inline base64 bytes or a file inside
/// the exchange directory.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AttachmentInput {
    /// Attachment file name as it should appear on the note.
    pub name: String,
    /// Base64-encoded content (inline mode).
    #[serde(default)]
    pub content_base64: Option<String>,
    /// File name relative to the exchange directory (file mode).
    #[serde(default)]
    pub file: Option<String>,
}

impl AttachmentInput {
    /// Resolve to decoded bytes under the per-operation aggregate budget.
    async fn resolve(
        &self,
        ctx: &ToolContext<'_>,
        remaining: &mut usize,
    ) -> Result<(String, Vec<u8>), Error> {
        let name = crate::identifiers::sanitize_file_name(&self.name)?;
        match (&self.content_base64, &self.file) {
            (Some(base64), None) => {
                let bytes = B64
                    .decode(base64.trim())
                    .map_err(|_| Error::InvalidParameter {
                        name: "attachments.content_base64",
                        reason: format!("{:?} is not valid base64", self.name),
                    })?;
                if bytes.len() > INLINE_ATTACHMENT_LIMIT || bytes.len() > *remaining {
                    return Err(Error::BodyTooLarge {
                        kind: crate::error::BodyKind::Binary,
                        limit_bytes: INLINE_ATTACHMENT_LIMIT.min(*remaining),
                    });
                }
                *remaining -= bytes.len();
                Ok((name, bytes))
            }
            (None, Some(relative)) => {
                let bytes = ctx.exchange.read_input(relative, *remaining)?;
                *remaining -= bytes.len();
                Ok((name, bytes))
            }
            (Some(_), Some(_)) => Err(Error::InvalidParameter {
                name: "attachments",
                reason: format!(
                    "{:?} sets both content_base64 and file; choose one source",
                    self.name
                ),
            }),
            (None, None) => Err(Error::InvalidParameter {
                name: "attachments",
                reason: format!("{:?} needs content_base64 or file", self.name),
            }),
        }
    }
}

/// Resolve every attachment before any dispatch (batch prevalidation covers
/// bounded content before the first request).
async fn resolve_attachments(
    ctx: &ToolContext<'_>,
    inputs: &[AttachmentInput],
) -> Result<Vec<(String, Vec<u8>)>, Error> {
    let mut remaining = BINARY_AGGREGATE_LIMIT;
    let mut resolved = Vec::with_capacity(inputs.len());
    for input in inputs {
        resolved.push(input.resolve(ctx, &mut remaining).await?);
    }
    Ok(resolved)
}

pub fn tool_defs() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "ticket_write",
            category: crate::config::Category::Tickets,
            description: "Create a ticket, apply a partial update (only provided fields are sent), \
                 batch-update up to 25 tickets in order with per-item receipts, or add or \
                 update requested items on a service request. Add requires item_id (the \
                 catalog item's DISPLAY ID) with optional quantity and the item's required \
                 form fields as custom_fields; update PUTs the instance addressed by \
                 requested_item_id, never the catalog item ID; upstream requires remarks \
                 when cancelling a requested item. Batch rules: all inputs are prevalidated \
                 before any dispatch; items execute in order; continue_on_error (default \
                 true) applies only to item-level rejections — auth, permission, \
                 throttling, systemic, and uncertain outcomes always stop; no rollback and \
                 no replay.",
            read_only: false,
            destructive: false,
            idempotent: false,
            open_world: true,
            schema: action_schema(
                schema_of::<TicketWriteParams>(),
                &[
                    ("create", &["fields"]),
                    ("update", &["fields", "ticket_id"]),
                    ("batch_update", &["tickets"]),
                    ("add_requested_items", &["ticket_id", "items"]),
                    (
                        "update_requested_item",
                        &["ticket_id", "requested_item_id", "items"],
                    ),
                ],
            ),
        },
        ToolDef {
            name: "ticket_delete",
            category: crate::config::Category::Tickets,
            description: "Delete one ticket permanently (upstream DELETE /tickets/{id}). This is \
                 destructive: deleted tickets move to the upstream deleted filter and may \
                 be permanently purged by the tenant's retention policy. There is no \
                 rollback and no replay on uncertain transport outcomes.",
            read_only: false,
            destructive: true,
            idempotent: true,
            open_world: true,
            schema: action_schema(schema_of::<TicketDeleteParams>(), &[]),
        },
        ToolDef {
            name: "ticket_note",
            category: crate::config::Category::Tickets,
            description: "Add a PRIVATE note to one ticket (single, or a batch of up to 25 notes on \
                 one ticket, executed in order with per-item receipts). Notes are never \
                 public; use ticket_reply for public replies. Attachments may be inline \
                 base64 or files inside the exchange directory; all content is validated \
                 and bounded before the first dispatch.",
            read_only: false,
            destructive: false,
            idempotent: false,
            open_world: true,
            schema: action_schema(schema_of::<TicketNoteParams>(), &[]),
        },
        ToolDef {
            name: "ticket_note_delete",
            category: crate::config::Category::Tickets,
            description: "Delete one note from a ticket. The note is verified first: it must exist \
                 among the ticket's conversations, be private, and carry source=2 (note). \
                 Replies (source=0), unknown notes, and notes on other tickets are refused \
                 and no DELETE is sent.",
            read_only: false,
            destructive: true,
            idempotent: true,
            open_world: true,
            schema: action_schema(schema_of::<TicketNoteDeleteParams>(), &[]),
        },
        ToolDef {
            name: "ticket_reply",
            category: crate::config::Category::Tickets,
            description: "Send a PUBLIC reply to the requester of one ticket. Replies are visible to \
                 the requester; use ticket_note for private notes. Attachments may be \
                 inline base64 or exchange-directory files, validated and bounded before \
                 dispatch.",
            read_only: false,
            destructive: false,
            idempotent: false,
            open_world: true,
            schema: action_schema(schema_of::<TicketReplyParams>(), &[]),
        },
        ToolDef {
            name: "ticket_task_write",
            category: crate::config::Category::Tickets,
            description: "Create a task on a ticket or apply a partial task update (only provided \
                 fields are sent). Tasks live under tickets/{id}/tasks; deletion is a \
                 separate permanent tool.",
            read_only: false,
            destructive: false,
            idempotent: false,
            open_world: true,
            schema: action_schema(
                schema_of::<TicketTaskWriteParams>(),
                &[("update", &["task_id"])],
            ),
        },
        ToolDef {
            name: "ticket_task_delete",
            category: crate::config::Category::Tickets,
            description: "Delete one task permanently (upstream DELETE under tickets/{id}/tasks). \
                 This is destructive and cannot be undone.",
            read_only: false,
            destructive: true,
            idempotent: true,
            open_world: true,
            schema: action_schema(schema_of::<TicketTaskDeleteParams>(), &[]),
        },
    ]
}

// -- parameter types ---------------------------------------------------------

/// What ticket_write can do; the input schema documents these as a closed
/// enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(inline)]
pub enum TicketWriteAction {
    Create,
    Update,
    #[serde(rename = "batch_update")]
    BatchUpdate,
    #[serde(rename = "add_requested_items")]
    AddRequestedItems,
    #[serde(rename = "update_requested_item")]
    UpdateRequestedItem,
}

impl TicketWriteAction {
    fn as_str(self) -> &'static str {
        match self {
            TicketWriteAction::Create => "create",
            TicketWriteAction::Update => "update",
            TicketWriteAction::BatchUpdate => "batch_update",
            TicketWriteAction::AddRequestedItems => "add_requested_items",
            TicketWriteAction::UpdateRequestedItem => "update_requested_item",
        }
    }
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TicketWriteParams {
    /// What to do: create, update, batch_update, add_requested_items, or
    /// update_requested_item.
    pub action: TicketWriteAction,
    /// create: the ticket fields (subject required upstream).
    #[serde(default)]
    pub fields: Option<Value>,
    /// update/batch_update: ticket ID.
    #[serde(default)]
    pub ticket_id: Option<u64>,
    /// batch_update: up to 25 {ticket_id, fields} items, executed in order.
    #[serde(default)]
    pub tickets: Option<Vec<BatchUpdateItem>>,
    /// update_requested_item: the requested_item_id (NOT the catalog item ID).
    #[serde(default)]
    pub requested_item_id: Option<u64>,
    /// add_requested_items/update_requested_item: the item payload(s).
    ///
    /// add: one object with item_id (the catalog item's display ID),
    /// optional quantity (whole number > 0), and custom_fields for the
    /// item's required form fields.
    #[serde(default)]
    pub items: Option<Value>,
    /// batch_update: continue past item-level rejections (default true).
    /// Auth, permission, throttling, systemic, and uncertain outcomes always
    /// stop regardless of this flag.
    #[serde(default)]
    pub continue_on_error: Option<bool>,
    /// Workspace ID for create when the caller does not name one; explicit
    /// input wins. Never injected into updates or direct calls.
    #[serde(default)]
    pub workspace_id: Option<u32>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BatchUpdateItem {
    /// Ticket ID.
    pub ticket_id: u64,
    /// Partial fields for this ticket.
    pub fields: Value,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TicketDeleteParams {
    /// Ticket ID.
    pub ticket_id: u64,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TicketNoteParams {
    /// Ticket ID.
    pub ticket_id: u64,
    /// Note body (single-note mode).
    #[serde(default)]
    pub body: Option<String>,
    /// Batch mode: up to 25 note bodies executed in order on this ticket.
    #[serde(default)]
    pub bodies: Option<Vec<String>>,
    /// Attachments for every note in this call.
    #[serde(default)]
    pub attachments: Vec<AttachmentInput>,
    /// Batch mode: continue past item-level rejections (default true).
    #[serde(default)]
    pub continue_on_error: Option<bool>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TicketNoteDeleteParams {
    /// Ticket ID the note belongs to.
    pub ticket_id: u64,
    /// Note (conversation) ID.
    pub note_id: u64,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TicketReplyParams {
    /// Ticket ID.
    pub ticket_id: u64,
    /// Reply body.
    pub body: String,
    /// Attachments.
    #[serde(default)]
    pub attachments: Vec<AttachmentInput>,
}

/// What ticket_task_write can do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(inline)]
pub enum TicketTaskWriteAction {
    Create,
    Update,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TicketTaskWriteParams {
    /// What to do: create or update.
    pub action: TicketTaskWriteAction,
    /// Ticket ID.
    pub ticket_id: u64,
    /// Task ID (update).
    #[serde(default)]
    pub task_id: Option<u64>,
    /// Task fields, placed as provided. The upstream documents no
    /// unconditionally mandatory field for ticket-task creation; partial
    /// updates send only the provided fields.
    pub fields: Value,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TicketTaskDeleteParams {
    /// Ticket ID.
    pub ticket_id: u64,
    /// Task ID.
    pub task_id: u64,
}

/// Dispatch one tickets write tool call by name.
pub async fn run(
    ctx: &ToolContext<'_>,
    name: &str,
    args: Option<JsonObject>,
) -> Result<Value, Error> {
    match name {
        "ticket_write" => ticket_write(ctx, args).await,
        "ticket_delete" => ticket_delete(ctx, args).await,
        "ticket_note" => ticket_note(ctx, args).await,
        "ticket_note_delete" => ticket_note_delete(ctx, args).await,
        "ticket_reply" => ticket_reply(ctx, args).await,
        "ticket_task_write" => ticket_task_write(ctx, args).await,
        "ticket_task_delete" => ticket_task_delete(ctx, args).await,
        _ => Err(Error::InvalidParameter {
            name: "tool",
            reason: format!("unknown tickets write tool {name:?}"),
        }),
    }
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

pub(crate) fn require_object(
    fields: &Value,
    tool: &'static str,
) -> Result<Map<String, Value>, Error> {
    fields.as_object().cloned().ok_or(Error::InvalidParameter {
        name: "fields",
        reason: format!("{tool} fields must be a JSON object"),
    })
}

/// Wrapper-level argument relevance for ticket_write: an argument belonging
/// to a different action than the one submitted is rejected before any
/// dispatch, never silently ignored.
fn ensure_relevant(params: &TicketWriteParams) -> Result<(), Error> {
    let set = [
        ("fields", params.fields.is_some()),
        ("ticket_id", params.ticket_id.is_some()),
        ("tickets", params.tickets.is_some()),
        ("requested_item_id", params.requested_item_id.is_some()),
        ("items", params.items.is_some()),
        ("continue_on_error", params.continue_on_error.is_some()),
        ("workspace_id", params.workspace_id.is_some()),
    ];
    let allowed: &[&str] = match params.action {
        TicketWriteAction::Create => &["fields", "workspace_id"],
        TicketWriteAction::Update => &["fields", "ticket_id"],
        TicketWriteAction::BatchUpdate => &["tickets", "continue_on_error"],
        TicketWriteAction::AddRequestedItems => &["ticket_id", "items"],
        TicketWriteAction::UpdateRequestedItem => &["ticket_id", "requested_item_id", "items"],
    };
    check_argument_relevance(&set, allowed, params.action.as_str())
}

async fn ticket_write(ctx: &ToolContext<'_>, args: Option<JsonObject>) -> Result<Value, Error> {
    let params: TicketWriteParams = parse_args("ticket_write", args, ctx.secrets)?;
    ensure_relevant(&params)?;
    match params.action {
        TicketWriteAction::Create => {
            let fields = require_object(
                params
                    .fields
                    .as_ref()
                    .ok_or(Error::MissingParameter { name: "fields" })?,
                "ticket_write create",
            )?;
            let mut body = fields.clone();
            // Workspace precedence: explicit top-level workspace_id wins over
            // fields.workspace_id; both present and different is a conflict;
            // neither present uses the configured default (create only).
            if let Some(explicit) = params.workspace_id {
                if let Some(in_fields) = body.get("workspace_id").and_then(Value::as_u64)
                    && in_fields != u64::from(explicit)
                {
                    return Err(Error::InvalidParameter {
                        name: "workspace_id",
                        reason: format!(
                            "top-level workspace_id {explicit} conflicts with fields.workspace_id {in_fields}"
                        ),
                    });
                }
                body.insert("workspace_id".to_owned(), Value::from(explicit));
            } else if !body.contains_key("workspace_id")
                && let Some(workspace) = ctx.workspace
            {
                body.insert("workspace_id".to_owned(), Value::from(workspace));
            }
            let response = ctx
                .client
                .send_json(
                    reqwest::Method::POST,
                    &["tickets"],
                    &[],
                    Some(&Value::Object(body)),
                )
                .await;
            receipt::single_receipt("create ticket", response, ctx.budget, ctx.secrets)
        }
        TicketWriteAction::Update => {
            let ticket_id = params
                .ticket_id
                .ok_or(Error::MissingParameter { name: "ticket_id" })?;
            check_id("ticket_id", ticket_id)?;
            let fields = require_object(
                params
                    .fields
                    .as_ref()
                    .ok_or(Error::MissingParameter { name: "fields" })?,
                "ticket_write update",
            )?;
            // Partial update: only the provided fields are sent.
            let response = ctx
                .client
                .send_json(
                    reqwest::Method::PUT,
                    &["tickets", &ticket_id.to_string()],
                    &[],
                    Some(&Value::Object(fields)),
                )
                .await;
            receipt::single_receipt("update ticket", response, ctx.budget, ctx.secrets)
        }
        TicketWriteAction::BatchUpdate => {
            let items = params.tickets.unwrap_or_default();
            if items.is_empty() {
                return Err(Error::MissingParameter { name: "tickets" });
            }
            if items.len() > MAX_BATCH_ITEMS {
                return Err(Error::InvalidParameter {
                    name: "tickets",
                    reason: format!("batch size must be 1..={MAX_BATCH_ITEMS}"),
                });
            }
            // Prevalidate every input before the first dispatch.
            let mut prepared = Vec::with_capacity(items.len());
            for item in &items {
                check_id("tickets.ticket_id", item.ticket_id)?;
                let fields = require_object(&item.fields, "ticket_write batch_update")?;
                prepared.push((item.ticket_id, Value::Object(fields)));
            }
            let ids: Vec<u64> = prepared.iter().map(|(id, _)| *id).collect();
            let continue_on_error = params.continue_on_error.unwrap_or(true);
            let receipts = receipt::run_batch(
                &prepared,
                continue_on_error,
                ctx.budget,
                |_index: usize, (ticket_id, fields): &(u64, Value)| {
                    let ticket_id = *ticket_id;
                    let fields = fields.clone();
                    async move {
                        let api = ctx
                            .client
                            .send_json(
                                reqwest::Method::PUT,
                                &["tickets", &ticket_id.to_string()],
                                &[],
                                Some(&fields),
                            )
                            .await?;
                        Ok(receipt::classify_response(api, ctx.secrets))
                    }
                },
            )
            .await?;
            let receipts = receipt::finalize_receipts(receipts, &ids);
            Ok(receipt::batch_receipts(&receipts, ids.len(), ctx.budget))
        }
        TicketWriteAction::AddRequestedItems => {
            let ticket_id = params
                .ticket_id
                .ok_or(Error::MissingParameter { name: "ticket_id" })?;
            check_id("ticket_id", ticket_id)?;
            let items = params
                .items
                .ok_or(Error::MissingParameter { name: "items" })?;
            require_object(&items, "ticket_write add_requested_items")?;
            // Documented add-operation requirements: item_id (the catalog
            // item's display ID) is mandatory, and quantity is optional but
            // must be a whole number greater than 0 when supplied. Required
            // form fields belong in the item's custom_fields map and cannot
            // be validated here without the item's form definition.
            let item_id =
                items
                    .get("item_id")
                    .and_then(Value::as_u64)
                    .ok_or(Error::InvalidParameter {
                        name: "items.item_id",
                        reason: "adding a requested item requires item_id: the catalog item's \
                             numeric display ID"
                            .to_owned(),
                    })?;
            check_id("items.item_id", item_id)?;
            if let Some(quantity) = items.get("quantity")
                && !quantity.as_u64().is_some_and(|q| q > 0)
            {
                return Err(Error::InvalidParameter {
                    name: "items.quantity",
                    reason: "quantity must be a whole number greater than 0".to_owned(),
                });
            }
            let response = ctx
                .client
                .send_json(
                    reqwest::Method::POST,
                    &["tickets", &ticket_id.to_string(), "requested_items"],
                    &[],
                    Some(&items),
                )
                .await;
            receipt::single_receipt("add requested items", response, ctx.budget, ctx.secrets)
        }
        TicketWriteAction::UpdateRequestedItem => {
            let ticket_id = params
                .ticket_id
                .ok_or(Error::MissingParameter { name: "ticket_id" })?;
            let requested_item_id = params.requested_item_id.ok_or(Error::MissingParameter {
                name: "requested_item_id",
            })?;
            check_id("ticket_id", ticket_id)?;
            check_id("requested_item_id", requested_item_id)?;
            let fields = params
                .items
                .ok_or(Error::MissingParameter { name: "items" })?;
            require_object(&fields, "ticket_write update_requested_item")?;
            // The instance is addressed by the requested_item_id, never the
            // catalog item ID.
            let response = ctx
                .client
                .send_json(
                    reqwest::Method::PUT,
                    &[
                        "tickets",
                        &ticket_id.to_string(),
                        "requested_items",
                        &requested_item_id.to_string(),
                    ],
                    &[],
                    Some(&fields),
                )
                .await;
            receipt::single_receipt("update requested item", response, ctx.budget, ctx.secrets)
        }
    }
}

async fn ticket_delete(ctx: &ToolContext<'_>, args: Option<JsonObject>) -> Result<Value, Error> {
    let params: TicketDeleteParams = parse_args("ticket_delete", args, ctx.secrets)?;
    check_id("ticket_id", params.ticket_id)?;
    let response = ctx
        .client
        .send_json(
            reqwest::Method::DELETE,
            &["tickets", &params.ticket_id.to_string()],
            &[],
            None,
        )
        .await;
    receipt::single_receipt("delete ticket", response, ctx.budget, ctx.secrets)
}

/// Build the multipart form for a note or reply.
fn note_form(
    body: &str,
    attachments: &[(String, Vec<u8>)],
    private: bool,
) -> reqwest::multipart::Form {
    let mut form = reqwest::multipart::Form::new()
        .text("body", body.to_owned())
        .text("private", private.to_string());
    for (name, bytes) in attachments {
        let part = reqwest::multipart::Part::bytes(bytes.clone()).file_name(name.clone());
        form = form.part("attachments[]", part);
    }
    form
}

async fn ticket_note(ctx: &ToolContext<'_>, args: Option<JsonObject>) -> Result<Value, Error> {
    let params: TicketNoteParams = parse_args("ticket_note", args, ctx.secrets)?;
    check_id("ticket_id", params.ticket_id)?;
    // Notes are private only.
    let bodies: Vec<String> = match (&params.body, &params.bodies) {
        (Some(body), None) => vec![body.clone()],
        (None, Some(bodies)) => {
            if bodies.is_empty() || bodies.len() > MAX_BATCH_ITEMS {
                return Err(Error::InvalidParameter {
                    name: "bodies",
                    reason: format!("batch size must be 1..={MAX_BATCH_ITEMS}"),
                });
            }
            bodies.clone()
        }
        (Some(_), Some(_)) => {
            return Err(Error::InvalidParameter {
                name: "body",
                reason: "set body or bodies, not both".to_owned(),
            });
        }
        (None, None) => return Err(Error::MissingParameter { name: "body" }),
    };
    for body in &bodies {
        if body.trim().is_empty() {
            return Err(Error::InvalidParameter {
                name: "body",
                reason: "note bodies must not be empty".to_owned(),
            });
        }
    }
    // All attachment content is resolved and bounded before the first
    // dispatch (batch prevalidation). The aggregate cap covers the total
    // upload across ALL notes in the batch, not just one POST.
    let attachments = resolve_attachments(ctx, &params.attachments).await?;
    let attachment_total: usize = attachments.iter().map(|(_, bytes)| bytes.len()).sum();
    let upload_total = attachment_total
        .checked_mul(bodies.len())
        .ok_or(Error::BodyTooLarge {
            kind: crate::error::BodyKind::Binary,
            limit_bytes: BINARY_AGGREGATE_LIMIT,
        })?;
    if upload_total > BINARY_AGGREGATE_LIMIT {
        return Err(Error::BodyTooLarge {
            kind: crate::error::BodyKind::Binary,
            limit_bytes: BINARY_AGGREGATE_LIMIT,
        });
    }
    let segments = ["tickets", &params.ticket_id.to_string(), "notes"];
    // A single note is a single mutation: one receipt, not a batch.
    if bodies.len() == 1 {
        let response = ctx
            .client
            .send_multipart(&segments, &[], note_form(&bodies[0], &attachments, true))
            .await;
        return receipt::single_receipt("add note", response, ctx.budget, ctx.secrets);
    }
    let ids: Vec<u64> = vec![params.ticket_id; bodies.len()];
    let continue_on_error = params.continue_on_error.unwrap_or(true);
    let receipts = receipt::run_batch(&bodies, continue_on_error, ctx.budget, |_index, body| {
        let body = body.clone();
        let attachments = attachments.clone();
        async move {
            let api = ctx
                .client
                .send_multipart(&segments, &[], note_form(&body, &attachments, true))
                .await?;
            Ok(receipt::classify_response(api, ctx.secrets))
        }
    })
    .await?;
    let receipts = receipt::finalize_receipts(receipts, &ids);
    Ok(receipt::batch_receipts(&receipts, ids.len(), ctx.budget))
}

async fn ticket_note_delete(
    ctx: &ToolContext<'_>,
    args: Option<JsonObject>,
) -> Result<Value, Error> {
    let params: TicketNoteDeleteParams = parse_args("ticket_note_delete", args, ctx.secrets)?;
    check_id("ticket_id", params.ticket_id)?;
    check_id("note_id", params.note_id)?;
    // Verification happens BEFORE any DELETE: paginated traversal to find
    // the note unambiguously on THIS ticket with private=true and source=2.
    let mut page = 1u32;
    const PER_PAGE: u32 = 100;
    let mut matches: Vec<Value> = Vec::new();
    loop {
        let (value, _rate_limit, _link_next) = ctx
            .client
            .get_json(
                &["tickets", &params.ticket_id.to_string(), "conversations"],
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
                    detail: "conversations response did not carry a conversations array".to_owned(),
                })?;
        for conversation in conversations {
            if conversation.get("id").and_then(Value::as_i64) == Some(params.note_id as i64) {
                matches.push(conversation.clone());
            }
        }
        if (conversations.len() as u32) < PER_PAGE {
            break;
        }
        page += 1;
        if page > 100 {
            // Full 100th page: more conversations may exist, so verification
            // is incomplete. Fail closed rather than risk an unverified DELETE.
            return Err(Error::InvalidParameter {
                name: "note_id",
                reason: format!(
                    "could not fully verify note {} on ticket {}: the conversation list \
                     exceeds the verification limit; no DELETE sent",
                    params.note_id, params.ticket_id
                ),
            });
        }
    }
    if matches.is_empty() {
        return Err(Error::InvalidParameter {
            name: "note_id",
            reason: format!(
                "note {} does not exist on ticket {}; no DELETE sent",
                params.note_id, params.ticket_id
            ),
        });
    }
    if matches.len() > 1 {
        return Err(Error::InvalidParameter {
            name: "note_id",
            reason: format!(
                "conversation {} is ambiguous on ticket {} ({} matching entries); no DELETE sent",
                params.note_id,
                params.ticket_id,
                matches.len()
            ),
        });
    }
    let conversation = &matches[0];
    let source = conversation.get("source").and_then(Value::as_i64);
    let private = conversation.get("private").and_then(Value::as_bool);
    if source == Some(0) {
        return Err(Error::InvalidParameter {
            name: "note_id",
            reason: format!(
                "note {} is a reply (source 0); replies are deleted with the ticket's reply tooling, not as notes",
                params.note_id
            ),
        });
    }
    if private != Some(true) || source != Some(2) {
        return Err(Error::InvalidParameter {
            name: "note_id",
            reason: format!(
                "conversation {} is not a private note (private={private:?}, source={source:?}); no DELETE sent",
                params.note_id
            ),
        });
    }
    let response = ctx
        .client
        .send_json(
            reqwest::Method::DELETE,
            &["conversations", &params.note_id.to_string()],
            &[],
            None,
        )
        .await;
    receipt::single_receipt("delete note", response, ctx.budget, ctx.secrets)
}

async fn ticket_reply(ctx: &ToolContext<'_>, args: Option<JsonObject>) -> Result<Value, Error> {
    let params: TicketReplyParams = parse_args("ticket_reply", args, ctx.secrets)?;
    check_id("ticket_id", params.ticket_id)?;
    if params.body.trim().is_empty() {
        return Err(Error::InvalidParameter {
            name: "body",
            reason: "reply bodies must not be empty".to_owned(),
        });
    }
    let attachments = resolve_attachments(ctx, &params.attachments).await?;
    let response = ctx
        .client
        .send_multipart(
            &["tickets", &params.ticket_id.to_string(), "reply"],
            &[],
            note_form(&params.body, &attachments, false),
        )
        .await;
    receipt::single_receipt("send reply", response, ctx.budget, ctx.secrets)
}

async fn ticket_task_write(
    ctx: &ToolContext<'_>,
    args: Option<JsonObject>,
) -> Result<Value, Error> {
    let params: TicketTaskWriteParams = parse_args("ticket_task_write", args, ctx.secrets)?;
    check_id("ticket_id", params.ticket_id)?;
    let fields = require_object(&params.fields, "ticket_task_write")?;
    // task_id belongs to the update action only.
    let allowed: &[&str] = match params.action {
        TicketTaskWriteAction::Create => &[],
        TicketTaskWriteAction::Update => &["task_id"],
    };
    check_argument_relevance(
        &[("task_id", params.task_id.is_some())],
        allowed,
        match params.action {
            TicketTaskWriteAction::Create => "create",
            TicketTaskWriteAction::Update => "update",
        },
    )?;
    match params.action {
        TicketTaskWriteAction::Create => {
            let response = ctx
                .client
                .send_json(
                    reqwest::Method::POST,
                    &["tickets", &params.ticket_id.to_string(), "tasks"],
                    &[],
                    Some(&Value::Object(fields)),
                )
                .await;
            receipt::single_receipt("create task", response, ctx.budget, ctx.secrets)
        }
        TicketTaskWriteAction::Update => {
            let task_id = params
                .task_id
                .ok_or(Error::MissingParameter { name: "task_id" })?;
            check_id("task_id", task_id)?;
            let response = ctx
                .client
                .send_json(
                    reqwest::Method::PUT,
                    &[
                        "tickets",
                        &params.ticket_id.to_string(),
                        "tasks",
                        &task_id.to_string(),
                    ],
                    &[],
                    Some(&Value::Object(fields)),
                )
                .await;
            receipt::single_receipt("update task", response, ctx.budget, ctx.secrets)
        }
    }
}

async fn ticket_task_delete(
    ctx: &ToolContext<'_>,
    args: Option<JsonObject>,
) -> Result<Value, Error> {
    let params: TicketTaskDeleteParams = parse_args("ticket_task_delete", args, ctx.secrets)?;
    check_id("ticket_id", params.ticket_id)?;
    check_id("task_id", params.task_id)?;
    let response = ctx
        .client
        .send_json(
            reqwest::Method::DELETE,
            &[
                "tickets",
                &params.ticket_id.to_string(),
                "tasks",
                &params.task_id.to_string(),
            ],
            &[],
            None,
        )
        .await;
    receipt::single_receipt("delete task", response, ctx.budget, ctx.secrets)
}
