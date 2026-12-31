// pattern: Functional Core
//! Ticket mutation tools: `ticket_write` (create, partial update, batch
//! update, add/update requested items), `ticket_delete`, `ticket_note`
//! (private notes, single or batch), `ticket_note_delete` (verified),
//! `ticket_reply` (public), `ticket_task_write`, and `ticket_task_delete`.
//!
//! Batch semantics: 1..=25 items, every input prevalidated (including
//! bounded attachment content) before the first dispatch; items execute in
//! order; `continue_on_error` (default true) applies only to item-level
//! upstream rejections — auth, permission, throttling, systemic, and
//! uncertain outcomes always stop. Ordered receipts carry index, ticket ID,
//! outcome (success/rejected/unknown/not_attempted) and bounded errors. No
//! rollback, no replay; transport ambiguity is reported as unknown, never as
//! success.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use rmcp::model::JsonObject;
use serde::Deserialize;
use serde_json::Value;

use crate::error::{Error, FieldError};
use crate::http::ApiResponse;
use crate::limits::{BINARY_AGGREGATE_LIMIT, INLINE_ATTACHMENT_LIMIT, MAX_BATCH_ITEMS};
use crate::tools::{ToolContext, ToolDef, parse_args, schema_of};

/// One attachment for a note or reply: inline base64 bytes or a file inside
/// the exchange directory.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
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
                 update requested items on a service request (add posts the collection; \
                 update PUTs the instance addressed by requested_item_id, never the catalog \
                 item ID). Batch rules: all inputs are prevalidated before any dispatch; \
                 items execute in order; continue_on_error (default true) applies only to \
                 item-level rejections — auth, permission, throttling, systemic, and \
                 uncertain outcomes always stop; no rollback and no replay.",
            read_only: false,
            destructive: false,
            idempotent: false,
            open_world: true,
            schema: schema_of::<TicketWriteParams>(),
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
            schema: schema_of::<TicketDeleteParams>(),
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
            schema: schema_of::<TicketNoteParams>(),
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
            schema: schema_of::<TicketNoteDeleteParams>(),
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
            schema: schema_of::<TicketReplyParams>(),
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
            schema: schema_of::<TicketTaskWriteParams>(),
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
            schema: schema_of::<TicketTaskDeleteParams>(),
        },
    ]
}

// -- parameter types ---------------------------------------------------------

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct TicketWriteParams {
    /// What to do: create, update, batch_update, add_requested_items, or
    /// update_requested_item.
    pub action: String,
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
pub struct BatchUpdateItem {
    /// Ticket ID.
    pub ticket_id: u64,
    /// Partial fields for this ticket.
    pub fields: Value,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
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

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct TicketTaskWriteParams {
    /// What to do: create or update.
    pub action: String,
    /// Ticket ID.
    pub ticket_id: u64,
    /// Task ID (update).
    #[serde(default)]
    pub task_id: Option<u64>,
    /// Task fields (title required on create; partial on update).
    pub fields: Value,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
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

use serde_json::Map;

/// One ordered batch receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchReceipt {
    pub index: usize,
    pub ticket_id: u64,
    pub outcome: BatchOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchOutcome {
    /// Definitive upstream success (including 204).
    Success,
    /// Definitive item-level rejection with sanitized details.
    Rejected {
        status: u16,
        details: Vec<FieldError>,
    },
    /// The outcome is not known (transport failure, timeout, disconnect).
    Unknown { reason: String },
    /// Never dispatched because an earlier item stopped the batch.
    NotAttempted,
}

impl BatchOutcome {
    fn to_value(&self) -> Value {
        match self {
            BatchOutcome::Success => json_outcome("success"),
            BatchOutcome::Rejected { status, details } => {
                let mut outcome = json_outcome("rejected");
                outcome["status"] = Value::from(*status);
                if !details.is_empty() {
                    let detail_values: Vec<Value> = details
                        .iter()
                        .map(|detail| {
                            serde_json::json!({
                                "field": detail.field,
                                "message": detail.message,
                                "code": detail.code,
                            })
                        })
                        .collect();
                    outcome["details"] = Value::Array(detail_values);
                }
                outcome
            }
            BatchOutcome::Unknown { reason } => {
                let mut outcome = json_outcome("unknown");
                outcome["reason"] = Value::from(reason.clone());
                outcome
            }
            BatchOutcome::NotAttempted => json_outcome("not_attempted"),
        }
    }
}

fn json_outcome(label: &str) -> Value {
    let mut map = Map::new();
    map.insert("outcome".to_owned(), Value::from(label));
    Value::Object(map)
}

/// Render ordered batch receipts, preserving every item's status.
///
/// If detailed rejection errors would make the receipt exceed the response
/// budget, details are dropped but every item's index, ticket_id and outcome
/// label are retained (a compact all-item receipt always fits the minimum
/// supported budget: 25 items × ~80 bytes ≈ 2 KB < 16,384).
pub fn batch_receipts(receipts: &[BatchReceipt], total: usize, budget: usize) -> Value {
    let build = |include_details: bool| -> Value {
        let items: Vec<Value> = receipts
            .iter()
            .map(|receipt| {
                let mut entry = serde_json::json!({
                    "index": receipt.index,
                    "ticket_id": receipt.ticket_id,
                    "outcome": receipt.outcome.to_value(),
                });
                if !include_details
                    && let Some(details) =
                        entry.get_mut("outcome").and_then(|o| o.get_mut("details"))
                {
                    *details = Value::Null;
                }
                entry
            })
            .collect();
        serde_json::json!({
            "items": items,
            "total": total,
            "completed": receipts.len(),
        })
    };
    let with_details = build(true);
    if let Ok(measured) = crate::result_budget::measured_result(&with_details)
        && measured.1 <= budget
    {
        return with_details;
    }
    build(false)
}

/// Execute one ordered batch. `attempt` runs item `index`; it returns the
/// definitive outcome for that item, or Err for stop-conditions (the current
/// item is then recorded Unknown with the sanitized reason).
async fn run_batch<T, F, Fut>(
    items: &[T],
    continue_on_error: bool,
    budget: usize,
    mut attempt: F,
) -> Result<Vec<BatchReceipt>, Error>
where
    F: FnMut(usize, &T) -> Fut,
    Fut: std::future::Future<Output = Result<BatchOutcome, Error>>,
{
    if items.is_empty() || items.len() > MAX_BATCH_ITEMS {
        return Err(Error::InvalidParameter {
            name: "batch",
            reason: format!("batch size must be 1..={MAX_BATCH_ITEMS}"),
        });
    }
    // Preflight: construct and measure a worst-case compact receipt (every
    // item with a bounded unknown-outcome reason) to verify it fits the
    // budget before any dispatch. The compact receipt carries only index,
    // ticket_id, and outcome label — 25 items × ~80 bytes ≈ 2 KB, well
    // within the 16,384 minimum — but the preflight proves it.
    let worst_case: Vec<BatchReceipt> = items
        .iter()
        .enumerate()
        .map(|(index, _)| BatchReceipt {
            index,
            ticket_id: 0,
            outcome: BatchOutcome::Unknown {
                reason: "w".repeat(crate::limits::MAX_SANITIZED_TEXT),
            },
        })
        .collect();
    let worst_receipt = serde_json::json!({
        "items": worst_case.iter().map(|r| serde_json::json!({
            "index": r.index, "ticket_id": r.ticket_id, "outcome": r.outcome.to_value(),
        })).collect::<Vec<_>>(),
        "total": items.len(),
        "completed": items.len(),
    });
    let (_, measured) = crate::result_budget::measured_result(&worst_receipt)?;
    if measured > budget {
        return Err(Error::InvalidParameter {
            name: "batch",
            reason: format!(
                "the batch receipt ({measured} bytes) cannot fit the response budget ({budget}); reduce the batch size"
            ),
        });
    }
    let mut receipts = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        match attempt(index, item).await {
            Ok(outcome) => {
                let stop = matches!(outcome, BatchOutcome::Unknown { .. });
                receipts.push(BatchReceipt {
                    index,
                    ticket_id: 0,
                    outcome,
                });
                if stop
                    || (!continue_on_error
                        && matches!(
                            receipts.last().map(|r| &r.outcome),
                            Some(BatchOutcome::Rejected { .. })
                        ))
                {
                    break;
                }
            }
            Err(error) => {
                // Stop-condition: record unknown for this item, mark the rest
                // not attempted, and stop. The sanitized error message is
                // bounded by the error display.
                receipts.push(BatchReceipt {
                    index,
                    ticket_id: 0,
                    outcome: BatchOutcome::Unknown {
                        reason: crate::error::sanitize_text(
                            &error.to_string(),
                            crate::limits::MAX_SANITIZED_TEXT,
                        ),
                    },
                });
                break;
            }
        }
    }
    Ok(receipts)
}

/// Fill ticket IDs and not-attempted tails into receipts.
fn finalize_receipts(mut receipts: Vec<BatchReceipt>, ids: &[u64]) -> Vec<BatchReceipt> {
    for (receipt, id) in receipts.iter_mut().zip(ids) {
        receipt.ticket_id = *id;
    }
    while receipts.len() < ids.len() {
        receipts.push(BatchReceipt {
            index: receipts.len(),
            ticket_id: ids[receipts.len()],
            outcome: BatchOutcome::NotAttempted,
        });
    }
    receipts
}

/// Classify one write response into a batch outcome.
fn classify_write(api: ApiResponse) -> BatchOutcome {
    if api.status < 300 {
        BatchOutcome::Success
    } else if api.status == 408 {
        // HTTP 408 (request timeout): the upstream may have processed the
        // mutation before timing out; the outcome is uncertain.
        BatchOutcome::Unknown {
            reason: "upstream returned HTTP 408; the change may or may not have been applied"
                .to_owned(),
        }
    } else if api.is_item_level_rejection() {
        BatchOutcome::Rejected {
            status: api.status,
            details: crate::http::validation_details(api.value.as_ref()),
        }
    } else {
        BatchOutcome::Unknown {
            reason: format!("upstream status {}", api.status),
        }
    }
}

async fn ticket_write(ctx: &ToolContext<'_>, args: Option<JsonObject>) -> Result<Value, Error> {
    let params: TicketWriteParams = parse_args("ticket_write", args)?;
    match params.action.as_str() {
        "create" => {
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
            let api = ctx
                .client
                .send_json(
                    reqwest::Method::POST,
                    &["tickets"],
                    &[],
                    Some(&Value::Object(body)),
                )
                .await?;
            write_result(api, "create ticket")
        }
        "update" => {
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
            let api = ctx
                .client
                .send_json(
                    reqwest::Method::PUT,
                    &["tickets", &ticket_id.to_string()],
                    &[],
                    Some(&Value::Object(fields)),
                )
                .await?;
            write_result(api, "update ticket")
        }
        "batch_update" => {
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
            let receipts = run_batch(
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
                            .await
                            .map_err(stop_error)?;
                        Ok(classify_write(api))
                    }
                },
            )
            .await?;
            let receipts = finalize_receipts(receipts, &ids);
            Ok(batch_receipts(&receipts, ids.len(), ctx.budget))
        }
        "add_requested_items" => {
            let ticket_id = params
                .ticket_id
                .ok_or(Error::MissingParameter { name: "ticket_id" })?;
            check_id("ticket_id", ticket_id)?;
            let items = params
                .items
                .ok_or(Error::MissingParameter { name: "items" })?;
            require_object(&items, "ticket_write add_requested_items")?;
            let api = ctx
                .client
                .send_json(
                    reqwest::Method::POST,
                    &["tickets", &ticket_id.to_string(), "requested_items"],
                    &[],
                    Some(&items),
                )
                .await?;
            write_result(api, "add requested items")
        }
        "update_requested_item" => {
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
            let api = ctx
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
                .await?;
            write_result(api, "update requested item")
        }
        other => Err(Error::InvalidParameter {
            name: "action",
            reason: format!(
                "{other:?} is not one of create, update, batch_update, add_requested_items, update_requested_item"
            ),
        }),
    }
}

/// Map a definitive write response to a bounded result value.
fn write_result(api: ApiResponse, label: &'static str) -> Result<Value, Error> {
    if api.status < 300 {
        match api.value {
            Some(mut value) => {
                crate::tools::projection::strip_signed_links(&mut value);
                Ok(value)
            }
            None => Ok(serde_json::json!({ "status": api.status })),
        }
    } else if api.is_item_level_rejection() {
        Err(Error::ValidationFailed {
            status: api.status,
            details: crate::http::validation_details(api.value.as_ref()),
        })
    } else {
        Err(Error::Upstream { status: api.status })
    }
    .map(|value| serde_json::json!({ "operation": label, "result": value }))
}

/// Errors that must stop a batch and mark the current item unknown.
fn stop_error(error: Error) -> Error {
    error
}

async fn ticket_delete(ctx: &ToolContext<'_>, args: Option<JsonObject>) -> Result<Value, Error> {
    let params: TicketDeleteParams = parse_args("ticket_delete", args)?;
    check_id("ticket_id", params.ticket_id)?;
    let api = ctx
        .client
        .send_json(
            reqwest::Method::DELETE,
            &["tickets", &params.ticket_id.to_string()],
            &[],
            None,
        )
        .await?;
    write_result(api, "delete ticket")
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
    let params: TicketNoteParams = parse_args("ticket_note", args)?;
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
    let ids: Vec<u64> = vec![params.ticket_id; bodies.len()];
    let continue_on_error = params.continue_on_error.unwrap_or(true);
    let receipts = run_batch(&bodies, continue_on_error, ctx.budget, |_index, body| {
        let body = body.clone();
        let attachments = attachments.clone();
        async move {
            let api = ctx
                .client
                .send_multipart(&segments, &[], note_form(&body, &attachments, true))
                .await
                .map_err(stop_error)?;
            Ok(classify_write(api))
        }
    })
    .await?;
    let receipts = finalize_receipts(receipts, &ids);
    Ok(batch_receipts(&receipts, ids.len(), ctx.budget))
}

async fn ticket_note_delete(
    ctx: &ToolContext<'_>,
    args: Option<JsonObject>,
) -> Result<Value, Error> {
    let params: TicketNoteDeleteParams = parse_args("ticket_note_delete", args)?;
    check_id("ticket_id", params.ticket_id)?;
    check_id("note_id", params.note_id)?;
    // Verification happens BEFORE any DELETE: paginated traversal to find
    // the note unambiguously on THIS ticket with private=true and source=2.
    let mut page = 1u32;
    const PER_PAGE: u32 = 100;
    let mut matches: Vec<Value> = Vec::new();
    loop {
        let (value, _rate_limit) = ctx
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
    let api = ctx
        .client
        .send_json(
            reqwest::Method::DELETE,
            &["conversations", &params.note_id.to_string()],
            &[],
            None,
        )
        .await?;
    write_result(api, "delete note")
}

async fn ticket_reply(ctx: &ToolContext<'_>, args: Option<JsonObject>) -> Result<Value, Error> {
    let params: TicketReplyParams = parse_args("ticket_reply", args)?;
    check_id("ticket_id", params.ticket_id)?;
    if params.body.trim().is_empty() {
        return Err(Error::InvalidParameter {
            name: "body",
            reason: "reply bodies must not be empty".to_owned(),
        });
    }
    let attachments = resolve_attachments(ctx, &params.attachments).await?;
    let api = ctx
        .client
        .send_multipart(
            &["tickets", &params.ticket_id.to_string(), "reply"],
            &[],
            note_form(&params.body, &attachments, false),
        )
        .await?;
    write_result(api, "send reply")
}

async fn ticket_task_write(
    ctx: &ToolContext<'_>,
    args: Option<JsonObject>,
) -> Result<Value, Error> {
    let params: TicketTaskWriteParams = parse_args("ticket_task_write", args)?;
    check_id("ticket_id", params.ticket_id)?;
    let fields = require_object(&params.fields, "ticket_task_write")?;
    match params.action.as_str() {
        "create" => {
            let api = ctx
                .client
                .send_json(
                    reqwest::Method::POST,
                    &["tickets", &params.ticket_id.to_string(), "tasks"],
                    &[],
                    Some(&Value::Object(fields)),
                )
                .await?;
            write_result(api, "create task")
        }
        "update" => {
            let task_id = params
                .task_id
                .ok_or(Error::MissingParameter { name: "task_id" })?;
            check_id("task_id", task_id)?;
            let api = ctx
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
                .await?;
            write_result(api, "update task")
        }
        other => Err(Error::InvalidParameter {
            name: "action",
            reason: format!("{other:?} is not one of create, update"),
        }),
    }
}

async fn ticket_task_delete(
    ctx: &ToolContext<'_>,
    args: Option<JsonObject>,
) -> Result<Value, Error> {
    let params: TicketTaskDeleteParams = parse_args("ticket_task_delete", args)?;
    check_id("ticket_id", params.ticket_id)?;
    check_id("task_id", params.task_id)?;
    let api = ctx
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
        .await?;
    write_result(api, "delete task")
}
