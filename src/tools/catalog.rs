// pattern: Functional Core
//! Catalog tool: `catalog_read` — service catalog items, list or detail.
//!
//! The detail route keys on the display ID, not the internal ID. R3 adds
//! `catalog_order` for placing requests.

use rmcp::model::JsonObject;
use serde::Deserialize;
use serde_json::Value;

use crate::error::Error;
use crate::tools::tickets_write::require_object;
use crate::tools::{ToolContext, ToolDef, parse_args, schema_of, validate_page_params};

pub fn tool_defs() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "catalog_read",
            category: crate::config::Category::Catalog,
            description: "Read the service catalog: list service items (optionally filtered by category \
             or workspace) or fetch one item's full record by its display ID. Ordering, \
             visibility, cost, delivery time, and quantity settings come from the item \
             record; placing a request is a separate write tool.",
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: true,
            schema: schema_of::<CatalogReadParams>(),
        },
        ToolDef {
            name: "catalog_order",
            category: crate::config::Category::Catalog,
            description: "Place a NEW service catalog request for one item (by display ID). This is a \
             write: it creates a new service request upstream, distinct from the requested \
             items already on an existing ticket. The request payload is placed exactly as \
             provided — required fields, quantity, and requester targeting are the agent's \
             responsibility. Business policy is never applied by this server.",
            read_only: false,
            destructive: false,
            idempotent: false,
            open_world: true,
            schema: schema_of::<CatalogOrderParams>(),
        },
    ]
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct CatalogReadParams {
    /// What to read: list or get.
    pub action: String,
    /// Item display ID (get).
    #[serde(default)]
    pub display_id: Option<u64>,
    /// list: category filter.
    #[serde(default)]
    pub category_id: Option<u64>,
    /// list: workspace ID filter.
    #[serde(default)]
    pub workspace_id: Option<u32>,
    /// Page number, starting at 1.
    #[serde(default)]
    pub page: Option<u32>,
    /// Page size, 1-100.
    #[serde(default)]
    pub per_page: Option<u32>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct CatalogOrderParams {
    /// Item display ID to request.
    pub display_id: u64,
    /// Request payload: quantity, requested_for, and any required item
    /// fields. Placed exactly as provided; business policy stays with the
    /// agent.
    pub request: Value,
}

pub async fn run(
    ctx: &ToolContext<'_>,
    name: &str,
    args: Option<JsonObject>,
) -> Result<Value, Error> {
    match name {
        "catalog_read" => catalog_read(ctx, args).await,
        "catalog_order" => catalog_order(ctx, args).await,
        _ => Err(Error::InvalidParameter {
            name: "tool",
            reason: format!("unknown catalog tool {name:?}"),
        }),
    }
}

/// Place a new catalog request: distinct from the requested items already on
/// a service request (those are managed through ticket_write).
async fn catalog_order(ctx: &ToolContext<'_>, args: Option<JsonObject>) -> Result<Value, Error> {
    let params: CatalogOrderParams = parse_args("catalog_order", args)?;
    if params.display_id == 0 || params.display_id > crate::limits::MAX_ID {
        return Err(Error::InvalidParameter {
            name: "display_id",
            reason: format!("{} is outside the supported ID range", params.display_id),
        });
    }
    let request = require_object(&params.request, "catalog_order")?;
    let api = ctx
        .client
        .send_json(
            reqwest::Method::POST,
            &[
                "service_catalog",
                "items",
                &params.display_id.to_string(),
                "place_request",
            ],
            &[],
            Some(&Value::Object(request)),
        )
        .await?;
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

async fn catalog_read(ctx: &ToolContext<'_>, args: Option<JsonObject>) -> Result<Value, Error> {
    let params: CatalogReadParams = parse_args("catalog_read", args)?;
    match params.action.as_str() {
        "list" => {
            let (page, per_page) = validate_page_params(params.page, params.per_page)?;
            let mut query: Vec<(String, String)> = vec![
                ("page".to_owned(), page.to_string()),
                ("per_page".to_owned(), per_page.to_string()),
            ];
            if let Some(category_id) = params.category_id {
                check_id("category_id", category_id)?;
                query.push(("category_id".to_owned(), category_id.to_string()));
            }
            if let Some(workspace) = params.workspace_id.or(ctx.workspace) {
                query.push(("workspace_id".to_owned(), workspace.to_string()));
            }
            let (value, _rate_limit) = ctx
                .client
                .get_json(&["service_catalog", "items"], &query, "service items")
                .await?;
            Ok(value)
        }
        "get" => {
            let display_id = params
                .display_id
                .ok_or(Error::MissingParameter { name: "display_id" })?;
            check_id("display_id", display_id)?;
            let (value, _rate_limit) = ctx
                .client
                .get_json(
                    &["service_catalog", "items", &display_id.to_string()],
                    &[],
                    "service item",
                )
                .await?;
            Ok(value)
        }
        other => Err(Error::InvalidParameter {
            name: "action",
            reason: format!("{other:?} is not one of list, get"),
        }),
    }
}
