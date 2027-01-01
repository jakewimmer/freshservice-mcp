// pattern: Functional Core
//! Organization tool: `organization_read` — workspaces, locations, and
//! departments, list or get where the upstream documents it.

use rmcp::model::JsonObject;
use serde::Deserialize;
use serde_json::Value;

use crate::error::Error;
use crate::tools::{ToolContext, ToolDef, parse_args, schema_of, validate_page_params};

pub fn tool_defs() -> Vec<ToolDef> {
    vec![ToolDef {
        name: "organization_read",
        category: crate::config::Category::Organization,
        description: "Read organization structure: list workspaces (the primary flag marks the \
             default workspace), list locations (optionally name-filtered), or list and \
             get departments. One upstream page per list call.",
        read_only: true,
        destructive: false,
        idempotent: true,
        open_world: true,
        schema: schema_of::<OrganizationReadParams>(),
    }]
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct OrganizationReadParams {
    /// What to read: workspaces, locations, departments (list), or
    /// department (get by ID).
    pub action: String,
    /// Department ID (department action).
    #[serde(default)]
    pub department_id: Option<u64>,
    /// locations/departments: workspace ID filter. The upstream defaults to a
    /// workspace of its own choosing when absent, so a configured default
    /// workspace is applied when this is absent and one is configured.
    #[serde(default)]
    pub workspace_id: Option<u32>,
    /// locations: name query filter.
    #[serde(default)]
    pub location_query: Option<String>,
    /// departments: name query filter.
    #[serde(default)]
    pub department_query: Option<String>,
    /// Page number, starting at 1 (paged actions).
    #[serde(default)]
    pub page: Option<u32>,
    /// Page size, 1-100 (paged actions).
    #[serde(default)]
    pub per_page: Option<u32>,
}

pub async fn run(
    ctx: &ToolContext<'_>,
    name: &str,
    args: Option<JsonObject>,
) -> Result<Value, Error> {
    match name {
        "organization_read" => organization_read(ctx, args).await,
        _ => Err(Error::InvalidParameter {
            name: "tool",
            reason: format!("unknown organization tool {name:?}"),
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

async fn organization_read(
    ctx: &ToolContext<'_>,
    args: Option<JsonObject>,
) -> Result<Value, Error> {
    let params: OrganizationReadParams = parse_args("organization_read", args, ctx.secrets)?;
    match params.action.as_str() {
        "workspaces" => {
            let (value, _rate_limit) = ctx
                .client
                .get_json(&["workspaces"], &[], "workspaces")
                .await?;
            Ok(value)
        }
        "locations" => {
            let (page, per_page) = validate_page_params(params.page, params.per_page)?;
            let mut query: Vec<(String, String)> = vec![
                ("page".to_owned(), page.to_string()),
                ("per_page".to_owned(), per_page.to_string()),
            ];
            if let Some(workspace) = params.workspace_id.or(ctx.workspace) {
                query.push(("workspace_id".to_owned(), workspace.to_string()));
            }
            if let Some(raw) = &params.location_query {
                let trimmed = raw.trim();
                if trimmed.is_empty() || trimmed.len() > 512 {
                    return Err(Error::InvalidParameter {
                        name: "location_query",
                        reason: "the name filter must be 1 to 512 characters".to_owned(),
                    });
                }
                query.push(("query".to_owned(), trimmed.to_owned()));
            }
            let (value, _rate_limit) = ctx
                .client
                .get_json(&["locations"], &query, "locations")
                .await?;
            Ok(value)
        }
        "departments" => {
            let (page, per_page) = validate_page_params(params.page, params.per_page)?;
            let mut query: Vec<(String, String)> = vec![
                ("page".to_owned(), page.to_string()),
                ("per_page".to_owned(), per_page.to_string()),
            ];
            if let Some(workspace) = params.workspace_id.or(ctx.workspace) {
                query.push(("workspace_id".to_owned(), workspace.to_string()));
            }
            if let Some(raw) = &params.department_query {
                let trimmed = raw.trim();
                if trimmed.is_empty() || trimmed.len() > 512 {
                    return Err(Error::InvalidParameter {
                        name: "department_query",
                        reason: "the name filter must be 1 to 512 characters".to_owned(),
                    });
                }
                query.push(("query".to_owned(), trimmed.to_owned()));
            }
            let (value, _rate_limit) = ctx
                .client
                .get_json(&["departments"], &query, "departments")
                .await?;
            Ok(value)
        }
        "department" => {
            let department_id = params.department_id.ok_or(Error::MissingParameter {
                name: "department_id",
            })?;
            check_id("department_id", department_id)?;
            let (value, _rate_limit) = ctx
                .client
                .get_json(
                    &["departments", &department_id.to_string()],
                    &[],
                    "department",
                )
                .await?;
            Ok(value)
        }
        other => Err(Error::InvalidParameter {
            name: "action",
            reason: format!(
                "{other:?} is not one of workspaces, locations, departments, department"
            ),
        }),
    }
}
