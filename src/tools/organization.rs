// pattern: Functional Core
//! Organization tool: `organization_read` — workspaces, locations, and
//! departments, list or get where the upstream documents it.

use rmcp::model::JsonObject;
use serde::Deserialize;
use serde_json::Value;

use crate::error::Error;
use crate::tools::projection::pagination;
use crate::tools::{
    ToolContext, ToolDef, action_schema, check_argument_relevance, parse_args, schema_of,
    validate_page_params, with_rate_limit,
};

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
        schema: action_schema(
            schema_of::<OrganizationReadParams>(),
            &[("department", &["department_id"])],
        ),
    }]
}

/// What organization_read can read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(inline)]
pub enum OrganizationReadAction {
    Workspaces,
    Locations,
    Departments,
    Department,
}

impl OrganizationReadAction {
    fn as_str(self) -> &'static str {
        match self {
            OrganizationReadAction::Workspaces => "workspaces",
            OrganizationReadAction::Locations => "locations",
            OrganizationReadAction::Departments => "departments",
            OrganizationReadAction::Department => "department",
        }
    }
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OrganizationReadParams {
    /// What to read: workspaces, locations, departments (list), or
    /// department (get by ID).
    pub action: OrganizationReadAction,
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

/// Wrapper-level argument relevance: an argument belonging to a different
/// action than the one submitted is rejected before any dispatch.
fn ensure_relevant(params: &OrganizationReadParams) -> Result<(), Error> {
    let set = [
        ("department_id", params.department_id.is_some()),
        ("workspace_id", params.workspace_id.is_some()),
        ("location_query", params.location_query.is_some()),
        ("department_query", params.department_query.is_some()),
        ("page", params.page.is_some()),
        ("per_page", params.per_page.is_some()),
    ];
    let allowed: &[&str] = match params.action {
        OrganizationReadAction::Workspaces => &[],
        OrganizationReadAction::Locations => {
            &["workspace_id", "location_query", "page", "per_page"]
        }
        OrganizationReadAction::Departments => {
            &["workspace_id", "department_query", "page", "per_page"]
        }
        OrganizationReadAction::Department => &["department_id"],
    };
    check_argument_relevance(&set, allowed, params.action.as_str())
}

/// Attach the conservative pagination object to a native list envelope.
fn with_pagination(
    value: Value,
    collection: &str,
    page: u32,
    per_page: u32,
    link_next: Option<bool>,
) -> Result<Value, Error> {
    let items = value
        .get(collection)
        .and_then(Value::as_array)
        .map(|items| items.len())
        .ok_or(Error::Schema {
            detail: format!("the {collection} response did not carry a {collection} array"),
        })?;
    let mut out = value;
    if let Some(object) = out.as_object_mut() {
        object.insert(
            "pagination".to_owned(),
            pagination(page, per_page, items, None, link_next),
        );
    }
    Ok(out)
}

async fn organization_read(
    ctx: &ToolContext<'_>,
    args: Option<JsonObject>,
) -> Result<Value, Error> {
    let params: OrganizationReadParams = parse_args("organization_read", args, ctx.secrets)?;
    ensure_relevant(&params)?;
    match params.action {
        OrganizationReadAction::Workspaces => {
            let (value, rate_limit, _link_next) = ctx
                .client
                .get_json(&["workspaces"], &[], "workspaces")
                .await?;
            Ok(with_rate_limit(value, rate_limit))
        }
        OrganizationReadAction::Locations => {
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
            let (value, rate_limit, link_next) = ctx
                .client
                .get_json(&["locations"], &query, "locations")
                .await?;
            Ok(with_rate_limit(
                with_pagination(value, "locations", page, per_page, Some(link_next))?,
                rate_limit,
            ))
        }
        OrganizationReadAction::Departments => {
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
            let (value, rate_limit, link_next) = ctx
                .client
                .get_json(&["departments"], &query, "departments")
                .await?;
            Ok(with_rate_limit(
                with_pagination(value, "departments", page, per_page, Some(link_next))?,
                rate_limit,
            ))
        }
        OrganizationReadAction::Department => {
            let department_id = params.department_id.ok_or(Error::MissingParameter {
                name: "department_id",
            })?;
            check_id("department_id", department_id)?;
            let (value, rate_limit, _link_next) = ctx
                .client
                .get_json(
                    &["departments", &department_id.to_string()],
                    &[],
                    "department",
                )
                .await?;
            Ok(with_rate_limit(value, rate_limit))
        }
    }
}
