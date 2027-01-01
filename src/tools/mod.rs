// pattern: Functional Core
//! The startup-selected tool registry: one source of truth for discovery and
//! dispatch. A tool outside the startup selection is absent from listing and
//! rejected on call before any effect.
//!
//! R2 registers the read tools (tickets reads, task reads, attachment
//! download, people, organization, catalog read, api_read). R3 completes the
//! planned 19-tool surface with writes, deletes, notes, replies, catalog
//! ordering, and the remaining direct API verbs; `Category::tool_count`
//! documents those final per-category counts.

pub mod catalog;
pub mod direct;
pub mod organization;
pub mod people;
pub mod projection;
pub mod receipt;
pub mod tickets;
pub mod tickets_write;
use std::collections::HashSet;

use rmcp::model::JsonObject;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::config::Category;
use crate::error::Error;
use crate::exchange::Exchange;
use crate::http::TenantClient;

/// Shared per-call context handed to every tool handler.
pub struct ToolContext<'a> {
    pub client: &'a TenantClient,
    pub exchange: &'a Exchange,
    /// Secret material (API key and precomputed Basic header value) every
    /// tool handler passes to [`crate::sanitize::value`] before returning a
    /// response. Supplied by the server layer; never logged or echoed.
    pub secrets: &'a crate::sanitize::Secrets,
    /// Default workspace applied only to domain calls that support one when
    /// the call does not name a workspace itself.
    pub workspace: Option<u32>,
    /// Measured serialized CallToolResult byte budget.
    pub budget: usize,
    /// Test-only transport override for attachment storage fetches: pinned
    /// sockets for the validated host plus an optional extra root
    /// certificate (a test CA). The shipped binary never populates these;
    /// production uses download_storage with classified DNS answers.
    #[doc(hidden)]
    pub storage_pinned: Option<Vec<std::net::SocketAddr>>,
    #[doc(hidden)]
    pub storage_root_der: Option<Vec<u8>>,
}

impl ToolContext<'_> {
    /// Fetch bytes from an already-validated storage URL. Production uses
    /// the classified-DNS path; tests may pin sockets and inject a CA.
    pub(crate) async fn fetch_storage_bytes(
        &self,
        validated: crate::download::ValidatedStorageUrl,
        max_bytes: usize,
    ) -> Result<Vec<u8>, Error> {
        match (&self.storage_pinned, self.storage_root_der.as_deref()) {
            (Some(pinned), root) => {
                crate::download::fetch_storage(
                    validated,
                    pinned,
                    crate::limits::OPERATION_DEADLINE,
                    max_bytes,
                    root,
                )
                .await
            }
            _ => {
                crate::download::download_storage(
                    validated,
                    crate::limits::OPERATION_DEADLINE,
                    max_bytes,
                )
                .await
            }
        }
    }
}

/// One registered tool: static metadata plus its JSON Schema.
pub struct ToolDef {
    pub name: &'static str,
    pub category: Category,
    pub description: &'static str,
    pub read_only: bool,
    pub destructive: bool,
    pub idempotent: bool,
    pub open_world: bool,
    pub schema: JsonObject,
}

/// Close a generated wrapper schema and attach action-specific required
/// fields: one if/then entry per action that carries extra mandatory fields,
/// so the schema the MCP client sees matches the runtime's per-action
/// validation (closed enum actions, no unknown wrapper keys, method-specific
/// required fields). The native field maps inside `fields`, `items`, and
/// `body` stay open; only the wrapper keys close.
pub fn action_schema(mut schema: JsonObject, requireds: &[(&str, &[&str])]) -> JsonObject {
    schema.insert("additionalProperties".to_owned(), Value::from(false));
    let branches: Vec<Value> = requireds
        .iter()
        .map(|(action, required)| {
            serde_json::json!({
                "if": {"properties": {"action": {"const": action}}},
                "then": {"required": required},
            })
        })
        .collect();
    if !branches.is_empty() {
        schema.insert("allOf".to_owned(), Value::from(branches));
    }
    schema
}

impl ToolDef {
    pub fn annotations(&self) -> rmcp::model::ToolAnnotations {
        rmcp::model::ToolAnnotations::from_raw(
            None,
            Some(self.read_only),
            Some(self.destructive),
            Some(self.idempotent),
            Some(self.open_world),
        )
    }
}

/// Derive a tool input schema from a parameters type.
pub fn schema_of<T: schemars::JsonSchema>() -> JsonObject {
    let root = schemars::schema_for!(T);
    serde_json::to_value(root)
        .expect("schema serialization cannot fail")
        .as_object()
        .cloned()
        .unwrap_or_default()
}

/// Parse tool arguments into a typed parameter struct, mapping shape errors
/// to invalid-parameter errors that name the offending location.
pub fn parse_args<T: DeserializeOwned>(
    name: &'static str,
    args: Option<JsonObject>,
    secrets: &crate::sanitize::Secrets,
) -> Result<T, Error> {
    let value = serde_json::Value::Object(args.unwrap_or_default());
    serde_json::from_value(value).map_err(|e| Error::InvalidParameter {
        name,
        reason: crate::sanitize::text(&e.to_string(), secrets),
    })
}

/// Shared pagination validation for list endpoints: page starts at 1 and
/// per_page sits between 1 and the documented maximum of 100.
pub fn validate_page_params(page: Option<u32>, per_page: Option<u32>) -> Result<(u32, u32), Error> {
    let page = page.unwrap_or(crate::limits::DEFAULT_PAGE);
    let per_page = per_page.unwrap_or(crate::limits::DEFAULT_PAGE_SIZE);
    if page == 0 {
        return Err(Error::InvalidParameter {
            name: "page",
            reason: "page starts at 1".to_owned(),
        });
    }
    if per_page == 0 || per_page > crate::limits::MAX_PAGE_SIZE {
        return Err(Error::InvalidParameter {
            name: "per_page",
            reason: format!(
                "per_page must be between 1 and {}",
                crate::limits::MAX_PAGE_SIZE
            ),
        });
    }
    Ok((page, per_page))
}

/// Wrapper-level route/visibility argument validation: reject every argument
/// the caller set that does not apply to the chosen action. An argument
/// belonging to a different action must fail loudly, never be silently
/// ignored; `set` pairs each parameter name with whether the caller supplied
/// it, `allowed` lists the names the action consumes.
pub fn check_argument_relevance(
    set: &[(&'static str, bool)],
    allowed: &[&str],
    action: &str,
) -> Result<(), Error> {
    for (field, is_set) in set {
        if *is_set && !allowed.contains(field) {
            return Err(Error::InvalidParameter {
                name: field,
                reason: format!("{field} is not a valid argument for the {action} action"),
            });
        }
    }
    Ok(())
}

/// Attach bounded upstream rate-limit metadata to a read output when the
/// upstream supplied it. Absent headers leave the output untouched, and only
/// the bounded numeric forms captured from the documented headers surface.
pub fn with_rate_limit(mut out: Value, rate_limit: Option<crate::error::RateLimitInfo>) -> Value {
    let Some(info) = rate_limit else {
        return out;
    };
    let Some(object) = out.as_object_mut() else {
        return out;
    };
    let mut rate = serde_json::Map::new();
    if let Some(total) = info.total {
        rate.insert("total".to_owned(), Value::from(total));
    }
    if let Some(remaining) = info.remaining {
        rate.insert("remaining".to_owned(), Value::from(remaining));
    }
    if let Some(used) = info.used {
        rate.insert("used".to_owned(), Value::from(used));
    }
    if let Some(retry_after) = info.retry_after {
        rate.insert("retry_after".to_owned(), Value::from(retry_after));
    }
    if !rate.is_empty() {
        object.insert("rate_limit".to_owned(), Value::Object(rate));
    }
    out
}

/// The full planned tool table. Order here is the canonical listing order.
pub fn all_tool_defs() -> Vec<ToolDef> {
    let mut defs = Vec::new();
    defs.extend(tickets::tool_defs());
    defs.extend(tickets_write::tool_defs());
    defs.extend(people::tool_defs());
    defs.extend(organization::tool_defs());
    defs.extend(catalog::tool_defs());
    defs.extend(direct::tool_defs());
    defs
}

/// Build the startup-selected registry: tools whose category is enabled and
/// that have handlers in this build.
pub fn build_registry(categories: &[Category]) -> Vec<ToolDef> {
    let enabled: HashSet<Category> = categories.iter().copied().collect();
    all_tool_defs()
        .into_iter()
        .filter(|def| enabled.contains(&def.category))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn r3_registry_exposes_exactly_the_planned_tools_per_category() {
        let tickets = build_registry(&[Category::Tickets]);
        let names: Vec<&str> = tickets.iter().map(|d| d.name).collect();
        assert_eq!(
            names,
            vec![
                "ticket_read",
                "ticket_task_read",
                "ticket_attachment_download",
                "ticket_write",
                "ticket_delete",
                "ticket_note",
                "ticket_note_delete",
                "ticket_reply",
                "ticket_task_write",
                "ticket_task_delete",
            ]
        );
        assert_eq!(tickets.len(), 10, "tickets category contributes 10 tools");
        let people = build_registry(&[Category::People]);
        assert_eq!(
            people.iter().map(|d| d.name).collect::<Vec<_>>(),
            vec!["requester_read", "agent_read", "group_read"]
        );
        let organization = build_registry(&[Category::Organization]);
        assert_eq!(
            organization.iter().map(|d| d.name).collect::<Vec<_>>(),
            vec!["organization_read"]
        );
        let catalog = build_registry(&[Category::Catalog]);
        assert_eq!(
            catalog.iter().map(|d| d.name).collect::<Vec<_>>(),
            vec!["catalog_read", "catalog_order"]
        );
        let api = build_registry(&[Category::ApiRead]);
        assert_eq!(
            api.iter().map(|d| d.name).collect::<Vec<_>>(),
            vec!["api_read"]
        );
        let api_all = build_registry(&[Category::ApiRead, Category::ApiWrite, Category::ApiDelete]);
        assert_eq!(
            api_all.iter().map(|d| d.name).collect::<Vec<_>>(),
            vec!["api_read", "api_write", "api_delete"]
        );
        // The full selection lists all 19 planned tools exactly once.
        let all = build_registry(&[
            Category::Tickets,
            Category::People,
            Category::Organization,
            Category::Catalog,
            Category::ApiRead,
            Category::ApiWrite,
            Category::ApiDelete,
        ]);
        assert_eq!(all.len(), 19);
        let mut names: Vec<&str> = all.iter().map(|d| d.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), 19, "no duplicate tool names");
        // Annotation policy: pure reads read-only; the disk-writing download
        // tool and every mutation tool not read-only; deletes, direct writes,
        // and catalog ordering marked destructive where destructive.
        for def in &all {
            match def.name {
                "ticket_attachment_download" => {
                    assert!(!def.read_only, "download writes local files");
                    assert!(!def.destructive, "download is additive, not destructive");
                }
                "ticket_write" | "ticket_note" | "ticket_reply" | "ticket_task_write"
                | "catalog_order" => {
                    assert!(!def.read_only, "{} mutates", def.name);
                    assert!(
                        !def.destructive,
                        "{} is additive, not destructive",
                        def.name
                    );
                    assert!(!def.idempotent, "{} is not idempotent (creates)", def.name);
                }
                "ticket_delete" | "ticket_note_delete" | "ticket_task_delete" | "api_write"
                | "api_delete" => {
                    assert!(!def.read_only, "{} mutates", def.name);
                    assert!(
                        def.destructive,
                        "{} must be destructive-annotated",
                        def.name
                    );
                }
                _ => {
                    assert!(def.read_only, "{} must be read-only (pure read)", def.name);
                    assert!(!def.destructive, "{} must not be destructive", def.name);
                }
            }
        }
    }

    #[test]
    fn tool_defs_have_schemas_and_descriptions() {
        for def in all_tool_defs() {
            assert!(
                def.schema.get("type").is_some(),
                "{} must carry a JSON schema",
                def.name
            );
            assert!(
                !def.description.is_empty(),
                "{} needs a description",
                def.name
            );
            assert!(def.name.len() <= 64, "{} name too long", def.name);
        }
    }
}
