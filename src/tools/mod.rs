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
pub mod tickets;
use std::collections::HashSet;

use rmcp::model::JsonObject;
use serde::de::DeserializeOwned;

use crate::config::Category;
use crate::error::Error;
use crate::exchange::Exchange;
use crate::http::TenantClient;

/// Shared per-call context handed to every tool handler.
pub struct ToolContext<'a> {
    pub client: &'a TenantClient,
    pub exchange: &'a Exchange,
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
) -> Result<T, Error> {
    let value = serde_json::Value::Object(args.unwrap_or_default());
    serde_json::from_value(value).map_err(|e| Error::InvalidParameter {
        name,
        reason: crate::error::sanitize_text(&e.to_string(), crate::limits::MAX_SANITIZED_TEXT),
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

/// The full planned tool table. R2 entries carry handlers; R3 completes the
/// surface. Order here is the canonical listing order.
pub fn all_tool_defs() -> Vec<ToolDef> {
    let mut defs = Vec::new();
    defs.extend(tickets::tool_defs());
    defs.extend(people::tool_defs());
    defs.extend(organization::tool_defs());
    defs.extend(catalog_defs());
    defs.extend(direct::tool_defs());
    defs
}

fn catalog_defs() -> Vec<ToolDef> {
    // catalog_read in R2; catalog_order joins in R3.
    catalog::tool_defs()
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
    fn r2_registry_exposes_exactly_the_read_tools_per_category() {
        let tickets = build_registry(&[Category::Tickets]);
        let names: Vec<&str> = tickets.iter().map(|d| d.name).collect();
        assert_eq!(
            names,
            vec![
                "ticket_read",
                "ticket_task_read",
                "ticket_attachment_download"
            ]
        );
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
            vec!["catalog_read"]
        );
        let api = build_registry(&[Category::ApiRead]);
        assert_eq!(
            api.iter().map(|d| d.name).collect::<Vec<_>>(),
            vec!["api_read"]
        );
        // The full selection lists every R2 read tool exactly once.
        let all = build_registry(&[
            Category::Tickets,
            Category::People,
            Category::Organization,
            Category::Catalog,
            Category::ApiRead,
            Category::ApiWrite,
            Category::ApiDelete,
        ]);
        assert_eq!(all.len(), 9);
        let mut names: Vec<&str> = all.iter().map(|d| d.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), 9);
        // Read tools are annotated read-only; the disk-writing download tool
        // is not (additive side effect, never destructive).
        for def in &all {
            if def.name == "ticket_attachment_download" {
                assert!(!def.read_only, "download writes local files");
                assert!(!def.destructive, "download is additive, not destructive");
            } else {
                assert!(def.read_only, "{} must be read-only in R2", def.name);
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
