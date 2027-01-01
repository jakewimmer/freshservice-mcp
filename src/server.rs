// pattern: Imperative Shell
//! MCP server wiring.
//!
//! The startup category selection determines exactly which tools exist: a
//! tool outside the selection is absent from listing and rejected on call
//! before any effect. R1 wires the server shell, instructions, and
//! exchange-root advertisement; the tool registry is filled in R2 (reads)
//! and R3 (writes and direct API access).

use std::sync::Arc;

use rmcp::ErrorData as McpError;
use rmcp::RoleServer;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ErrorCode, Implementation,
    ListToolsResult, PaginatedRequestParams, ServerCapabilities, ServerConfig,
};
use rmcp::service::RequestContext;

use crate::config::Config;
use crate::error::Error;
use crate::exchange::Exchange;
use crate::http::TenantClient;
use crate::tools;

pub struct FreshserviceServer {
    client: Arc<TenantClient>,
    exchange: Arc<Exchange>,
    workspace: Option<u32>,
    response_budget: usize,
    /// Tools enabled by the startup category selection, in canonical order.
    registry: Vec<tools::ToolDef>,
    /// Every tool definition, used to distinguish unknown names from
    /// known-but-disabled ones with an actionable rejection.
    all_defs: Vec<tools::ToolDef>,
    /// Test-only storage transport override (see ToolContext). The shipped
    /// binary never populates these.
    #[doc(hidden)]
    storage_pinned: Option<Vec<std::net::SocketAddr>>,
    #[doc(hidden)]
    storage_root_der: Option<Vec<u8>>,
}

impl FreshserviceServer {
    pub fn new(client: TenantClient, exchange: Exchange, config: &Config) -> Self {
        let all_defs = tools::all_tool_defs();
        let registry = tools::build_registry(config.categories());
        Self {
            client: Arc::new(client),
            exchange: Arc::new(exchange),
            workspace: config.workspace_id(),
            response_budget: config.response_budget(),
            registry,
            all_defs,
            storage_pinned: None,
            storage_root_der: None,
        }
    }

    /// Test-only transport override for attachment storage fetches. Never
    /// reachable through CLI or environment in the shipped binary.
    #[doc(hidden)]
    pub fn set_storage_transport_override(
        &mut self,
        pinned: Vec<std::net::SocketAddr>,
        root_der: Option<Vec<u8>>,
    ) {
        self.storage_pinned = Some(pinned);
        self.storage_root_der = root_der;
    }

    /// Server instructions: what this server is, the resolved exchange
    /// directory, and its lifetime.
    fn instructions(&self) -> String {
        let lifetime = if self.exchange.persists() {
            "operator-selected and persistent; the operator owns its cleanup"
        } else {
            "private to this process and removed on graceful shutdown; abnormal termination can leave files behind"
        };
        format!(
            "Freshservice v2 operations for agents: tickets, people, organization, catalog, and \
             separately selectable direct API access. All tenant access is bounded and sanitized; \
             outputs are compact and oversized reads are saved to the exchange directory with a \
             bounded receipt. Files published for the agent live in the exchange directory: {}. \
             That directory is {lifetime}.",
            self.exchange.root().display()
        )
    }

    /// Run one enabled tool call end to end: dispatch, budget the result,
    /// and route errors to the protocol or a sanitized tool failure.
    async fn run_tool_call(
        &self,
        name: &str,
        args: Option<rmcp::model::JsonObject>,
    ) -> Result<CallToolResponse, McpError> {
        let ctx = tools::ToolContext {
            client: &self.client,
            exchange: &self.exchange,
            secrets: self.client.secrets(),
            workspace: self.workspace,
            budget: self.response_budget,
            storage_pinned: self.storage_pinned.clone(),
            storage_root_der: self.storage_root_der.clone(),
        };
        let outcome = dispatch_tool(&ctx, name, args).await;
        // Mutation tools (read_only=false) use finalize_write so a completed
        // write never becomes a retryable failure because of response size;
        // pure reads use finalize_read with the spill path.
        let is_mutation = self
            .all_defs
            .iter()
            .find(|def| def.name == name)
            .map(|def| !def.read_only)
            .unwrap_or(false);
        let finalized = match outcome {
            Ok(mut value) => {
                // Central choke point: every successful tool output is
                // sanitized before it is measured or persisted, so fitted
                // results, receipts, and spill files all carry the same
                // redactions the handlers already applied.
                crate::sanitize::value(&mut value, self.client.secrets());
                if is_mutation {
                    crate::result_budget::finalize_write(
                        value,
                        self.response_budget,
                        &self.exchange,
                        "The requested change completed successfully.",
                    )
                } else {
                    crate::result_budget::finalize_read(value, self.response_budget, &self.exchange)
                }
                .map(|finalized| match finalized {
                    crate::result_budget::Finalized::Fit(result)
                    | crate::result_budget::Finalized::Spilled(result)
                    | crate::result_budget::Finalized::WriteWithheld(result) => result,
                })
            }
            Err(error) => Err(error),
        };
        match finalized {
            Ok(call_result) => Ok(CallToolResponse::Complete(call_result)),
            Err(error @ (Error::InvalidParameter { .. } | Error::MissingParameter { .. })) => {
                Err(McpError::new(
                    ErrorCode::INVALID_PARAMS,
                    crate::sanitize::text(&error.to_string(), self.client.secrets()),
                    None,
                ))
            }
            Err(other) => Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                rmcp::model::ContentBlock::text(crate::sanitize::text(
                    &other.to_string(),
                    self.client.secrets(),
                )),
            ]))),
        }
    }
}

impl rmcp::ServerHandler for FreshserviceServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(
                Implementation::new(env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"))
                    .with_title("Freshservice v2 operations")
                    .with_description("MCP server for agents operating a Freshservice v2 tenant"),
            )
            .with_instructions(self.instructions())
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        // Exactly the startup-selected tools, in canonical order.
        let listed = self
            .registry
            .iter()
            .map(|def| {
                let mut tool =
                    rmcp::model::Tool::new(def.name, def.description, def.schema.clone());
                tool.annotations = Some(def.annotations());
                tool
            })
            .collect();
        Ok(ListToolsResult {
            result_type: None,
            tools: listed,
            meta: None,
            next_cursor: None,
            ttl_ms: None,
            cache_scope: None,
        })
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let name = request.name.as_ref();
        // Zero dispatch: unknown and disabled names are rejected before any
        // effect, with distinct actionable reasons.
        let known = self.all_defs.iter().any(|def| def.name == name);
        let enabled = self.registry.iter().any(|def| def.name == name);
        if !known {
            return Err(McpError::new(
                ErrorCode::INVALID_PARAMS,
                format!("unknown tool: {name}"),
                None,
            ));
        }
        if !enabled {
            return Err(McpError::new(
                ErrorCode::INVALID_PARAMS,
                format!("tool {name} is not enabled by the startup category selection"),
                None,
            ));
        }
        self.run_tool_call(name, request.arguments).await
    }
}

/// Route a tool call to its domain module after the registry lookup.
pub(crate) async fn dispatch_tool(
    ctx: &tools::ToolContext<'_>,
    name: &str,
    args: Option<rmcp::model::JsonObject>,
) -> Result<serde_json::Value, Error> {
    match name {
        "ticket_read" | "ticket_task_read" | "ticket_attachment_download" => {
            tools::tickets::run(ctx, name, args).await
        }
        "ticket_write" | "ticket_delete" | "ticket_note" | "ticket_note_delete"
        | "ticket_reply" | "ticket_task_write" | "ticket_task_delete" => {
            tools::tickets_write::run(ctx, name, args).await
        }
        "requester_read" | "agent_read" | "group_read" => tools::people::run(ctx, name, args).await,
        "organization_read" => tools::organization::run(ctx, name, args).await,
        "catalog_read" | "catalog_order" => tools::catalog::run(ctx, name, args).await,
        "api_read" | "api_write" | "api_delete" => tools::direct::run(ctx, name, args).await,
        _ => Err(Error::InvalidParameter {
            name: "tool",
            reason: format!("unknown tool {name:?}"),
        }),
    }
}

/// Serve the MCP server over the given byte transport until it closes.
pub async fn serve_over<S, E, A>(server: FreshserviceServer, transport: S) -> Result<(), McpError>
where
    S: rmcp::transport::IntoTransport<RoleServer, E, A>,
    E: std::error::Error + Send + Sync + 'static,
{
    let running = rmcp::service::serve_server(server, transport)
        .await
        .map_err(|error| {
            McpError::new(
                ErrorCode::INTERNAL_ERROR,
                format!("MCP server failed to start: {error}"),
                None,
            )
        })?;
    running.waiting().await.map_err(|error| {
        McpError::new(
            ErrorCode::INTERNAL_ERROR,
            format!("MCP server terminated: {error}"),
            None,
        )
    })?;
    Ok(())
}
