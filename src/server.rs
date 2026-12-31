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
    CallToolRequestParams, CallToolResponse, ErrorCode, Implementation, ListToolsResult,
    PaginatedRequestParams, ServerCapabilities, ServerConfig,
};
use rmcp::service::RequestContext;

use crate::config::Config;
use crate::exchange::Exchange;
use crate::http::TenantClient;

pub struct FreshserviceServer {
    #[allow(dead_code)] // used by the tool registry in R2
    client: Arc<TenantClient>,
    exchange: Arc<Exchange>,
    #[allow(dead_code)] // consumed by the tool registry in R2
    workspace: Option<u32>,
    #[allow(dead_code)] // consumed by the result budget in R2
    response_budget: usize,
}

impl FreshserviceServer {
    pub fn new(client: TenantClient, exchange: Exchange, config: &Config) -> Self {
        Self {
            client: Arc::new(client),
            exchange: Arc::new(exchange),
            workspace: config.workspace_id(),
            response_budget: config.response_budget(),
        }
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
        // The registry is populated in R2 (reads) and R3 (writes); until then
        // the startup selection exposes no tools and every call is unknown.
        Ok(ListToolsResult {
            result_type: None,
            tools: vec![],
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
        // Zero dispatch: unknown names are rejected before any effect.
        Err(McpError::new(
            ErrorCode::INVALID_PARAMS,
            format!("unknown tool: {}", request.name),
            None,
        ))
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
