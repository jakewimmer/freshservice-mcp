// pattern: Imperative Shell
//! Stdio executable entry point: parse CLI arguments, load configuration
//! from the environment, open the attachment exchange directory, initialize
//! stderr logging, and serve the MCP server over stdio until EOF. Invalid
//! startup fails before any protocol or network activity.

use clap::Parser;
use freshservice_mcp::config::{self, LocalSettings};

/// MCP server for agents operating a Freshservice v2 tenant.
#[derive(Parser)]
#[command(name = "freshservice-mcp", version, about)]
struct Cli {
    /// Comma-separated tool categories to enable. Accepted tokens: tickets,
    /// people, organization, catalog, api_read, api_write, api_delete, all,
    /// api_all. Required.
    #[arg(long, value_name = "CATEGORIES")]
    categories: String,

    /// Default workspace ID applied to domain calls that support one when
    /// the call does not name a workspace itself. Positive integer.
    #[arg(long, value_name = "ID")]
    workspace_id: Option<String>,

    /// Existing directory for published files (downloads, spilled reads).
    /// The directory persists and the operator owns its cleanup. Absent, a
    /// private directory under the OS temp directory is used and removed on
    /// graceful shutdown.
    #[arg(long, value_name = "DIR")]
    attachment_dir: Option<String>,

    /// Measured serialized tool-result byte budget before oversized reads
    /// are saved to the exchange directory. 16384..=1048576.
    #[arg(long, value_name = "BYTES")]
    max_response_bytes: Option<String>,
}

fn load_settings() -> Result<LocalSettings, freshservice_mcp::error::Error> {
    let cli = Cli::parse();
    config::LocalSettings::from_sources(
        std::env::var(config::ENV_DOMAIN).ok().as_deref(),
        std::env::var(config::ENV_API_KEY).ok().as_deref(),
        Some(&cli.categories),
        cli.workspace_id.as_deref(),
        cli.attachment_dir.as_deref(),
        cli.max_response_bytes.as_deref(),
    )
}

fn main() {
    let settings = match load_settings() {
        Ok(settings) => settings,
        Err(error) => {
            // The error message names the problem, never credential values.
            eprintln!("configuration error: {error}");
            std::process::exit(2);
        }
    };
    freshservice_mcp::logging::init_tracing();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|error| {
            eprintln!("failed to start the async runtime: {error}");
            std::process::exit(1);
        });

    let exit_code = runtime.block_on(async move {
        // The exchange directory opens from validated local settings before
        // any discovery network use: a bad --attachment-dir fails first and
        // offline.
        let exchange =
            match freshservice_mcp::exchange::Exchange::open(settings.attachment_dir.as_deref()) {
                Ok(exchange) => exchange,
                Err(error) => {
                    eprintln!("failed to open the exchange directory: {error}");
                    return 1;
                }
            };
        // A canonical tenant finalizes with no network use at all; a custom
        // portal runs discovery exactly once. Failure exits before any
        // protocol output with guidance to configure the canonical hostname.
        let config = match config::resolve_config(settings).await {
            Ok(config) => config,
            Err(error) => {
                eprintln!("configuration error: {error}");
                eprintln!(
                    "set FRESHSERVICE_DOMAIN to the canonical <tenant>.freshservice.com \
                     hostname if the portal cannot be confirmed"
                );
                return 2;
            }
        };
        let client = match freshservice_mcp::http::TenantClient::new(&config) {
            Ok(client) => client,
            Err(error) => {
                eprintln!("failed to initialize the Freshservice client: {error}");
                return 1;
            }
        };
        let server = freshservice_mcp::server::FreshserviceServer::new(client, exchange, &config);
        let transport = rmcp::transport::stdio();
        match freshservice_mcp::server::serve_over(server, transport).await {
            Ok(()) => 0,
            Err(error) => {
                eprintln!("MCP server error: {error}");
                1
            }
        }
        // `server` (holding the exchange) drops here, so a private exchange
        // directory is removed before the process exits.
    });
    std::process::exit(exit_code);
}
