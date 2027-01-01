//! freshservice-mcp: a Rust stdio MCP server for operating a Freshservice v2
//! tenant.
//!
//! The crate is a single package: pure configuration, validation, origin
//! policy, and normalization logic (functional core) plus a bounded HTTP
//! client, attachment exchange, result budgeting, MCP server, and stdio
//! executable (imperative shell).
pub mod config;
pub mod download;
pub mod error;
pub mod exchange;
pub mod http;
pub mod identifiers;
pub mod limits;
pub mod logging;
pub mod origin;
pub mod portal_discovery;
pub mod result_budget;
pub mod sanitize;
pub mod server;
pub mod tools;
