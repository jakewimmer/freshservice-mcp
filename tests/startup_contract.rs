//! AC.1 startup contract: invalid startup fails before protocol and network;
//! a valid startup serves JSON-RPC over stdio and shuts down cleanly on EOF.
//! All values are synthetic; no tenant is contacted.

mod common;

use common::{SYNTHETIC_KEY, StdioProcess, valid_env, wait_with_timeout};
use serde_json::json;
use std::time::Duration;

#[derive(Debug)]
struct FailedStartup {
    args: Vec<&'static str>,
    env: Vec<(&'static str, &'static str)>,
    expect_exit: i32,
    expect_stderr_contains: &'static str,
}

async fn assert_failed_startup(case: FailedStartup) {
    let mut process = StdioProcess::spawn(&case.args, &case.env);
    // Stdin stays open across the exit check: the process must fail on its
    // own configuration, never by reading protocol input.
    let status = wait_with_timeout(&mut process.child, "invalid startup").await;
    assert_eq!(
        status.code(),
        Some(case.expect_exit),
        "unexpected exit for {case:?}"
    );
    let stdout = process.drain_stdout().await;
    assert!(
        stdout.trim().is_empty(),
        "invalid startup must not write protocol bytes; got {stdout:?}"
    );
    let stderr = process.drain_stderr().await;
    assert!(
        stderr.contains(case.expect_stderr_contains),
        "stderr must name the problem ({:?}); got {stderr:?}",
        case.expect_stderr_contains
    );
    assert!(
        !stderr.contains(SYNTHETIC_KEY),
        "the API key must never appear on stderr"
    );
}

#[tokio::test]
async fn missing_domain_fails_before_protocol() {
    assert_failed_startup(FailedStartup {
        args: vec!["--categories", "tickets"],
        env: vec![("FRESHSERVICE_API_KEY", SYNTHETIC_KEY)],
        expect_exit: 2,
        expect_stderr_contains: "FRESHSERVICE_DOMAIN",
    })
    .await;
}

#[tokio::test]
async fn missing_api_key_fails_before_protocol() {
    assert_failed_startup(FailedStartup {
        args: vec!["--categories", "tickets"],
        env: vec![("FRESHSERVICE_DOMAIN", "synthetic-tenant.freshservice.com")],
        expect_exit: 2,
        expect_stderr_contains: "FRESHSERVICE_API_KEY",
    })
    .await;
}

#[tokio::test]
async fn missing_categories_flag_fails_before_protocol() {
    assert_failed_startup(FailedStartup {
        args: vec![],
        env: valid_env(),
        expect_exit: 2,
        expect_stderr_contains: "--categories",
    })
    .await;
}

#[tokio::test]
async fn unknown_category_token_fails_before_protocol() {
    assert_failed_startup(FailedStartup {
        args: vec!["--categories", "ticketsx"],
        env: valid_env(),
        expect_exit: 2,
        expect_stderr_contains: "unknown category",
    })
    .await;
}

#[tokio::test]
async fn empty_category_member_fails_before_protocol() {
    assert_failed_startup(FailedStartup {
        args: vec!["--categories", "tickets,,people"],
        env: valid_env(),
        expect_exit: 2,
        expect_stderr_contains: "empty member",
    })
    .await;
}

#[tokio::test]
async fn invalid_domain_syntax_fails_before_protocol() {
    // A syntactically invalid tenant value fails classification with no
    // network use. A foreign but well-formed host would be a custom portal
    // whose tenant is discovered at startup, so syntax failures are asserted
    // here instead.
    assert_failed_startup(FailedStartup {
        args: vec!["--categories", "tickets"],
        env: vec![
            ("FRESHSERVICE_DOMAIN", "my company.freshservice.com"),
            ("FRESHSERVICE_API_KEY", SYNTHETIC_KEY),
        ],
        expect_exit: 2,
        expect_stderr_contains: "FRESHSERVICE_DOMAIN",
    })
    .await;
}

#[tokio::test]
async fn invalid_workspace_id_fails_before_protocol() {
    assert_failed_startup(FailedStartup {
        args: vec!["--categories", "tickets", "--workspace-id", "0"],
        env: valid_env(),
        expect_exit: 2,
        expect_stderr_contains: "--workspace-id",
    })
    .await;
}

#[tokio::test]
async fn invalid_response_budget_fails_before_protocol() {
    assert_failed_startup(FailedStartup {
        args: vec!["--categories", "tickets", "--max-response-bytes", "1"],
        env: valid_env(),
        expect_exit: 2,
        expect_stderr_contains: "--max-response-bytes",
    })
    .await;
}

#[tokio::test]
async fn missing_attachment_directory_fails_before_serving() {
    assert_failed_startup(FailedStartup {
        args: vec![
            "--categories",
            "tickets",
            "--attachment-dir",
            "/nonexistent-freshservice-mcp-test-dir",
        ],
        env: valid_env(),
        expect_exit: 1,
        expect_stderr_contains: "exchange",
    })
    .await;
}

#[tokio::test]
async fn valid_startup_serves_and_exits_cleanly_on_eof() {
    let args: Vec<&str> = vec!["--categories", "tickets"];
    let mut process = StdioProcess::spawn(&args, &valid_env());
    process.initialize().await;

    // R3 registry: the tickets selection advertises exactly its ten tools.
    process
        .send(json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}))
        .await;
    let listing = process.read_frame(1).await;
    let tools = listing["result"]["tools"].as_array().expect("tools");
    let names: Vec<&str> = tools
        .iter()
        .map(|tool| tool["name"].as_str().expect("name"))
        .collect();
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
        ],
        "the startup selection advertises exactly its tools: {listing}"
    );
    for tool in tools {
        assert!(tool["inputSchema"].is_object(), "{tool}");
        let read_only = tool["annotations"]["readOnlyHint"].as_bool().expect("hint");
        let mutating = [
            "ticket_attachment_download",
            "ticket_write",
            "ticket_delete",
            "ticket_note",
            "ticket_note_delete",
            "ticket_reply",
            "ticket_task_write",
            "ticket_task_delete",
        ];
        if mutating.contains(&tool["name"].as_str().unwrap_or_default()) {
            assert!(
                !read_only,
                "mutation tools must not claim read-only: {tool}"
            );
        } else {
            assert_eq!(
                tool["annotations"]["readOnlyHint"],
                json!(true),
                "pure read tools must be annotated read-only: {tool}"
            );
        }
    }

    process.close_stdin();
    let status = wait_with_timeout(&mut process.child, "valid startup").await;
    assert_eq!(status.code(), Some(0), "EOF must end the server cleanly");
    let stdout = process.drain_stdout().await;
    // Every stdout byte is protocol: each line parses as JSON-RPC.
    for line in stdout.lines() {
        let frame: serde_json::Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("stdout line must parse as JSON: {line:?}: {e}"));
        assert_eq!(frame["jsonrpc"], json!("2.0"), "frame: {line:?}");
    }
    let stderr = process.drain_stderr().await;
    assert!(
        !stderr.contains(SYNTHETIC_KEY),
        "the API key must never appear on stderr: {stderr:?}"
    );
}

#[tokio::test]
async fn unknown_tool_call_is_rejected_without_dispatch() {
    let args: Vec<&str> = vec!["--categories", "tickets"];
    let mut process = StdioProcess::spawn(&args, &valid_env());
    process.initialize().await;
    process
        .send(json!({
            "jsonrpc": "2.0", "id": 7, "method": "tools/call",
            "params": {"name": "nonexistent_tool", "arguments": {}}
        }))
        .await;
    let reply = tokio::time::timeout(Duration::from_secs(5), process.read_frame(7)).await;
    let frame = reply.expect("a rejection within 5s; dispatch must not stall on DNS");
    assert!(
        frame["error"].is_object(),
        "an unknown tool must be a JSON-RPC error: {frame}"
    );
    assert!(
        frame["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("unknown tool")),
        "the rejection must name the problem: {frame}"
    );
    process.close_stdin();
    let status = wait_with_timeout(&mut process.child, "unknown tool").await;
    assert_eq!(status.code(), Some(0));
}

#[tokio::test]
async fn disabled_tool_call_is_rejected_without_dispatch() {
    // api_read exists but the tickets-only selection does not enable it: the
    // call is rejected as disabled (distinct from unknown) with zero network
    // dispatch, and the tool is absent from listing.
    let args: Vec<&str> = vec!["--categories", "tickets"];
    let mut process = StdioProcess::spawn(&args, &valid_env());
    process.initialize().await;
    process
        .send(json!({
            "jsonrpc": "2.0", "id": 8, "method": "tools/call",
            "params": {"name": "api_read", "arguments": {"path": "tickets"}}
        }))
        .await;
    let frame = tokio::time::timeout(Duration::from_secs(5), process.read_frame(8))
        .await
        .expect("a rejection within 5s; zero dispatch must not stall on DNS");
    assert!(
        frame["error"].is_object(),
        "a disabled tool must be a JSON-RPC error: {frame}"
    );
    assert!(
        frame["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("not enabled")),
        "the rejection must explain the startup selection: {frame}"
    );
    process
        .send(json!({"jsonrpc": "2.0", "id": 9, "method": "tools/list", "params": {}}))
        .await;
    let listing = process.read_frame(9).await;
    let names: Vec<&str> = listing["result"]["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    assert!(
        !names.contains(&"api_read"),
        "disabled tool must not be listed: {names:?}"
    );
    process.close_stdin();
    let status = wait_with_timeout(&mut process.child, "disabled tool").await;
    assert_eq!(status.code(), Some(0));
}

#[tokio::test]
async fn eof_terminates_the_server_without_input() {
    // Deliberate disconnect at the stdio level: EOF on stdin without any
    // protocol spoken terminates the server promptly. The transport treats a
    // session that never initialized as abnormal (exit 1); the contract under
    // test is prompt termination, not a success code.
    let args: Vec<&str> = vec!["--categories", "tickets"];
    let mut process = StdioProcess::spawn(&args, &valid_env());
    process.close_stdin();
    let status = wait_with_timeout(&mut process.child, "eof").await;
    assert_eq!(
        status.code(),
        Some(1),
        "EOF before initialize is an abnormal close: {status}"
    );
}

#[tokio::test]
#[should_panic(expected = "stdout must parse as JSON")]
async fn frame_reader_rejects_malformed_server_output() {
    // Self-check of the harness boundary: malformed server stdout fed to the
    // frame reader is rejected, never silently tolerated.
    common::parse_frame("this is not a frame\n", 0);
}

// -- discovery integration (AC.2 startup_discovery_bypass) ---------------------

use freshservice_mcp::config::{LocalSettings, resolve_config_with};
use freshservice_mcp::error::Error;

fn settings_for(domain: &str) -> LocalSettings {
    LocalSettings::from_sources(
        Some(domain),
        Some(SYNTHETIC_KEY),
        Some("tickets"),
        None,
        None,
        None,
    )
    .expect("local settings validate")
}

#[tokio::test]
async fn canonical_tenant_finalizes_without_any_discovery() {
    for domain in [
        "synthetic-tenant.freshservice.com",
        "https://Synthetic-Tenant.Freshservice.COM/support/login",
    ] {
        let config = resolve_config_with(settings_for(domain), |host| async move {
            panic!("discovery must not run for a canonical tenant; asked for {host}");
        })
        .await
        .expect("canonical tenant finalizes offline");
        assert_eq!(config.domain(), "synthetic-tenant.freshservice.com");
        assert_eq!(
            config.origin().as_str(),
            "https://synthetic-tenant.freshservice.com/"
        );
    }
}

#[tokio::test]
async fn custom_portal_discovers_exactly_once_and_finalizes() {
    let settings = settings_for("portal.example.test");
    let mut calls = 0;
    let config = resolve_config_with(settings, |_host| {
        calls += 1;
        async { Ok("discovered-tenant.freshservice.com".to_owned()) }
    })
    .await
    .expect("discovered tenant finalizes");
    assert_eq!(config.domain(), "discovered-tenant.freshservice.com");
    assert_eq!(
        config.origin().as_str(),
        "https://discovered-tenant.freshservice.com/"
    );
    assert_eq!(calls, 1, "discovery runs exactly once");
}

#[tokio::test]
async fn discovery_failure_is_a_configuration_error() {
    let settings = settings_for("portal.example.test");
    let result = resolve_config_with(settings, |_host| async {
        Err(Error::DestinationNotAllowed {
            reason: "no redirect".to_owned(),
        })
    })
    .await;
    assert!(
        matches!(result, Err(Error::DestinationNotAllowed { .. })),
        "{result:?}"
    );
}
