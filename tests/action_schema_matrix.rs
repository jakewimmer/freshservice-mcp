//! AC.6 action/schema matrix: tool input schemas document every action
//! choice as a closed enum, wrapper-level validation rejects irrelevant or
//! conflicting arguments before any dispatch, assumed ticket status labels
//! outside the documented 2..=5 set are gone, spilled reads surface their
//! pagination context, read outputs carry bounded rate-limit metadata when
//! the upstream supplies it, and every paged list reports conservative
//! continuation. All fixtures are synthetic.

mod common;

use common::{SYNTHETIC_KEY, assert_request_journal, spawn_tool_harness};
use freshservice_mcp::config::Config;
use freshservice_mcp::result_budget::finalize_read;
use freshservice_mcp::tools::all_tool_defs;
use freshservice_mcp::tools::projection::{compact_ticket, status_name};
use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn config() -> Config {
    Config::from_sources(
        Some("synthetic-tenant.freshservice.com"),
        Some(SYNTHETIC_KEY),
        Some("all, api_all"),
        None,
        None,
        None,
    )
    .expect("synthetic config")
}

fn schema_actions(name: &str) -> Vec<String> {
    let def = all_tool_defs()
        .into_iter()
        .find(|def| def.name == name)
        .unwrap_or_else(|| panic!("{name} is registered"));
    def.schema["properties"]["action"]["enum"]
        .as_array()
        .unwrap_or_else(|| panic!("{name} documents action as an enum"))
        .iter()
        .map(Value::as_str)
        .collect::<Option<Vec<_>>>()
        .unwrap_or_else(|| panic!("{name} action enum values are strings"))
        .into_iter()
        .map(str::to_owned)
        .collect()
}

#[test]
fn action_parameters_are_documented_enums() {
    assert_eq!(
        schema_actions("ticket_read"),
        vec![
            "list",
            "get",
            "filter",
            "fields",
            "conversations",
            "requested_items"
        ]
    );
    assert_eq!(schema_actions("ticket_task_read"), vec!["list", "get"]);
    assert_eq!(
        schema_actions("ticket_write"),
        vec![
            "create",
            "update",
            "batch_update",
            "add_requested_items",
            "update_requested_item"
        ]
    );
    assert_eq!(
        schema_actions("ticket_task_write"),
        vec!["create", "update"]
    );
    for tool in ["requester_read", "agent_read", "group_read"] {
        assert_eq!(schema_actions(tool), vec!["list", "get"], "{tool}");
    }
    assert_eq!(
        schema_actions("organization_read"),
        vec!["workspaces", "locations", "departments", "department"]
    );
    assert_eq!(schema_actions("catalog_read"), vec!["list", "get"]);
    // The direct write tool documents its method choices the same way.
    let def = all_tool_defs()
        .into_iter()
        .find(|def| def.name == "api_write")
        .expect("api_write registered");
    assert_eq!(
        def.schema["properties"]["method"]["enum"],
        json!(["POST", "PUT", "PATCH"])
    );
}

#[tokio::test]
async fn irrelevant_arguments_are_rejected_without_dispatch() {
    let server = MockServer::start().await;
    // A narrow mock: if any request were dispatched, the complete-journal
    // assertion at the end would notice (received_requests records every
    // request, matched or not), so a passing zero-dispatch assertion can
    // never be vacuous.
    Mock::given(method("GET"))
        .and(path("/api/v2/tickets"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"tickets": []})))
        .mount(&server)
        .await;
    let harness = spawn_tool_harness(
        &config(),
        format!("{}/api/v2", server.uri()).parse().expect("uri"),
        None,
    )
    .await;

    // ticket_read: arguments that belong to other actions.
    for (arguments, field) in [
        (json!({"action": "list", "include": ["tags"]}), "include"),
        (json!({"action": "list", "query": "status:2"}), "query"),
        (
            json!({"action": "get", "ticket_id": 1, "email": "a@b.test"}),
            "email",
        ),
        (
            json!({"action": "get", "ticket_id": 1, "include_body_html": true}),
            "include_body_html",
        ),
        (
            json!({"action": "filter", "query": "status:2", "ticket_id": 1}),
            "ticket_id",
        ),
        (json!({"action": "fields", "page": 2}), "page"),
        (
            json!({"action": "conversations", "ticket_id": 1, "include": ["tags"]}),
            "include",
        ),
        (
            json!({"action": "requested_items", "ticket_id": 1, "query": "status:2"}),
            "query",
        ),
    ] {
        let error = harness
            .call_tool("ticket_read", arguments)
            .await
            .expect_err("an irrelevant argument must be rejected");
        assert!(error.contains(field), "error must name {field}: {error}");
    }
    // ticket_write and ticket_task_write: conflicting route arguments.
    for (name, arguments, field) in [
        (
            "ticket_write",
            json!({"action": "create", "fields": {"subject": "x"}, "tickets": []}),
            "tickets",
        ),
        (
            "ticket_write",
            json!({"action": "batch_update", "tickets": [{"ticket_id": 1, "fields": {}}], "fields": {}}),
            "fields",
        ),
        (
            "ticket_write",
            json!({"action": "update", "ticket_id": 1, "fields": {}, "requested_item_id": 2}),
            "requested_item_id",
        ),
        (
            "ticket_write",
            json!({"action": "add_requested_items", "ticket_id": 1, "items": {}, "continue_on_error": true}),
            "continue_on_error",
        ),
        (
            "ticket_task_write",
            json!({"action": "create", "ticket_id": 1, "fields": {"title": "t"}, "task_id": 2}),
            "task_id",
        ),
        (
            "organization_read",
            json!({"action": "workspaces", "page": 1}),
            "page",
        ),
        (
            "group_read",
            json!({"action": "list", "group_type": "agent", "group_id": 1}),
            "group_id",
        ),
        (
            "catalog_read",
            json!({"action": "get", "display_id": 1, "category_id": 2}),
            "category_id",
        ),
        (
            "requester_read",
            json!({"action": "get", "requester_id": 1, "include_agents": true}),
            "include_agents",
        ),
        (
            "agent_read",
            json!({"action": "get", "agent_id": 1, "state": "fulltime"}),
            "state",
        ),
        (
            "ticket_task_read",
            json!({"action": "list", "ticket_id": 1, "task_id": 2}),
            "task_id",
        ),
        // A typo'd wrapper key is an unknown field, rejected by the runtime
        // exactly as the closed schema promises.
        (
            "ticket_read",
            json!({"action": "get", "ticket_id": 1, "query_typo": "x"}),
            "query_typo",
        ),
    ] {
        let error = harness
            .call_tool(name, arguments)
            .await
            .expect_err("an irrelevant argument must be rejected");
        assert!(
            error.contains(field),
            "{name}: error must name {field}: {error}"
        );
    }
    assert_request_journal(&server, &[]).await;
    harness.shutdown().await;
}

#[test]
fn wrapper_schemas_close_and_document_per_action_requireds() {
    let def = all_tool_defs()
        .into_iter()
        .find(|def| def.name == "ticket_write")
        .expect("ticket_write registered");
    // The wrapper object is closed: unknown keys are a schema violation,
    // matching the runtime's deny_unknown_fields.
    assert_eq!(def.schema["additionalProperties"], json!(false));
    // Method-specific required fields are expressed per action.
    let branches = def.schema["allOf"].as_array().expect("per-action branches");
    let requireds_for = |action: &str| -> Value {
        branches
            .iter()
            .find(|branch| branch["if"]["properties"]["action"]["const"] == json!(action))
            .unwrap_or_else(|| panic!("no branch for {action}"))["then"]["required"]
            .clone()
    };
    assert_eq!(requireds_for("create"), json!(["fields"]));
    assert_eq!(requireds_for("update"), json!(["fields", "ticket_id"]));
    assert_eq!(requireds_for("batch_update"), json!(["tickets"]));
    assert_eq!(
        requireds_for("add_requested_items"),
        json!(["ticket_id", "items"])
    );
    assert_eq!(
        requireds_for("update_requested_item"),
        json!(["ticket_id", "requested_item_id", "items"])
    );
    // The native field map stays open: no additionalProperties inside it.
    let fields = &def.schema["properties"]["fields"];
    assert!(
        fields.get("additionalProperties").is_none()
            || fields["additionalProperties"] != json!(false),
        "native field maps must remain open"
    );
    // A read tool carries the same closure and its per-action requireds.
    let def = all_tool_defs()
        .into_iter()
        .find(|def| def.name == "ticket_read")
        .expect("ticket_read registered");
    assert_eq!(def.schema["additionalProperties"], json!(false));
    let branches = def.schema["allOf"].as_array().expect("per-action branches");
    assert_eq!(
        branches.len(),
        4,
        "get/filter/conversations/requested_items"
    );
}

#[tokio::test]
async fn accepted_actions_still_dispatch_after_relevance_check() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v2/tickets"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"tickets": [
            {"id": 1, "subject": "s", "status": 2, "priority": 3}
        ]})))
        .mount(&server)
        .await;
    let harness = spawn_tool_harness(
        &config(),
        format!("{}/api/v2", server.uri()).parse().expect("uri"),
        None,
    )
    .await;
    let output = harness
        .call_tool("ticket_read", json!({"action": "list", "per_page": 1}))
        .await
        .expect("a clean list call still dispatches");
    assert_eq!(output["tickets"][0]["id"], json!(1));
    assert_request_journal(&server, &[("GET", "/api/v2/tickets")]).await;
    harness.shutdown().await;
}

#[test]
fn assumed_status_labels_outside_documented_set_are_gone() {
    // The documented standard ticket statuses are 2..=5. Values beyond the
    // documented set (custom tenant statuses, reserved codes) pass through
    // numerically without an invented name.
    assert_eq!(status_name(2), Some("Open"));
    assert_eq!(status_name(3), Some("Pending"));
    assert_eq!(status_name(4), Some("Resolved"));
    assert_eq!(status_name(5), Some("Closed"));
    assert_eq!(status_name(6), None, "6 is not a documented ticket status");
    assert_eq!(status_name(7), None, "7 is not a documented ticket status");
    let record = json!({"id": 1, "status": 6, "priority": 4})
        .as_object()
        .expect("object")
        .clone();
    let compact = compact_ticket(
        &record,
        &freshservice_mcp::sanitize::Secrets::from_api_key("synthetic-key"),
    );
    assert_eq!(compact["status"], json!(6));
    assert!(
        compact.get("status_name").is_none(),
        "no assumed label for undocumented status 6"
    );
}

#[test]
fn spill_receipts_surface_nested_pagination_context() {
    let exchange = freshservice_mcp::exchange::Exchange::open_private().expect("exchange");
    let value = json!({
        "tickets": (0..40).map(|i| json!({"id": i, "subject": "synthetic subject".repeat(6)})).collect::<Vec<_>>(),
        "pagination": {"page": 3, "per_page": 40, "more_pages": true},
    });
    // The heavy value far exceeds 4096 bytes, so it spills, while the
    // bounded receipt (including a long Windows temp path in saved_to)
    // still fits that budget on every platform.
    let finalized = finalize_read(value, 4096, &exchange).expect("spills");
    let freshservice_mcp::result_budget::Finalized::Spilled(result) = finalized else {
        panic!("expected spill");
    };
    let text = result
        .content
        .first()
        .and_then(|block| block.as_text().map(|t| t.text.clone()))
        .expect("receipt text");
    let receipt: Value = serde_json::from_str(&text).expect("receipt parses");
    assert_eq!(receipt["pagination"]["page"], json!(3));
    assert_eq!(receipt["pagination"]["more_pages"], json!(true));
}

#[tokio::test]
async fn read_outputs_surface_bounded_rate_limit_metadata() {
    let server = MockServer::start().await;
    // Documented rate-limit headers surface as a bounded object; absent
    // headers leave the output untouched.
    Mock::given(method("GET"))
        .and(path("/api/v2/tickets"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"tickets": [{"id": 1, "subject": "s", "status": 2}]}))
                .insert_header("X-RateLimit-Total", "5000")
                .insert_header("X-RateLimit-Remaining", "4999")
                .insert_header("X-RateLimit-Used-CurrentRequest", "1"),
        )
        .mount(&server)
        .await;
    let harness = spawn_tool_harness(
        &config(),
        format!("{}/api/v2", server.uri()).parse().expect("uri"),
        None,
    )
    .await;
    let output = harness
        .call_tool("ticket_read", json!({"action": "list"}))
        .await
        .expect("list succeeds");
    assert_eq!(output["rate_limit"]["total"], json!("5000"));
    assert_eq!(output["rate_limit"]["remaining"], json!("4999"));
    assert_eq!(output["rate_limit"]["used"], json!("1"));
    harness.shutdown().await;

    let plain = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v2/tickets"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"tickets": [{"id": 1, "subject": "s", "status": 2}]})),
        )
        .mount(&plain)
        .await;
    let harness = spawn_tool_harness(
        &config(),
        format!("{}/api/v2", plain.uri()).parse().expect("uri"),
        None,
    )
    .await;
    let output = harness
        .call_tool("ticket_read", json!({"action": "list"}))
        .await
        .expect("list succeeds");
    assert!(
        output.get("rate_limit").is_none(),
        "no invented rate-limit data without upstream headers"
    );
    harness.shutdown().await;
}

#[tokio::test]
async fn paged_lists_report_conservative_continuation() {
    // A full page without an upstream total is conservatively reported as
    // possibly having a continuation, on every paged list tool.
    let server = MockServer::start().await;
    for (route, envelope) in [
        (
            "/api/v2/requesters",
            json!({"requesters": [{"id": 1}, {"id": 2}]}),
        ),
        ("/api/v2/groups", json!({"groups": [{"id": 1}, {"id": 2}]})),
        (
            "/api/v2/locations",
            json!({"locations": [{"id": 1}, {"id": 2}]}),
        ),
        (
            "/api/v2/service_catalog/items",
            json!({"service_items": [{"id": 1}, {"id": 2}]}),
        ),
    ] {
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(ResponseTemplate::new(200).set_body_json(envelope))
            .mount(&server)
            .await;
    }
    let harness = spawn_tool_harness(
        &config(),
        format!("{}/api/v2", server.uri()).parse().expect("uri"),
        None,
    )
    .await;

    let requesters = harness
        .call_tool(
            "requester_read",
            json!({"action": "list", "page": 1, "per_page": 2}),
        )
        .await
        .expect("requester list");
    assert_eq!(requesters["pagination"]["page"], json!(1));
    assert_eq!(requesters["pagination"]["more_pages"], json!(true));

    let groups = harness
        .call_tool(
            "group_read",
            json!({"action": "list", "group_type": "agent", "page": 1, "per_page": 2}),
        )
        .await
        .expect("group list");
    assert_eq!(groups["pagination"]["more_pages"], json!(true));

    let locations = harness
        .call_tool(
            "organization_read",
            json!({"action": "locations", "page": 1, "per_page": 2}),
        )
        .await
        .expect("locations list");
    assert_eq!(locations["pagination"]["more_pages"], json!(true));

    let items = harness
        .call_tool(
            "catalog_read",
            json!({"action": "list", "page": 1, "per_page": 2}),
        )
        .await
        .expect("catalog list");
    assert_eq!(items["pagination"]["more_pages"], json!(true));

    // A partial page is a verified end.
    let requesters = harness
        .call_tool(
            "requester_read",
            json!({"action": "list", "page": 1, "per_page": 10}),
        )
        .await
        .expect("requester list");
    assert_eq!(requesters["pagination"]["more_pages"], json!(false));
    harness.shutdown().await;
}
