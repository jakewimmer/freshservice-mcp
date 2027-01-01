//! AC.6 vendor wire matrix (delta over the read/mutation workflow suites):
//! the documented Link pagination contract, requester-group routes and
//! vendor-shaped envelopes, documented requested-item add requirements, and
//! the filter endpoint's 512-character boundary — each against synthetic
//! vendor-shaped fixtures with exact route/query/body assertions.

mod common;

use common::{SYNTHETIC_KEY, assert_request_journal, spawn_tool_harness};
use freshservice_mcp::config::Config;
use serde_json::{Value, json};
use wiremock::matchers::{body_partial_json, method, path, query_param};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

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

async fn spawn_harness(api_base: reqwest::Url) -> common::ToolHarness {
    spawn_tool_harness(&config(), api_base, None).await
}

fn output_string(value: &Value) -> String {
    serde_json::to_string(value).expect("output serializes")
}

#[tokio::test]
async fn link_header_drives_conservative_pagination() {
    // A partial page with the documented Link header: rel="next" wins and
    // the next-page pointer is a page number, never the upstream URL.
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v2/tickets"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"tickets": [{"id": 1}]}))
                .insert_header(
                    "Link",
                    format!(
                        "<{}/api/v2/tickets?page=2&per_page=30>;rel=\"next\"",
                        server.uri()
                    ),
                ),
        )
        .mount(&server)
        .await;
    let harness = spawn_harness(format!("{}/api/v2", server.uri()).parse().expect("uri")).await;
    let output = harness
        .call_tool("ticket_read", json!({"action": "list"}))
        .await
        .expect("list succeeds");
    assert_eq!(output["pagination"]["more_pages"], json!(true));
    assert_eq!(output["pagination"]["next_page"], json!(2));
    // The upstream URL from the header is never exposed.
    assert!(
        !output_string(&output).contains(&server.uri()),
        "the Link header URL must never surface: {}",
        output_string(&output)
    );
    harness.shutdown().await;

    // A hostile Link header still only yields the boolean fact.
    let hostile = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v2/tickets"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"tickets": [{"id": 1}]}))
                .insert_header("Link", "<https://evil.test/api/v2/tickets>;rel=\"next\""),
        )
        .mount(&hostile)
        .await;
    let harness = spawn_harness(format!("{}/api/v2", hostile.uri()).parse().expect("uri")).await;
    let output = harness
        .call_tool("ticket_read", json!({"action": "list"}))
        .await
        .expect("list succeeds");
    assert_eq!(output["pagination"]["more_pages"], json!(true));
    assert!(
        !output_string(&output).contains("evil"),
        "hostile Link targets must never surface"
    );
    harness.shutdown().await;

    // A target URL that merely contains the text rel=next carries no
    // relation parameter and must not set the continuation boolean: with a
    // partial page the conservative rule reports a verified end.
    let decoy = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v2/tickets"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"tickets": [{"id": 1}]}))
                .insert_header("Link", "<https://decoy.test/api/v2/rel=next>"),
        )
        .mount(&decoy)
        .await;
    let harness = spawn_harness(format!("{}/api/v2", decoy.uri()).parse().expect("uri")).await;
    let output = harness
        .call_tool("ticket_read", json!({"action": "list", "per_page": 10}))
        .await
        .expect("list succeeds");
    assert_eq!(
        output["pagination"]["more_pages"],
        json!(false),
        "a rel=next substring inside the target URL is not a relation"
    );
    harness.shutdown().await;

    // A full page without the header stays a conservative, uncertain
    // continuation; a partial page without it is a verified end.
    let bare = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v2/tickets"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"tickets": [
            {"id": 1}, {"id": 2}
        ]})))
        .mount(&bare)
        .await;
    let harness = spawn_harness(format!("{}/api/v2", bare.uri()).parse().expect("uri")).await;
    let output = harness
        .call_tool("ticket_read", json!({"action": "list", "per_page": 2}))
        .await
        .expect("list succeeds");
    assert_eq!(output["pagination"]["more_pages"], json!(true));
    let output = harness
        .call_tool("ticket_read", json!({"action": "list", "per_page": 10}))
        .await
        .expect("list succeeds");
    assert_eq!(output["pagination"]["more_pages"], json!(false));
    assert!(output["pagination"].get("next_page").is_none());
    harness.shutdown().await;
}

#[tokio::test]
async fn requester_groups_use_documented_routes_and_envelopes() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v2/requester_groups"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"requester_groups": [
                {"id": 21, "name": "Branch Managers", "type": "manual", "workspace_id": 1}
            ]})),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v2/requester_groups/21"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"requester_group": {
                "id": 21,
                "name": "Branch Managers",
                "description": "Requester group for branch managers across all locations",
                "type": "manual",
                "workspace_id": 1
            }})),
        )
        .mount(&server)
        .await;
    let harness = spawn_harness(format!("{}/api/v2", server.uri()).parse().expect("uri")).await;

    let list = harness
        .call_tool(
            "group_read",
            json!({"action": "list", "group_type": "requester", "per_page": 30}),
        )
        .await
        .expect("requester group list");
    assert_eq!(
        list["requester_groups"][0]["name"],
        json!("Branch Managers")
    );
    assert_eq!(list["pagination"]["more_pages"], json!(false));

    let detail = harness
        .call_tool(
            "group_read",
            json!({"action": "get", "group_type": "requester", "group_id": 21}),
        )
        .await
        .expect("requester group detail");
    // The vendor envelope passes through untouched (no headers, no wrappers).
    assert_eq!(
        detail,
        json!({"requester_group": {
            "id": 21,
            "name": "Branch Managers",
            "description": "Requester group for branch managers across all locations",
            "type": "manual",
            "workspace_id": 1
        }})
    );
    assert_request_journal(
        &server,
        &[
            ("GET", "/api/v2/requester_groups"),
            ("GET", "/api/v2/requester_groups/21"),
        ],
    )
    .await;
    harness.shutdown().await;
}

#[tokio::test]
async fn organization_routes_match_documented_endpoints() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v2/locations"))
        .and(query_param("query", "Medford"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"locations": [
                {"id": 1, "name": "Medford Site"}
            ]})),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v2/departments"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"departments": [
                {"id": 2, "name": "Operations"}
            ]})),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v2/departments/2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "department": {"id": 2, "name": "Operations"}
        })))
        .mount(&server)
        .await;
    let harness = spawn_harness(format!("{}/api/v2", server.uri()).parse().expect("uri")).await;

    let locations = harness
        .call_tool(
            "organization_read",
            json!({"action": "locations", "location_query": "Medford"}),
        )
        .await
        .expect("locations");
    assert_eq!(locations["locations"][0]["name"], json!("Medford Site"));
    let departments = harness
        .call_tool("organization_read", json!({"action": "departments"}))
        .await
        .expect("departments");
    assert_eq!(departments["pagination"]["more_pages"], json!(false));
    let department = harness
        .call_tool(
            "organization_read",
            json!({"action": "department", "department_id": 2}),
        )
        .await
        .expect("department detail");
    assert_eq!(department["department"]["id"], json!(2));
    assert_request_journal(
        &server,
        &[
            ("GET", "/api/v2/locations"),
            ("GET", "/api/v2/departments"),
            ("GET", "/api/v2/departments/2"),
        ],
    )
    .await;
    harness.shutdown().await;
}

#[tokio::test]
async fn requested_item_add_validates_documented_requirements() {
    // The documented add operation mandates item_id (the catalog item's
    // display ID); quantity must be a whole number greater than 0 when
    // supplied. Invalid shapes are rejected before any dispatch.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v2/tickets/7/requested_items"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"requested_item": {
                "id": 91, "item_id": 23, "quantity": 1, "service_request_id": 7, "stage": 1
            }})),
        )
        .mount(&server)
        .await;
    let harness = spawn_harness(format!("{}/api/v2", server.uri()).parse().expect("uri")).await;

    for (items, field) in [
        (json!({"quantity": 1}), "item_id"),
        (json!({"item_id": "23"}), "item_id"),
        (json!({"item_id": 0}), "item_id"),
        (json!({"item_id": 23, "quantity": 0}), "quantity"),
        (json!({"item_id": 23, "quantity": 2.5}), "quantity"),
        (json!({"item_id": 23, "quantity": -1}), "quantity"),
    ] {
        let error = harness
            .call_tool(
                "ticket_write",
                json!({"action": "add_requested_items", "ticket_id": 7, "items": items}),
            )
            .await
            .expect_err("a documented requirement violation must be rejected");
        assert!(error.contains(field), "must name {field}: {error}");
    }
    assert_request_journal(&server, &[]).await;

    let output = harness
        .call_tool(
            "ticket_write",
            json!({"action": "add_requested_items", "ticket_id": 7,
                   "items": {"item_id": 23}}),
        )
        .await
        .expect("a documented add shape dispatches");
    assert_eq!(output["outcome"], json!("success"));
    assert_eq!(output["data"]["requested_item"]["item_id"], json!(23));

    // The exact documented body travels: item_id as a number.
    let received: Vec<Request> = server.received_requests().await.expect("journal");
    assert_eq!(received.len(), 1);
    let body: Value = serde_json::from_slice(&received[0].body).expect("JSON body");
    assert_eq!(body, json!({"item_id": 23}));
    harness.shutdown().await;
}

#[tokio::test]
async fn requested_item_update_put_is_instance_addressed() {
    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path("/api/v2/tickets/7/requested_items/91"))
        .and(body_partial_json(json!({"quantity": 2, "stage": 2})))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"requested_item": {
                "id": 91, "quantity": 2, "stage": 2
            }})),
        )
        .mount(&server)
        .await;
    let harness = spawn_harness(format!("{}/api/v2", server.uri()).parse().expect("uri")).await;
    let output = harness
        .call_tool(
            "ticket_write",
            json!({"action": "update_requested_item", "ticket_id": 7,
                   "requested_item_id": 91, "items": {"quantity": 2, "stage": 2}}),
        )
        .await
        .expect("a documented update shape dispatches");
    assert_eq!(output["outcome"], json!("success"));
    assert_eq!(output["status"], json!(200));
    assert_request_journal(&server, &[("PUT", "/api/v2/tickets/7/requested_items/91")]).await;
    harness.shutdown().await;
}

#[tokio::test]
async fn filter_expression_boundary_and_total() {
    let server = MockServer::start().await;
    // Query-specific mock first: wiremock prefers the earliest registered
    // match, so this mock answers its expression and the boundary-length
    // expression falls through to the generic filter mock below.
    Mock::given(method("GET"))
        .and(path("/api/v2/tickets/filter"))
        .and(query_param("query", "\"status:2 AND priority:3\""))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "tickets": [{"id": 1, "status": 2, "priority": 3}],
            "total": 84
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v2/tickets/filter"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "tickets": [],
            "total": 0
        })))
        .mount(&server)
        .await;
    let harness = spawn_harness(format!("{}/api/v2", server.uri()).parse().expect("uri")).await;

    // The expression is double-quoted exactly once on the wire and the
    // documented total surfaces in the pagination context.
    let output = harness
        .call_tool(
            "ticket_read",
            json!({"action": "filter", "query": "status:2 AND priority:3"}),
        )
        .await
        .expect("filter succeeds");
    assert_eq!(output["pagination"]["total"], json!(84));

    // The documented 512-character expression limit: exactly 512 is sent,
    // 513 is rejected before any dispatch.
    let exactly = "a".repeat(512);
    let output = harness
        .call_tool("ticket_read", json!({"action": "filter", "query": exactly}))
        .await
        .expect("a 512-character expression is accepted");
    assert_eq!(output["pagination"]["page"], json!(1));
    let too_long = "a".repeat(513);
    let error = harness
        .call_tool(
            "ticket_read",
            json!({"action": "filter", "query": too_long}),
        )
        .await
        .expect_err("a 513-character expression is rejected");
    assert!(error.contains("512"), "{error}");

    // The documented limit counts characters: a 512-character multibyte
    // expression traverses the transport and dispatches exactly once.
    let multibyte = "é".repeat(512);
    let output = harness
        .call_tool(
            "ticket_read",
            json!({"action": "filter", "query": multibyte}),
        )
        .await
        .expect("a 512-character multibyte expression is accepted");
    assert_eq!(output["pagination"]["page"], json!(1));

    // The journal holds the accepted dispatches only: rejected expressions
    // never left the process. The boundary dispatches must carry the
    // complete original expressions, double-quoted exactly once, not a
    // reshaped or truncated version of them.
    let received: Vec<Request> = server.received_requests().await.expect("journal");
    assert_eq!(
        received.len(),
        3,
        "named + ASCII boundary + multibyte dispatch"
    );
    let boundary_query = |index: usize, expected: String, label: &str| {
        let query = received[index]
            .url
            .query_pairs()
            .find(|(name, _)| name == "query")
            .map(|(_, value)| value.to_string())
            .unwrap_or_else(|| panic!("{label} dispatch carries a query"));
        assert_eq!(query, expected, "{label} travels complete and quoted once");
    };
    boundary_query(1, format!("\"{}\"", "a".repeat(512)), "the ASCII boundary");
    boundary_query(
        2,
        format!("\"{}\"", "é".repeat(512)),
        "the multibyte boundary",
    );
    harness.shutdown().await;
}
