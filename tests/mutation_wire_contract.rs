//! AC.6 mutation wire contract + AC.7 batch outcomes: every write/delete
//! maps to the documented method/path/body, partial updates omit unrelated
//! fields, unverified note deletion sends no DELETE, batch semantics preserve
//! order with correct stop rules, and oversized/malformed inputs are refused
//! before dispatch. All fixtures are synthetic.

mod common;

use common::{ToolHarness, assert_request_journal};
use freshservice_mcp::config::Config;
use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn config() -> Config {
    Config::from_sources(
        Some("synthetic-tenant.freshservice.com"),
        Some("synthetic-key"),
        Some("all, api_all"),
        None,
        None,
        None,
    )
    .expect("synthetic config")
}

async fn spawn(server: &MockServer) -> ToolHarness {
    let base: reqwest::Url = format!("{}/api/v2", server.uri()).parse().unwrap();
    common::spawn_tool_harness(&config(), base, None).await
}

#[tokio::test]
async fn ticket_create_maps_to_documented_post() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v2/tickets"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "ticket": {"id": 1, "subject": "New"}
        })))
        .expect(1)
        .mount(&server)
        .await;
    let harness = spawn(&server).await;
    let output = harness
        .call_tool(
            "ticket_write",
            json!({
                "action": "create",
                "fields": {"subject": "New", "status": 2, "priority": 1}
            }),
        )
        .await
        .expect("create succeeds");
    assert_eq!(output["data"]["ticket"]["id"], json!(1));
    assert_eq!(output["operation"], json!("create ticket"));
    assert_eq!(output["outcome"], json!("success"));
    assert_eq!(output["status"], json!(201));
    assert_request_journal(&server, &[("POST", "/api/v2/tickets")]).await;
    harness.shutdown().await;
}

#[tokio::test]
async fn partial_update_sends_only_provided_fields() {
    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path("/api/v2/tickets/5"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "ticket": {"id": 5, "status": 4}
        })))
        .expect(1)
        .mount(&server)
        .await;
    let harness = spawn(&server).await;
    let output = harness
        .call_tool(
            "ticket_write",
            json!({"action": "update", "ticket_id": 5, "fields": {"status": 4}}),
        )
        .await
        .expect("update succeeds");
    assert_eq!(output["data"]["ticket"]["status"], json!(4));
    // The PUT body carried exactly the provided field.
    let received = server.received_requests().await.expect("journal").remove(0);
    let body: Value = serde_json::from_slice(&received.body).expect("JSON body");
    assert_eq!(
        body,
        json!({"status": 4}),
        "partial update must omit unrelated fields: {body}"
    );
    harness.shutdown().await;
}

#[tokio::test]
async fn batch_update_executes_in_order_with_ordered_receipts() {
    let server = MockServer::start().await;
    // 16-ticket sequence: every PUT recorded in order.
    for id in 1..=16 {
        Mock::given(method("PUT"))
            .and(path(format!("/api/v2/tickets/{id}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "ticket": {"id": id}
            })))
            .expect(1)
            .mount(&server)
            .await;
    }
    let harness = spawn(&server).await;
    let tickets: Vec<Value> = (1..=16)
        .map(|id| json!({"ticket_id": id, "fields": {"status": 4}}))
        .collect();
    let output = harness
        .call_tool(
            "ticket_write",
            json!({"action": "batch_update", "tickets": tickets}),
        )
        .await
        .expect("batch succeeds");
    let items = output["items"].as_array().expect("receipts");
    assert_eq!(items.len(), 16);
    for (index, item) in items.iter().enumerate() {
        assert_eq!(item["index"], json!(index));
        assert_eq!(item["ticket_id"], json!(index + 1));
        assert_eq!(item["outcome"]["outcome"], json!("success"));
    }
    assert_eq!(output["total"], json!(16));
    harness.shutdown().await;
}

#[tokio::test]
async fn invalid_batch_input_causes_zero_writes() {
    let server = MockServer::start().await;
    let harness = spawn(&server).await;
    // Invalid ticket ID in the middle: prevalidation must reject the whole
    // batch before any dispatch.
    let outcome = harness
        .call_tool(
            "ticket_write",
            json!({
                "action": "batch_update",
                "tickets": [
                    {"ticket_id": 1, "fields": {"status": 4}},
                    {"ticket_id": 0, "fields": {"status": 4}}
                ]
            }),
        )
        .await;
    assert!(outcome.is_err(), "invalid input must fail the batch");
    assert_request_journal(&server, &[]).await;
    harness.shutdown().await;
}

#[tokio::test]
async fn batch_stops_on_continue_on_error_false_and_marks_rest_not_attempted() {
    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path("/api/v2/tickets/1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"ticket": {"id": 1}})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/api/v2/tickets/2"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "description": "Validation failed",
            "errors": [{"field": "status", "message": "invalid", "code": "invalid_value"}]
        })))
        .expect(1)
        .mount(&server)
        .await;
    let harness = spawn(&server).await;
    let output = harness
        .call_tool(
            "ticket_write",
            json!({
                "action": "batch_update",
                "continue_on_error": false,
                "tickets": [
                    {"ticket_id": 1, "fields": {"status": 4}},
                    {"ticket_id": 2, "fields": {"status": 99}},
                    {"ticket_id": 3, "fields": {"status": 4}}
                ]
            }),
        )
        .await
        .expect("batch returns receipts");
    let items = output["items"].as_array().expect("receipts");
    assert_eq!(items.len(), 3, "every item gets a receipt");
    assert_eq!(items[0]["outcome"]["outcome"], json!("success"));
    assert_eq!(items[1]["outcome"]["outcome"], json!("rejected"));
    assert_eq!(items[1]["outcome"]["status"], json!(400));
    // The details carry the sanitized validation fields.
    let details = items[1]["outcome"]["details"].as_array().expect("details");
    assert!(
        details.iter().any(|d| d["field"] == json!("status")),
        "field-level detail present: {details:?}"
    );
    assert_eq!(items[2]["outcome"]["outcome"], json!("not_attempted"));
    assert_request_journal(
        &server,
        &[("PUT", "/api/v2/tickets/1"), ("PUT", "/api/v2/tickets/2")],
    )
    .await;
    harness.shutdown().await;
}

#[tokio::test]
async fn batch_continues_past_rejections_by_default() {
    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path("/api/v2/tickets/1"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "description": "Validation failed"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/api/v2/tickets/2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"ticket": {"id": 2}})))
        .expect(1)
        .mount(&server)
        .await;
    let harness = spawn(&server).await;
    let output = harness
        .call_tool(
            "ticket_write",
            json!({
                "action": "batch_update",
                "tickets": [
                    {"ticket_id": 1, "fields": {"status": 99}},
                    {"ticket_id": 2, "fields": {"status": 4}}
                ]
            }),
        )
        .await
        .expect("batch returns receipts");
    let items = output["items"].as_array().expect("receipts");
    assert_eq!(items[0]["outcome"]["outcome"], json!("rejected"));
    assert_eq!(items[1]["outcome"]["outcome"], json!("success"));
    assert_request_journal(
        &server,
        &[("PUT", "/api/v2/tickets/1"), ("PUT", "/api/v2/tickets/2")],
    )
    .await;
    harness.shutdown().await;
}

#[tokio::test]
async fn batch_stops_on_auth_failure_with_unknown_current_item() {
    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path("/api/v2/tickets/1"))
        .respond_with(ResponseTemplate::new(401))
        .expect(1)
        .mount(&server)
        .await;
    let harness = spawn(&server).await;
    let output = harness
        .call_tool(
            "ticket_write",
            json!({
                "action": "batch_update",
                "tickets": [
                    {"ticket_id": 1, "fields": {"status": 4}},
                    {"ticket_id": 2, "fields": {"status": 4}}
                ]
            }),
        )
        .await
        .expect("batch returns receipts despite auth failure");
    let items = output["items"].as_array().expect("receipts");
    assert_eq!(items[0]["outcome"]["outcome"], json!("unknown"));
    assert_eq!(items[1]["outcome"]["outcome"], json!("not_attempted"));
    assert_request_journal(&server, &[("PUT", "/api/v2/tickets/1")]).await;
    harness.shutdown().await;
}

#[tokio::test]
async fn note_delete_verification_gates_the_delete() {
    let server = MockServer::start().await;
    // Ticket 7's conversations: a private note (source 2) and a reply (source 0).
    Mock::given(method("GET"))
        .and(path("/api/v2/tickets/7/conversations"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "conversations": [
                {"id": 500, "private": true, "source": 2, "body_text": "note"},
                {"id": 501, "private": false, "source": 0, "body_text": "reply"}
            ]
        })))
        .expect(3)
        .mount(&server)
        .await;
    // DELETE succeeds for the verified note.
    Mock::given(method("DELETE"))
        .and(path("/api/v2/conversations/500"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;
    let harness = spawn(&server).await;

    let output = harness
        .call_tool(
            "ticket_note_delete",
            json!({"ticket_id": 7, "note_id": 500}),
        )
        .await
        .expect("verified note delete succeeds");
    assert_eq!(output["operation"], json!("delete note"));

    // Reply (source 0): refused, no DELETE.
    let outcome = harness
        .call_tool(
            "ticket_note_delete",
            json!({"ticket_id": 7, "note_id": 501}),
        )
        .await;
    let error = outcome.expect_err("reply deletion refused");
    assert!(error.contains("reply"), "{error}");

    // Unknown note: refused, no DELETE.
    let outcome = harness
        .call_tool(
            "ticket_note_delete",
            json!({"ticket_id": 7, "note_id": 999}),
        )
        .await;
    let error = outcome.expect_err("unknown note refused");
    assert!(error.contains("does not exist"), "{error}");

    assert_request_journal(
        &server,
        &[
            ("GET", "/api/v2/tickets/7/conversations"),
            ("DELETE", "/api/v2/conversations/500"),
            ("GET", "/api/v2/tickets/7/conversations"),
            ("GET", "/api/v2/tickets/7/conversations"),
        ],
    )
    .await;
    harness.shutdown().await;
}

#[tokio::test]
async fn note_batch_maps_to_multipart_posts_in_order() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v2/tickets/9/notes"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "note": {"id": 1, "private": true}
        })))
        .expect(3)
        .mount(&server)
        .await;
    let harness = spawn(&server).await;
    let output = harness
        .call_tool(
            "ticket_note",
            json!({"ticket_id": 9, "bodies": ["first", "second", "third"]}),
        )
        .await
        .expect("note batch succeeds");
    let items = output["items"].as_array().expect("receipts");
    assert_eq!(items.len(), 3);
    assert!(
        items
            .iter()
            .all(|item| item["outcome"]["outcome"] == json!("success"))
    );
    assert_request_journal(
        &server,
        &[
            ("POST", "/api/v2/tickets/9/notes"),
            ("POST", "/api/v2/tickets/9/notes"),
            ("POST", "/api/v2/tickets/9/notes"),
        ],
    )
    .await;
    harness.shutdown().await;
}

#[tokio::test]
async fn task_writes_and_delete_map_to_documented_routes() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v2/tickets/3/tasks"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "task": {"id": 8, "title": "Check"}
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/api/v2/tickets/3/tasks/8"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "task": {"id": 8, "status": 3}
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/api/v2/tickets/3/tasks/8"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;
    let harness = spawn(&server).await;
    let created = harness
        .call_tool(
            "ticket_task_write",
            json!({"action": "create", "ticket_id": 3, "fields": {"title": "Check"}}),
        )
        .await
        .expect("create task");
    assert_eq!(created["data"]["task"]["id"], json!(8));
    let updated = harness
        .call_tool(
            "ticket_task_write",
            json!({"action": "update", "ticket_id": 3, "task_id": 8, "fields": {"status": 3}}),
        )
        .await
        .expect("update task");
    assert_eq!(updated["data"]["task"]["status"], json!(3));
    harness
        .call_tool("ticket_task_delete", json!({"ticket_id": 3, "task_id": 8}))
        .await
        .expect("delete task");
    assert_request_journal(
        &server,
        &[
            ("POST", "/api/v2/tickets/3/tasks"),
            ("PUT", "/api/v2/tickets/3/tasks/8"),
            ("DELETE", "/api/v2/tickets/3/tasks/8"),
        ],
    )
    .await;
    harness.shutdown().await;
}

#[tokio::test]
async fn requested_items_use_collection_post_and_instance_put() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v2/tickets/21/requested_items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "requested_items": [{"id": 500}]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/api/v2/tickets/21/requested_items/500"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "requested_item": {"id": 500, "quantity": 2}
        })))
        .expect(1)
        .mount(&server)
        .await;
    let harness = spawn(&server).await;
    harness
        .call_tool(
            "ticket_write",
            json!({
                "action": "add_requested_items",
                "ticket_id": 21,
                "items": {"requested_items": [{"service_item_id": 8, "quantity": 1}]}
            }),
        )
        .await
        .expect("add requested items");
    harness
        .call_tool(
            "ticket_write",
            json!({
                "action": "update_requested_item",
                "ticket_id": 21,
                "requested_item_id": 500,
                "items": {"quantity": 2}
            }),
        )
        .await
        .expect("update requested item");
    assert_request_journal(
        &server,
        &[
            ("POST", "/api/v2/tickets/21/requested_items"),
            ("PUT", "/api/v2/tickets/21/requested_items/500"),
        ],
    )
    .await;
    harness.shutdown().await;
}

#[tokio::test]
async fn direct_write_and_delete_map_to_documented_verbs() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v2/products"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "product": {"id": 1}
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/api/v2/products/1"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;
    let harness = spawn(&server).await;
    let created = harness
        .call_tool(
            "api_write",
            json!({"method": "POST", "path": "products", "body": {"name": "Widget"}}),
        )
        .await
        .expect("api_write POST");
    assert_eq!(created["data"]["product"]["id"], json!(1));
    assert_eq!(created["outcome"], json!("success"));
    harness
        .call_tool("api_delete", json!({"path": "products/1"}))
        .await
        .expect("api_delete");
    assert_request_journal(
        &server,
        &[
            ("POST", "/api/v2/products"),
            ("DELETE", "/api/v2/products/1"),
        ],
    )
    .await;
    harness.shutdown().await;
}

#[tokio::test]
async fn api_write_rejects_non_object_body_and_unsupported_methods() {
    let server = MockServer::start().await;
    let harness = spawn(&server).await;
    for arguments in [
        json!({"method": "GET", "path": "tickets", "body": {}}),
        json!({"method": "POST", "path": "tickets", "body": [1, 2]}),
        json!({"method": "DELETE", "path": "tickets/1", "body": {}}),
    ] {
        let outcome = harness.call_tool("api_write", arguments).await;
        assert!(
            outcome.is_err(),
            "unsupported api_write input must be refused"
        );
    }
    assert_request_journal(&server, &[]).await;
    harness.shutdown().await;
}

#[tokio::test]
async fn catalog_order_maps_to_place_request_route() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v2/service_catalog/items/8/place_request"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "service_request": {"id": 55, "display_id": 9001}
        })))
        .expect(1)
        .mount(&server)
        .await;
    let harness = spawn(&server).await;
    let output = harness
        .call_tool(
            "catalog_order",
            json!({
                "display_id": 8,
                "request": {"quantity": 1, "requested_for": {"email": "a@b.test"}}
            }),
        )
        .await
        .expect("catalog order succeeds");
    assert_eq!(output["data"]["service_request"]["display_id"], json!(9001));
    assert_eq!(output["operation"], json!("place catalog order"));
    assert_eq!(output["outcome"], json!("success"));
    assert_request_journal(
        &server,
        &[("POST", "/api/v2/service_catalog/items/8/place_request")],
    )
    .await;
    harness.shutdown().await;
}
