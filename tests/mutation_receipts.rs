//! Mutation receipt contract: every submitted single mutation returns a
//! non-error receipt (success with data, rejected with details, or unknown
//! with a reconcile note), 401/403/429 stay errors, batch receipts carry
//! explicit totals for both continuation modes and every stop rule, and
//! rate-limit retry metadata surfaces on unknown outcomes. All fixtures
//! are synthetic.

mod common;

use common::{RawJournal, ResponseScript, ToolHarness, assert_request_journal};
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

const RECONCILE_NOTE: &str =
    "do not repeat this operation; reconcile the resource state (read it back) before retrying";

// -- single-mutation receipts -------------------------------------------------

#[tokio::test]
async fn single_success_receipt_carries_data() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v2/tickets"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "ticket": {"id": 42, "subject": "Receipted"}
        })))
        .expect(1)
        .mount(&server)
        .await;
    let harness = spawn(&server).await;
    let output = harness
        .call_tool(
            "ticket_write",
            json!({"action": "create", "fields": {"subject": "Receipted"}}),
        )
        .await
        .expect("success is a non-error receipt");
    assert_eq!(output["operation"], json!("create ticket"));
    assert_eq!(output["outcome"], json!("success"));
    assert_eq!(output["status"], json!(201));
    assert_eq!(output["data"]["ticket"]["id"], json!(42));
    harness.shutdown().await;
}

#[tokio::test]
async fn single_204_success_receipt_has_no_data() {
    let server = MockServer::start().await;
    Mock::given(method("DELETE"))
        .and(path("/api/v2/tickets/9"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;
    let harness = spawn(&server).await;
    let output = harness
        .call_tool("ticket_delete", json!({"ticket_id": 9}))
        .await
        .expect("204 is definitive success");
    assert_eq!(output["operation"], json!("delete ticket"));
    assert_eq!(output["outcome"], json!("success"));
    assert_eq!(output["status"], json!(204));
    assert!(
        output.get("data").is_none(),
        "204 carries no body: {output}"
    );
    assert!(
        output.get("data_unavailable").is_none(),
        "204 is clean, not a data problem: {output}"
    );
    harness.shutdown().await;
}

#[tokio::test]
async fn single_500_is_unknown_receipt_with_reconcile_note() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v2/tickets"))
        .respond_with(ResponseTemplate::new(500).set_body_json(json!({"message": "boom"})))
        .expect(1)
        .mount(&server)
        .await;
    let harness = spawn(&server).await;
    let output = harness
        .call_tool(
            "ticket_write",
            json!({"action": "create", "fields": {"subject": "x"}}),
        )
        .await
        .expect("an uncertain 5xx is a non-error receipt");
    assert_eq!(output["outcome"], json!("unknown"));
    let reason = output["reason"].as_str().expect("reason");
    assert!(
        reason.contains("upstream returned HTTP 500")
            && reason.contains("may or may not have been applied"),
        "{reason}"
    );
    assert_eq!(output["note"], json!(RECONCILE_NOTE));
    assert_eq!(output["status"], json!(500));
    assert!(output.get("data").is_none());
    // Exactly one dispatch: the caller must not blindly repeat the write.
    assert_request_journal(&server, &[("POST", "/api/v2/tickets")]).await;
    harness.shutdown().await;
}

#[tokio::test]
async fn single_400_is_rejected_receipt_with_details() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v2/tickets"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "description": "Validation failed",
            "errors": [{"field": "subject", "message": "can't be blank", "code": "invalid_value"}]
        })))
        .expect(1)
        .mount(&server)
        .await;
    let harness = spawn(&server).await;
    let output = harness
        .call_tool(
            "ticket_write",
            json!({"action": "create", "fields": {"subject": ""}}),
        )
        .await
        .expect("an item-level rejection is a receipt the caller reads");
    assert_eq!(output["outcome"], json!("rejected"));
    assert_eq!(output["status"], json!(400));
    let details = output["details"].as_array().expect("details");
    assert!(
        details
            .iter()
            .any(|d| d["field"] == json!("subject") && d["code"] == json!("invalid_value")),
        "sanitized field-level detail present: {details:?}"
    );
    harness.shutdown().await;
}

#[tokio::test]
async fn single_401_stays_an_error() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v2/tickets"))
        .respond_with(ResponseTemplate::new(401))
        .expect(1)
        .mount(&server)
        .await;
    let harness = spawn(&server).await;
    let outcome = harness
        .call_tool(
            "ticket_write",
            json!({"action": "create", "fields": {"subject": "x"}}),
        )
        .await;
    let error = outcome.expect_err("credential failures never become receipts");
    assert!(error.contains("credentials"), "{error}");
    harness.shutdown().await;
}

#[tokio::test]
async fn single_unknown_receipt_surfaces_retry_after_metadata() {
    // A 5xx that carried rate-limit metadata surfaces retry_after on the
    // unknown receipt so the caller can pace the reconcile read-back.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v2/tickets"))
        .respond_with(
            ResponseTemplate::new(503)
                .insert_header("Retry-After", "30")
                .insert_header("X-RateLimit-Remaining", "2"),
        )
        .expect(1)
        .mount(&server)
        .await;
    let harness = spawn(&server).await;
    let output = harness
        .call_tool(
            "ticket_write",
            json!({"action": "create", "fields": {"subject": "x"}}),
        )
        .await
        .expect("non-error unknown receipt");
    assert_eq!(output["outcome"], json!("unknown"));
    assert_eq!(output["retry_after"], json!("30"));
    assert_eq!(output["note"], json!(RECONCILE_NOTE));
    harness.shutdown().await;
}

// -- batch totals --------------------------------------------------------------

fn batch_args(tickets: &[u64], continue_on_error: bool) -> Value {
    json!({
        "action": "batch_update",
        "continue_on_error": continue_on_error,
        "tickets": tickets
            .iter()
            .map(|id| json!({"ticket_id": id, "fields": {"status": 4}}))
            .collect::<Vec<_>>(),
    })
}

async fn mount(server: &MockServer, ticket_id: u64, status: u16, body: Value) {
    Mock::given(method("PUT"))
        .and(path(format!("/api/v2/tickets/{ticket_id}")))
        .respond_with(ResponseTemplate::new(status).set_body_json(body))
        .expect(1)
        .mount(server)
        .await;
}

#[tokio::test]
async fn batch_totals_continue_on_error_true_counts_every_outcome() {
    let server = MockServer::start().await;
    mount(&server, 1, 200, json!({"ticket": {"id": 1}})).await;
    mount(&server, 2, 400, json!({"description": "Validation failed"})).await;
    mount(&server, 3, 200, json!({"ticket": {"id": 3}})).await;
    let harness = spawn(&server).await;
    let output = harness
        .call_tool("ticket_write", batch_args(&[1, 2, 3], true))
        .await
        .expect("batch returns receipts");
    assert_eq!(output["total"], json!(3));
    assert_eq!(output["attempted"], json!(3));
    assert_eq!(output["succeeded"], json!(2));
    assert_eq!(output["rejected"], json!(1));
    assert_eq!(output["unknown"], json!(0));
    assert_eq!(output["not_attempted"], json!(0));
    let items = output["items"].as_array().expect("items");
    assert_eq!(items.len(), 3);
    assert_eq!(items[1]["outcome"], json!("rejected"));
    harness.shutdown().await;
}

#[tokio::test]
async fn batch_totals_continue_on_error_false_stop_case() {
    let server = MockServer::start().await;
    mount(&server, 1, 200, json!({"ticket": {"id": 1}})).await;
    mount(&server, 2, 400, json!({"description": "Validation failed"})).await;
    let harness = spawn(&server).await;
    let output = harness
        .call_tool("ticket_write", batch_args(&[1, 2, 3], false))
        .await
        .expect("batch returns receipts");
    assert_eq!(output["total"], json!(3));
    assert_eq!(output["attempted"], json!(2));
    assert_eq!(output["succeeded"], json!(1));
    assert_eq!(output["rejected"], json!(1));
    assert_eq!(output["unknown"], json!(0));
    assert_eq!(output["not_attempted"], json!(1));
    let items = output["items"].as_array().expect("items");
    assert_eq!(items[2]["outcome"], json!("not_attempted"));
    assert_eq!(items[2]["ticket_id"], json!(3));
    harness.shutdown().await;
}

#[tokio::test]
async fn batch_totals_unknown_stop_case() {
    let server = MockServer::start().await;
    mount(&server, 1, 500, json!({"message": "boom"})).await;
    let harness = spawn(&server).await;
    let output = harness
        .call_tool("ticket_write", batch_args(&[1, 2, 3], true))
        .await
        .expect("batch returns receipts despite the unknown stop");
    assert_eq!(output["total"], json!(3));
    assert_eq!(output["attempted"], json!(1));
    assert_eq!(output["succeeded"], json!(0));
    assert_eq!(output["rejected"], json!(0));
    assert_eq!(output["unknown"], json!(1));
    assert_eq!(output["not_attempted"], json!(2));
    let items = output["items"].as_array().expect("items");
    assert_eq!(items[0]["outcome"], json!("unknown"));
    assert!(
        items[0]["reason"]
            .as_str()
            .is_some_and(|r| r.contains("HTTP 500"))
    );
    assert_eq!(items[1]["outcome"], json!("not_attempted"));
    assert_eq!(items[2]["outcome"], json!("not_attempted"));
    // Unknown stops even with continue_on_error=true: exactly one dispatch.
    assert_request_journal(&server, &[("PUT", "/api/v2/tickets/1")]).await;
    harness.shutdown().await;
}

#[tokio::test]
async fn batch_items_are_flat_and_keep_each_received_status() {
    let server = MockServer::start().await;
    mount(&server, 1, 200, json!({"ticket": {"id": 1}})).await;
    mount(&server, 2, 400, json!({"description": "invalid"})).await;
    mount(&server, 3, 500, json!({"message": "uncertain"})).await;
    let harness = spawn(&server).await;
    let output = harness
        .call_tool("ticket_write", batch_args(&[1, 2, 3], true))
        .await
        .expect("batch returns receipts");
    let items = output["items"].as_array().expect("items");
    assert_eq!(items.len(), 3);
    assert_eq!(items[0]["index"], json!(0));
    assert_eq!(items[0]["ticket_id"], json!(1));
    assert_eq!(items[0]["outcome"], json!("success"));
    assert_eq!(items[0]["status"], json!(200));
    assert_eq!(items[1]["outcome"], json!("rejected"));
    assert_eq!(items[1]["status"], json!(400));
    assert!(items[1]["details"].is_array());
    assert_eq!(items[2]["outcome"], json!("unknown"));
    assert_eq!(items[2]["status"], json!(500));
    assert!(items[2]["reason"].is_string());
    assert_eq!(items[2]["note"], json!(RECONCILE_NOTE));
    for item in items {
        assert!(item["outcome"].is_string(), "outcome is top-level: {item}");
    }
    harness.shutdown().await;
}

#[tokio::test]
async fn single_truncated_200_mutation_is_success_with_unavailable_data() {
    let mut journal = RawJournal::start(ResponseScript::Bytes(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"ticket\":{\"id\":42}}".to_vec(),
    ));
    let base: reqwest::Url = format!("http://{}/api/v2", journal.addr)
        .parse()
        .expect("journal URL parses");
    let harness = common::spawn_tool_harness(&config(), base, None).await;
    let output = harness
        .call_tool(
            "ticket_write",
            json!({"action": "create", "fields": {"subject": "x"}}),
        )
        .await
        .expect("received 2xx remains non-error success");
    assert_eq!(output["outcome"], json!("success"));
    assert!(output["data_unavailable"].is_string());
    assert!(output.get("data").is_none());
    assert_eq!(
        journal.requests().len(),
        1,
        "one real loopback mutation dispatch"
    );
    harness.shutdown().await;
    journal.abort();
}

#[tokio::test]
async fn single_redirect_mutation_receipt_carries_status() {
    let server = MockServer::start().await;
    // The Location points at an observable loopback target: redirects are
    // disabled, so a followed redirect would surface here as an extra
    // recorded request and fail the complete-journal assertion.
    let location = format!("{}/api/v2/tickets", server.uri());
    Mock::given(method("POST"))
        .and(path("/api/v2/tickets"))
        .respond_with(ResponseTemplate::new(302).insert_header("Location", location.as_str()))
        .expect(1)
        .mount(&server)
        .await;
    let harness = spawn(&server).await;
    let output = harness
        .call_tool(
            "ticket_write",
            json!({"action": "create", "fields": {"subject": "x"}}),
        )
        .await
        .expect("redirected mutation returns an unknown receipt");
    assert_eq!(output["outcome"], json!("unknown"));
    assert_eq!(output["status"], json!(302));
    assert!(
        output["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("redirect"))
    );
    assert!(
        output["note"]
            .as_str()
            .is_some_and(|note| note.contains("do not repeat")),
        "the unknown receipt carries the reconcile guidance"
    );
    // Exactly one dispatch, never followed: the complete journal holds only
    // the initial mutation request.
    let journal = server.received_requests().await.expect("journal");
    assert_eq!(journal.len(), 1, "the redirect must not be followed");
    assert_eq!(journal[0].url.path(), "/api/v2/tickets");
    harness.shutdown().await;
}

#[tokio::test]
async fn batch_redirect_mutation_is_unknown_with_received_status() {
    let server = MockServer::start().await;
    // Location at an observable loopback target; a followed redirect or a
    // dispatch to the tail item would appear in the complete journal.
    let location = format!("{}/api/v2/tickets/2", server.uri());
    Mock::given(method("PUT"))
        .and(path("/api/v2/tickets/1"))
        .respond_with(ResponseTemplate::new(302).insert_header("Location", location.as_str()))
        .expect(1)
        .mount(&server)
        .await;
    let harness = spawn(&server).await;
    let output = harness
        .call_tool("ticket_write", batch_args(&[1, 2], true))
        .await
        .expect("redirected batch mutation becomes unknown receipt");
    let items = output["items"].as_array().expect("items");
    assert_eq!(items[0]["outcome"], json!("unknown"));
    assert_eq!(items[0]["status"], json!(302));
    assert!(
        items[0]["reason"]
            .as_str()
            .is_some_and(|text| text.contains("redirect"))
    );
    assert!(
        items[0]["note"]
            .as_str()
            .is_some_and(|note| note.contains("do not repeat")),
        "the stopped batch item's unknown receipt carries the reconcile guidance"
    );
    assert_eq!(items[1]["outcome"], json!("not_attempted"));
    // The complete journal holds exactly the one stopped item's request: no
    // followed redirect and no dispatch to the tail item.
    let journal = server.received_requests().await.expect("journal");
    assert_eq!(journal.len(), 1, "exactly one dispatch, never followed");
    assert_eq!(journal[0].method, "PUT");
    assert_eq!(journal[0].url.path(), "/api/v2/tickets/1");
    harness.shutdown().await;
}

#[tokio::test]
async fn batch_429_stop_surfaces_retry_after_on_the_unknown_item() {
    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path("/api/v2/tickets/1"))
        .respond_with(
            ResponseTemplate::new(429)
                .insert_header("Retry-After", "30")
                .insert_header("X-RateLimit-Remaining", "0"),
        )
        .expect(1)
        .mount(&server)
        .await;
    let harness = spawn(&server).await;
    let output = harness
        .call_tool("ticket_write", batch_args(&[1, 2], true))
        .await
        .expect("batch returns receipts despite throttling");
    let items = output["items"].as_array().expect("items");
    assert_eq!(items[0]["outcome"], json!("unknown"));
    assert_eq!(items[0]["retry_after"], json!("30"));
    assert_eq!(items[1]["outcome"], json!("not_attempted"));
    assert_eq!(output["unknown"], json!(1));
    assert_eq!(output["not_attempted"], json!(1));
    harness.shutdown().await;
}
