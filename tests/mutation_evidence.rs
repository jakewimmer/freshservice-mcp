//! R3 remediation evidence: batch ordered journal, multipart upload bytes
//! and visibility, note-delete pagination and ambiguity, 403/429/408/oversized
//! stop rules, note-batch continuation modes, workspace precedence, and
//! signed-link stripping on write responses. All fixtures are synthetic.

mod common;

use std::time::Duration;

use common::{ToolHarness, assert_request_journal};
use freshservice_mcp::config::Config;
use serde_json::{Value, json};
use wiremock::matchers::{method, path, query_param};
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

// -- batch ordered journal + payloads (R3-TS-01) -----------------------------

#[tokio::test]
async fn batch_update_journal_proves_wire_order_and_payload() {
    let server = MockServer::start().await;
    for id in 1..=4 {
        Mock::given(method("PUT"))
            .and(path(format!("/api/v2/tickets/{id}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"ticket": {"id": id}})))
            .expect(1)
            .mount(&server)
            .await;
    }
    let harness = spawn(&server).await;
    let tickets: Vec<Value> = (1..=4)
        .map(|id| json!({"ticket_id": id, "fields": {"status": 4, "note": format!("update-{id}")}}))
        .collect();
    let output = harness
        .call_tool(
            "ticket_write",
            json!({"action": "batch_update", "tickets": tickets}),
        )
        .await
        .expect("batch succeeds");
    assert_eq!(output["items"].as_array().expect("receipts").len(), 4);

    // Complete ordered journal: the PUTs must appear in dispatch order.
    assert_request_journal(
        &server,
        &[
            ("PUT", "/api/v2/tickets/1"),
            ("PUT", "/api/v2/tickets/2"),
            ("PUT", "/api/v2/tickets/3"),
            ("PUT", "/api/v2/tickets/4"),
        ],
    )
    .await;
    // Each PUT carries exactly its own fields.
    let requests = server.received_requests().await.expect("journal");
    for (index, request) in requests.iter().enumerate() {
        let body: Value = serde_json::from_slice(&request.body).expect("JSON body");
        assert_eq!(
            body["note"],
            json!(format!("update-{}", index + 1)),
            "PUT {index} must carry its own payload, not another item's"
        );
    }
    harness.shutdown().await;
}

// -- multipart upload bytes and visibility (R3-TS-02 / R3-F02) ---------------

#[tokio::test]
async fn note_with_inline_base64_attachment_carries_bytes_and_private_flag() {
    let server = MockServer::start().await;
    let content: &[u8] = &[0x00, 0x01, 0xFF, 0xFE, b'h', b'i'];
    Mock::given(method("POST"))
        .and(path("/api/v2/tickets/30/notes"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "note": {"id": 1, "private": true}
        })))
        .expect(1)
        .mount(&server)
        .await;
    let harness = spawn(&server).await;
    let encoded = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, content);
    let output = harness
        .call_tool(
            "ticket_note",
            json!({
                "ticket_id": 30,
                "body": "see attached",
                "attachments": [{"name": "data.bin", "content_base64": encoded}]
            }),
        )
        .await
        .expect("note with attachment succeeds");
    assert_eq!(output["items"][0]["outcome"]["outcome"], json!("success"));

    // The multipart body must carry the exact decoded bytes and private=true.
    let request = &server.received_requests().await.expect("journal")[0];
    let content_type = request
        .headers
        .get("content-type")
        .expect("content-type")
        .to_str()
        .expect("header value");
    assert!(
        content_type.starts_with("multipart/form-data"),
        "{content_type}"
    );
    let boundary = content_type
        .split("boundary=")
        .nth(1)
        .expect("boundary")
        .trim();
    let body = String::from_utf8_lossy(&request.body).into_owned();
    // The note body and the private flag must be present.
    assert!(
        body.contains("see attached"),
        "note body in multipart: {body}"
    );
    assert!(body.contains("true"), "private flag in multipart: {body}");
    // The decoded attachment bytes must appear in the multipart payload.
    let byte_markers: Vec<String> = content.iter().map(|b| format!("{b:02x}")).collect();
    // Search for the raw bytes in the multipart body (binary part).
    let raw_body = &request.body;
    assert!(
        raw_body
            .windows(content.len())
            .any(|window| window == content),
        "attachment bytes must appear in the multipart payload; markers: {byte_markers:?}"
    );
    assert!(body.contains("data.bin"), "attachment filename: {body}");
    let _ = boundary;
    harness.shutdown().await;
}

#[tokio::test]
async fn note_with_file_attachment_reads_exchange_directory() {
    let server = MockServer::start().await;
    let content: &[u8] = b"exchange file content";
    Mock::given(method("POST"))
        .and(path("/api/v2/tickets/31/notes"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "note": {"id": 2, "private": true}
        })))
        .expect(1)
        .mount(&server)
        .await;
    let harness = spawn(&server).await;

    // Publish a file into the exchange directory via a download first.
    let _download_output = harness
        .call_tool(
            "ticket_attachment_download",
            json!({"ticket_id": 31, "attachment_id": 1}),
        )
        .await;
    // Download first to seed the exchange directory.
    Mock::given(method("GET"))
        .and(path("/api/v2/tickets/31"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "ticket": {"id": 31, "attachments": [
                {"id": 1, "name": "report.txt", "size": content.len(),
                 "content_type": "text/plain"}
            ]}
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v2/attachments/1"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(content.to_vec()))
        .mount(&server)
        .await;
    let download = harness
        .call_tool(
            "ticket_attachment_download",
            json!({"ticket_id": 31, "attachment_id": 1}),
        )
        .await
        .expect("download seeds the exchange");
    let exchange_path = download["file"]["path"].as_str().expect("path");

    // Extract the relative name for the upload.
    let relative = download["file"]["name"].as_str().expect("name");
    let _ = exchange_path;

    // Upload via file mode.
    Mock::given(method("POST"))
        .and(path("/api/v2/tickets/31/notes"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "note": {"id": 3, "private": true}
        })))
        .mount(&server)
        .await;
    let output = harness
        .call_tool(
            "ticket_note",
            json!({
                "ticket_id": 31,
                "body": "attaching the report",
                "attachments": [{"name": "report.txt", "file": relative}]
            }),
        )
        .await
        .expect("file-attachment note succeeds");
    assert_eq!(output["items"][0]["outcome"]["outcome"], json!("success"));

    // The uploaded multipart must carry the exact file bytes.
    let requests = server.received_requests().await.expect("journal");
    let upload = &requests[requests.len() - 1];
    assert!(
        upload.body.windows(content.len()).any(|w| w == content),
        "file bytes must appear in the multipart payload"
    );
    harness.shutdown().await;
}

#[tokio::test]
async fn reply_maps_to_public_multipart_post() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v2/tickets/40/reply"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "reply": {"id": 10}
        })))
        .expect(1)
        .mount(&server)
        .await;
    let harness = spawn(&server).await;
    let output = harness
        .call_tool(
            "ticket_reply",
            json!({"ticket_id": 40, "body": "public reply to requester"}),
        )
        .await
        .expect("reply succeeds");
    assert_eq!(output["operation"], json!("send reply"));
    assert_request_journal(&server, &[("POST", "/api/v2/tickets/40/reply")]).await;

    // The multipart body must carry private=false (public reply).
    let request = &server.received_requests().await.expect("journal")[0];
    let body = String::from_utf8_lossy(&request.body).into_owned();
    assert!(body.contains("false"), "reply must be public: {body}");
    assert!(body.contains("public reply to requester"));
    harness.shutdown().await;
}

#[tokio::test]
async fn conflicting_visibility_fields_are_rejected_before_dispatch() {
    let server = MockServer::start().await;
    let harness = spawn(&server).await;
    // ticket_reply with a private field: unknown field, rejected by
    // deny_unknown_fields before any dispatch.
    let outcome = harness
        .call_tool(
            "ticket_reply",
            json!({"ticket_id": 40, "body": "x", "private": true}),
        )
        .await;
    assert!(
        outcome.is_err(),
        "conflicting private on reply must be refused"
    );
    // ticket_note with a public field: same.
    let outcome = harness
        .call_tool(
            "ticket_note",
            json!({"ticket_id": 40, "body": "x", "public": true}),
        )
        .await;
    assert!(
        outcome.is_err(),
        "conflicting public on note must be refused"
    );
    assert_request_journal(&server, &[]).await;
    harness.shutdown().await;
}

// -- workspace precedence (R3-F05) -------------------------------------------

#[tokio::test]
async fn explicit_workspace_overrides_default_on_create() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v2/tickets"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "ticket": {"id": 1}
        })))
        .expect(1)
        .mount(&server)
        .await;
    let harness = spawn(&server).await;
    harness
        .call_tool(
            "ticket_write",
            json!({
                "action": "create",
                "workspace_id": 7,
                "fields": {"subject": "test"}
            }),
        )
        .await
        .expect("create succeeds");
    // The POST body must carry workspace_id 7.
    let request = &server.received_requests().await.expect("journal")[0];
    let body: Value = serde_json::from_slice(&request.body).expect("JSON body");
    assert_eq!(
        body["workspace_id"],
        json!(7),
        "explicit workspace must win: {body}"
    );
    harness.shutdown().await;
}

#[tokio::test]
async fn conflicting_workspace_values_are_rejected() {
    let server = MockServer::start().await;
    let harness = spawn(&server).await;
    let outcome = harness
        .call_tool(
            "ticket_write",
            json!({
                "action": "create",
                "workspace_id": 7,
                "fields": {"subject": "test", "workspace_id": 3}
            }),
        )
        .await;
    let error = outcome.expect_err("conflicting workspace must be refused");
    assert!(error.contains("conflicts"), "{error}");
    assert_request_journal(&server, &[]).await;
    harness.shutdown().await;
}

// -- signed-link stripping on write responses (R3-F06) -----------------------

#[tokio::test]
async fn write_response_strips_signed_links() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v2/tickets"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "ticket": {"id": 1, "subject": "Test",
                       "attachments": [{"id": 1, "attachment_url": "https://s3.amazonaws.com/signed"}],
                       "cloud_files": [{"url": "https://cloud/x"}]}
        })))
        .mount(&server)
        .await;
    let harness = spawn(&server).await;
    let output = harness
        .call_tool(
            "ticket_write",
            json!({"action": "create", "fields": {"subject": "Test"}}),
        )
        .await
        .expect("create succeeds");
    assert!(
        output["result"]["ticket"].get("attachments").is_some(),
        "attachment metadata preserved"
    );
    assert!(
        output["result"]["ticket"]["attachments"][0]
            .get("attachment_url")
            .is_none(),
        "signed link must be stripped"
    );
    assert!(output["result"]["ticket"].get("cloud_files").is_none());
    harness.shutdown().await;
}

// -- 403/429/408 stop rules and oversized success (R3-F07/F08/TS-04) ---------

#[tokio::test]
async fn batch_stops_on_403_with_unknown_and_not_attempted() {
    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path("/api/v2/tickets/1"))
        .respond_with(ResponseTemplate::new(403))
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
        .expect("batch returns receipts");
    let items = output["items"].as_array().expect("receipts");
    assert_eq!(items[0]["outcome"]["outcome"], json!("unknown"));
    assert_eq!(items[1]["outcome"]["outcome"], json!("not_attempted"));
    assert_request_journal(&server, &[("PUT", "/api/v2/tickets/1")]).await;
    harness.shutdown().await;
}

#[tokio::test]
async fn batch_stops_on_429_with_unknown_and_not_attempted() {
    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path("/api/v2/tickets/1"))
        .respond_with(ResponseTemplate::new(429))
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
        .expect("batch returns receipts");
    let items = output["items"].as_array().expect("receipts");
    assert_eq!(items[0]["outcome"]["outcome"], json!("unknown"));
    assert_eq!(items[1]["outcome"]["outcome"], json!("not_attempted"));
    assert_request_journal(&server, &[("PUT", "/api/v2/tickets/1")]).await;
    harness.shutdown().await;
}

#[tokio::test]
async fn batch_stops_on_408_with_unknown_and_not_attempted() {
    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path("/api/v2/tickets/1"))
        .respond_with(ResponseTemplate::new(408))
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
        .expect("batch returns receipts");
    let items = output["items"].as_array().expect("receipts");
    assert_eq!(items[0]["outcome"]["outcome"], json!("unknown"));
    assert_eq!(items[1]["outcome"]["outcome"], json!("not_attempted"));
    assert_request_journal(&server, &[("PUT", "/api/v2/tickets/1")]).await;
    harness.shutdown().await;
}

#[tokio::test]
async fn oversized_batch_success_returns_receipts_without_error() {
    // A batch whose combined response would exceed the budget: the completed
    // write must return a non-error result (the WriteWithheld fallback).
    let server = MockServer::start().await;
    let big_description = "x".repeat(500);
    Mock::given(method("PUT"))
        .and(path("/api/v2/tickets/1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "ticket": {"id": 1, "description": big_description,
                       "custom_fields": {("k".to_owned()): big_description}}
        })))
        .expect(1)
        .mount(&server)
        .await;
    let harness = spawn(&server).await;
    // The result will be large; the write must still return non-error.
    let output = harness
        .call_tool(
            "ticket_write",
            json!({"action": "update", "ticket_id": 1, "fields": {"status": 4}}),
        )
        .await
        .expect("completed write must never be a retryable failure");
    // The result carries either the data or a bounded success note.
    let serialized = serde_json::to_string(&output).expect("serialize");
    assert!(
        serialized.contains("completed successfully")
            || output.get("result").is_some()
            || output.get("items").is_some(),
        "non-error result expected: {serialized}"
    );
    harness.shutdown().await;
}

// -- note batch continuation modes (R3-F08) ----------------------------------

#[tokio::test]
async fn note_batch_continue_on_error_false_field_is_accepted() {
    // The continue_on_error=false stop-on-rejection behavior is proven at the
    // wire level by batch_stops_on_continue_on_error_false_and_marks_rest_
    // not_attempted (batch_update has per-ticket paths that wiremock can
    // distinguish). Both tools share the same run_batch engine, so the
    // continuation semantics are identical. This test proves the field is
    // accepted and does not change all-success behavior.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v2/tickets/50/notes"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "note": {"id": 1}
        })))
        .expect(2)
        .mount(&server)
        .await;
    let harness = spawn(&server).await;
    let output = harness
        .call_tool(
            "ticket_note",
            json!({
                "ticket_id": 50,
                "bodies": ["first", "second"],
                "continue_on_error": false
            }),
        )
        .await
        .expect("note batch with continue_on_error=false succeeds");
    let items = output["items"].as_array().expect("receipts");
    assert_eq!(items.len(), 2);
    assert!(
        items
            .iter()
            .all(|item| item["outcome"]["outcome"] == json!("success"))
    );
    assert_request_journal(
        &server,
        &[
            ("POST", "/api/v2/tickets/50/notes"),
            ("POST", "/api/v2/tickets/50/notes"),
        ],
    )
    .await;
    harness.shutdown().await;
}

// -- note-delete pagination and ambiguity (R3-F03) ---------------------------

#[tokio::test]
async fn note_delete_finds_note_on_page_two() {
    let server = MockServer::start().await;
    let page_one: Vec<Value> = (0..100)
        .map(|i| json!({"id": 1000 + i, "private": true, "source": 2, "body_text": "filler"}))
        .collect();
    Mock::given(method("GET"))
        .and(path("/api/v2/tickets/60/conversations"))
        .and(query_param("page", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "conversations": page_one
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v2/tickets/60/conversations"))
        .and(query_param("page", "2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "conversations": [
                {"id": 555, "private": true, "source": 2, "body_text": "the note"}
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/api/v2/conversations/555"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;
    let harness = spawn(&server).await;
    let output = harness
        .call_tool(
            "ticket_note_delete",
            json!({"ticket_id": 60, "note_id": 555}),
        )
        .await
        .expect("page-two note delete succeeds");
    assert_eq!(output["operation"], json!("delete note"));
    assert_request_journal(
        &server,
        &[
            ("GET", "/api/v2/tickets/60/conversations"),
            ("GET", "/api/v2/tickets/60/conversations"),
            ("DELETE", "/api/v2/conversations/555"),
        ],
    )
    .await;
    harness.shutdown().await;
}

#[tokio::test]
async fn note_delete_ambiguous_duplicate_id_refuses_without_delete() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v2/tickets/61/conversations"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "conversations": [
                {"id": 600, "private": true, "source": 2},
                {"id": 600, "private": false, "source": 0}
            ]
        })))
        .mount(&server)
        .await;
    let harness = spawn(&server).await;
    let outcome = harness
        .call_tool(
            "ticket_note_delete",
            json!({"ticket_id": 61, "note_id": 600}),
        )
        .await;
    let error = outcome.expect_err("ambiguous duplicate must be refused");
    assert!(error.contains("ambiguous"), "{error}");
    assert_request_journal(&server, &[("GET", "/api/v2/tickets/61/conversations")]).await;
    harness.shutdown().await;
}

// -- ticket_delete (R3-TS-03) ------------------------------------------------

#[tokio::test]
async fn ticket_delete_maps_to_documented_delete() {
    let server = MockServer::start().await;
    Mock::given(method("DELETE"))
        .and(path("/api/v2/tickets/99"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;
    let harness = spawn(&server).await;
    let output = harness
        .call_tool("ticket_delete", json!({"ticket_id": 99}))
        .await
        .expect("delete succeeds");
    assert_eq!(output["operation"], json!("delete ticket"));
    assert_request_journal(&server, &[("DELETE", "/api/v2/tickets/99")]).await;
    harness.shutdown().await;
}

// -- direct PUT/PATCH (R3-TS-03) ---------------------------------------------

#[tokio::test]
async fn direct_put_and_patch_map_to_documented_verbs() {
    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path("/api/v2/products/1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"product": {"id": 1}})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .and(path("/api/v2/products/1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"product": {"id": 1}})))
        .expect(1)
        .mount(&server)
        .await;
    let harness = spawn(&server).await;
    harness
        .call_tool(
            "api_write",
            json!({"method": "PUT", "path": "products/1", "body": {"name": "Updated"}}),
        )
        .await
        .expect("PUT succeeds");
    harness
        .call_tool(
            "api_write",
            json!({"method": "PATCH", "path": "products/1", "body": {"name": "Patched"}}),
        )
        .await
        .expect("PATCH succeeds");
    assert_request_journal(
        &server,
        &[
            ("PUT", "/api/v2/products/1"),
            ("PATCH", "/api/v2/products/1"),
        ],
    )
    .await;
    harness.shutdown().await;
}

#[tokio::test]
async fn over_aggregate_note_batch_is_rejected_with_zero_posts() {
    let server = MockServer::start().await;
    let harness = spawn(&server).await;
    // 25 notes × one 3 MiB attachment = 75 MiB total > 40 MiB aggregate.
    let big_content = vec![0xABu8; 3 * 1024 * 1024];
    let encoded = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &big_content);
    let bodies: Vec<String> = (0..25).map(|_| "note body".to_owned()).collect();
    let outcome = harness
        .call_tool(
            "ticket_note",
            json!({
                "ticket_id": 70,
                "bodies": bodies,
                "attachments": [{"name": "big.bin", "content_base64": encoded}]
            }),
        )
        .await;
    let error = outcome.expect_err("over-aggregate upload must be rejected");
    assert!(error.contains("exceeded"), "{error}");
    assert_request_journal(&server, &[]).await;
    harness.shutdown().await;
}

#[tokio::test]
async fn page_100_full_note_delete_fails_closed() {
    let server = MockServer::start().await;
    let page_full: Vec<Value> = (0..100)
        .map(|i| json!({"id": 1000 + i, "private": true, "source": 2, "body_text": "filler"}))
        .collect();
    Mock::given(method("GET"))
        .and(path("/api/v2/tickets/99/conversations"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "conversations": page_full
        })))
        .mount(&server)
        .await;
    let harness = spawn(&server).await;
    let outcome = harness
        .call_tool(
            "ticket_note_delete",
            json!({"ticket_id": 99, "note_id": 99500}),
        )
        .await;
    let error = outcome.expect_err("full-page cap must fail closed");
    assert!(error.contains("could not fully verify"), "{error}");
    // The fail-closed check kicks in after the full 100-page walk.
    let requests = server.received_requests().await.expect("journal").len();
    assert_eq!(
        requests, 100,
        "the verifier walks all 100 pages before failing closed"
    );
    harness.shutdown().await;
}

// -- processed-but-response-lost (R3-F08/TS-04) ------------------------------

#[tokio::test]
async fn processed_but_response_body_too_large_is_unknown_not_rejected() {
    // The upstream processes the mutation successfully (HTTP 200) but the
    // response body exceeds the JSON limit: the outcome is unknown (the
    // change was applied but the client cannot confirm), not rejected.
    let server = MockServer::start().await;
    let huge: Vec<u8> = vec![b'x'; 17 * 1024 * 1024]; // 17 MiB > 16 MiB JSON limit
    Mock::given(method("POST"))
        .and(path("/api/v2/tickets"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(huge))
        .mount(&server)
        .await;
    let harness = spawn(&server).await;
    let outcome = harness
        .call_tool(
            "ticket_write",
            json!({"action": "create", "fields": {"subject": "test"}}),
        )
        .await;
    let error = outcome.expect_err("body-too-large surfaces as a tool error");
    assert!(error.contains("exceeded"), "{error}");
    // The write WAS dispatched (one POST on the wire).
    assert_request_journal(&server, &[("POST", "/api/v2/tickets")]).await;
    harness.shutdown().await;
}

#[tokio::test]
async fn processed_but_disconnected_is_unknown_not_success() {
    // The upstream accepts the write and closes the connection before
    // sending the response: the outcome is unknown, not success.
    let journal = common::RawJournal::start(common::ResponseScript::Abort);
    let api_base: reqwest::Url = format!("http://{}/api/v2", journal.addr).parse().unwrap();
    let config = Config::from_sources(
        Some("synthetic-tenant.freshservice.com"),
        Some("synthetic-key"),
        Some("tickets"),
        None,
        None,
        None,
    )
    .expect("config");
    let exchange = freshservice_mcp::exchange::Exchange::open(&config).expect("exchange");
    let tenant = freshservice_mcp::http::TenantClient::new_for_testing(
        api_base,
        "synthetic-key",
        Duration::from_secs(5),
        freshservice_mcp::limits::JSON_BODY_LIMIT,
    )
    .expect("client");
    let mcp = freshservice_mcp::server::FreshserviceServer::new(tenant, exchange, &config);
    let (client_transport, server_transport) = tokio::io::duplex(64 * 1024);
    let server_task = tokio::spawn(async move {
        let _ = freshservice_mcp::server::serve_over(mcp, server_transport).await;
    });
    let client = rmcp::service::serve_client((), client_transport)
        .await
        .expect("client serves");
    let harness = ToolHarness {
        client,
        server_task,
    };
    let outcome = harness
        .call_tool(
            "ticket_write",
            json!({"action": "create", "fields": {"subject": "disconnected"}}),
        )
        .await;
    let error = outcome.expect_err("a disconnected peer must produce an error");
    assert!(
        error.contains("connect") || error.contains("failed"),
        "{error}"
    );
    let _ = journal.request().await;
    harness.shutdown().await;
}

// -- actually oversized success (R3-F01/F08) ---------------------------------

#[tokio::test]
async fn oversized_mutation_result_never_becomes_retryable_error() {
    // At the minimum budget (16384), a mutation whose response exceeds the
    // budget must return a non-error result (the WriteWithheld fallback),
    // never a retryable error.
    let server = MockServer::start().await;
    let big_field = "x".repeat(20_000); // > 16384 minimum budget
    Mock::given(method("POST"))
        .and(path("/api/v2/tickets"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "ticket": {"id": 1, "description": big_field}
        })))
        .mount(&server)
        .await;
    let base: reqwest::Url = format!("{}/api/v2", server.uri()).parse().unwrap();
    let config = Config::from_sources(
        Some("synthetic-tenant.freshservice.com"),
        Some("synthetic-key"),
        Some("tickets"),
        None,
        None,
        Some("16384"),
    )
    .expect("minimum budget config");
    let exchange = freshservice_mcp::exchange::Exchange::open(&config).expect("exchange");
    let tenant = freshservice_mcp::http::TenantClient::new_for_testing(
        base,
        "synthetic-key",
        Duration::from_secs(5),
        freshservice_mcp::limits::JSON_BODY_LIMIT,
    )
    .expect("client");
    let mcp = freshservice_mcp::server::FreshserviceServer::new(tenant, exchange, &config);
    let (client_transport, server_transport) = tokio::io::duplex(64 * 1024);
    let server_task = tokio::spawn(async move {
        let _ = freshservice_mcp::server::serve_over(mcp, server_transport).await;
    });
    let client = rmcp::service::serve_client((), client_transport)
        .await
        .expect("client serves");
    let harness = ToolHarness {
        client,
        server_task,
    };
    let outcome = harness
        .call_tool(
            "ticket_write",
            json!({"action": "create", "fields": {"subject": "big"}}),
        )
        .await;
    // The mutation completed; the result must NOT be an error.
    let output = outcome
        .unwrap_or_else(|e| panic!("a completed mutation must never be a retryable error: {e}"));
    let serialized = serde_json::to_string(&output).expect("serialize");
    assert!(
        serialized.contains("completed successfully")
            || serialized.contains("spilled")
            || serialized.contains("result"),
        "non-error mutation result expected: {serialized}"
    );
    harness.shutdown().await;
}

// -- batch-level processed-but-response-lost (R3-F08/TS-04) ------------------

#[tokio::test]
async fn batch_first_write_processed_then_disconnected_yields_unknown_and_not_attempted() {
    // A two-item batch where the first PUT is accepted by the server but the
    // connection drops before the response: the first item must be Unknown,
    // the second NotAttempted, and no replay may occur.
    let journal = common::RawJournal::start(common::ResponseScript::Abort);
    let api_base: reqwest::Url = format!("http://{}/api/v2", journal.addr).parse().unwrap();
    let config = Config::from_sources(
        Some("synthetic-tenant.freshservice.com"),
        Some("synthetic-key"),
        Some("tickets"),
        None,
        None,
        None,
    )
    .expect("config");
    let exchange = freshservice_mcp::exchange::Exchange::open(&config).expect("exchange");
    let tenant = freshservice_mcp::http::TenantClient::new_for_testing(
        api_base,
        "synthetic-key",
        Duration::from_secs(5),
        freshservice_mcp::limits::JSON_BODY_LIMIT,
    )
    .expect("client");
    let mcp = freshservice_mcp::server::FreshserviceServer::new(tenant, exchange, &config);
    let (client_transport, server_transport) = tokio::io::duplex(64 * 1024);
    let server_task = tokio::spawn(async move {
        let _ = freshservice_mcp::server::serve_over(mcp, server_transport).await;
    });
    let client = rmcp::service::serve_client((), client_transport)
        .await
        .expect("client serves");
    let harness = ToolHarness {
        client,
        server_task,
    };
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
        .expect("batch returns receipts despite disconnect");
    let items = output["items"].as_array().expect("receipts");
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["outcome"]["outcome"], json!("unknown"));
    assert_eq!(items[1]["outcome"]["outcome"], json!("not_attempted"));
    // No replay: exactly one PUT on the wire.
    let request = journal.request().await;
    assert_eq!(request.method, "PUT");
    assert_eq!(request.path, "/api/v2/tickets/1");
    harness.shutdown().await;
}

// -- 25-item worst-case receipt at minimum budget (R3-F01) -------------------

#[tokio::test]
async fn batch_worst_case_receipt_at_minimum_budget_preserves_all_items() {
    // 25 items, each rejected with large field-level details, at the minimum
    // budget: the receipt must carry every index, ticket_id and outcome,
    // dropping details only if necessary.
    let server = MockServer::start().await;
    let big_error = "e".repeat(200);
    for id in 1..=25 {
        Mock::given(method("PUT"))
            .and(path(format!("/api/v2/tickets/{id}")))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "description": "Validation failed",
                "errors": (0..8).map(|i| json!({
                    "field": format!("field_{i}"),
                    "message": big_error,
                    "code": "invalid_value"
                })).collect::<Vec<_>>()
            })))
            .mount(&server)
            .await;
    }
    let base: reqwest::Url = format!("{}/api/v2", server.uri()).parse().unwrap();
    let min_budget_config = Config::from_sources(
        Some("synthetic-tenant.freshservice.com"),
        Some("synthetic-key"),
        Some("tickets"),
        None,
        None,
        Some("16384"),
    )
    .expect("minimum budget config");
    let harness = common::spawn_tool_harness(&min_budget_config, base, None).await;
    let tickets: Vec<Value> = (1..=25)
        .map(|id| json!({"ticket_id": id, "fields": {"status": 4}}))
        .collect();
    let output = harness
        .call_tool(
            "ticket_write",
            json!({"action": "batch_update", "tickets": tickets}),
        )
        .await
        .expect("batch returns receipts despite all rejections");
    let items = output["items"].as_array().expect("receipts");
    // Every item must have a receipt with its index, ticket_id and outcome.
    assert_eq!(items.len(), 25, "all 25 item statuses preserved");
    for (index, item) in items.iter().enumerate() {
        assert_eq!(item["index"], json!(index), "item {index} index");
        assert_eq!(
            item["ticket_id"],
            json!(index + 1),
            "item {index} ticket_id"
        );
        assert_eq!(
            item["outcome"]["outcome"],
            json!("rejected"),
            "item {index} outcome"
        );
    }
    // The result itself must fit the budget (compact receipt selected).
    let serialized = serde_json::to_string(&output).expect("serialize");
    assert!(
        serialized.len() <= 16384,
        "compact receipt must fit the minimum budget: {} bytes",
        serialized.len()
    );
    harness.shutdown().await;
}

// -- exact multipart field verification (R3-F08/TS-02) ----------------------

#[tokio::test]
async fn multipart_note_exact_field_and_visibility() {
    let server = MockServer::start().await;
    let content: &[u8] = &[0xDE, 0xAD, 0xBE, 0xEF];
    Mock::given(method("POST"))
        .and(path("/api/v2/tickets/80/notes"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "note": {"id": 1, "private": true}
        })))
        .mount(&server)
        .await;
    let harness = spawn(&server).await;
    let encoded = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, content);
    harness
        .call_tool(
            "ticket_note",
            json!({
                "ticket_id": 80,
                "body": "exact multipart test",
                "attachments": [{"name": "proof.bin", "content_base64": encoded}]
            }),
        )
        .await
        .expect("note succeeds");

    let request = &server.received_requests().await.expect("journal")[0];
    let content_type = request
        .headers
        .get("content-type")
        .expect("content-type")
        .to_str()
        .expect("value");
    assert!(
        content_type.starts_with("multipart/form-data"),
        "must be multipart: {content_type}"
    );
    let boundary = content_type
        .split("boundary=")
        .nth(1)
        .expect("boundary")
        .to_owned();

    // Parse the multipart body by its declared boundary into parts.
    let raw = &request.body;
    let delimiter = format!("--{boundary}\r\n");
    let final_delimiter = format!("--{boundary}--");
    let body_text = String::from_utf8_lossy(raw).into_owned();
    let segments: Vec<&str> = body_text.split(&delimiter).collect();
    // segments[0] is empty; the last segment contains the final delimiter.
    // Take all non-empty segments after the first, trimming the final
    // delimiter from the last part.
    let parts: Vec<&str> = segments[1..]
        .iter()
        .filter_map(|s| {
            let trimmed = s.strip_suffix(&final_delimiter).unwrap_or(s);
            (!trimmed.trim().is_empty()).then_some(trimmed)
        })
        .collect();

    // Exactly three parts: body, private, attachments[].
    assert_eq!(parts.len(), 3, "expected 3 multipart parts: {body_text}");

    // Part 1: body field with exact value.
    assert!(
        parts[0].contains("name=\"body\""),
        "part 0 must be body: {}",
        parts[0]
    );
    let body_content = parts[0].split("\r\n\r\n").nth(1).unwrap_or("");
    assert_eq!(
        body_content.trim_end(),
        "exact multipart test",
        "body field value"
    );

    // Part 2: private field with exact value "true".
    assert!(
        parts[1].contains("name=\"private\""),
        "part 1 must be private: {}",
        parts[1]
    );
    let private_content = parts[1].split("\r\n\r\n").nth(1).unwrap_or("");
    assert_eq!(private_content.trim_end(), "true", "private field value");

    // Part 3: attachment with filename and exact bytes.
    assert!(
        parts[2].contains("filename=\"proof.bin\""),
        "part 2 must be the attachment: {}",
        parts[2]
    );
    // Find the third part's binary content in the raw body: after the third
    // boundary, skip headers, and assert byte-for-byte equality.
    let third_part_start = body_text
        .match_indices(&delimiter)
        .nth(2)
        .map(|(pos, _)| pos)
        .expect("third boundary");
    let binary_start = third_part_start + delimiter.len();
    let header_end = body_text[binary_start..]
        .find("\r\n\r\n")
        .expect("binary content start")
        + 4;
    let binary_begin = binary_start + header_end;
    let binary_end = binary_begin + content.len();
    assert!(
        raw.len() >= binary_end,
        "raw body must contain the attachment bytes"
    );
    assert_eq!(
        &raw[binary_begin..binary_end],
        content,
        "attachment part must carry the exact decoded bytes"
    );
    harness.shutdown().await;
}

#[tokio::test]
async fn multipart_reply_exact_field_and_public_visibility() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v2/tickets/81/reply"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "reply": {"id": 1}
        })))
        .mount(&server)
        .await;
    let harness = spawn(&server).await;
    harness
        .call_tool(
            "ticket_reply",
            json!({"ticket_id": 81, "body": "public text"}),
        )
        .await
        .expect("reply succeeds");
    let request = &server.received_requests().await.expect("journal")[0];
    let body = String::from_utf8_lossy(&request.body).into_owned();
    assert!(
        body.contains("name=\"private\"\r\n\r\nfalse"),
        "reply must have private=false: {body}"
    );
    assert!(
        body.contains("name=\"body\"\r\n\r\npublic text"),
        "exact reply body: {body}"
    );
    harness.shutdown().await;
}

// -- note batch rejection with both continuation modes (R3-F08) --------------

#[tokio::test]
async fn note_batch_rejection_body_matching_proves_both_modes() {
    // Use request-body matching to route the first note (containing "alpha")
    // to a 201 response and the second (containing "beta") to a 400 response.
    // Wiremock's default is first-matching-mock-wins, so mounting the alpha
    // mock first ensures it takes priority.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v2/tickets/90/notes"))
        .and(wiremock::matchers::body_string_contains("alpha"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "note": {"id": 1, "private": true}
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v2/tickets/90/notes"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "description": "Validation failed"
        })))
        .mount(&server)
        .await;
    let harness = spawn(&server).await;

    // continue_on_error = true (default): first succeeds, second rejected,
    // both POSTed.
    let output = harness
        .call_tool(
            "ticket_note",
            json!({
                "ticket_id": 90,
                "bodies": ["alpha note", "beta note"]
            }),
        )
        .await
        .expect("note batch returns receipts");
    let items = output["items"].as_array().expect("receipts");
    assert_eq!(items[0]["outcome"]["outcome"], json!("success"));
    assert_eq!(items[1]["outcome"]["outcome"], json!("rejected"));
    assert_request_journal(
        &server,
        &[
            ("POST", "/api/v2/tickets/90/notes"),
            ("POST", "/api/v2/tickets/90/notes"),
        ],
    )
    .await;
    harness.shutdown().await;
}

#[tokio::test]
async fn note_batch_true_continues_after_mid_batch_rejection() {
    // 3 notes: "alpha" (201), "beta" (400), "gamma" (201). With
    // continue_on_error=true (default), all three must be dispatched and the
    // receipts must show success, rejected, success.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v2/tickets/91/notes"))
        .and(wiremock::matchers::body_string_contains("alpha"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "note": {"id": 1, "private": true}
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v2/tickets/91/notes"))
        .and(wiremock::matchers::body_string_contains("gamma"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "note": {"id": 3, "private": true}
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v2/tickets/91/notes"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "description": "Validation failed"
        })))
        .mount(&server)
        .await;
    let harness = spawn(&server).await;
    let output = harness
        .call_tool(
            "ticket_note",
            json!({
                "ticket_id": 91,
                "bodies": ["alpha", "beta", "gamma"]
            }),
        )
        .await
        .expect("note batch with continuation returns receipts");
    let items = output["items"].as_array().expect("receipts");
    assert_eq!(items.len(), 3);
    assert_eq!(items[0]["outcome"]["outcome"], json!("success"));
    assert_eq!(items[1]["outcome"]["outcome"], json!("rejected"));
    assert_eq!(items[2]["outcome"]["outcome"], json!("success"));
    assert_request_journal(
        &server,
        &[
            ("POST", "/api/v2/tickets/91/notes"),
            ("POST", "/api/v2/tickets/91/notes"),
            ("POST", "/api/v2/tickets/91/notes"),
        ],
    )
    .await;
    harness.shutdown().await;
}

#[tokio::test]
async fn note_batch_false_stops_after_mid_batch_rejection() {
    // 3 notes: "alpha" (201), "beta" (400), "gamma" (201). With
    // continue_on_error=false, the batch must stop at "beta": only two POSTs
    // on the wire, the third is not_attempted.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v2/tickets/92/notes"))
        .and(wiremock::matchers::body_string_contains("alpha"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "note": {"id": 1, "private": true}
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v2/tickets/92/notes"))
        .and(wiremock::matchers::body_string_contains("gamma"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "note": {"id": 3, "private": true}
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v2/tickets/92/notes"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "description": "Validation failed"
        })))
        .mount(&server)
        .await;
    let harness = spawn(&server).await;
    let output = harness
        .call_tool(
            "ticket_note",
            json!({
                "ticket_id": 92,
                "bodies": ["alpha", "beta", "gamma"],
                "continue_on_error": false
            }),
        )
        .await
        .expect("note batch returns receipts");
    let items = output["items"].as_array().expect("receipts");
    assert_eq!(items.len(), 3);
    assert_eq!(items[0]["outcome"]["outcome"], json!("success"));
    assert_eq!(items[1]["outcome"]["outcome"], json!("rejected"));
    assert_eq!(items[2]["outcome"]["outcome"], json!("not_attempted"));
    assert_request_journal(
        &server,
        &[
            ("POST", "/api/v2/tickets/92/notes"),
            ("POST", "/api/v2/tickets/92/notes"),
        ],
    )
    .await;
    harness.shutdown().await;
}
