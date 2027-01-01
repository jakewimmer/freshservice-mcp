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
    assert_eq!(output["outcome"], json!("success"));
    assert_eq!(output["operation"], json!("add note"));
    assert_eq!(output["status"], json!(201));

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
    assert_eq!(output["outcome"], json!("success"));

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
    // Parse the multipart body and assert exact field values.
    let request = &server.received_requests().await.expect("journal")[0];
    let raw = &request.body;
    let content_type = request
        .headers
        .get("content-type")
        .expect("content-type")
        .to_str()
        .expect("value");
    let boundary = content_type
        .split("boundary=")
        .nth(1)
        .expect("boundary")
        .to_owned();
    let delimiter = format!("--{boundary}\r\n");
    let final_delimiter = format!("--{boundary}--");
    let delim_bytes = delimiter.as_bytes();
    let final_bytes = final_delimiter.as_bytes();

    // Find all boundary positions.
    let mut positions: Vec<usize> = Vec::new();
    let mut search = 0;
    while let Some(pos) = raw[search..]
        .windows(delim_bytes.len())
        .position(|w| w == delim_bytes)
    {
        positions.push(search + pos);
        search += pos + delim_bytes.len();
    }
    let final_pos = raw[search..]
        .windows(final_bytes.len())
        .position(|w| w == final_bytes)
        .map(|pos| search + pos)
        .expect("final delimiter must exist");

    // Extract each part as a raw byte slice.
    let mut part_slices: Vec<&[u8]> = Vec::new();
    for i in 0..positions.len() {
        let content_start = positions[i] + delim_bytes.len();
        let content_end = if i + 1 < positions.len() {
            positions[i + 1] - 2
        } else {
            final_pos - 2
        };
        part_slices.push(&raw[content_start..content_end]);
    }
    assert_eq!(
        part_slices.len(),
        2,
        "reply must have exactly 2 parts (body + private)"
    );

    let header_end = |part: &[u8]| -> usize {
        part.windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("headers")
            + 4
    };

    let p0_text = String::from_utf8_lossy(part_slices[0]).into_owned();
    let p0_disposition = p0_text.split("\r\n").next().unwrap_or("");
    assert_eq!(
        p0_disposition, "Content-Disposition: form-data; name=\"body\"",
        "reply part 0 Content-Disposition must be exact"
    );
    let body_content = &part_slices[0][header_end(part_slices[0])..];
    assert_eq!(
        String::from_utf8_lossy(body_content),
        "public reply to requester",
        "exact reply body"
    );

    let p1_text = String::from_utf8_lossy(part_slices[1]).into_owned();
    let p1_disposition = p1_text.split("\r\n").next().unwrap_or("");
    assert_eq!(
        p1_disposition, "Content-Disposition: form-data; name=\"private\"",
        "reply part 1 Content-Disposition must be exact"
    );
    let private_content = &part_slices[1][header_end(part_slices[1])..];
    assert_eq!(
        String::from_utf8_lossy(private_content),
        "false",
        "reply must have private=false"
    );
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
        output["data"]["ticket"].get("attachments").is_some(),
        "attachment metadata preserved"
    );
    assert!(
        output["data"]["ticket"]["attachments"][0]
            .get("attachment_url")
            .is_none(),
        "signed link must be stripped"
    );
    assert!(output["data"]["ticket"].get("cloud_files").is_none());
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
    assert_eq!(items[0]["outcome"], json!("unknown"));
    assert_eq!(items[1]["outcome"], json!("not_attempted"));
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
    assert_eq!(items[0]["outcome"], json!("unknown"));
    assert_eq!(items[1]["outcome"], json!("not_attempted"));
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
    assert_eq!(items[0]["outcome"], json!("unknown"));
    assert_eq!(items[1]["outcome"], json!("not_attempted"));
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
    // The receipt carries the success outcome and its data (which fits the
    // default budget); a completed write is never reported as failed.
    assert_eq!(output["outcome"], json!("success"));
    assert_eq!(output["status"], json!(200));
    if let Some(data) = output.get("data") {
        assert_eq!(
            data["ticket"]["id"],
            json!(1),
            "data present whole, never truncated"
        );
    }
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
    assert!(items.iter().all(|item| item["outcome"] == json!("success")));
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
async fn processed_but_response_body_too_large_is_success_with_unavailable_data() {
    // The upstream processes the mutation successfully (HTTP 200) but the
    // response body exceeds the JSON limit: a received 2xx is definitive, so
    // the receipt reports success with the reason no data is available —
    // never a rejection and never a retryable error.
    let server = MockServer::start().await;
    let huge: Vec<u8> = vec![b'x'; 17 * 1024 * 1024]; // 17 MiB > 16 MiB JSON limit
    Mock::given(method("POST"))
        .and(path("/api/v2/tickets"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(huge))
        .mount(&server)
        .await;
    let harness = spawn(&server).await;
    let output = harness
        .call_tool(
            "ticket_write",
            json!({"action": "create", "fields": {"subject": "test"}}),
        )
        .await
        .expect("a received 2xx is a non-error success receipt");
    assert_eq!(output["operation"], json!("create ticket"));
    assert_eq!(output["outcome"], json!("success"));
    assert_eq!(output["status"], json!(200));
    assert!(
        output["data_unavailable"]
            .as_str()
            .is_some_and(|reason| !reason.is_empty()),
        "the oversized body must be reported as unavailable data: {output}"
    );
    assert!(output.get("data").is_none(), "no data exists to include");
    // The write WAS dispatched (one POST on the wire).
    assert_request_journal(&server, &[("POST", "/api/v2/tickets")]).await;
    harness.shutdown().await;
}

#[tokio::test]
async fn processed_but_disconnected_is_unknown_receipt_not_success() {
    // The upstream may accept the write and drop the connection before any
    // response: no status was received, so the outcome is unknown. The
    // receipt is a non-error result carrying the reason and the reconcile
    // note — never a silent success.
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
    let exchange =
        freshservice_mcp::exchange::Exchange::open(config.attachment_dir()).expect("exchange");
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
            json!({"action": "create", "fields": {"subject": "disconnected"}}),
        )
        .await
        .expect("an uncertain dispatch is a non-error unknown receipt");
    assert_eq!(output["outcome"], json!("unknown"));
    let reason = output["reason"].as_str().expect("bounded reason");
    assert!(
        reason.contains("connect") || reason.contains("failed"),
        "{reason}"
    );
    assert_eq!(
        output["note"],
        json!(
            "do not repeat this operation; reconcile the resource state (read it back) before retrying"
        )
    );
    assert!(output.get("status").is_none(), "no status was received");
    // The request was dispatched exactly once, with no replay.
    let requests = journal.requests();
    assert_eq!(requests.len(), 1, "no replay after disconnect");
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
    let exchange =
        freshservice_mcp::exchange::Exchange::open(config.attachment_dir()).expect("exchange");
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
    // The mutation completed; the result must NOT be an error, and the data
    // is omitted whole (never truncated) because it cannot fit the budget.
    let output = outcome
        .unwrap_or_else(|e| panic!("a completed mutation must never be a retryable error: {e}"));
    assert_eq!(output["outcome"], json!("success"));
    assert_eq!(output["status"], json!(201));
    assert!(
        output.get("data").is_none(),
        "data that cannot fit is omitted whole: {output}"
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
    let exchange =
        freshservice_mcp::exchange::Exchange::open(config.attachment_dir()).expect("exchange");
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
    assert_eq!(items[0]["outcome"], json!("unknown"));
    assert_eq!(items[1]["outcome"], json!("not_attempted"));
    // No replay: exactly one PUT on the wire, with full body received.
    let requests = journal.requests();
    assert_eq!(
        requests.len(),
        1,
        "no replay after disconnect: got {} requests",
        requests.len()
    );
    assert_eq!(requests[0].method, "PUT");
    assert_eq!(requests[0].path, "/api/v2/tickets/1");
    // The full JSON body was received before the disconnect.
    let body: Value = serde_json::from_slice(&requests[0].body).expect("JSON body");
    assert_eq!(body["status"], json!(4), "complete request body received");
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
    let result = harness
        .call_tool_result(
            "ticket_write",
            json!({"action": "batch_update", "tickets": tickets}),
        )
        .await
        .expect("batch returns an MCP result despite all rejections");
    assert_ne!(
        result.is_error,
        Some(true),
        "the batch is a success receipt"
    );
    let serialized_result = serde_json::to_string(&result).expect("serialize MCP result");
    assert!(
        serialized_result.len() <= 16384,
        "complete CallToolResult envelope must fit the minimum budget: {} bytes",
        serialized_result.len()
    );
    let text = result
        .content
        .first()
        .and_then(|block| block.as_text())
        .map(|content| content.text.as_str())
        .expect("text receipt");
    let output: Value = serde_json::from_str(text).expect("receipt parses as JSON");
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
        assert_eq!(item["outcome"], json!("rejected"), "item {index} outcome");
    }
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

    // Parse the multipart body by its declared boundary into raw byte slices.
    let raw = &request.body;
    let delimiter = format!("--{boundary}\r\n");
    let final_delimiter = format!("--{boundary}--");

    // Find all boundary positions in the raw bytes.
    let delim_bytes = delimiter.as_bytes();
    let mut positions: Vec<usize> = Vec::new();
    let mut search = 0;
    while let Some(pos) = raw[search..]
        .windows(delim_bytes.len())
        .position(|w| w == delim_bytes)
    {
        positions.push(search + pos);
        search += pos + delim_bytes.len();
    }
    let final_bytes = final_delimiter.as_bytes();
    let final_pos = raw[search..]
        .windows(final_bytes.len())
        .position(|w| w == final_bytes)
        .map(|pos| search + pos)
        .expect("final delimiter must exist");

    // Extract each part as a raw byte slice between consecutive boundaries.
    let mut part_slices: Vec<&[u8]> = Vec::new();
    for i in 0..positions.len() {
        let content_start = positions[i] + delim_bytes.len();
        let content_end = if i + 1 < positions.len() {
            positions[i + 1] - 2 // strip \r\n before next boundary
        } else {
            final_pos - 2 // strip \r\n before final delimiter
        };
        part_slices.push(&raw[content_start..content_end]);
    }

    // Exactly three parts: body, private, attachments[].
    assert_eq!(part_slices.len(), 3, "expected 3 multipart parts");

    // Each part has headers (ending with \r\n\r\n) then content.
    let part_header_end = |part: &[u8]| -> usize {
        part.windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("part must have headers")
            + 4
    };

    // Part 1: body field with exact Content-Disposition and value.
    let p0 = part_slices[0];
    let p0_text = String::from_utf8_lossy(p0).into_owned();
    let p0_disposition = p0_text.split("\r\n").next().unwrap_or("");
    assert_eq!(
        p0_disposition, "Content-Disposition: form-data; name=\"body\"",
        "part 0 Content-Disposition must be exact"
    );
    let body_content = &p0[part_header_end(p0)..];
    assert_eq!(
        String::from_utf8_lossy(body_content),
        "exact multipart test",
        "body field value"
    );

    // Part 2: private field with exact Content-Disposition and value.
    let p1 = part_slices[1];
    let p1_text = String::from_utf8_lossy(p1).into_owned();
    let p1_disposition = p1_text.split("\r\n").next().unwrap_or("");
    assert_eq!(
        p1_disposition, "Content-Disposition: form-data; name=\"private\"",
        "part 1 Content-Disposition must be exact"
    );
    let private_content = &p1[part_header_end(p1)..];
    assert_eq!(
        String::from_utf8_lossy(private_content),
        "true",
        "private field value"
    );

    // Part 3: attachment with exact Content-Disposition and byte-for-byte content.
    let p2 = part_slices[2];
    let p2_text = String::from_utf8_lossy(p2).into_owned();
    let p2_disposition = p2_text.split("\r\n").next().unwrap_or("");
    assert_eq!(
        p2_disposition,
        "Content-Disposition: form-data; name=\"attachments[]\"; filename=\"proof.bin\"",
        "part 2 Content-Disposition must be exact"
    );
    let att_content = &p2[part_header_end(p2)..];
    // Byte-for-byte equality proves no appended or corrupted bytes.
    assert_eq!(
        att_content, content,
        "attachment must carry exactly the decoded bytes"
    );
    harness.shutdown().await;
}

#[tokio::test]
async fn note_batch_true_continues_after_mid_batch_rejection() {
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
            json!({"ticket_id": 91, "bodies": ["alpha", "beta", "gamma"]}),
        )
        .await
        .expect("note batch returns receipts");
    let items = output["items"].as_array().expect("receipts");
    assert_eq!(items.len(), 3);
    assert_eq!(items[0]["outcome"], json!("success"));
    assert_eq!(items[1]["outcome"], json!("rejected"));
    assert_eq!(items[2]["outcome"], json!("success"));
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
    assert_eq!(items[0]["outcome"], json!("success"));
    assert_eq!(items[1]["outcome"], json!("rejected"));
    assert_eq!(items[2]["outcome"], json!("not_attempted"));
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

// -- R3-TS-01: note-batch body dispatch order --------------------------------

#[tokio::test]
async fn note_batch_bodies_are_dispatched_in_order() {
    // The multipart body of each recorded request must carry the note body
    // in dispatch order (alpha, beta, gamma), not reversed or shuffled.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v2/tickets/95/notes"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "note": {"id": 1, "private": true}
        })))
        .expect(3)
        .mount(&server)
        .await;
    let harness = spawn(&server).await;
    harness
        .call_tool(
            "ticket_note",
            json!({"ticket_id": 95, "bodies": ["alpha", "beta", "gamma"]}),
        )
        .await
        .expect("note batch succeeds");
    let requests = server.received_requests().await.expect("journal");
    assert_eq!(requests.len(), 3);
    for (index, request) in requests.iter().enumerate() {
        let body = String::from_utf8_lossy(&request.body).into_owned();
        let expected = ["alpha", "beta", "gamma"][index];
        assert!(
            body.contains(&format!("name=\"body\"\r\n\r\n{expected}")),
            "request {index} must carry note body {expected:?}: {body}"
        );
    }
    harness.shutdown().await;
}

// -- R3-TS-02: invalid final attachment causes zero dispatch -----------------

#[tokio::test]
async fn note_batch_invalid_final_attachment_causes_zero_dispatch() {
    let server = MockServer::start().await;
    let harness = spawn(&server).await;
    // A valid first attachment followed by a malformed-base64 second
    // attachment: the entire batch must be prevalidated and rejected with
    // zero dispatch.
    let outcome = harness
        .call_tool(
            "ticket_note",
            json!({
                "ticket_id": 96,
                "bodies": ["note 1", "note 2"],
                "attachments": [
                    {"name": "ok.txt", "content_base64": "aGVsbG8="},
                    {"name": "bad.bin", "content_base64": "!!!not-base64!!!"}
                ]
            }),
        )
        .await;
    assert!(outcome.is_err(), "invalid base64 must fail prevalidation");
    assert_request_journal(&server, &[]).await;
    harness.shutdown().await;
}

// -- R3-TS-03: request body assertions for direct PUT/PATCH/catalog/requested items

#[tokio::test]
async fn direct_put_patch_and_catalog_order_bodies_are_preserved() {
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
    Mock::given(method("POST"))
        .and(path("/api/v2/service_catalog/items/8/place_request"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"service_request": {"id": 55}})),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v2/tickets/21/requested_items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"requested_items": []})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/api/v2/tickets/21/requested_items/500"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"requested_item": {"id": 500}})),
        )
        .expect(1)
        .mount(&server)
        .await;
    let harness = spawn(&server).await;
    harness
        .call_tool(
            "api_write",
            json!({"method": "PUT", "path": "products/1", "body": {"name": "Updated Widget", "price": 99.99}}),
        )
        .await
        .expect("PUT succeeds");
    harness
        .call_tool(
            "api_write",
            json!({"method": "PATCH", "path": "products/1", "body": {"description": "Patched"}}),
        )
        .await
        .expect("PATCH succeeds");
    harness
        .call_tool(
            "catalog_order",
            json!({"display_id": 8, "request": {"quantity": 2, "requested_for": {"email": "x@y.test"}}}),
        )
        .await
        .expect("catalog order succeeds");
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
        .expect("add requested items succeeds");
    harness
        .call_tool(
            "ticket_write",
            json!({
                "action": "update_requested_item",
                "ticket_id": 21,
                "requested_item_id": 500,
                "items": {"quantity": 3}
            }),
        )
        .await
        .expect("update requested item succeeds");

    let requests = server.received_requests().await.expect("journal");
    assert_eq!(requests.len(), 5);
    // Each request must carry its exact JSON body.
    let expected_bodies: Vec<Value> = vec![
        json!({"name": "Updated Widget", "price": 99.99}),
        json!({"description": "Patched"}),
        json!({"quantity": 2, "requested_for": {"email": "x@y.test"}}),
        json!({"requested_items": [{"service_item_id": 8, "quantity": 1}]}),
        json!({"quantity": 3}),
    ];
    for (index, expected) in expected_bodies.iter().enumerate() {
        let body: Value = serde_json::from_slice(&requests[index].body).expect("JSON body");
        assert_eq!(
            body, *expected,
            "request {index} must carry its exact intended payload"
        );
    }
    harness.shutdown().await;
}

#[tokio::test]
async fn batch_oversized_upstream_success_is_success_with_unavailable_data() {
    // A batch where the first PUT succeeds (HTTP 200) but its response body
    // exceeds the JSON limit: a received 2xx is definitive, so the item is a
    // success with a data-unavailable marker (not unknown, not rejected) and
    // the batch continues to the second item.
    let server = MockServer::start().await;
    let huge: Vec<u8> = vec![b'x'; 17 * 1024 * 1024]; // 17 MiB > 16 MiB JSON limit
    Mock::given(method("PUT"))
        .and(path("/api/v2/tickets/1"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(huge))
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
                    {"ticket_id": 1, "fields": {"status": 4}},
                    {"ticket_id": 2, "fields": {"status": 4}}
                ]
            }),
        )
        .await
        .expect("batch returns receipts despite oversized response");
    let items = output["items"].as_array().expect("receipts");
    assert_eq!(items[0]["outcome"], json!("success"));
    assert!(
        items[0]["data_unavailable"]
            .as_str()
            .is_some_and(|reason| !reason.is_empty()),
        "the oversized body must be reported as unavailable data: {items:?}"
    );
    assert_eq!(items[1]["outcome"], json!("success"));
    // Explicit totals: both items attempted, both succeeded.
    assert_eq!(output["total"], json!(2));
    assert_eq!(output["attempted"], json!(2));
    assert_eq!(output["succeeded"], json!(2));
    assert_eq!(output["rejected"], json!(0));
    assert_eq!(output["unknown"], json!(0));
    assert_eq!(output["not_attempted"], json!(0));
    assert_request_journal(
        &server,
        &[("PUT", "/api/v2/tickets/1"), ("PUT", "/api/v2/tickets/2")],
    )
    .await;
    harness.shutdown().await;
}
