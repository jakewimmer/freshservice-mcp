//! AC.5 endpoint-level download round trips through the real
//! ticket_attachment_download tool: verified parentage before any byte
//! fetch, tenant-route-first for ticket files, validated redirect targets,
//! credential-free storage requests, parent-mismatch refusals, and file and
//! inline output modes. All fixtures are synthetic.

mod common;

use common::{ToolHarness, assert_request_journal, generate_chain, spawn_tls_peer};
use freshservice_mcp::config::Config;
use rmcp::model::JsonObject;
use serde_json::{Value, json};
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const SYNTHETIC_DOMAIN: &str = "synthetic-tenant.freshservice.com";

fn config() -> Config {
    Config::from_sources(
        Some(SYNTHETIC_DOMAIN),
        Some("synthetic-key"),
        Some("tickets"),
        None,
        None,
        None,
    )
    .expect("synthetic config")
}

const STORAGE_PREFIX: &str =
    "https://s3.amazonaws.com/cdn.freshgenie.com/data/helpdesk/attachments/production/";

async fn download(harness: &ToolHarness, arguments: Value) -> Result<Value, String> {
    let params = rmcp::model::CallToolRequestParams::new("ticket_attachment_download".to_owned())
        .with_arguments(
            arguments
                .as_object()
                .cloned()
                .map(JsonObject::from_iter)
                .unwrap_or_default(),
        );
    let result = harness
        .client
        .call_tool(params)
        .await
        .map_err(|e| e.to_string())?;
    let text = result
        .content
        .first()
        .map(|block| block.as_text().map(|t| t.text.clone()))
        .unwrap_or(None);
    if result.is_error == Some(true) {
        return Err(text.expect("error text"));
    }
    Ok(serde_json::from_str(&text.expect("text")).expect("JSON"))
}

#[tokio::test]
async fn ticket_file_uses_the_documented_tenant_route_then_exchange() {
    let server = MockServer::start().await;
    let body: &[u8] = b"synthetic ticket file bytes";
    // Metadata carries a storage URL, but ticket files must still go through
    // the documented authenticated route.
    Mock::given(method("GET"))
        .and(path("/api/v2/tickets/11"))
        .and(query_param("include", "ticket_attachments"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "ticket": {"id": 11, "attachments": [
                {"id": 77, "name": "evidence.bin", "size": body.len(),
                 "content_type": "application/octet-stream",
                 "attachment_url": format!("{STORAGE_PREFIX}77/original/evidence.bin")}
            ]}
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v2/attachments/77"))
        .respond_with(
            ResponseTemplate::new(200)
                .append_header("Content-Type", "application/octet-stream")
                .set_body_bytes(body.to_vec()),
        )
        .expect(1)
        .mount(&server)
        .await;

    let (ca_der, leaf_key, leaf_cert) = generate_chain("s3.amazonaws.com");
    let (peer, _peer_task) = spawn_tls_peer(
        &ca_der,
        leaf_key,
        leaf_cert,
        b"HTTP/1.1 500 Unreachable\r\nContent-Length: 0\r\n\r\n".to_vec(),
    )
    .await;
    let base: reqwest::Url = format!("{}/api/v2", server.uri()).parse().unwrap();
    let harness =
        common::spawn_tool_harness(&config(), base, Some((peer.addr, ca_der.as_ref().to_vec())))
            .await;

    let output = download(&harness, json!({"ticket_id": 11, "attachment_id": 77}))
        .await
        .expect("ticket file download succeeds");
    assert_eq!(output["mode"], json!("file"));
    let path = output["file"]["path"].as_str().expect("path");
    let written = std::fs::read(path).expect("published bytes");
    assert_eq!(written, body, "the exact bytes must land in the exchange");

    // Complete journal: parentage first, then the tenant route. The storage
    // peer must never be contacted for a ticket file served directly.
    assert_request_journal(
        &server,
        &[
            ("GET", "/api/v2/tickets/11"),
            ("GET", "/api/v2/attachments/77"),
        ],
    )
    .await;
    assert!(
        peer.requests().is_empty(),
        "no storage request for a direct 200"
    );
    harness.shutdown().await;
}

#[tokio::test]
async fn tenant_redirect_is_validated_then_fetched_without_credentials() {
    let server = MockServer::start().await;
    let body: &[u8] = b"redirected attachment body";
    Mock::given(method("GET"))
        .and(path("/api/v2/tickets/12"))
        .and(query_param("include", "ticket_attachments"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "ticket": {"id": 12, "attachments": [
                {"id": 88, "name": "report.pdf", "size": body.len(),
                 "content_type": "application/pdf"}
            ]}
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v2/attachments/88"))
        .respond_with(ResponseTemplate::new(302).append_header(
            "Location",
            format!("{STORAGE_PREFIX}88/original/report.pdf?X-Amz-Signature=abc"),
        ))
        .expect(1)
        .mount(&server)
        .await;

    let (ca_der, leaf_key, leaf_cert) = generate_chain("s3.amazonaws.com");
    let script = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/pdf\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    let mut script = script;
    script.extend_from_slice(body);
    let (peer, _peer_task) = spawn_tls_peer(&ca_der, leaf_key, leaf_cert, script).await;
    let base: reqwest::Url = format!("{}/api/v2", server.uri()).parse().unwrap();
    let harness =
        common::spawn_tool_harness(&config(), base, Some((peer.addr, ca_der.as_ref().to_vec())))
            .await;

    let output = download(&harness, json!({"ticket_id": 12, "attachment_id": 88}))
        .await
        .expect("redirected download succeeds");
    assert_eq!(output["mode"], json!("file"));
    let written =
        std::fs::read(output["file"]["path"].as_str().expect("path")).expect("published bytes");
    assert_eq!(written, body);

    // The storage request carried no tenant credentials and hit the exact
    // validated object path.
    let requests = peer.requests();
    assert_eq!(requests.len(), 1, "exactly one storage fetch");
    let recorded = requests[0].clone();
    assert_eq!(
        recorded.path,
        "/cdn.freshgenie.com/data/helpdesk/attachments/production/88/original/report.pdf?X-Amz-Signature=abc"
    );
    assert!(
        !recorded.authorization_present,
        "storage fetch must be credential-free"
    );
    assert_request_journal(
        &server,
        &[
            ("GET", "/api/v2/tickets/12"),
            ("GET", "/api/v2/attachments/88"),
        ],
    )
    .await;
    harness.shutdown().await;
}

#[tokio::test]
async fn tenant_redirect_to_a_disallowed_destination_fetches_nothing() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v2/tickets/13"))
        .and(query_param("include", "ticket_attachments"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "ticket": {"id": 13, "attachments": [
                {"id": 99, "name": "evil.bin", "size": 4, "content_type": "application/octet-stream"}
            ]}
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v2/attachments/99"))
        .respond_with(ResponseTemplate::new(302).append_header(
            "Location",
            "https://evil.test/cdn.freshgenie.com/data/helpdesk/attachments/production/1/x",
        ))
        .expect(1)
        .mount(&server)
        .await;

    let (ca_der, leaf_key, leaf_cert) = generate_chain("s3.amazonaws.com");
    let (peer, _peer_task) = spawn_tls_peer(
        &ca_der,
        leaf_key,
        leaf_cert,
        b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nplanted!!".to_vec(),
    )
    .await;
    let base: reqwest::Url = format!("{}/api/v2", server.uri()).parse().unwrap();
    let harness =
        common::spawn_tool_harness(&config(), base, Some((peer.addr, ca_der.as_ref().to_vec())))
            .await;

    let outcome = download(&harness, json!({"ticket_id": 13, "attachment_id": 99})).await;
    let error = outcome.expect_err("a disallowed redirect target must be refused");
    assert!(error.contains("not allowed"), "{error}");
    // Zero bytes were fetched from anywhere.
    assert!(
        peer.requests().is_empty(),
        "the storage peer must receive nothing for a disallowed target"
    );
    assert_request_journal(
        &server,
        &[
            ("GET", "/api/v2/tickets/13"),
            ("GET", "/api/v2/attachments/99"),
        ],
    )
    .await;
    harness.shutdown().await;
}

#[tokio::test]
async fn conversation_file_uses_verified_metadata_url_and_enforces_parentage() {
    let server = MockServer::start().await;
    let body: &[u8] = b"conversation attachment";
    let conversation_with_attachment = json!({
        "id": 5, "private": true, "body": "<p>n</p>", "body_text": "n",
        "attachments": [
            {"id": 66, "name": "note-file.txt", "size": body.len(),
             "content_type": "text/plain",
             "attachment_url": format!("{STORAGE_PREFIX}66/original/note-file.txt")}
        ]
    });
    Mock::given(method("GET"))
        .and(path("/api/v2/tickets/14/conversations"))
        .and(query_param("page", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "conversations": [conversation_with_attachment]
        })))
        .expect(3)
        .mount(&server)
        .await;

    let (ca_der, leaf_key, leaf_cert) = generate_chain("s3.amazonaws.com");
    let script = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    let mut script = script;
    script.extend_from_slice(body);
    let (peer, _peer_task) = spawn_tls_peer(&ca_der, leaf_key, leaf_cert, script).await;
    let base: reqwest::Url = format!("{}/api/v2", server.uri()).parse().unwrap();
    let harness =
        common::spawn_tool_harness(&config(), base, Some((peer.addr, ca_der.as_ref().to_vec())))
            .await;

    // Happy path: right conversation, right attachment.
    let output = download(
        &harness,
        json!({"ticket_id": 14, "attachment_id": 66, "conversation_id": 5}),
    )
    .await
    .expect("conversation download succeeds");
    let written =
        std::fs::read(output["file"]["path"].as_str().expect("path")).expect("published bytes");
    assert_eq!(written, body);
    let requests = peer.requests();
    assert_eq!(requests.len(), 1, "exactly one storage fetch");
    assert!(!requests[0].authorization_present);

    // Wrong conversation: the attachment ID exists on a DIFFERENT
    // conversation of the same ticket — must be refused with no byte fetch.
    let outcome = download(
        &harness,
        json!({"ticket_id": 14, "attachment_id": 66, "conversation_id": 6}),
    )
    .await;
    let error = outcome.expect_err("mismatched conversation must be refused");
    assert!(error.contains("404"), "{error}");

    // Right conversation, wrong attachment ID.
    let outcome = download(
        &harness,
        json!({"ticket_id": 14, "attachment_id": 67, "conversation_id": 5}),
    )
    .await;
    let error = outcome.expect_err("mismatched attachment must be refused");
    assert!(error.contains("404"), "{error}");

    // Only the initial metadata page ever left for the tenant; the storage
    // peer served exactly one successful fetch (the happy path).
    assert_request_journal(
        &server,
        &[
            ("GET", "/api/v2/tickets/14/conversations"),
            ("GET", "/api/v2/tickets/14/conversations"),
            ("GET", "/api/v2/tickets/14/conversations"),
        ],
    )
    .await;
    harness.shutdown().await;
}

#[tokio::test]
async fn inline_mode_round_trips_small_files_and_refuses_oversized() {
    let server = MockServer::start().await;
    let body: &[u8] = b"tiny";
    Mock::given(method("GET"))
        .and(path("/api/v2/tickets/15"))
        .and(query_param("include", "ticket_attachments"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "ticket": {"id": 15, "attachments": [
                {"id": 71, "name": "tiny.txt", "size": body.len(), "content_type": "text/plain"}
            ]}
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v2/attachments/71"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body.to_vec()))
        .expect(1)
        .mount(&server)
        .await;
    // An oversized attachment for the inline refusal path (base64 of 20000
    // bytes exceeds the 16384-byte minimum budget).
    let big: Vec<u8> = vec![b'x'; 20_000];
    Mock::given(method("GET"))
        .and(path("/api/v2/tickets/16"))
        .and(query_param("include", "ticket_attachments"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "ticket": {"id": 16, "attachments": [
                {"id": 72, "name": "big.bin", "size": big.len(), "content_type": "application/octet-stream"}
            ]}
        })))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v2/attachments/72"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(big.clone()))
        .expect(1)
        .mount(&server)
        .await;

    let base: reqwest::Url = format!("{}/api/v2", server.uri()).parse().unwrap();
    let tiny_budget = Config::from_sources(
        Some(SYNTHETIC_DOMAIN),
        Some("synthetic-key"),
        Some("tickets"),
        None,
        None,
        Some("16384"),
    )
    .expect("tiny budget config");
    let harness = common::spawn_tool_harness(&tiny_budget, base, None).await;

    // Inline happy path.
    let inline = download(
        &harness,
        json!({"ticket_id": 15, "attachment_id": 71, "mode": "inline"}),
    )
    .await
    .expect("inline succeeds");
    assert_eq!(inline["mode"], json!("inline"));
    use base64::Engine as _;
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(inline["content_base64"].as_str().expect("b64"))
            .expect("decode"),
        body
    );

    // File mode always works regardless of size.
    let file = download(&harness, json!({"ticket_id": 16, "attachment_id": 72}))
        .await
        .expect("file mode succeeds");
    assert_eq!(file["mode"], json!("file"));
    let written = std::fs::read(file["file"]["path"].as_str().expect("path")).expect("bytes");
    assert_eq!(written.len(), big.len());

    // Inline for the oversized attachment is refused with actionable
    // guidance before any encoding is attempted.
    let outcome = download(
        &harness,
        json!({"ticket_id": 16, "attachment_id": 72, "mode": "inline"}),
    )
    .await;
    let error = outcome.expect_err("oversized inline must be refused");
    assert!(
        error.contains("inline") && error.contains("file"),
        "{error}"
    );

    assert_request_journal(
        &server,
        &[
            ("GET", "/api/v2/tickets/15"),
            ("GET", "/api/v2/attachments/71"),
            ("GET", "/api/v2/tickets/16"),
            ("GET", "/api/v2/attachments/72"),
            // The oversized inline attempt resolves metadata, refuses on the
            // verified size before any byte fetch, and never re-fetches.
            ("GET", "/api/v2/tickets/16"),
        ],
    )
    .await;
    harness.shutdown().await;
}

#[tokio::test]
async fn conversation_parentage_resolves_across_pages_and_mismatches_fetch_nothing() {
    let server = MockServer::start().await;
    let body: &[u8] = b"page two attachment";
    // Page 1 is a FULL page (100 conversations, none matching), so the
    // parentage walk must continue to page 2 to find the target.
    let page_one: Vec<Value> = (0..100)
        .map(|i| json!({"id": 1000 + i, "private": true, "body_text": "filler"}))
        .collect();
    Mock::given(method("GET"))
        .and(path("/api/v2/tickets/20/conversations"))
        .and(query_param("page", "1"))
        .and(query_param("per_page", "100"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "conversations": page_one
        })))
        .expect(3)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v2/tickets/20/conversations"))
        .and(query_param("page", "2"))
        .and(query_param("per_page", "100"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "conversations": [
                {"id": 5, "private": true, "body_text": "target",
                 "attachments": [
                    {"id": 66, "name": "page-two.txt", "size": body.len(),
                     "content_type": "text/plain",
                     "attachment_url": format!("{STORAGE_PREFIX}66/original/page-two.txt")}
                 ]}
            ]
        })))
        .expect(3)
        .mount(&server)
        .await;

    let (ca_der, leaf_key, leaf_cert) = generate_chain("s3.amazonaws.com");
    let script = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    let mut script = script;
    script.extend_from_slice(body);
    let (peer, _peer_task) = spawn_tls_peer(&ca_der, leaf_key, leaf_cert, script).await;
    let base: reqwest::Url = format!("{}/api/v2", server.uri()).parse().unwrap();
    let harness =
        common::spawn_tool_harness(&config(), base, Some((peer.addr, ca_der.as_ref().to_vec())))
            .await;

    // Happy path across pages.
    let output = download(
        &harness,
        json!({"ticket_id": 20, "attachment_id": 66, "conversation_id": 5}),
    )
    .await
    .expect("page-two download succeeds");
    let written = std::fs::read(output["file"]["path"].as_str().expect("path")).expect("bytes");
    assert_eq!(written, body);

    // Both mismatches resolve parentage (two more conversation page pairs)
    // and must not fetch any bytes from storage.
    let fetches_before = peer.requests().len();
    for arguments in [
        json!({"ticket_id": 20, "attachment_id": 66, "conversation_id": 6}),
        json!({"ticket_id": 20, "attachment_id": 67, "conversation_id": 5}),
    ] {
        let outcome = download(&harness, arguments).await;
        let error = outcome.expect_err("mismatch must be refused");
        assert!(error.contains("404"), "{error}");
    }
    assert_eq!(
        peer.requests().len(),
        fetches_before,
        "mismatched parentage must never fetch bytes from storage"
    );

    // Metadata journal: page 1 + page 2 for the happy path, then page 1 +
    // page 2 for each mismatch walk.
    assert_request_journal(
        &server,
        &[
            ("GET", "/api/v2/tickets/20/conversations"),
            ("GET", "/api/v2/tickets/20/conversations"),
            ("GET", "/api/v2/tickets/20/conversations"),
            ("GET", "/api/v2/tickets/20/conversations"),
            ("GET", "/api/v2/tickets/20/conversations"),
            ("GET", "/api/v2/tickets/20/conversations"),
        ],
    )
    .await;
    harness.shutdown().await;
}
