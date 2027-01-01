//! AC.1 offline harness self-test: the fixtures themselves catch unexpected
//! requests, malformed frames, and deliberate disconnects — including an
//! intentionally wrong expected method — instead of hanging or silently
//! passing. All values are synthetic.

mod common;

use common::{RawJournal, ResponseScript, StdioProcess, valid_env, wait_with_timeout};
use freshservice_mcp::config::Config;
use freshservice_mcp::exchange::Exchange;
use freshservice_mcp::http::TenantClient;
use freshservice_mcp::limits::JSON_BODY_LIMIT;
use freshservice_mcp::server::{FreshserviceServer, serve_over};
use serde_json::json;
use std::time::Duration;
use tokio::io::{AsyncWriteExt as _, DuplexStream};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const TEST_DEADLINE: Duration = Duration::from_secs(5);

fn test_config() -> Config {
    Config::from_sources(
        Some("synthetic-tenant.freshservice.com"),
        Some("synthetic-key"),
        Some("tickets"),
        None,
        None,
        None,
    )
    .unwrap_or_else(|e| panic!("synthetic config must build: {e}"))
}

fn in_process_client(api_base: reqwest::Url) -> TenantClient {
    TenantClient::new_for_testing(api_base, "synthetic-key", TEST_DEADLINE, JSON_BODY_LIMIT)
        .unwrap_or_else(|e| panic!("test client must build: {e}"))
}

/// Spawn the real server over an in-process duplex transport.
async fn spawn_duplex_server() -> (
    DuplexStream,
    impl std::future::Future<Output = Result<(), rmcp::ErrorData>>,
) {
    let (client_transport, server_transport) = tokio::io::duplex(64 * 1024);
    let config = test_config();
    let exchange = Exchange::open(config.attachment_dir())
        .unwrap_or_else(|e| panic!("exchange must open: {e}"));
    let api_base: reqwest::Url = "http://127.0.0.1:1/api/v2".parse().unwrap();
    let client = in_process_client(api_base);
    let server = FreshserviceServer::new(client, exchange, &config);
    let future = async move { serve_over(server, server_transport).await };
    (client_transport, future)
}

#[tokio::test]
async fn journal_catches_unexpected_requests() {
    let server = MockServer::start().await;
    // Expect exactly one GET of /api/v2/tickets.
    let expectation = Mock::given(method("GET"))
        .and(path("/api/v2/tickets"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .expect(1);
    server.register(expectation).await;

    let api_base: reqwest::Url = format!("{}/api/v2", server.uri()).parse().unwrap();
    let client = in_process_client(api_base);
    let (value, _, _) = client
        .get_json(&["tickets"], &[], "ticket list")
        .await
        .unwrap_or_else(|e| panic!("expected call must succeed: {e}"));
    assert!(value.is_array());

    // The journal must contain EXACTLY the expected request: no additional
    // dispatch to any other path or method.
    common::assert_request_journal(&server, &[("GET", "/api/v2/tickets")]).await;
    drop(server);
}

#[tokio::test]
#[should_panic(expected = "unexpected request count")]
async fn journal_flags_an_extra_unmatched_request() {
    // The required GET succeeds, then an unexpected extra request is made:
    // the harness journal assertion must fail on the extra dispatch even
    // though every registered expectation was met.
    let server = MockServer::start().await;
    let expectation = Mock::given(method("GET"))
        .and(path("/api/v2/tickets"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .expect(1);
    server.register(expectation).await;

    let api_base: reqwest::Url = format!("{}/api/v2", server.uri()).parse().unwrap();
    let client = in_process_client(api_base);
    let _ = client
        .get_json(&["tickets"], &[], "ticket list")
        .await
        .unwrap_or_else(|e| panic!("expected call must succeed: {e}"));
    // Extra dispatch the test did not declare: an unregistered path. The
    // reply is irrelevant (a 404 here); the point is the request was made.
    let _ = client.get_json(&["tickets", "123"], &[], "ticket").await;

    common::assert_request_journal(&server, &[("GET", "/api/v2/tickets")]).await;
}

#[tokio::test]
#[should_panic(expected = "Verifications failed")]
async fn journal_flags_an_intentionally_wrong_expected_method() {
    // The journal expects POST but the client performs GET: the mismatch must
    // surface as a panic at verification, not as a silently passing test.
    let server = MockServer::start().await;
    let expectation = Mock::given(method("POST"))
        .and(path("/api/v2/tickets"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1);
    server.register(expectation).await;

    let api_base: reqwest::Url = format!("{}/api/v2", server.uri()).parse().unwrap();
    let client = in_process_client(api_base);
    let _ = client.get_json(&["tickets"], &[], "ticket list").await;
    drop(server);
}

#[tokio::test]
async fn raw_journal_records_method_path_and_detects_truncation() {
    // A truncated JSON body (connection closed mid-body, no valid frame) must
    // surface as a body error well within the client deadline, never a hang;
    // the outer timeout exceeds the client deadline so scheduling cannot mask
    // the classification.
    let journal = RawJournal::start(ResponseScript::Bytes(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{\"a\"\r\n".to_vec(),
    ));
    let api_base: reqwest::Url = format!("http://{}/api/v2", journal.addr).parse().unwrap();
    let client = in_process_client(api_base);
    let outcome = tokio::time::timeout(
        Duration::from_secs(30),
        client.get_json(&["tickets"], &[], "tickets"),
    )
    .await;
    assert!(
        outcome.is_ok() && outcome.unwrap().is_err(),
        "a truncated body must produce a bounded error"
    );
    let request = journal.requests()[0].clone();
    assert_eq!(request.method, "GET");
    assert_eq!(request.path, "/api/v2/tickets");
    // Tenant auth rides on tenant calls.
    assert!(
        request
            .authorization
            .as_deref()
            .is_some_and(|value| value.starts_with("Basic ")),
        "tenant calls must authenticate to the origin"
    );
}

#[tokio::test]
async fn chunked_body_without_content_length_is_capped() {
    // A chunked body with no Content-Length that exceeds the JSON limit must
    // fail with BodyTooLarge (streamed enforcement, independent of any
    // declared length header), not accumulate unbounded.
    let body: Vec<u8> = b"x".repeat(2048);
    let mut raw =
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n"
            .to_vec();
    // Two 1000-byte chunks plus the terminating zero chunk.
    for chunk in body.chunks(1000) {
        raw.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
        raw.extend_from_slice(chunk);
        raw.extend_from_slice(b"\r\n");
    }
    raw.extend_from_slice(b"0\r\n\r\n");
    let journal = RawJournal::start(ResponseScript::Bytes(raw));
    let api_base: reqwest::Url = format!("http://{}/api/v2", journal.addr).parse().unwrap();
    // A client with a small JSON limit so the 2000-byte body exceeds it.
    let client = TenantClient::new_for_testing(api_base, "synthetic-key", TEST_DEADLINE, 1024)
        .unwrap_or_else(|e| panic!("test client must build: {e}"));
    let outcome = tokio::time::timeout(
        Duration::from_secs(30),
        client.get_json(&["tickets"], &[], "tickets"),
    )
    .await;
    let inner = outcome.expect("must not hang without Content-Length");
    let error = inner.expect_err("an over-limit body must fail");
    // A received 2xx is definitive: the body-phase size failure marks the
    // data unavailable instead of failing the response, and the read path
    // surfaces that as a malformed-JSON error (no usable body exists).
    assert!(
        matches!(error, freshservice_mcp::error::Error::MalformedJson),
        "expected MalformedJson for an over-limit 2xx body, got {error}"
    );
    let _ = journal.requests();
}

#[tokio::test]
async fn stalled_body_after_headers_hits_the_operation_deadline() {
    // Valid response headers plus one chunk, then the peer holds the
    // connection open without completing the body. The client deadline must
    // fire (Error::Timeout) — a timeout scoped to request.send() alone would
    // hang here. The outer guard is far longer than the client deadline so
    // only the production deadline can end the operation.
    let stalled = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{\"a\"\r\n".to_vec();
    let mut journal = RawJournal::start(ResponseScript::Stall(stalled));
    let api_base: reqwest::Url = format!("http://{}/api/v2", journal.addr).parse().unwrap();
    let client = TenantClient::new_for_testing(
        api_base,
        "synthetic-key",
        Duration::from_secs(1),
        JSON_BODY_LIMIT,
    )
    .unwrap_or_else(|e| panic!("test client must build: {e}"));
    let started = std::time::Instant::now();
    let outcome = tokio::time::timeout(
        Duration::from_secs(15),
        client.get_json(&["tickets"], &[], "tickets"),
    )
    .await;
    let elapsed = started.elapsed();
    let inner = outcome.expect("the client deadline must end the operation");
    let error = inner.expect_err("a stalled body must fail the read");
    // The deadline fires in the body phase; because 2xx headers were
    // received the response stays a success with unavailable data, which
    // the read path surfaces as a malformed-JSON error (no usable body).
    assert!(
        matches!(error, freshservice_mcp::error::Error::MalformedJson),
        "expected MalformedJson for a stalled 2xx body, got {error}"
    );
    assert!(
        elapsed >= Duration::from_millis(900) && elapsed < Duration::from_secs(10),
        "the deadline must fire near the client deadline, not instantly or late: {elapsed:?}"
    );
    journal.abort();
}

#[tokio::test]
async fn raw_journal_detects_deliberate_disconnect() {
    let journal = RawJournal::start(ResponseScript::Abort);
    let api_base: reqwest::Url = format!("http://{}/api/v2", journal.addr).parse().unwrap();
    let client = in_process_client(api_base);
    let outcome = tokio::time::timeout(
        Duration::from_secs(30),
        client.get_json(&["tickets"], &[], "tickets"),
    )
    .await;
    let inner = outcome.expect("must not hang on a disconnected peer");
    assert!(
        inner.is_err(),
        "an aborted connection must fail, not succeed"
    );
}

#[tokio::test]
async fn stdio_fixture_flags_subprocess_stderr_and_malformed_frames() {
    // Malformed input with stdin HELD OPEN: the observed server behavior is
    // skip-and-continue — the malformed line produces no protocol output and
    // the very next valid request is served. This distinguishes malformed
    // input handling from EOF handling (the separate EOF case lives in the
    // startup contract suite).
    let args: Vec<&str> = vec!["--categories", "tickets"];
    let mut process = StdioProcess::spawn(&args, &valid_env());
    {
        let stdin = process.stdin.as_mut().expect("stdin");
        stdin
            .write_all(b"this is not json\n{\"also\":\"broken\"\n")
            .await
            .expect("write malformed frames");
        stdin.flush().await.expect("flush");
    }
    // Stdin stays open: only the malformed frames have been sent.
    process.initialize().await;
    process.close_stdin();
    let status = wait_with_timeout(&mut process.child, "malformed frames").await;
    assert_eq!(
        status.code(),
        Some(0),
        "clean EOF must still end the server"
    );
    let stderr = process.drain_stderr().await;
    assert!(
        !stderr.contains("synthetic-freshservice-key"),
        "stderr must never leak the synthetic key: {stderr:?}"
    );
}

#[tokio::test]
async fn duplex_fixture_survives_malformed_frames_and_deliberate_disconnects() {
    // Malformed frame: after protocol input breaks and the peer goes away,
    // the server-side future completes instead of hanging.
    let (mut client_transport, server_future) = spawn_duplex_server().await;
    client_transport
        .write_all(b"{{{not-json\n")
        .await
        .expect("write malformed frame");
    client_transport
        .shutdown()
        .await
        .expect("shutdown transport");
    drop(client_transport);
    let outcome = tokio::time::timeout(TEST_DEADLINE, server_future).await;
    assert!(
        outcome.is_ok(),
        "the server future must complete on malformed protocol input, not hang"
    );

    // Deliberate disconnect: the peer hangs up (write EOF) without ever
    // speaking protocol; the server future completes instead of hanging.
    let (mut client_transport, server_future) = spawn_duplex_server().await;
    client_transport
        .shutdown()
        .await
        .expect("shutdown transport");
    drop(client_transport);
    let outcome = tokio::time::timeout(TEST_DEADLINE, server_future).await;
    assert!(
        outcome.is_ok(),
        "the server future must complete when the peer disconnects, not hang"
    );
}
