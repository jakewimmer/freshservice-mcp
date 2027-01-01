//! Transport-level status/body decoupling (plan R2): a received 2xx status is
//! definitive success for mutations regardless of body quality; body
//! decode/limit/deadline problems surface as data-unavailable metadata, never
//! as operation failures that would misrepresent a confirmed write. A lost
//! response (no status received) stays a transport error so the receipt layer
//! can classify it as an unknown outcome.

mod common;

use std::time::Duration;

use common::{RawJournal, ResponseScript};
use freshservice_mcp::error::Error;
use freshservice_mcp::http::TenantClient;
use freshservice_mcp::limits::JSON_BODY_LIMIT;

const SHORT_DEADLINE: Duration = Duration::from_secs(1);
const LONG_DEADLINE: Duration = Duration::from_secs(5);

fn response(status_line: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut head = format!("{status_line}\r\n");
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    let mut bytes = head.into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

fn client(journal: &RawJournal, deadline: Duration) -> TenantClient {
    let base: reqwest::Url = format!("http://{}/api/v2", journal.addr)
        .parse()
        .expect("journal base parses");
    TenantClient::new_for_testing(base, "synthetic-key", deadline, JSON_BODY_LIMIT)
        .expect("client builds")
}

#[tokio::test]
async fn two_hundred_with_malformed_json_body_is_success_with_unavailable_data() {
    let mut journal = RawJournal::start(ResponseScript::Bytes(response(
        "HTTP/1.1 200 OK",
        &[("Content-Type", "application/json")],
        b"{not json at all",
    )));
    let client = client(&journal, LONG_DEADLINE);
    let api = client
        .send_json(
            reqwest::Method::POST,
            &["tickets"],
            &[],
            Some(&serde_json::json!({"status": 2})),
        )
        .await
        .expect("a received 2xx status is never a transport failure");
    assert_eq!(api.status, 200);
    assert!(
        api.value.is_none(),
        "no parsed data: {}",
        api.value.is_some()
    );
    assert!(
        api.data_unavailable.is_some(),
        "the malformed body must be reported as unavailable data"
    );
    assert_eq!(journal.requests().len(), 1, "exactly one dispatch");
    journal.abort();
}

#[tokio::test]
async fn two_zero_four_is_clean_success_without_data() {
    let mut journal = RawJournal::start(ResponseScript::Bytes(response(
        "HTTP/1.1 204 No Content",
        &[],
        b"",
    )));
    let client = client(&journal, LONG_DEADLINE);
    let api = client
        .send_json(reqwest::Method::DELETE, &["tickets", "7"], &[], None)
        .await
        .expect("204 is definitive success");
    assert_eq!(api.status, 204);
    assert!(api.value.is_none());
    assert!(
        api.data_unavailable.is_none(),
        "204 carries no body by design"
    );
    journal.abort();
}

#[tokio::test]
async fn two_hundred_with_oversized_body_reports_unavailable_data() {
    let big = vec![b'x'; JSON_BODY_LIMIT + 1024];
    let mut journal = RawJournal::start(ResponseScript::Bytes(response(
        "HTTP/1.1 200 OK",
        &[("Content-Type", "application/json")],
        &big,
    )));
    let client = client(&journal, LONG_DEADLINE);
    let api = client
        .send_json(
            reqwest::Method::POST,
            &["tickets"],
            &[],
            Some(&serde_json::json!({"status": 2})),
        )
        .await
        .expect("the 2xx status was received; the oversized body is a data problem");
    assert_eq!(api.status, 200);
    assert!(api.value.is_none());
    assert!(api.data_unavailable.is_some());
    journal.abort();
}

#[tokio::test]
async fn stalled_two_hundred_body_at_deadline_is_success_with_unavailable_data() {
    let mut journal = RawJournal::start(ResponseScript::Stall(response(
        "HTTP/1.1 200 OK",
        &[("Content-Type", "application/json")],
        b"{\"partial\"",
    )));
    let client = client(&journal, SHORT_DEADLINE);
    let api = client
        .send_json(
            reqwest::Method::POST,
            &["tickets"],
            &[],
            Some(&serde_json::json!({"status": 2})),
        )
        .await
        .expect("headers with 2xx arrived, so the write is confirmed");
    assert_eq!(api.status, 200);
    assert!(api.value.is_none());
    assert!(api.data_unavailable.is_some());
    journal.abort();
}

#[tokio::test]
async fn five_hundred_is_a_status_not_a_transport_error() {
    let mut journal = RawJournal::start(ResponseScript::Bytes(response(
        "HTTP/1.1 500 Internal Server Error",
        &[],
        b"boom",
    )));
    let client = client(&journal, LONG_DEADLINE);
    let api = client
        .send_json(
            reqwest::Method::POST,
            &["tickets"],
            &[],
            Some(&serde_json::json!({"status": 2})),
        )
        .await
        .expect("5xx is a status the receipt layer classifies as unknown");
    assert_eq!(api.status, 500);
    journal.abort();
}

#[tokio::test]
async fn lost_response_without_status_is_a_transport_error() {
    // Nothing listens on the port: the request cannot have been dispatched
    // and no status exists, so the transport failure stays an error for the
    // receipt layer to map to an unknown outcome.
    let base: reqwest::Url = "http://127.0.0.1:1/api/v2".parse().unwrap();
    let client =
        TenantClient::new_for_testing(base, "synthetic-key", LONG_DEADLINE, JSON_BODY_LIMIT)
            .expect("client builds");
    let outcome = client
        .send_json(
            reqwest::Method::POST,
            &["tickets"],
            &[],
            Some(&serde_json::json!({"status": 2})),
        )
        .await;
    assert!(
        matches!(outcome, Err(Error::Connect)),
        "no-status failures stay transport errors: {outcome:?}"
    );
}

#[tokio::test]
async fn pooling_enabled_negative_control_reuses_one_connection() {
    let body = b"{\"ok\":true}";
    let scripted = response(
        "HTTP/1.1 200 OK",
        &[
            ("Content-Type", "application/json"),
            ("Content-Length", "11"),
            ("Connection", "keep-alive"),
        ],
        body,
    );
    let mut journal = RawJournal::start(ResponseScript::KeepAlive(scripted));
    let base: reqwest::Url = format!("http://{}/api/v2", journal.addr)
        .parse()
        .expect("journal base parses");
    let client = TenantClient::new_for_testing_with_pool(
        base,
        "synthetic-key",
        LONG_DEADLINE,
        JSON_BODY_LIMIT,
    )
    .expect("pooling test client builds");
    for request in 1..=2 {
        let response = client
            .send_json(reqwest::Method::GET, &["tickets"], &[], None)
            .await
            .unwrap_or_else(|error| panic!("GET {request} completes: {error}"));
        assert_eq!(response.status, 200);
    }
    assert_eq!(
        journal.connections(),
        1,
        "pooling-enabled client reuses one socket"
    );
    assert_eq!(journal.requests().len(), 2, "fixture parses both requests");
    journal.abort();
}

#[tokio::test]
async fn requests_never_reuse_pooled_connections() {
    // Write-replay safety: reqwest retries protocol NACKs by default, and
    // hyper-util's legacy client replays a request that was canceled before
    // its response on a REUSED pooled connection — including POST/PUT/PATCH/
    // DELETE, which no receipt layer can distinguish from a fresh dispatch.
    // The client therefore holds no idle connections: every request dials
    // its own connection, removing the reused-connection path the replay
    // rides on (a practical mitigation, not a formal transport guarantee).
    // The KeepAlive script answers with server-side keep-alive and parses
    // repeated requests per connection: a pooling client would send its
    // second request on connection 1, so the CONNECTION count (not the
    // request count) is what detects reuse.
    let body = b"{\"ok\":true}";
    let mut head = String::from("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n");
    head.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    let mut scripted = head.into_bytes();
    scripted.extend_from_slice(body);
    let mut journal = RawJournal::start(ResponseScript::KeepAlive(scripted));
    let client = client(&journal, LONG_DEADLINE);
    for attempt in 1..=2 {
        let api = client
            .send_json(
                reqwest::Method::POST,
                &["tickets"],
                &[],
                Some(&serde_json::json!({"status": 2})),
            )
            .await
            .unwrap_or_else(|e| panic!("request {attempt} must complete: {e}"));
        assert_eq!(api.status, 200, "request {attempt}");
    }
    assert_eq!(journal.requests().len(), 2, "both requests recorded");
    assert_eq!(
        journal.connections(),
        2,
        "each request must dial a fresh connection: with idle pooling \
         enabled the negative control proves this fixture completes both \
         requests on ONE connection, so this assertion detects removal of \
         the pool safeguard"
    );
    journal.abort();
}
