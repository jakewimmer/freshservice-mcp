//! Transport-level tests for custom-portal discovery against a controlled
//! TLS peer: the single anonymous GET, its exact shape, hostile responses,
//! and the total deadline.

mod common;

use std::time::{Duration, Instant};

use tokio::net::TcpStream;

use common::{
    generate_ca, generate_chain, generate_leaf_with_ca, spawn_stalling_tls_peer,
    spawn_tls_handshake_stalling_peer, spawn_tls_peer,
};
use freshservice_mcp::error::Error;
use freshservice_mcp::portal_discovery::{
    DISCOVERY_DEADLINE, LOGIN_PATH, resolve_custom_portal_pinned,
};

const PORTAL_HOST: &str = "portal.example.test";
const ORG: &str = "org";
const TENANT: &str = "mycompany";
const TENANT_HOST: &str = "mycompany.freshservice.com";

/// The documented redirect Location: one org label under myfreshworks.com on
/// /oauth/authorize, with the three matching tenant hints.
fn documented_location() -> String {
    format!(
        "https://{ORG}.myfreshworks.com/oauth/authorize?client_id=abc&response_type=code&\
         target_portal=https%3A%2F%2F{TENANT}.freshservice.com%2F&hd={TENANT}&\
         redirect_uri=https%3A%2F%2F{TENANT}.freshservice.com%2Ffreshid%2Fauthorize_callback"
    )
}

fn response(head: &str) -> Vec<u8> {
    format!("{head}\r\nContent-Length: 0\r\n\r\n").into_bytes()
}

#[tokio::test]
async fn anonymous_portal_transport_proves_one_clean_get() {
    let (ca_der, leaf_key, leaf_cert) = generate_chain(PORTAL_HOST);
    let (peer, task) = spawn_tls_peer(
        &ca_der,
        leaf_key,
        leaf_cert,
        response(&format!(
            "HTTP/1.1 302 Found\r\nLocation: {}",
            documented_location()
        )),
    )
    .await;
    let pinned = vec![peer.addr];
    let tenant = resolve_custom_portal_pinned(PORTAL_HOST, &pinned, Some(ca_der.as_ref()))
        .await
        .expect("discovery resolves the documented redirect");
    assert_eq!(tenant, TENANT_HOST);
    let requests = peer.requests();
    assert_eq!(
        requests.len(),
        1,
        "exactly one discovery request: {requests:?}"
    );
    let request = &requests[0];
    assert_eq!(request.method, "GET", "the discovery request is a GET");
    assert_eq!(request.path, LOGIN_PATH, "the fixed login path only");
    assert_eq!(request.host_header.as_deref(), Some(PORTAL_HOST));
    assert!(!request.authorization_present, "discovery is anonymous");
    assert!(!request.cookie_present, "discovery sends no cookies");
    assert!(
        common::anonymous_get_headers_allowed(&request.headers),
        "discovery headers must satisfy the complete anonymous allowlist: {:?}",
        request.headers
    );
    // The peer keeps accepting connections by design; end it explicitly.
    task.abort();
}

#[tokio::test]
async fn portal_transport_rejects_hostile_responses_without_following() {
    let (ca, ca_params, ca_key) = generate_ca();
    let cases: [(&str, Vec<u8>); 6] = [
        ("200-page", response("HTTP/1.1 200 OK")),
        ("404-page", response("HTTP/1.1 404 Not Found")),
        ("500-page", response("HTTP/1.1 500 Internal Server Error")),
        (
            "relative-location",
            response("HTTP/1.1 302 Found\r\nLocation: /oauth/authorize?x=1"),
        ),
        (
            "foreign-location",
            response("HTTP/1.1 302 Found\r\nLocation: https://org.evil.test/oauth/authorize?x=1"),
        ),
        (
            "duplicate-location-headers",
            response("HTTP/1.1 302 Found\r\nLocation: /a\r\nLocation: /b"),
        ),
    ];
    for (name, script) in cases {
        let (leaf_key, leaf_cert) = generate_leaf_with_ca(&ca_params, &ca_key, PORTAL_HOST);
        let (peer, task) = spawn_tls_peer(&ca, leaf_key, leaf_cert, script).await;
        let result =
            resolve_custom_portal_pinned(PORTAL_HOST, &[peer.addr], Some(ca.as_ref())).await;
        assert!(result.is_err(), "{name}: must be rejected");
        assert!(
            matches!(result, Err(Error::DestinationNotAllowed { .. })),
            "{name}: {result:?}"
        );
        let requests = peer.requests();
        assert_eq!(requests.len(), 1, "{name}: exactly one request");
        assert!(!requests[0].authorization_present, "{name}: anonymous");
        task.abort();
    }
}

#[tokio::test]
async fn portal_total_deadline_covers_response_header_stall_without_replay() {
    let (ca, ca_params, ca_key) = generate_ca();
    let (leaf_key, leaf_cert) = generate_leaf_with_ca(&ca_params, &ca_key, PORTAL_HOST);
    let (peer, task) = spawn_stalling_tls_peer(leaf_key, leaf_cert).await;
    let start = Instant::now();
    let result = resolve_custom_portal_pinned(PORTAL_HOST, &[peer.addr], Some(ca.as_ref())).await;
    let elapsed = start.elapsed();
    assert!(
        matches!(result, Err(Error::Timeout)),
        "a stalled peer must time out: {result:?}"
    );
    assert!(
        elapsed >= DISCOVERY_DEADLINE - Duration::from_millis(100),
        "the deadline must cover the whole operation: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(10),
        "no retry or reconnect after the deadline: {elapsed:?}"
    );
    peer.stop_and_drain().await;
    assert_eq!(peer.connections(), 1, "exactly one accepted connection");
    assert_eq!(peer.requests().len(), 1, "exactly one request; no replay");
    task.abort();
}

#[tokio::test]
async fn response_header_stall_fixture_records_a_second_connection() {
    let (ca, ca_params, ca_key) = generate_ca();
    let (leaf_key, leaf_cert) = generate_leaf_with_ca(&ca_params, &ca_key, PORTAL_HOST);
    let (peer, task) = spawn_stalling_tls_peer(leaf_key, leaf_cert).await;
    let peer_addr = peer.addr;
    let ca_der = ca.to_vec();
    let discovery = tokio::spawn(async move {
        resolve_custom_portal_pinned(PORTAL_HOST, &[peer_addr], Some(&ca_der)).await
    });
    tokio::time::timeout(Duration::from_secs(2), async {
        while peer.requests().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the first request must reach the response-header stall");
    let _second_connection = TcpStream::connect(peer.addr)
        .await
        .expect("the second loopback connection reaches the stalled peer");

    peer.stop_and_drain().await;
    tokio::time::timeout(Duration::from_secs(2), async {
        while peer.connections() < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the fixture must record the deliberately opened second connection");
    // The counter increments on every accept; disabling second-connection
    // recording would leave it at 1 and this condition wait would time out.
    assert_eq!(peer.connections(), 2);
    discovery.abort();
    let _ = discovery.await;
    task.abort();
}

#[tokio::test]
async fn portal_total_deadline_covers_tls_handshake_stall_without_replay() {
    let (peer, task) = spawn_tls_handshake_stalling_peer().await;
    let start = Instant::now();
    let result = resolve_custom_portal_pinned(PORTAL_HOST, &[peer.addr], None).await;
    let elapsed = start.elapsed();
    assert!(
        matches!(result, Err(Error::Timeout)),
        "a stalled TLS handshake must time out: {result:?}"
    );
    assert!(
        elapsed >= DISCOVERY_DEADLINE - Duration::from_millis(100),
        "the deadline must cover the TLS handshake: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(10),
        "no retry or reconnect after the deadline: {elapsed:?}"
    );
    peer.stop_and_drain().await;
    assert_eq!(peer.connections(), 1, "exactly one accepted connection");
    assert!(peer.requests().is_empty(), "TLS handshake never completed");
    task.abort();
}
