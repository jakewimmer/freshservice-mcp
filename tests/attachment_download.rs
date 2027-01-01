//! AC.5 download portion + AC.2 transport integrity for attachment
//! destinations at the transport seam: destination policy runs before any
//! transport use, the pinned address reaches the dialer, TLS peer identity is
//! verified against the original hostname under one shared trusted CA, no
//! tenant credentials ride on storage requests, and redirects are refused.
//! All values are synthetic.

mod common;

use common::{TlsPeer, generate_ca, generate_leaf_with_ca, spawn_tls_peer};
use freshservice_mcp::download::{fetch_storage, validate_storage_url};
use std::time::Duration;

const DEADLINE: Duration = Duration::from_secs(10);
const STORAGE_URL: &str = "https://s3.amazonaws.com/cdn.freshgenie.com/data/helpdesk/attachments/production/19852343/original/api_attach.png";

/// Serve `body` from a TLS peer presenting `leaf` material.
async fn serve_body(
    ca_der: &rustls::pki_types::CertificateDer<'static>,
    leaf_key_der: Vec<u8>,
    leaf_cert_der: rustls::pki_types::CertificateDer<'static>,
    body: &[u8],
) -> (TlsPeer, tokio::task::JoinHandle<()>) {
    let script = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    let mut script: Vec<u8> = script;
    script.extend_from_slice(body);
    spawn_tls_peer(ca_der, leaf_key_der, leaf_cert_der, script).await
}

#[tokio::test]
async fn pinned_storage_fetch_reaches_the_controlled_peer_without_credentials() {
    let (ca_der, ca_params, ca_key) = generate_ca();
    let (leaf_key, leaf_cert) = generate_leaf_with_ca(&ca_params, &ca_key, "s3.amazonaws.com");
    let body: &[u8] = &[
        0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0xDE, 0xAD, 0xBE, 0xEF,
    ];
    let (peer, peer_task) = serve_body(&ca_der, leaf_key, leaf_cert, body).await;
    let validated = validate_storage_url(STORAGE_URL).expect("policy passes before transport");
    let bytes = fetch_storage(
        validated,
        &[peer.addr],
        DEADLINE,
        1024 * 1024,
        Some(&ca_der),
    )
    .await
    .unwrap_or_else(|error| {
        panic!(
            "pinned fetch must succeed against the controlled peer: {error:?}; peer errors: {:?}",
            peer.errors()
        )
    });
    assert_eq!(bytes, body, "the exact staged bytes must round-trip");

    let requests = peer.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].path,
        "/cdn.freshgenie.com/data/helpdesk/attachments/production/19852343/original/api_attach.png"
    );
    assert!(
        !requests[0].authorization_present,
        "storage requests must never carry tenant credentials"
    );
    // The peer served the request; it keeps accepting by design, so the
    // test aborts it after the observations.
    let requests = peer.requests();
    assert_eq!(requests.len(), 1);
    peer_task.abort();
}

#[tokio::test]
async fn tls_peer_identity_is_verified_against_the_original_hostname() {
    // Paired evidence under ONE trusted CA: the matching-name leaf is served
    // successfully; the mismatching-name leaf (same CA, same pinned socket
    // setup) is refused. Only the peer identity differs, so the negative
    // result attributes to hostname verification, not fixture failure.
    let (ca_der, ca_params, ca_key) = generate_ca();

    // Positive control: matching identity, same CA.
    let (good_key, good_cert) = generate_leaf_with_ca(&ca_params, &ca_key, "s3.amazonaws.com");
    let body: &[u8] = b"identity-ok";
    let (good_peer, good_task) = serve_body(&ca_der, good_key, good_cert, body).await;
    let validated = validate_storage_url(STORAGE_URL).expect("policy passes");
    let bytes = fetch_storage(
        validated.clone(),
        &[good_peer.addr],
        DEADLINE,
        1024 * 1024,
        Some(&ca_der),
    )
    .await
    .unwrap_or_else(|error| {
        panic!(
            "the matching-name leaf must be accepted: {error:?}; peer errors: {:?}",
            good_peer.errors()
        )
    });
    assert_eq!(bytes, body);
    good_task.abort();

    // Negative: a leaf for another hostname signed by the SAME CA.
    let (bad_key, bad_cert) = generate_leaf_with_ca(&ca_params, &ca_key, "wrong.example.com");
    let (bad_peer, bad_task) = serve_body(&ca_der, bad_key, bad_cert, b"should-not-be-read").await;
    let outcome = fetch_storage(
        validated,
        &[bad_peer.addr],
        DEADLINE,
        1024 * 1024,
        Some(&ca_der),
    )
    .await;
    assert!(
        outcome.is_err(),
        "a certificate for another hostname must be refused: {outcome:?}"
    );
    // The peer observed the abandoned handshake (the task ends without
    // recording a request) — the failure happened during TLS verification.
    tokio::time::timeout(Duration::from_secs(5), bad_task)
        .await
        .expect("peer task completes")
        .expect("peer task did not panic");
    assert!(
        bad_peer.requests().is_empty(),
        "no HTTP request may be processed after an identity failure"
    );
}

#[tokio::test]
async fn storage_redirects_are_refused() {
    let (ca_der, ca_params, ca_key) = generate_ca();
    let (leaf_key, leaf_cert) = generate_leaf_with_ca(&ca_params, &ca_key, "s3.amazonaws.com");
    let script =
        b"HTTP/1.1 302 Found\r\nLocation: https://s3.amazonaws.com/elsewhere\r\nContent-Length: 0\r\n\r\n"
            .to_vec();
    let (peer, _peer_task) = spawn_tls_peer(&ca_der, leaf_key, leaf_cert, script).await;
    let validated = validate_storage_url(STORAGE_URL).expect("policy passes");
    let outcome = fetch_storage(
        validated,
        &[peer.addr],
        DEADLINE,
        1024 * 1024,
        Some(&ca_der),
    )
    .await;
    let error = match outcome {
        Err(error) => error,
        Ok(bytes) => panic!(
            "a redirect must be refused, but the fetch succeeded with {} bytes; peer errors: {:?}",
            bytes.len(),
            peer.errors()
        ),
    };
    assert!(
        matches!(
            error,
            freshservice_mcp::error::Error::UnexpectedRedirect { status: 302 }
        ),
        "expected UnexpectedRedirect(302), got {error:?}"
    );
    _peer_task.abort();
}
