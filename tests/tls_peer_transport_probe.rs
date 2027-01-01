//! Transport probe for the controlled TLS peer: isolates where a client-side
//! Connect failure comes from — plain TCP reachability, a raw rustls
//! handshake, or reqwest's root-store handling on a pinned address. Each
//! layer builds the same peer fixture the download and discovery tests use.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{generate_chain, spawn_tls_peer};
use freshservice_mcp::http::client_builder;
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;

const HOST: &str = "s3.amazonaws.com";
const REQUEST: &[u8] =
    b"GET /probe HTTP/1.1\r\nHost: s3.amazonaws.com\r\nConnection: close\r\n\r\n";

fn ok_response() -> Vec<u8> {
    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec()
}

#[tokio::test]
async fn plain_loopback_tcp_is_reachable() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("addr");
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        drop(stream);
    });
    let stream = TcpStream::connect(addr)
        .await
        .unwrap_or_else(|error| panic!("plain TCP connect to loopback failed: {error}"));
    drop(stream);
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("peer accepts")
        .expect("task");
}

#[tokio::test]
async fn raw_rustls_handshake_reaches_the_tls_peer() {
    let (ca_der, leaf_key, leaf_cert) = generate_chain(HOST);
    let (peer, task) = spawn_tls_peer(&ca_der, leaf_key, leaf_cert, ok_response()).await;
    let stream = TcpStream::connect(peer.addr)
        .await
        .unwrap_or_else(|error| panic!("raw TCP connect to the TLS peer failed: {error}"));
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(ca_der.clone())
        .expect("the test CA parses as a root");
    #[allow(deprecated)]
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let name = ServerName::try_from(HOST.to_owned()).expect("server name");
    let mut tls = connector
        .connect(name, stream)
        .await
        .unwrap_or_else(|error| panic!("raw rustls handshake failed: {error:?}"));
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    tls.write_all(REQUEST)
        .await
        .expect("write request over TLS");
    let mut response = Vec::new();
    let mut buffer = [0u8; 1024];
    let read_all = async {
        // The fixture peer closes without TLS close_notify; tolerate that
        // EOF shape instead of requiring a clean shutdown.
        loop {
            match tls.read(&mut buffer).await {
                Ok(0) => break,
                Ok(read) => response.extend_from_slice(&buffer[..read]),
                Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(error) => panic!("read over raw TLS failed: {error}"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(5), read_all)
        .await
        .expect("read response within 5s");
    assert!(
        response.starts_with(b"HTTP/1.1 200"),
        "expected an HTTP response over raw TLS: {response:?}"
    );
    assert_eq!(peer.requests().len(), 1, "the peer must record the request");
    task.abort();
}

#[tokio::test]
async fn tls_recorder_captures_and_rejects_unexpected_credential_headers() {
    let (ca_der, leaf_key, leaf_cert) = generate_chain(HOST);
    let (peer, task) = spawn_tls_peer(&ca_der, leaf_key, leaf_cert, ok_response()).await;
    let url: reqwest::Url = format!("https://{HOST}/probe").parse().expect("url");
    let client = client_builder()
        .resolve_to_addrs(HOST, &[peer.addr])
        .tls_certs_only(vec![
            reqwest::Certificate::from_der(ca_der.as_ref()).expect("certificate"),
        ])
        .build()
        .expect("client builds");
    let response = client
        .get(url)
        .header("Proxy-Authorization", "Bearer synthetic-credential")
        .send()
        .await
        .expect("loopback request succeeds");
    assert_eq!(response.status().as_u16(), 200);

    let requests = peer.requests();
    assert_eq!(requests.len(), 1);
    assert!(
        requests[0]
            .headers
            .iter()
            .any(|(name, _)| name == "proxy-authorization"),
        "the recorder must preserve unexpected headers: {requests:?}"
    );
    assert!(
        !common::anonymous_get_headers_allowed(&requests[0].headers),
        "the anonymous request allowlist must reject a credential header"
    );
    task.abort();
}

#[tokio::test]
async fn reqwest_with_tls_certs_only_reaches_the_tls_peer() {
    // tls_certs_only is what the fetch_storage and portal-discovery test
    // seams use for a supplied root: on Windows the platform verifier
    // delegates chain validation to the OS certificate store, which cannot
    // verify an in-memory root, so a test root must replace the store.
    let (ca_der, leaf_key, leaf_cert) = generate_chain(HOST);
    let (peer, task) = spawn_tls_peer(&ca_der, leaf_key, leaf_cert, ok_response()).await;
    let url: reqwest::Url = format!("https://{HOST}/probe").parse().expect("url");
    let client = client_builder()
        .resolve_to_addrs(HOST, &[peer.addr])
        .tls_certs_only(vec![
            reqwest::Certificate::from_der(ca_der.as_ref()).expect("certificate"),
        ])
        .build()
        .expect("client builds");
    let response = client.get(url).send().await;
    match response {
        Ok(response) => {
            let status = response.status();
            let _ = response.text().await;
            assert_eq!(status.as_u16(), 200, "the peer must answer the probe");
            assert_eq!(peer.requests().len(), 1);
        }
        Err(error) => {
            let mut chain = format!("{error}");
            let mut source = std::error::Error::source(&error);
            while let Some(cause) = source {
                chain.push_str(&format!(" <- {cause}"));
                source = cause.source();
            }
            panic!(
                "reqwest with tls_certs_only failed: {chain}; peer errors: {:?}; requests: {:?}",
                peer.errors(),
                peer.requests()
            );
        }
    }
    task.abort();
}
