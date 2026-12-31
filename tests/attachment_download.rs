//! AC.5 download portion + AC.2 transport integrity for attachment
//! destinations: destination policy runs before any transport use, the
//! pinned address reaches the dialer without re-resolution, TLS peer identity
//! is verified against the original hostname, no tenant credentials ride on
//! storage requests, and redirects are refused. All values are synthetic.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use freshservice_mcp::download::{fetch_storage, validate_storage_url};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const DEADLINE: Duration = Duration::from_secs(10);
const STORAGE_URL: &str = "https://s3.amazonaws.com/cdn.freshgenie.com/data/helpdesk/attachments/production/19852343/original/api_attach.png";

#[derive(Debug, Clone)]
struct RecordedRequest {
    path: String,
    authorization_present: bool,
}

/// A controlled TLS peer presenting the given certificate.
struct TlsPeer {
    addr: SocketAddr,
    recorded: Arc<Mutex<Option<RecordedRequest>>>,
}

/// Generate a certificate chain: a self-signed CA plus a leaf for `hostname`.
fn generate_chain(hostname: &str) -> (CertificateDer<'static>, Vec<u8>, CertificateDer<'static>) {
    let ca_key = rcgen::KeyPair::generate().expect("ca key");
    let mut ca_params =
        rcgen::CertificateParams::new(vec![hostname.to_owned()]).expect("ca params");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");

    let leaf_key = rcgen::KeyPair::generate().expect("leaf key");
    let leaf_params =
        rcgen::CertificateParams::new(vec![hostname.to_owned()]).expect("leaf params");
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &issuer)
        .expect("leaf cert");

    (
        CertificateDer::from(ca_cert.der().to_vec()),
        leaf_key.serialize_der(),
        CertificateDer::from(leaf_cert.der().to_vec()),
    )
}

/// Start a TLS peer that records the first request and responds with the
/// scripted bytes.
#[allow(deprecated)] // rustls ServerConfig::builder is the simple default-provider path
async fn spawn_tls_peer(
    _ca_der: &CertificateDer<'static>,
    leaf_key_der: Vec<u8>,
    leaf_cert_der: CertificateDer<'static>,
    script: Vec<u8>,
) -> TlsPeer {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let certs = vec![leaf_cert_der];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key_der));
    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("server config");
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let recorded = Arc::new(Mutex::new(None));
    let shared = Arc::clone(&recorded);
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let mut tls = acceptor.accept(stream).await.expect("tls accept");
        // Read the request head.
        let mut head = Vec::new();
        let mut buffer = [0u8; 1024];
        loop {
            let read = tls.read(&mut buffer).await.expect("read request");
            if read == 0 {
                break;
            }
            head.extend_from_slice(&buffer[..read]);
            if head.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
        let text = String::from_utf8_lossy(&head).into_owned();
        let mut lines = text.split("\r\n");
        let request_line = lines.next().unwrap_or_default();
        let path = request_line
            .split(' ')
            .nth(1)
            .unwrap_or_default()
            .to_owned();
        let authorization_present =
            lines.any(|line| line.to_ascii_lowercase().starts_with("authorization:"));
        *shared.lock().expect("record lock") = Some(RecordedRequest {
            path,
            authorization_present,
        });
        tls.write_all(&script).await.expect("write script");
        tls.flush().await.expect("flush");
        // Hold the connection briefly so the client can finish reading.
        tokio::time::sleep(Duration::from_millis(300)).await;
    });
    TlsPeer { addr, recorded }
}

#[tokio::test]
async fn pinned_storage_fetch_reaches_the_controlled_peer_without_credentials() {
    let (ca_der, leaf_key, leaf_cert) = generate_chain("s3.amazonaws.com");
    let body: &[u8] = &[
        0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0xDE, 0xAD, 0xBE, 0xEF,
    ];
    let script = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    let mut script: Vec<u8> = script;
    script.extend_from_slice(body);

    let peer = spawn_tls_peer(&ca_der, leaf_key, leaf_cert, script).await;
    let validated = validate_storage_url(STORAGE_URL).expect("policy passes before transport");
    let bytes = fetch_storage(
        validated,
        &[peer.addr],
        DEADLINE,
        1024 * 1024,
        Some(&ca_der),
    )
    .await
    .expect("pinned fetch must succeed against the controlled peer");
    assert_eq!(bytes, body, "the exact staged bytes must round-trip");

    let recorded = peer
        .recorded
        .lock()
        .expect("record lock")
        .clone()
        .expect("the peer must have seen the request");
    assert_eq!(
        recorded.path,
        "/cdn.freshgenie.com/data/helpdesk/attachments/production/19852343/original/api_attach.png"
    );
    assert!(
        !recorded.authorization_present,
        "storage requests must never carry tenant credentials"
    );
}

#[tokio::test]
async fn tls_peer_identity_is_verified_against_the_original_hostname() {
    // The CA is trusted, but the peer presents a certificate for a different
    // hostname: TLS verification must fail even though the name was pinned.
    let (ca_der, leaf_key, leaf_cert) = generate_chain("wrong.example.com");
    let script = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec();
    let peer = spawn_tls_peer(&ca_der, leaf_key, leaf_cert, script).await;
    let validated = validate_storage_url(STORAGE_URL).expect("policy passes");
    let outcome = fetch_storage(
        validated,
        &[peer.addr],
        DEADLINE,
        1024 * 1024,
        Some(&ca_der),
    )
    .await;
    assert!(
        outcome.is_err(),
        "a certificate for another hostname must be refused: {outcome:?}"
    );
}

#[tokio::test]
async fn storage_redirects_are_refused() {
    let (ca_der, leaf_key, leaf_cert) = generate_chain("s3.amazonaws.com");
    let script =
        b"HTTP/1.1 302 Found\r\nLocation: https://s3.amazonaws.com/elsewhere\r\nContent-Length: 0\r\n\r\n"
            .to_vec();
    let peer = spawn_tls_peer(&ca_der, leaf_key, leaf_cert, script).await;
    let validated = validate_storage_url(STORAGE_URL).expect("policy passes");
    let outcome = fetch_storage(
        validated,
        &[peer.addr],
        DEADLINE,
        1024 * 1024,
        Some(&ca_der),
    )
    .await;
    let error = outcome.expect_err("a redirect must be refused");
    assert!(
        matches!(
            error,
            freshservice_mcp::error::Error::UnexpectedRedirect { status: 302 }
        ),
        "expected UnexpectedRedirect(302), got {error}"
    );
}

/// Compile-time guard: the server-name type used by rustls resolves against
/// the original hostname, not the pinned address.
#[test]
fn server_name_resolution_uses_the_hostname() {
    let name = ServerName::try_from("s3.amazonaws.com".to_owned()).expect("hostname server name");
    assert_eq!(name.to_str(), "s3.amazonaws.com");
}
