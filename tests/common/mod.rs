#![allow(dead_code)] // shared harness; not every test file uses every helper
//! Shared offline-harness helpers for executable stdio tests.
//!
//! Every subprocess runs with a cleared environment so inherited real
//! credentials can never be used; only explicitly supplied synthetic values
//! and loader-required system variables are visible to the binary.

use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::oneshot;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command};
use wiremock::MockServer;

use freshservice_mcp::config::Config;
use freshservice_mcp::exchange::Exchange;
use freshservice_mcp::http::TenantClient;
use freshservice_mcp::limits::JSON_BODY_LIMIT;
use freshservice_mcp::server::FreshserviceServer;
use rmcp::model::JsonObject;
use rmcp::service::{RoleClient, RunningService};

pub const BIN: &str = env!("CARGO_BIN_EXE_freshservice-mcp");
pub const SYNTHETIC_KEY: &str = "synthetic-freshservice-key-0123456789abcdef";
pub const SYNTHETIC_DOMAIN: &str = "synthetic-tenant.freshservice.com";

/// Windows system variables the process loader and Winsock need even in a
/// cleared environment.
#[cfg(windows)]
const REQUIRED_WINDOWS_SYSTEM_VARS: [&str; 5] =
    ["SystemRoot", "SystemDrive", "COMSPEC", "TEMP", "TMP"];

/// Flags every valid startup needs.
pub const VALID_FLAGS: [(&str, &str); 1] = [("--categories", "tickets")];

/// Build an isolated command for the real executable.
pub fn isolated_command(args: &[&str], extra_env: &[(&str, &str)]) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.env_clear();
    cmd.env(
        "PATH",
        std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_owned()),
    );
    #[cfg(windows)]
    for name in REQUIRED_WINDOWS_SYSTEM_VARS {
        if let Ok(value) = std::env::var(name) {
            cmd.env(name, value);
        }
    }
    for (name, value) in extra_env {
        cmd.env(name, value);
    }
    for arg in args {
        cmd.arg(arg);
    }
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

/// Environment for a syntactically valid startup (synthetic credentials).
pub fn valid_env() -> Vec<(&'static str, &'static str)> {
    vec![
        ("FRESHSERVICE_DOMAIN", SYNTHETIC_DOMAIN),
        ("FRESHSERVICE_API_KEY", SYNTHETIC_KEY),
    ]
}

pub struct StdioProcess {
    pub child: Child,
    pub stdin: Option<ChildStdin>,
    pub stdout: BufReader<ChildStdout>,
    pub stderr: ChildStderr,
}

impl StdioProcess {
    pub fn spawn(args: &[&str], extra_env: &[(&str, &str)]) -> Self {
        let mut child = isolated_command(args, extra_env)
            .spawn()
            .expect("spawn server");
        let stdin = child.stdin.take().expect("stdin piped");
        let stdout = BufReader::new(child.stdout.take().expect("stdout piped"));
        let stderr = child.stderr.take().expect("stderr piped");
        Self {
            child,
            stdin: Some(stdin),
            stdout,
            stderr,
        }
    }

    pub async fn send(&mut self, frame: Value) {
        let stdin = self.stdin.as_mut().expect("stdin still open for writing");
        stdin
            .write_all(format!("{frame}\n").as_bytes())
            .await
            .expect("write request");
        stdin.flush().await.expect("flush request");
    }

    /// Close the write half, signalling EOF to the server.
    pub fn close_stdin(&mut self) {
        self.stdin.take().expect("stdin still present");
    }

    /// Read one line-delimited JSON-RPC frame and verify it parses as protocol.
    pub async fn read_frame(&mut self, expected_id: u64) -> Value {
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(5), self.stdout.read_line(&mut line))
            .await
            .expect("a response line within 5s")
            .expect("read stdout");
        parse_frame(&line, expected_id)
    }

    pub async fn initialize(&mut self) {
        self.send(json!({
            "jsonrpc": "2.0", "id": 0, "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "stdio-test", "version": "0.0.0"}
            }
        }))
        .await;
        let init = self.read_frame(0).await;
        assert_eq!(
            init["result"]["serverInfo"]["name"],
            json!("freshservice-mcp"),
            "initialize result: {init}"
        );
        self.send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
            .await;
    }

    pub async fn drain_stderr(&mut self) -> String {
        let mut stderr = Vec::new();
        self.stderr
            .read_to_end(&mut stderr)
            .await
            .expect("read stderr through EOF");
        String::from_utf8_lossy(&stderr).into_owned()
    }

    pub async fn drain_stdout(&mut self) -> String {
        let mut stdout = Vec::new();
        self.stdout
            .read_to_end(&mut stdout)
            .await
            .expect("read stdout through EOF");
        String::from_utf8_lossy(&stdout).into_owned()
    }
}

/// The stdio fixture's frame boundary: every line of server stdout must be a
/// line-delimited JSON-RPC frame with the expected id. Malformed protocol
/// output is rejected here rather than silently tolerated.
pub fn parse_frame(line: &str, expected_id: u64) -> Value {
    assert!(
        line.ends_with('\n'),
        "stdout frames must be line-delimited: {line:?}"
    );
    let frame: Value = serde_json::from_str(line)
        .unwrap_or_else(|e| panic!("stdout must parse as JSON: {line:?}: {e}"));
    assert_eq!(
        frame["jsonrpc"],
        json!("2.0"),
        "stdout frames must be JSON-RPC: {line:?}"
    );
    assert_eq!(frame["id"], json!(expected_id), "frame: {line:?}");
    frame
}

pub async fn wait_with_timeout(child: &mut Child, label: &str) -> std::process::ExitStatus {
    tokio::time::timeout(Duration::from_secs(10), child.wait())
        .await
        .unwrap_or_else(|_| panic!("{label}: process must exit promptly"))
        .expect("wait on child")
}

/// Assert the COMPLETE request journal of a wiremock server: exactly the
/// expected (method, path) requests, in order, and nothing else. This is the
/// harness boundary that detects unexpected dispatch. Recording failure is a
/// hard error so a zero-request assertion can never pass vacuously.
pub async fn assert_request_journal(server: &MockServer, expected: &[(&str, &str)]) {
    let received = server
        .received_requests()
        .await
        .expect("wiremock request recording must be available");
    assert_eq!(
        received.len(),
        expected.len(),
        "unexpected request count; received: {received:?}"
    );
    for (request, (method, path)) in received.iter().zip(expected) {
        assert_eq!(request.method, *method, "unexpected method: {request:?}");
        assert_eq!(request.url.path(), *path, "unexpected path: {request:?}");
    }
}

/// A scripted loopback TCP server that records full requests (including
/// body) across multiple connections and responds with scripted raw bytes,
/// aborts, or stalls mid-body.
pub struct RawJournal {
    pub addr: std::net::SocketAddr,
    handle: Option<tokio::task::JoinHandle<()>>,
    recorded: Arc<Mutex<Vec<RecordedRequest>>>,
    connection_count: Arc<AtomicUsize>,
}

#[derive(Debug, Clone)]
pub struct RecordedRequest {
    pub method: String,
    pub path: String,
    pub authorization: Option<String>,
    pub body: Vec<u8>,
}

pub enum ResponseScript {
    /// Write these bytes, then close cleanly.
    Bytes(Vec<u8>),
    /// Write these bytes, then hold the connection open (server-side
    /// keep-alive) while the accept loop continues to accept. Responses must
    /// carry Content-Length: the client cannot rely on EOF for framing.
    KeepAlive(Vec<u8>),
    /// Accept and immediately abort the connection.
    Abort,
    /// Write these bytes and then hold the connection open forever without
    /// closing (a stalled peer). The recorded request is never produced.
    Stall(Vec<u8>),
}

impl RawJournal {
    /// Start a listener that accepts up to 64 sequential connections, reads
    /// each full request (including Content-Length-delimited body), records
    /// it, and applies the script. The cap exceeds the largest mutation
    /// batch (25): with idle-pool retention disabled every request dials its
    /// own connection, so one call can open many connections.
    pub fn start(script: ResponseScript) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        listener
            .set_nonblocking(true)
            .expect("listener must be nonblocking for the async runtime");
        let listener = tokio::net::TcpListener::from_std(listener).expect("async listener");
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let shared = Arc::clone(&recorded);
        let connection_count = Arc::new(AtomicUsize::new(0));
        let shared_connections = Arc::clone(&connection_count);
        let handle = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            for _ in 0..64 {
                let (stream, _) = match listener.accept().await {
                    Ok(accepted) => accepted,
                    Err(_) => break,
                };
                shared_connections.fetch_add(1, Ordering::SeqCst);
                let recorded = Arc::clone(&shared);
                let script = match &script {
                    ResponseScript::Bytes(bytes) => Some((bytes.clone(), false, false)),
                    ResponseScript::KeepAlive(bytes) => Some((bytes.clone(), true, false)),
                    ResponseScript::Stall(bytes) => Some((bytes.clone(), false, true)),
                    ResponseScript::Abort => None,
                };
                connections.spawn(async move {
                    let mut reader = BufReader::new(stream);
                    if script.is_none() {
                        let request = read_full_request(&mut reader).await;
                        if !request.method.is_empty() {
                            recorded.lock().expect("record lock").push(request);
                        }
                        return;
                    }
                    let Some((bytes, keep_alive, stall)) = script else {
                        return;
                    };
                    loop {
                        let request = read_full_request(&mut reader).await;
                        if request.method.is_empty() {
                            break;
                        }
                        recorded.lock().expect("record lock").push(request);
                        if reader.get_mut().write_all(&bytes).await.is_err()
                            || reader.get_mut().flush().await.is_err()
                        {
                            break;
                        }
                        if stall {
                            std::future::pending::<()>().await;
                        }
                        if !keep_alive {
                            break;
                        }
                    }
                });
            }
            while connections.join_next().await.is_some() {}
        });
        Self {
            addr,
            handle: Some(handle),
            recorded,
            connection_count,
        }
    }

    /// Abort the journal task (releasing a stalled connection).
    pub fn abort(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }

    /// Number of accepted TCP connections so far.
    pub fn connections(&self) -> usize {
        self.connection_count.load(Ordering::SeqCst)
    }

    /// All recorded requests so far.
    pub fn requests(&self) -> Vec<RecordedRequest> {
        self.recorded.lock().expect("record lock").clone()
    }

    /// Await task completion (for single-connection scripts).
    pub async fn wait(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.await.expect("journal task must not panic");
        }
    }
}

/// Read a complete HTTP request including its Content-Length-delimited body.
async fn read_full_request(reader: &mut BufReader<tokio::net::TcpStream>) -> RecordedRequest {
    let mut head = Vec::new();
    let mut buffer = [0u8; 1024];
    loop {
        let read = reader.read(&mut buffer).await.unwrap_or(0);
        if read == 0 {
            break;
        }
        head.extend_from_slice(&buffer[..read]);
        if head.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let head_text = String::from_utf8_lossy(&head).into_owned();
    let mut lines = head_text.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or_default().to_owned();
    let path = parts.next().unwrap_or_default().to_owned();
    let mut authorization = None;
    let mut content_length: usize = 0;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim();
            let value = value.trim();
            if name.eq_ignore_ascii_case("authorization") {
                authorization = Some(value.to_owned());
            } else if name.eq_ignore_ascii_case("content-length") {
                content_length = value.parse().unwrap_or(0);
            }
        }
    }
    if head.is_empty() {
        return RecordedRequest {
            method: String::new(),
            path: String::new(),
            authorization: None,
            body: Vec::new(),
        };
    }
    // Read the body if Content-Length indicates one.
    let header_len = head
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
        .unwrap_or(head.len());
    let mut body = head[header_len..].to_vec();
    while body.len() < content_length {
        let read = reader.read(&mut buffer).await.unwrap_or(0);
        if read == 0 {
            break;
        }
        body.extend_from_slice(&buffer[..read]);
    }
    body.truncate(content_length);
    RecordedRequest {
        method,
        path,
        authorization,
        body,
    }
}

async fn read_request(reader: &mut BufReader<tokio::net::TcpStream>) -> RecordedRequest {
    let mut head = Vec::new();
    // Read until end of headers.
    let mut buffer = [0u8; 1024];
    loop {
        let read = reader.read(&mut buffer).await.expect("read request head");
        if read == 0 {
            break;
        }
        head.extend_from_slice(&buffer[..read]);
        if head.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
    }
    let head_text = String::from_utf8_lossy(&head).into_owned();
    let mut lines = head_text.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or_default().to_owned();
    let path = parts.next().unwrap_or_default().to_owned();
    let mut authorization = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case("authorization") {
            authorization = Some(value.trim().to_owned());
        }
    }
    RecordedRequest {
        method,
        path,
        authorization,
        body: Vec::new(),
    }
}

// -- shared duplex MCP harness ------------------------------------------------

/// A duplex in-process harness: the real FreshserviceServer behind a real
/// rmcp client.
pub struct ToolHarness {
    pub client: RunningService<RoleClient, ()>,
    pub(crate) server_task: tokio::task::JoinHandle<()>,
}

/// Spawn the harness against a wiremock base URL and an optional storage
/// transport override (test-only; see FreshserviceServer).
pub async fn spawn_tool_harness(
    config: &Config,
    api_base: reqwest::Url,
    storage_override: Option<(std::net::SocketAddr, Vec<u8>)>,
) -> ToolHarness {
    let (client_transport, server_transport) = tokio::io::duplex(64 * 1024);
    let exchange = Exchange::open(config.attachment_dir()).expect("exchange opens");
    let tenant = TenantClient::new_for_testing(
        api_base,
        "synthetic-key",
        Duration::from_secs(5),
        JSON_BODY_LIMIT,
    )
    .expect("client builds");
    let mut server = FreshserviceServer::new(tenant, exchange, config);
    if let Some((pinned, root)) = storage_override {
        server.set_storage_transport_override(vec![pinned], Some(root));
    }
    let server_task = tokio::spawn(async move {
        freshservice_mcp::server::serve_over(server, server_transport)
            .await
            .expect("server serves cleanly");
    });
    let client = rmcp::service::serve_client((), client_transport)
        .await
        .expect("client serves");
    ToolHarness {
        client,
        server_task,
    }
}

impl ToolHarness {
    pub async fn list_tools(&self) -> Vec<String> {
        self.client
            .list_tools(None)
            .await
            .expect("tools/list succeeds")
            .tools
            .into_iter()
            .map(|tool| tool.name.to_string())
            .collect()
    }

    /// Call one tool and retain the complete MCP result envelope.
    pub async fn call_tool_result(
        &self,
        name: &str,
        arguments: Value,
    ) -> Result<rmcp::model::CallToolResult, String> {
        let params = rmcp::model::CallToolRequestParams::new(name.to_owned()).with_arguments(
            arguments
                .as_object()
                .cloned()
                .map(JsonObject::from_iter)
                .unwrap_or_default(),
        );
        self.client
            .call_tool(params)
            .await
            .map_err(|error| error.to_string())
    }

    /// Call one tool. Sanitized tool failures (isError) return Err(message).
    pub async fn call_tool(&self, name: &str, arguments: Value) -> Result<Value, String> {
        let result = self.call_tool_result(name, arguments).await?;
        let text = result
            .content
            .first()
            .map(|block| block.as_text().map(|content| content.text.clone()))
            .unwrap_or(None);
        if result.is_error == Some(true) {
            return Err(text.expect("error text"));
        }
        Ok(serde_json::from_str(&text.expect("text content")).expect("tool result is JSON"))
    }

    pub async fn shutdown(self) {
        drop(self.client);
        tokio::time::timeout(Duration::from_secs(5), self.server_task)
            .await
            .expect("server shuts down promptly")
            .expect("server task did not panic");
    }
}

// -- controlled TLS peer ------------------------------------------------------

use rcgen::CertificateParams as RcgenParams;
use rustls::pki_types::{CertificateDer as TlsCertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::net::TcpListener as AsyncTcpListener;
use tokio_rustls::TlsAcceptor;

/// A request recorded by the controlled TLS peer.
#[derive(Debug, Clone)]
pub struct TlsRequest {
    pub method: String,
    pub path: String,
    pub host_header: Option<String>,
    pub authorization_present: bool,
    pub cookie_present: bool,
    pub headers: Vec<(String, String)>,
}

/// Check the complete header contract for anonymous portal discovery.
pub fn anonymous_get_headers_allowed(headers: &[(String, String)]) -> bool {
    const ALLOWED: [&str; 6] = [
        "host",
        "accept",
        "content-type",
        "content-length",
        "user-agent",
        "accept-encoding",
    ];
    const CREDENTIAL_HEADERS: [&str; 5] = [
        "authorization",
        "cookie",
        "proxy-authorization",
        "proxy-authenticate",
        "x-api-key",
    ];
    headers.iter().all(|(name, _)| {
        ALLOWED.contains(&name.as_str())
            && !CREDENTIAL_HEADERS.contains(&name.as_str())
            && !["token", "secret", "key"]
                .iter()
                .any(|marker| name.contains(marker))
    })
}
/// A controlled TLS peer presenting the given certificate. The peer accepts
/// multiple connections (up to a bounded number) and records every request it
/// observes, so tests can prove both positive fetches and the ABSENCE of
/// fetches. Connection and handshake failures are recorded, never swallowed,
/// so a client-side Connect failure can be attributed to the peer or not.
pub struct TlsPeer {
    pub addr: std::net::SocketAddr,
    recorded: Arc<Mutex<Vec<TlsRequest>>>,
    errors: Arc<Mutex<Vec<String>>>,
    connection_count: Arc<AtomicUsize>,
    stop_and_drain: Option<StopAndDrain>,
}

struct StopAndDrain {
    stop: Mutex<Option<oneshot::Sender<()>>>,
    completion: Mutex<Option<oneshot::Receiver<Result<(), String>>>>,
}

impl TlsPeer {
    /// Every request the peer has observed so far.
    pub fn requests(&self) -> Vec<TlsRequest> {
        self.recorded.lock().expect("record lock").clone()
    }

    /// Signal the stall listener to drain pending sockets and await its acknowledgment.
    pub async fn stop_and_drain(&self) {
        let stop_and_drain = self
            .stop_and_drain
            .as_ref()
            .expect("stop-and-drain is available only for stalling peers");
        let stop = stop_and_drain
            .stop
            .lock()
            .expect("stop lock")
            .take()
            .expect("stop-and-drain may be requested only once");
        let _ = stop.send(());
        let receiver = stop_and_drain
            .completion
            .lock()
            .expect("completion lock")
            .take()
            .expect("stop-and-drain may be acknowledged only once");
        tokio::time::timeout(Duration::from_secs(2), receiver)
            .await
            .expect("stall peer did not acknowledge its socket drain within 2s")
            .expect("stall peer dropped the drain acknowledgment")
            .unwrap_or_else(|error| panic!("stall peer failed to drain pending sockets: {error}"));
    }

    /// Number of accepted TCP connections, including handshakes still in progress.
    pub fn connections(&self) -> usize {
        self.connection_count.load(Ordering::SeqCst)
    }

    /// Every connection or handshake failure the peer observed. An empty
    /// list with a client-side Connect error means the client never reached
    /// the listener.
    pub fn errors(&self) -> Vec<String> {
        self.errors.lock().expect("error lock").clone()
    }

    fn record_error(&self, message: String) {
        self.errors.lock().expect("error lock").push(message);
    }
}

/// Generate a certificate chain: a self-signed CA plus a leaf for `hostname`.
/// Returns (CA DER, leaf key DER, leaf DER).
pub fn generate_chain(
    hostname: &str,
) -> (
    TlsCertificateDer<'static>,
    Vec<u8>,
    TlsCertificateDer<'static>,
) {
    let ca_key = rcgen::KeyPair::generate().expect("ca key");
    let mut ca_params = RcgenParams::new(vec![hostname.to_owned()]).expect("ca params");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");

    let leaf_key = rcgen::KeyPair::generate().expect("leaf key");
    let leaf_params = RcgenParams::new(vec![hostname.to_owned()]).expect("leaf params");
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &issuer)
        .expect("leaf cert");

    (
        TlsCertificateDer::from(ca_cert.der().to_vec()),
        leaf_key.serialize_der(),
        TlsCertificateDer::from(leaf_cert.der().to_vec()),
    )
}

/// Sign an additional leaf for `hostname` with the same CA inputs.
pub fn generate_leaf_with_ca(
    ca_params: &RcgenParams,
    ca_key: &rcgen::KeyPair,
    hostname: &str,
) -> (Vec<u8>, TlsCertificateDer<'static>) {
    let leaf_key = rcgen::KeyPair::generate().expect("leaf key");
    let leaf_params = RcgenParams::new(vec![hostname.to_owned()]).expect("leaf params");
    let issuer = rcgen::Issuer::from_params(ca_params, ca_key);
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &issuer)
        .expect("leaf cert");
    (
        leaf_key.serialize_der(),
        TlsCertificateDer::from(leaf_cert.der().to_vec()),
    )
}

async fn serve_tls_connection(
    stream: tokio::net::TcpStream,
    acceptor: TlsAcceptor,
    script: Vec<u8>,
    hold: Duration,
    recorded: Arc<Mutex<Vec<TlsRequest>>>,
    errors: Arc<Mutex<Vec<String>>>,
) -> bool {
    let mut tls = match acceptor.accept(stream).await {
        Ok(tls) => tls,
        Err(error) => {
            errors
                .lock()
                .expect("error lock")
                .push(format!("handshake failed: {error:?}"));
            return false;
        }
    };
    let mut head = Vec::new();
    let mut buffer = [0u8; 1024];
    while let Ok(read) = tls.read(&mut buffer).await {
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
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or_default().to_owned();
    let path = parts.next().unwrap_or_default().to_owned();
    let mut host_header = None;
    let mut authorization_present = false;
    let mut cookie_present = false;
    let mut headers = Vec::new();
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim().to_owned();
        match name.as_str() {
            "host" => host_header = Some(value.clone()),
            "authorization" => authorization_present = true,
            "cookie" => cookie_present = true,
            _ => {}
        }
        headers.push((name, value));
    }
    recorded.lock().expect("record lock").push(TlsRequest {
        method,
        path,
        host_header,
        authorization_present,
        cookie_present,
        headers,
    });
    if tls.write_all(&script).await.is_err() {
        return true;
    }
    let _ = tls.flush().await;
    tokio::time::sleep(hold).await;
    true
}

/// Start a TLS peer that records the first request and responds with the
/// scripted bytes. Returns the peer plus its task handle so tests can observe
/// the lifecycle (e.g. a rejected handshake).
pub async fn spawn_tls_peer(
    _ca_der: &TlsCertificateDer<'static>,
    leaf_key_der: Vec<u8>,
    leaf_cert_der: TlsCertificateDer<'static>,
    script: Vec<u8>,
) -> (TlsPeer, tokio::task::JoinHandle<()>) {
    spawn_tls_peer_with_hold(
        _ca_der,
        leaf_key_der,
        leaf_cert_der,
        script,
        Duration::from_millis(100),
    )
    .await
}

/// Start a TLS peer that records the request, writes the scripted bytes, and
/// then holds the connection open for `hold` before dropping it. A hold
/// longer than the client deadline models a stalled peer mid-response.
pub async fn spawn_tls_peer_with_hold(
    _ca_der: &TlsCertificateDer<'static>,
    leaf_key_der: Vec<u8>,
    leaf_cert_der: TlsCertificateDer<'static>,
    script: Vec<u8>,
    hold: Duration,
) -> (TlsPeer, tokio::task::JoinHandle<()>) {
    spawn_tls_peer_with_hold_controlled(_ca_der, leaf_key_der, leaf_cert_der, script, hold, None)
        .await
}

struct StallChannels {
    stop_receiver: oneshot::Receiver<()>,
    acknowledged: oneshot::Sender<Result<(), String>>,
    handle: StopAndDrain,
}

async fn spawn_tls_peer_with_hold_controlled(
    _ca_der: &TlsCertificateDer<'static>,
    leaf_key_der: Vec<u8>,
    leaf_cert_der: TlsCertificateDer<'static>,
    script: Vec<u8>,
    hold: Duration,
    stall: Option<StallChannels>,
) -> (TlsPeer, tokio::task::JoinHandle<()>) {
    #[allow(deprecated)] // rustls ServerConfig::builder is the simple default-provider path
    let listener = AsyncTcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let certs = vec![leaf_cert_der];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key_der));
    #[allow(deprecated)]
    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("server config");
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let errors = Arc::new(Mutex::new(Vec::new()));
    let connection_count = Arc::new(AtomicUsize::new(0));
    let shared = Arc::clone(&recorded);
    let shared_errors = Arc::clone(&errors);
    let shared_connections = Arc::clone(&connection_count);
    let (mut stop_receiver, mut acknowledged, stop_handle) = match stall {
        Some(stall) => (
            Some(stall.stop_receiver),
            Some(stall.acknowledged),
            Some(stall.handle),
        ),
        None => (None, None, None),
    };
    let handle = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        let mut accepted_count = 0;
        let mut accepting = true;
        loop {
            if !accepting && connections.is_empty() {
                break;
            }
            tokio::select! {
                _ = async {
                    if let Some(stop) = &mut stop_receiver {
                        let _ = stop.await;
                    }
                }, if stop_receiver.is_some() => {
                    stop_receiver.take().expect("stall stop receiver");
                    let acknowledged = acknowledged
                        .take()
                        .expect("stall acknowledgment sender");
                    drain_stalling_listener(
                        listener,
                        Arc::clone(&shared_connections),
                        connections,
                        acknowledged,
                    ).await;
                    return;
                }
                accepted = listener.accept(), if accepting => {
                    match accepted {
                        Ok((stream, _)) => {
                            shared_connections.fetch_add(1, Ordering::SeqCst);
                            accepted_count += 1;
                            if accepted_count == 8 {
                                accepting = false;
                            }
                            let acceptor = acceptor.clone();
                            let script = script.clone();
                            let recorded = Arc::clone(&shared);
                            let errors = Arc::clone(&shared_errors);
                            connections.spawn(async move {
                                serve_tls_connection(
                                    stream, acceptor, script, hold, recorded, errors,
                                ).await
                            });
                        }
                        Err(error) => {
                            shared_errors
                                .lock()
                                .expect("error lock")
                                .push(format!("accept failed: {error}"));
                            accepting = false;
                        }
                    }
                }
                completed = connections.join_next(), if !connections.is_empty() => {
                    if matches!(completed, Some(Ok(false))) {
                        accepting = false;
                    }
                }
            }
        }
    });
    (
        TlsPeer {
            addr,
            recorded,
            errors,
            connection_count,
            stop_and_drain: stop_handle,
        },
        handle,
    )
}

async fn drain_stalling_listener<T: Send + 'static>(
    listener: AsyncTcpListener,
    connection_count: Arc<AtomicUsize>,
    mut connections: tokio::task::JoinSet<T>,
    acknowledged: oneshot::Sender<Result<(), String>>,
) {
    let drain_result = match listener.into_std() {
        Ok(listener) => match listener.set_nonblocking(true) {
            Ok(()) => loop {
                match listener.accept() {
                    Ok((stream, _)) => {
                        connection_count.fetch_add(1, Ordering::SeqCst);
                        drop(stream);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break Ok(()),
                    Err(error) => break Err(format!("accept failed while draining: {error}")),
                }
            },
            Err(error) => Err(format!("failed to set listener nonblocking: {error}")),
        },
        Err(error) => Err(format!("failed to convert listener for drain: {error}")),
    };
    connections.abort_all();
    while connections.join_next().await.is_some() {}
    let _ = acknowledged.send(drain_result);
}

/// Start a TLS peer that records the request and then stalls: it writes
/// nothing and holds the connection open, modeling a dead or hung upstream.
pub async fn spawn_stalling_tls_peer(
    leaf_key_der: Vec<u8>,
    leaf_cert_der: TlsCertificateDer<'static>,
) -> (TlsPeer, tokio::task::JoinHandle<()>) {
    let (stop_sender, stop_receiver) = oneshot::channel();
    let (acknowledged, completion) = oneshot::channel();
    let handle = StopAndDrain {
        stop: Mutex::new(Some(stop_sender)),
        completion: Mutex::new(Some(completion)),
    };
    spawn_tls_peer_with_hold_controlled(
        &TlsCertificateDer::from(vec![]),
        leaf_key_der,
        leaf_cert_der,
        Vec::new(),
        Duration::from_secs(60),
        Some(StallChannels {
            stop_receiver,
            acknowledged,
            handle,
        }),
    )
    .await
}

/// Accept loopback TCP connections without sending any TLS handshake bytes.
pub async fn spawn_tls_handshake_stalling_peer() -> (TlsPeer, tokio::task::JoinHandle<()>) {
    let listener = AsyncTcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let errors = Arc::new(Mutex::new(Vec::new()));
    let connection_count = Arc::new(AtomicUsize::new(0));
    let accepted = Arc::clone(&connection_count);
    let shared_errors = Arc::clone(&errors);
    let (stop_sender, mut stop_receiver) = oneshot::channel();
    let (acknowledged, completion) = oneshot::channel();
    let stop_handle = StopAndDrain {
        stop: Mutex::new(Some(stop_sender)),
        completion: Mutex::new(Some(completion)),
    };
    let handle = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = &mut stop_receiver => {
                    drain_stalling_listener(
                        listener,
                        Arc::clone(&accepted),
                        connections,
                        acknowledged,
                    ).await;
                    return;
                }
                accepted_connection = listener.accept() => {
                    match accepted_connection {
                        Ok((stream, _)) => {
                            accepted.fetch_add(1, Ordering::SeqCst);
                            connections.spawn(async move {
                                let _stream = stream;
                                std::future::pending::<()>().await;
                            });
                        }
                        Err(error) => {
                            shared_errors
                                .lock()
                                .expect("error lock")
                                .push(format!("accept failed: {error}"));
                            return;
                        }
                    }
                }
            }
        }
    });
    (
        TlsPeer {
            addr,
            recorded,
            errors,
            connection_count,
            stop_and_drain: Some(stop_handle),
        },
        handle,
    )
}

/// Generate a fresh self-signed CA usable for paired leaf-signing tests.
/// Returns (CA DER, CA params, CA key).
pub fn generate_ca() -> (TlsCertificateDer<'static>, RcgenParams, rcgen::KeyPair) {
    let ca_key = rcgen::KeyPair::generate().expect("ca key");
    let mut ca_params = RcgenParams::new(vec!["s3.amazonaws.com".to_owned()]).expect("ca params");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");
    (
        TlsCertificateDer::from(ca_cert.der().to_vec()),
        ca_params,
        ca_key,
    )
}
