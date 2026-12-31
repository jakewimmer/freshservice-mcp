#![allow(dead_code)] // shared harness; not every test file uses every helper
//! Shared offline-harness helpers for executable stdio tests.
//!
//! Every subprocess runs with a cleared environment so inherited real
//! credentials can never be used; only explicitly supplied synthetic values
//! and loader-required system variables are visible to the binary.

use std::process::Stdio;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command};
use wiremock::MockServer;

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
/// harness boundary that detects unexpected dispatch.
pub async fn assert_request_journal(server: &MockServer, expected: &[(&str, &str)]) {
    let received = server.received_requests().await.unwrap_or_default();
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

/// A scripted loopback TCP server that records exactly one request and
/// responds with scripted raw bytes (or aborts the connection).
pub struct RawJournal {
    pub addr: std::net::SocketAddr,
    handle: Option<tokio::task::JoinHandle<RecordedRequest>>,
}

pub struct RecordedRequest {
    pub method: String,
    pub path: String,
    pub authorization: Option<String>,
    pub body: Vec<u8>,
}

pub enum ResponseScript {
    /// Write these bytes, then close cleanly.
    Bytes(Vec<u8>),
    /// Accept and immediately abort the connection.
    Abort,
    /// Write these bytes and then hold the connection open forever without
    /// closing (a stalled peer). The recorded request is never produced.
    Stall(Vec<u8>),
}

impl RawJournal {
    /// Start a one-shot listener.
    pub fn start(script: ResponseScript) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        listener
            .set_nonblocking(true)
            .expect("listener must be nonblocking for the async runtime");
        let listener = tokio::net::TcpListener::from_std(listener).expect("async listener");
        let handle = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept one connection");
            let mut reader = BufReader::new(stream);
            let request = read_request(&mut reader).await;
            match &script {
                ResponseScript::Bytes(bytes) => {
                    let mut writer = reader.into_inner();
                    writer.write_all(bytes).await.expect("write scripted bytes");
                    writer.flush().await.expect("flush");
                    // Close cleanly.
                }
                ResponseScript::Abort => {
                    // Close immediately without responding: the peer sees the
                    // connection end before any response bytes.
                    drop(reader);
                }
                ResponseScript::Stall(bytes) => {
                    let mut writer = reader.into_inner();
                    writer.write_all(bytes).await.expect("write scripted bytes");
                    writer.flush().await.expect("flush");
                    // Hold the connection open forever: a stalled peer. The
                    // parked task keeps the socket alive until aborted.
                    std::future::pending::<()>().await;
                }
            }
            request
        });
        Self {
            addr,
            handle: Some(handle),
        }
    }

    /// Abort the journal task (releasing a stalled connection).
    pub fn abort(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }

    pub async fn request(mut self) -> RecordedRequest {
        self.handle
            .take()
            .expect("journal task must be present")
            .await
            .expect("journal task must not panic")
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
