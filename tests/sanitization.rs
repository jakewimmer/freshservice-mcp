//! Plan item 5: centralized sanitization, verified end to end through the
//! real FreshserviceServer and rmcp client over a duplex transport against
//! wiremock journals, plus the error-fragment path directly. All fixtures
//! are synthetic; no live network I/O.

use freshservice_mcp::config::Config;
use freshservice_mcp::exchange::Exchange;
use freshservice_mcp::http::TenantClient;
use freshservice_mcp::limits::JSON_BODY_LIMIT;
use freshservice_mcp::server::{FreshserviceServer, serve_over};
use rmcp::model::{CallToolRequestParams, JsonObject};
use rmcp::service::{RoleClient, RunningService};
use serde_json::{Value, json};
use std::time::Duration;
use tokio::task::JoinHandle;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const TEST_DEADLINE: Duration = Duration::from_secs(5);
const SYNTHETIC_DOMAIN: &str = "synthetic-tenant.freshservice.com";
const SYNTHETIC_KEY: &str = "synthetic-key";

struct Harness {
    client: RunningService<RoleClient, ()>,
    server_task: JoinHandle<()>,
}

async fn spawn(harness_config: Config, api_base: reqwest::Url) -> Harness {
    let (client_transport, server_transport) = tokio::io::duplex(64 * 1024);
    let exchange = Exchange::open(harness_config.attachment_dir()).expect("exchange opens");
    let tenant =
        TenantClient::new_for_testing(api_base, SYNTHETIC_KEY, TEST_DEADLINE, JSON_BODY_LIMIT)
            .expect("client builds");
    let server = FreshserviceServer::new(tenant, exchange, &harness_config);
    let server_task = tokio::spawn(async move {
        serve_over(server, server_transport)
            .await
            .expect("server serves cleanly");
    });
    let client = rmcp::service::serve_client((), client_transport)
        .await
        .expect("client serves");
    Harness {
        client,
        server_task,
    }
}

impl Harness {
    async fn call(&self, name: &str, arguments: Value) -> Result<Value, String> {
        let params = CallToolRequestParams::new(name.to_owned()).with_arguments(
            arguments
                .as_object()
                .cloned()
                .map(JsonObject::from_iter)
                .unwrap_or_default(),
        );
        let result = self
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
        Ok(serde_json::from_str(&text.expect("text content")).expect("tool result is JSON"))
    }

    async fn shutdown(self) {
        drop(self.client);
        tokio::time::timeout(TEST_DEADLINE, self.server_task)
            .await
            .expect("server shuts down promptly")
            .expect("server task did not panic");
    }
}

fn config_with_budget(response_budget: Option<&str>) -> Config {
    Config::from_sources(
        Some(SYNTHETIC_DOMAIN),
        Some(SYNTHETIC_KEY),
        Some("all, api_all"),
        Some("3"),
        None,
        response_budget,
    )
    .expect("synthetic config")
}

#[tokio::test]
async fn tool_outputs_redact_marker_urls_html_and_secret_material() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v2/tickets/11"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "ticket": {
                "id": 11,
                "subject": "Native",
                "description": "<p>See <a href=\"https://cdn.example.com/x?token=secret&amp;user=1\">file</a> \
                                <img src=\"https://cdn.example.com/y.png?X-Amz-Signature=abc\"> \
                                and https%3A%2F%2Fcdn.example.com%2Fz%3Fsig%3D1 encoded.</p>",
                "mirror_url": "https://s3.amazonaws.com/bucket/obj?X-Amz-Signature=abc&X-Amz-Expires=600",
                "attachments": [
                    {"id": 3, "name": "a.png", "attachment_url": "https://s3.amazonaws.com/signed"}
                ],
                "cloud_files": [{"url": "https://cloud/x"}],
                "echoed_key": format!("upstream echoed the key {SYNTHETIC_KEY} in text"),
                "echoed_header": "Basic c3ludGhldGljLWtleTpY",
                "plain_link": "https://example.com/plain.png"
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let base: reqwest::Url = format!("{}/api/v2", server.uri()).parse().unwrap();
    let harness = spawn(config_with_budget(None), base).await;
    let output = harness
        .call("api_read", json!({"path": "tickets/11"}))
        .await
        .expect("api_read succeeds");
    let ticket = &output["ticket"];

    // Removed fields are gone; unrelated content survives.
    assert_eq!(ticket["id"], json!(11));
    assert_eq!(ticket["subject"], json!("Native"));
    assert!(ticket["attachments"][0].get("attachment_url").is_none());
    assert!(ticket.get("cloud_files").is_none());

    // A signed URL under an arbitrary key is redacted whole.
    assert_eq!(ticket["mirror_url"], json!("[redacted-url]"));

    // HTML attributes, bare links, and once-percent-encoded URLs are
    // redacted in place inside the HTML-bearing field.
    let description = ticket["description"].as_str().expect("description");
    assert!(
        description.contains("<a href=\"[redacted-url]\">file</a>"),
        "href with HTML-escaped separator must be redacted: {description}"
    );
    assert!(
        description.contains("src=\"[redacted-url]\""),
        "src attribute must be redacted: {description}"
    );
    assert!(
        description.contains("and [redacted-url] encoded."),
        "percent-encoded URL must be redacted: {description}"
    );

    // The configured API key and Basic header value never survive.
    assert_eq!(
        ticket["echoed_key"],
        json!("upstream echoed the key [redacted] in text")
    );
    assert_eq!(ticket["echoed_header"], json!("[redacted]"));

    // A URL without any listed marker passes through.
    assert_eq!(ticket["plain_link"], json!("https://example.com/plain.png"));

    let serialized = serde_json::to_string(&output).expect("serialize");
    assert!(
        !serialized.contains(SYNTHETIC_KEY)
            && !serialized.contains("X-Amz-Signature")
            && !serialized.contains("cdn.example.com"),
        "no secret material or signed URL fragments may survive: {serialized}"
    );
    harness.shutdown().await;
}

#[tokio::test]
async fn spilled_reads_persist_sanitized_content() {
    // Enough marker-bearing records to exceed the minimum supported
    // response budget, forcing the read down the spill path.
    let records: Vec<Value> = (0..60)
        .map(|index| {
            json!({
                "id": index,
                "subject": "filler subject to exceed the minimum response budget".repeat(3),
                "mirror_url": format!("https://s3.amazonaws.com/obj/{index}?X-Amz-Signature=abc"),
                "attachment_url": "https://s3.amazonaws.com/signed"
            })
        })
        .collect();
    let payload = json!({"tickets": records, "page": 1});

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v2/tickets"))
        .respond_with(ResponseTemplate::new(200).set_body_json(payload.clone()))
        .expect(1)
        .mount(&server)
        .await;

    let base: reqwest::Url = format!("{}/api/v2", server.uri()).parse().unwrap();
    let harness = spawn(config_with_budget(Some("16384")), base).await;
    let output = harness
        .call("api_read", json!({"path": "tickets"}))
        .await
        .expect("api_read succeeds");

    // The response spilled: a bounded receipt, not the raw value.
    assert_eq!(output["spilled"], json!(true));
    assert_eq!(output["items"]["collection"], json!("tickets"));

    // The persisted spill file is sanitized, and it parses back.
    let saved_to = output["saved_to"].as_str().expect("saved_to path");
    let saved = std::fs::read_to_string(saved_to).expect("spill file readable");
    let parsed: Value = serde_json::from_str(&saved).expect("spill parses back");
    assert!(
        !saved.contains("X-Amz-Signature") && !saved.contains("attachment_url"),
        "the spill file must be sanitized: {saved_to}"
    );
    let spilled_tickets = parsed["tickets"].as_array().expect("tickets survive");
    assert_eq!(spilled_tickets.len(), 60);
    for record in spilled_tickets {
        assert_eq!(record["mirror_url"], json!("[redacted-url]"));
        assert!(record.get("attachment_url").is_none());
    }
    harness.shutdown().await;
}

#[tokio::test]
async fn write_receipts_carry_sanitized_response_data() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v2/tickets"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "ticket": {
                "id": 99,
                "attachments": [{"id": 1, "name": "evidence.png",
                                  "attachment_url": "https://s3.amazonaws.com/signed?sig=1"}],
                "mirror_url": "https://s3.amazonaws.com/bucket/obj?X-Amz-Credential=ak/scope"
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let base: reqwest::Url = format!("{}/api/v2", server.uri()).parse().unwrap();
    let harness = spawn(config_with_budget(None), base).await;
    let receipt = harness
        .call(
            "api_write",
            json!({"method": "POST", "path": "tickets", "body": {"subject": "synthetic"}}),
        )
        .await
        .expect("api_write succeeds");

    assert_eq!(receipt["outcome"], json!("success"));
    assert_eq!(receipt["status"], json!(201));
    let data = &receipt["data"]["ticket"];
    assert_eq!(data["id"], json!(99));
    assert!(
        data["attachments"][0].get("attachment_url").is_none(),
        "write receipts must drop signed links: {receipt}"
    );
    assert!(
        data["attachments"][0]["name"] == json!("evidence.png"),
        "unrelated sibling content survives: {receipt}"
    );
    assert_eq!(data["mirror_url"], json!("[redacted-url]"));
    harness.shutdown().await;
}

#[tokio::test]
async fn read_error_diagnostics_redact_secrets_and_signed_urls() {
    let basic = freshservice_mcp::sanitize::Secrets::from_api_key(SYNTHETIC_KEY);
    let basic = basic.basic_header();
    let plain = "https://s3.example.test/file?X-Amz-Signature=synthetic";
    let encoded = "https%3A%2F%2Fs3.example.test%2Ffile%3Fsig%3Dsynthetic";
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v2/tickets/11"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "description": format!("{SYNTHETIC_KEY} {basic} {plain} {encoded}"),
            "errors": [{
                "field": format!("{SYNTHETIC_KEY} {basic} {plain} {encoded}"),
                "message": format!("{SYNTHETIC_KEY} {basic} {plain} {encoded}"),
                "code": format!("{SYNTHETIC_KEY} {basic} {plain} {encoded}")
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    let base: reqwest::Url = format!("{}/api/v2", server.uri()).parse().unwrap();
    let harness = spawn(config_with_budget(None), base).await;
    let error = harness
        .call("api_read", json!({"path": "tickets/11"}))
        .await
        .expect_err("read 400 is surfaced as a tool error");
    for secret in [SYNTHETIC_KEY, basic] {
        assert!(!error.contains(secret), "secret leaked in {error}");
    }
    assert!(
        !error.contains("X-Amz-Signature"),
        "signed marker leaked: {error}"
    );
    assert!(
        !error.contains("s3.example.test"),
        "plain signed URL leaked: {error}"
    );
    assert!(!error.contains("%3A%2F%2F"), "encoded URL leaked: {error}");
    harness.shutdown().await;
}

#[tokio::test]
async fn invalid_argument_diagnostic_redacts_configured_key() {
    let base: reqwest::Url = "http://127.0.0.1:1/api/v2".parse().unwrap();
    let harness = spawn(config_with_budget(None), base).await;
    let outcome = harness
        .call("ticket_read", json!({"ticket_id": SYNTHETIC_KEY}))
        .await;
    let error = outcome.expect_err("invalid ticket_id type is INVALID_PARAMS");
    assert!(
        !error.contains(SYNTHETIC_KEY),
        "configured key leaked: {error}"
    );
    harness.shutdown().await;
}

#[test]
fn error_fragments_redact_signed_links_in_every_encoding() {
    use freshservice_mcp::http::{sanitize_untrusted, validation_details};

    // Plain signed links stay redacted (regression guard on the blanket
    // "://" token rule).
    let plain = sanitize_untrusted("see https://s3.example.com/f.pdf?X-Amz-Signature=abc here");
    assert!(plain.contains("[redacted-url]"), "{plain}");
    assert!(!plain.contains("X-Amz-Signature"), "{plain}");

    // Once-percent-encoded signed links are redacted too.
    let encoded = sanitize_untrusted(
        "upload failed for https%3A%2F%2Fs3.example.com%2Ff.pdf%3FX-Amz-Signature%3Dabc",
    );
    assert!(encoded.contains("[redacted-url]"), "{encoded}");
    assert!(!encoded.contains("X-Amz-Signature"), "{encoded}");

    // The length bound is kept for hostile fragments.
    let hostile = format!(
        "{} https%3A%2F%2Fs3.example.com%2Ff.pdf%3Fsig%3D1",
        "x".repeat(10_000)
    );
    let bounded = sanitize_untrusted(&hostile);
    assert!(
        bounded.len() <= freshservice_mcp::limits::MAX_SANITIZED_TEXT,
        "bounds must hold: {}",
        bounded.len()
    );

    // The upstream validation-details path applies the same redaction
    // before anything reaches an error message.
    let body = json!({
        "description": "upload failed for https%3A%2F%2Fs3.example.com%2Ff.pdf%3Fsig%3Dabc",
        "errors": [{"field": "status", "message": "link https://s3.example.com/x?token=1 rejected"}]
    });
    let details = validation_details(Some(&body));
    assert!(!details.is_empty());
    for detail in &details {
        assert!(
            !detail.message.contains("://") && !detail.message.contains("%3A%2F%2F"),
            "signed URL leaked in {detail:?}"
        );
    }
    assert!(
        details.iter().any(|d| d.message.contains("[redacted-url]")),
        "redaction marker expected: {details:?}"
    );
}
