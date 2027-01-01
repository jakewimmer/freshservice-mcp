//! AC.4 ticket_read workflow + lookup routes + AC.6 direct read + AC.8
//! read-only inventory subset: the real FreshserviceServer and rmcp client
//! over a duplex transport, exercising real tools through the real HTTP
//! client against wiremock journals that assert the exact wire requests. All
//! fixtures are synthetic.

mod common;

use common::assert_request_journal;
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
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const TEST_DEADLINE: Duration = Duration::from_secs(5);
const SYNTHETIC_DOMAIN: &str = "synthetic-tenant.freshservice.com";

struct Harness {
    client: RunningService<RoleClient, ()>,
    server_task: JoinHandle<()>,
}

async fn spawn(harness_config: Config, api_base: reqwest::Url) -> Harness {
    let (client_transport, server_transport) = tokio::io::duplex(64 * 1024);
    let exchange = Exchange::open(harness_config.attachment_dir()).expect("exchange opens");
    let tenant =
        TenantClient::new_for_testing(api_base, "synthetic-key", TEST_DEADLINE, JSON_BODY_LIMIT)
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
    async fn list_tools(&self) -> Vec<String> {
        self.client
            .list_tools(None)
            .await
            .expect("tools/list succeeds")
            .tools
            .into_iter()
            .map(|tool| tool.name.to_string())
            .collect()
    }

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
        // Sanitized tool failures carry a bounded human message, not JSON.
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

fn harness_config() -> Config {
    Config::from_sources(
        Some(SYNTHETIC_DOMAIN),
        Some("synthetic-key"),
        Some("all, api_all"),
        Some("3"),
        None,
        None,
    )
    .expect("synthetic config")
}

fn args(value: Value) -> Value {
    value
}

#[tokio::test]
async fn full_inventory_lists_exactly_the_nineteen_r3_tools() {
    let config = harness_config();
    let base: reqwest::Url = "http://127.0.0.1:1/api/v2".parse().unwrap();
    let harness = spawn(config, base).await;
    let names = harness.list_tools().await;
    assert_eq!(
        names,
        vec![
            "ticket_read",
            "ticket_task_read",
            "ticket_attachment_download",
            "ticket_write",
            "ticket_delete",
            "ticket_note",
            "ticket_note_delete",
            "ticket_reply",
            "ticket_task_write",
            "ticket_task_delete",
            "requester_read",
            "agent_read",
            "group_read",
            "organization_read",
            "catalog_read",
            "catalog_order",
            "api_read",
            "api_write",
            "api_delete",
        ],
        "canonical R3 inventory: {names:?}"
    );
    harness.shutdown().await;
}

#[tokio::test]
async fn ticket_list_projects_compact_records_and_injects_default_workspace() {
    let server = MockServer::start().await;
    // Default workspace 3 from the config is injected when absent.
    Mock::given(method("GET"))
        .and(path("/api/v2/tickets"))
        .and(query_param("page", "1"))
        .and(query_param("per_page", "25"))
        .and(query_param("workspace_id", "3"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "tickets": [
                {"id": 11, "subject": "Synthetic ticket", "description": "<p>big body</p>",
                 "description_text": "big body", "status": 2, "priority": 3, "type": "Incident",
                 "requester_id": 5, "workspace_id": 3,
                 "attachments": [{"id": 77, "name": "evidence.png", "size": 10,
                                  "content_type": "image/png",
                                  "attachment_url": "https://s3.amazonaws.com/signed"}]},
                {"id": 12, "subject": "Custom status", "status": 42, "workspace_id": 3}
            ]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let base: reqwest::Url = format!("{}/api/v2", server.uri()).parse().unwrap();
    let harness = spawn(harness_config(), base).await;
    let output = harness
        .call("ticket_read", args(json!({"action": "list"})))
        .await
        .expect("list succeeds");
    let tickets = output["tickets"].as_array().expect("projected tickets");
    assert_eq!(tickets.len(), 2);
    let first = &tickets[0];
    assert_eq!(first["id"], json!(11));
    assert_eq!(first["status_name"], json!("Open"));
    assert_eq!(first["priority_name"], json!("High"));
    // Bodies are never fetched per list item.
    assert!(first.get("description").is_none());
    assert!(first.get("description_text").is_none());
    // Attachment metadata survives; signed links never do.
    assert_eq!(first["attachments"][0]["name"], json!("evidence.png"));
    assert!(first["attachments"][0].get("attachment_url").is_none());
    // Unknown custom statuses pass through without invented names.
    assert_eq!(tickets[1]["status"], json!(42));
    assert!(tickets[1].get("status_name").is_none());
    assert_eq!(output["pagination"]["more_pages"], json!(false));

    assert_request_journal(&server, &[("GET", "/api/v2/tickets")]).await;
    harness.shutdown().await;
}

#[tokio::test]
async fn ticket_filter_quotes_the_native_query_exactly_once() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v2/tickets/filter"))
        .and(query_param("query", "\"status:2 AND priority:3\""))
        .and(query_param("workspace_id", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "tickets": [{"id": 13, "subject": "Filtered", "status": 2, "workspace_id": 0}],
            "total": 1
        })))
        .expect(1)
        .mount(&server)
        .await;

    let base: reqwest::Url = format!("{}/api/v2", server.uri()).parse().unwrap();
    let harness = spawn(harness_config(), base).await;
    let output = harness
        .call(
            "ticket_read",
            args(json!({
                "action": "filter",
                "query": "status:2 AND priority:3",
                "workspace_id": 0
            })),
        )
        .await
        .expect("filter succeeds");
    // The explicit workspace 0 (all workspaces) wins over the default 3.
    assert_eq!(output["tickets"][0]["id"], json!(13));
    assert_eq!(output["pagination"]["total"], json!(1));

    assert_request_journal(&server, &[("GET", "/api/v2/tickets/filter")]).await;
    harness.shutdown().await;
}

#[tokio::test]
async fn ticket_detail_strips_bodies_unless_requested() {
    let server = MockServer::start().await;
    // The same upstream body serves both calls; the only difference is the
    // include_description argument, which changes local projection only.
    Mock::given(method("GET"))
        .and(path("/api/v2/tickets/11"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "ticket": {"id": 11, "subject": "Detail", "description": "<p>body</p>",
                       "description_text": "body", "status": 3}
        })))
        .expect(2)
        .mount(&server)
        .await;

    let base: reqwest::Url = format!("{}/api/v2", server.uri()).parse().unwrap();
    let harness = spawn(harness_config(), base).await;
    let stripped = harness
        .call(
            "ticket_read",
            args(json!({"action": "get", "ticket_id": 11})),
        )
        .await
        .expect("get succeeds");
    assert!(stripped["ticket"].get("description").is_none());
    assert!(stripped["ticket"].get("description_text").is_none());

    let kept = harness
        .call(
            "ticket_read",
            args(json!({"action": "get", "ticket_id": 11, "include_description": true})),
        )
        .await
        .expect("get with description succeeds");
    assert_eq!(kept["ticket"]["description_text"], json!("body"));

    assert_request_journal(
        &server,
        &[("GET", "/api/v2/tickets/11"), ("GET", "/api/v2/tickets/11")],
    )
    .await;
    harness.shutdown().await;
}

#[tokio::test]
async fn lookup_routes_hit_documented_paths() {
    let server = MockServer::start().await;
    // Ticket form fields (bare array envelope).
    Mock::given(method("GET"))
        .and(path("/api/v2/ticket_form_fields"))
        .and(query_param("workspace_id", "3"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(
            [{"id": 1, "name": "status", "label": "Status", "field_type": 2}]
        )))
        .expect(1)
        .mount(&server)
        .await;
    // Conversations.
    Mock::given(method("GET"))
        .and(path("/api/v2/tickets/11/conversations"))
        .and(query_param("per_page", "25"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "conversations": [{"id": 5, "private": true, "body": "<p>note</p>",
                               "body_text": "note",
                               "attachments": [{"id": 9, "attachment_url": "https://s3.amazonaws.com/x"}]}]
        })))
        .expect(1)
        .mount(&server)
        .await;
    // Requested items.
    Mock::given(method("GET"))
        .and(path("/api/v2/tickets/11/requested_items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "requested_items": [{"id": 21, "quantity": 1, "stage": "Approved",
                                 "service_item_name": "Laptop",
                                 "cloud_files": [{"url": "https://cloud/x"}]}]
        })))
        .expect(1)
        .mount(&server)
        .await;
    // Tasks list and detail.
    Mock::given(method("GET"))
        .and(path("/api/v2/tickets/11/tasks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "tasks": [{"id": 31, "title": "Check", "status": 1}]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v2/tickets/11/tasks/31"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "task": {"id": 31, "title": "Check", "status": 1}
        })))
        .expect(1)
        .mount(&server)
        .await;
    // People and organization lookups.
    Mock::given(method("GET"))
        .and(path("/api/v2/requesters/5"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "requester": {"id": 5, "primary_email": "a@b.test", "active": true}
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v2/agents"))
        .and(query_param("page", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "agents": [{"id": 6, "email": "agent@b.test", "occasional": false}]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v2/groups"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "groups": [{"id": 7, "name": "L1"}]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v2/workspaces"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "workspaces": [{"id": 3, "name": "Client", "primary": false}]
        })))
        .expect(1)
        .mount(&server)
        .await;
    // Service catalog list and detail (by display ID).
    Mock::given(method("GET"))
        .and(path("/api/v2/service_catalog/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "service_items": [{"id": 1, "display_id": 8, "name": "Laptop", "cost": "999.00"}]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v2/service_catalog/items/8"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "service_item": {"id": 1, "display_id": 8, "name": "Laptop",
                             "delivery_time": 3, "allow_quantity": true}
        })))
        .expect(1)
        .mount(&server)
        .await;

    let base: reqwest::Url = format!("{}/api/v2", server.uri()).parse().unwrap();
    let harness = spawn(harness_config(), base).await;

    let fields = harness
        .call("ticket_read", args(json!({"action": "fields"})))
        .await
        .expect("fields");
    assert_eq!(fields["count"], json!(1));
    assert_eq!(fields["fields"][0]["name"], json!("status"));

    let conversations = harness
        .call(
            "ticket_read",
            args(json!({"action": "conversations", "ticket_id": 11})),
        )
        .await
        .expect("conversations");
    assert_eq!(
        conversations["conversations"][0]["body_text"],
        json!("note")
    );
    assert!(
        conversations["conversations"][0]["attachments"][0]
            .get("attachment_url")
            .is_none(),
        "conversation attachment links must be stripped"
    );

    let requested = harness
        .call(
            "ticket_read",
            args(json!({"action": "requested_items", "ticket_id": 11})),
        )
        .await
        .expect("requested items");
    assert_eq!(
        requested["requested_items"][0]["service_item_name"],
        json!("Laptop")
    );
    assert!(
        requested["requested_items"][0].get("cloud_files").is_none(),
        "cloud file links must be dropped"
    );

    let tasks = harness
        .call(
            "ticket_task_read",
            args(json!({"action": "list", "ticket_id": 11})),
        )
        .await
        .expect("tasks");
    assert_eq!(tasks["count"], json!(1));
    let task = harness
        .call(
            "ticket_task_read",
            args(json!({"action": "get", "ticket_id": 11, "task_id": 31})),
        )
        .await
        .expect("task detail");
    assert_eq!(task["task"]["title"], json!("Check"));

    let requester = harness
        .call(
            "requester_read",
            args(json!({"action": "get", "requester_id": 5})),
        )
        .await
        .expect("requester");
    assert_eq!(requester["requester"]["primary_email"], json!("a@b.test"));

    let agents = harness
        .call("agent_read", args(json!({"action": "list"})))
        .await
        .expect("agents");
    assert_eq!(agents["count"], json!(1));

    let groups = harness
        .call(
            "group_read",
            args(json!({"action": "list", "group_type": "agent"})),
        )
        .await
        .expect("groups");
    assert_eq!(groups["groups"][0]["name"], json!("L1"));

    let workspaces = harness
        .call("organization_read", args(json!({"action": "workspaces"})))
        .await
        .expect("workspaces");
    assert_eq!(workspaces["workspaces"][0]["id"], json!(3));

    let items = harness
        .call("catalog_read", args(json!({"action": "list"})))
        .await
        .expect("catalog list");
    assert_eq!(items["service_items"][0]["display_id"], json!(8));
    let item = harness
        .call(
            "catalog_read",
            args(json!({"action": "get", "display_id": 8})),
        )
        .await
        .expect("catalog detail");
    assert_eq!(item["service_item"]["delivery_time"], json!(3));

    // The complete ordered journal of every lookup above.
    assert_request_journal(
        &server,
        &[
            ("GET", "/api/v2/ticket_form_fields"),
            ("GET", "/api/v2/tickets/11/conversations"),
            ("GET", "/api/v2/tickets/11/requested_items"),
            ("GET", "/api/v2/tickets/11/tasks"),
            ("GET", "/api/v2/tickets/11/tasks/31"),
            ("GET", "/api/v2/requesters/5"),
            ("GET", "/api/v2/agents"),
            ("GET", "/api/v2/groups"),
            ("GET", "/api/v2/workspaces"),
            ("GET", "/api/v2/service_catalog/items"),
            ("GET", "/api/v2/service_catalog/items/8"),
        ],
    )
    .await;

    harness.shutdown().await;
}

#[tokio::test]
async fn api_read_returns_native_json_under_tenant_constraints() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v2/products"))
        .and(query_param("page", "2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "products": [{"id": 1, "name": "Widget"}]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let base: reqwest::Url = format!("{}/api/v2", server.uri()).parse().unwrap();
    let harness = spawn(harness_config(), base).await;
    let output = harness
        .call(
            "api_read",
            args(json!({"path": "/products", "query": [{"name": "page", "value": "2"}]})),
        )
        .await
        .expect("api_read succeeds");
    assert_eq!(output["products"][0]["name"], json!("Widget"));
    assert_request_journal(&server, &[("GET", "/api/v2/products")]).await;
    harness.shutdown().await;
}

#[tokio::test]
async fn api_read_rejects_unsafe_paths_before_any_dispatch() {
    let server = MockServer::start().await;
    let base: reqwest::Url = format!("{}/api/v2", server.uri()).parse().unwrap();
    let harness = spawn(harness_config(), base).await;
    for hostile in ["../tickets", "https://evil.test/tickets", "tickets//42", ""] {
        let outcome = harness
            .call("api_read", args(json!({"path": hostile})))
            .await;
        assert!(outcome.is_err(), "expected rejection of {hostile:?}");
    }
    // Zero dispatch: nothing reached the wire.
    assert_request_journal(&server, &[]).await;
    harness.shutdown().await;
}

#[tokio::test]
async fn upstream_failures_surface_as_sanitized_tool_errors() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v2/tickets/404"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v2/tickets"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "description": "Validation failed",
            "errors": [{"field": "workspace_id", "message": "is invalid", "code": "invalid_value"}]
        })))
        .mount(&server)
        .await;

    let base: reqwest::Url = format!("{}/api/v2", server.uri()).parse().unwrap();
    let harness = spawn(harness_config(), base).await;
    let not_found = harness
        .call(
            "ticket_read",
            args(json!({"action": "get", "ticket_id": 404})),
        )
        .await;
    let not_found = not_found.expect_err("404 becomes a tool error");
    assert!(not_found.contains("404"), "{not_found}");

    let validation = harness
        .call("ticket_read", args(json!({"action": "list"})))
        .await;
    let validation = validation.expect_err("400 becomes a tool error");
    assert!(validation.contains("Validation failed"), "{validation}");
    assert!(
        validation.contains("workspace_id") && validation.contains("invalid_value"),
        "field-level detail is surfaced: {validation}"
    );
    assert_request_journal(
        &server,
        &[("GET", "/api/v2/tickets/404"), ("GET", "/api/v2/tickets")],
    )
    .await;
    harness.shutdown().await;
}

#[tokio::test]
async fn api_read_strips_signed_links_from_native_json() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v2/tickets/11"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "ticket": {
                "id": 11,
                "subject": "Native",
                "attachments": [
                    {"id": 3, "name": "a.png",
                     "attachment_url": "https://s3.amazonaws.com/cdn.freshgenie.com/data/helpdesk/attachments/production/1/a.png?X-Amz-Signature=zz"}
                ],
                "conversation": {
                    "cloud_files": [{"url": "https://cloud/x"}],
                    "attachments": [{"id": 4, "attachment_url": "https://s3.amazonaws.com/signed2"}]
                }
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let base: reqwest::Url = format!("{}/api/v2", server.uri()).parse().unwrap();
    let harness = spawn(harness_config(), base).await;
    let output = harness
        .call("api_read", args(json!({"path": "tickets/11"})))
        .await
        .expect("api_read succeeds");
    // Native structure intact, signed links gone everywhere.
    assert_eq!(output["ticket"]["subject"], json!("Native"));
    assert_eq!(output["ticket"]["attachments"][0]["name"], json!("a.png"));
    assert!(
        output["ticket"]["attachments"][0]
            .get("attachment_url")
            .is_none(),
        "signed link must be redacted: {output}"
    );
    assert!(
        output["ticket"]["conversation"]
            .get("cloud_files")
            .is_none()
    );
    let serialized = serde_json::to_string(&output).expect("serialize");
    assert!(
        !serialized.contains("s3.amazonaws.com") && !serialized.contains("X-Amz-Signature"),
        "no signed URL fragments may survive: {serialized}"
    );
    harness.shutdown().await;
}

#[tokio::test]
async fn disabled_tool_call_is_observed_against_an_empty_tenant_journal() {
    // A tickets-only selection: api_read is known but disabled. The call
    // reaches the real server and is rejected with the not-enabled error
    // while the tenant journal stays empty — zero dispatch, observed at the
    // wire.
    let config = Config::from_sources(
        Some(SYNTHETIC_DOMAIN),
        Some("synthetic-key"),
        Some("tickets"),
        None,
        None,
        None,
    )
    .expect("tickets-only config");
    let server = MockServer::start().await;
    let base: reqwest::Url = format!("{}/api/v2", server.uri()).parse().unwrap();
    let harness = spawn(config, base).await;
    let outcome = harness
        .call("api_read", args(json!({"path": "tickets"})))
        .await;
    let error = outcome.expect_err("a disabled tool must be rejected");
    assert!(error.contains("not enabled"), "{error}");
    assert_request_journal(&server, &[]).await;
    harness.shutdown().await;
}
