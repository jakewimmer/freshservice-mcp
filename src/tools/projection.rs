// pattern: Functional Core
//! Shared projection helpers for tool outputs: compact records, consistent
//! status names when known, and removal of fetchable signed links.
//!
//! Attachment metadata is kept (id, name, size, content type) but signed
//! storage URLs are stripped: downloads are resolved by ID through verified
//! metadata, and signed links are never echoed into results. Every
//! projection routes its output through [`crate::sanitize::value`] with the
//! caller's [`crate::sanitize::Secrets`], so projected reads carry the same
//! redactions as every other output.

use serde_json::{Map, Value};

use crate::sanitize::Secrets;

/// Documented standard ticket status values: the Freshservice v2 docs define
/// 2 Open, 3 Pending, 4 Resolved, and 5 Closed, and nothing else. Custom
/// tenant statuses have their own numeric IDs and are passed through without
/// an invented name.
pub fn status_name(status: i64) -> Option<&'static str> {
    match status {
        2 => Some("Open"),
        3 => Some("Pending"),
        4 => Some("Resolved"),
        5 => Some("Closed"),
        _ => None,
    }
}

/// Documented standard priority values.
pub fn priority_name(priority: i64) -> Option<&'static str> {
    match priority {
        1 => Some("Low"),
        2 => Some("Medium"),
        3 => Some("High"),
        4 => Some("Urgent"),
        _ => None,
    }
}

/// Project an upstream ticket list record to its compact triage shape.
///
/// Bodies (description HTML/text) are never fetched per list item; the
/// projection simply does not carry them.
pub fn compact_ticket(record: &Map<String, Value>, secrets: &Secrets) -> Value {
    let mut out = Map::new();
    let keys = [
        "id",
        "workspace_id",
        "subject",
        "type",
        "requester_id",
        "requested_for_id",
        "responder_id",
        "group_id",
        "department_id",
        "priority",
        "created_at",
        "updated_at",
        "due_by",
        "fr_due_by",
        "is_escalated",
    ];
    for key in keys {
        if let Some(found) = record.get(key) {
            out.insert(key.to_owned(), found.clone());
        }
    }
    if let Some(status) = record.get("status").and_then(Value::as_i64) {
        out.insert("status".to_owned(), Value::from(status));
        if let Some(name) = status_name(status) {
            out.insert("status_name".to_owned(), Value::from(name));
        }
    }
    if let Some(priority) = record.get("priority").and_then(Value::as_i64)
        && let Some(name) = priority_name(priority)
    {
        out.insert("priority_name".to_owned(), Value::from(name));
    }
    // Attachment metadata when the upstream list supplied it; the whole
    // projection is sanitized so signed links never survive.
    if let Some(attachments) = record.get("attachments") {
        out.insert("attachments".to_owned(), attachments.clone());
    }
    let mut value = Value::Object(out);
    crate::sanitize::value(&mut value, secrets);
    value
}

/// Project a full ticket record for detail views: everything upstream
/// returned, minus description bodies unless opted in, minus signed links.
pub fn detail_ticket(
    record: &Map<String, Value>,
    include_description: bool,
    secrets: &Secrets,
) -> Value {
    let mut out = record.clone();
    if !include_description {
        out.remove("description");
        out.remove("description_text");
    }
    let mut value = Value::Object(out);
    crate::sanitize::value(&mut value, secrets);
    value
}

/// Project a conversation record: plain-text body by default, HTML only when
/// explicitly requested; attachment metadata without signed links.
pub fn compact_conversation(
    record: &Map<String, Value>,
    include_body_html: bool,
    secrets: &Secrets,
) -> Value {
    let mut out = Map::new();
    for key in [
        "id",
        "ticket_id",
        "private",
        "incoming",
        "source",
        "user_id",
        "support_email",
        "to_emails",
        "cc_emails",
        "bcc_emails",
        "from_email",
        "created_at",
        "updated_at",
    ] {
        if let Some(found) = record.get(key) {
            out.insert(key.to_owned(), found.clone());
        }
    }
    if let Some(attachments) = record.get("attachments") {
        out.insert("attachments".to_owned(), attachments.clone());
    }
    // Plain text by default; the HTML body only on explicit request.
    if include_body_html {
        if let Some(body) = record.get("body") {
            out.insert("body".to_owned(), body.clone());
        } else if let Some(body_text) = record.get("body_text") {
            out.insert("body_text".to_owned(), body_text.clone());
        }
    } else if let Some(body_text) = record.get("body_text") {
        out.insert("body_text".to_owned(), body_text.clone());
    }
    let mut value = Value::Object(out);
    crate::sanitize::value(&mut value, secrets);
    value
}

/// Pagination context appended to list outputs.
///
/// Continuation follows the documented upstream pagination contract: the
/// Link response header advertises rel="next" when a next page exists, and
/// the filter endpoint supplies a `total`. When the header definitively
/// advertises a next page, that wins. A full page without the header stays a
/// conservative, uncertain continuation (not every list view is documented
/// to implement the header), and a partial page is a verified end. The
/// next-page pointer is a page number only; upstream URLs are never exposed.
pub fn pagination(
    page: u32,
    per_page: u32,
    items: usize,
    total: Option<i64>,
    link_next: Option<bool>,
) -> Value {
    let more_pages = link_next == Some(true) || items == per_page as usize;
    let mut out = Map::new();
    out.insert("page".to_owned(), Value::from(page));
    out.insert("per_page".to_owned(), Value::from(per_page));
    out.insert("more_pages".to_owned(), Value::from(more_pages));
    if more_pages {
        out.insert("next_page".to_owned(), Value::from(page + 1));
    }
    if let Some(total) = total {
        out.insert("total".to_owned(), Value::from(total));
    }
    Value::Object(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn secrets() -> Secrets {
        Secrets::from_api_key("synthetic-key")
    }

    #[test]
    fn compact_ticket_carries_triage_fields_and_names() {
        let record = json!({
            "id": 7,
            "subject": "Printer on fire",
            "description": "<p>long html</p>",
            "description_text": "long html",
            "status": 2,
            "priority": 4,
            "type": "Incident",
            "requester_id": 3,
            "workspace_id": 2,
            "custom_fields": {"team": "ops"},
        })
        .as_object()
        .expect("object")
        .clone();
        let compact = compact_ticket(&record, &secrets());
        assert_eq!(compact["id"], json!(7));
        assert_eq!(compact["status_name"], json!("Open"));
        assert_eq!(compact["priority_name"], json!("Urgent"));
        assert!(compact.get("description").is_none());
        assert!(compact.get("description_text").is_none());
        // Non-triage data stays out of the compact record.
        assert!(compact.get("custom_fields").is_none());
    }

    #[test]
    fn unknown_statuses_pass_through_without_names() {
        let record = json!({"id": 1, "status": 42}).as_object().unwrap().clone();
        let compact = compact_ticket(&record, &secrets());
        assert_eq!(compact["status"], json!(42));
        assert!(compact.get("status_name").is_none());
    }

    #[test]
    fn projections_strip_signed_links_and_redact_marker_urls() {
        // The same upstream fixture flows through the detail projection:
        // removed fields disappear, marker URLs in surviving string fields
        // are redacted, and unrelated sibling content survives.
        let record = json!({
            "id": 5,
            "subject": "kept",
            "attachments": [
                {"id": 1, "name": "a.png", "attachment_url": "https://s3.amazonaws.com/signed?sig=1"},
                {"id": 2, "name": "b.png", "attachment_url": "https://s3.amazonaws.com/signed2"}
            ],
            "cloud_files": [{"url": "https://dropbox/x"}],
            "conversation": {"attachments": [{"id": 3, "attachment_url": "https://s3.amazonaws.com/s3"}]},
            "mirror_url": "https://s3.amazonaws.com/bucket/obj?X-Amz-Signature=abc",
        })
        .as_object()
        .unwrap()
        .clone();
        let detail = detail_ticket(&record, false, &secrets());
        let attachments = detail["attachments"].as_array().unwrap();
        assert!(
            attachments
                .iter()
                .all(|a| a.get("attachment_url").is_none())
        );
        assert_eq!(attachments[0]["name"], json!("a.png"));
        assert!(detail.get("cloud_files").is_none());
        assert!(
            detail["conversation"]["attachments"][0]
                .get("attachment_url")
                .is_none()
        );
        assert_eq!(detail["mirror_url"], json!("[redacted-url]"));
        assert_eq!(detail["subject"], json!("kept"));
    }

    #[test]
    fn conversation_projection_prefers_plain_text() {
        let record = json!({
            "id": 9,
            "private": true,
            "body": "<p>html</p>",
            "body_text": "html",
            "attachments": [{"id": 4, "attachment_url": "https://s3.amazonaws.com/x"}],
        })
        .as_object()
        .unwrap()
        .clone();
        let compact = compact_conversation(&record, false, &secrets());
        assert_eq!(compact["body_text"], json!("html"));
        assert!(compact.get("body").is_none());
        assert!(compact["attachments"][0].get("attachment_url").is_none());
        let with_html = compact_conversation(&record, true, &secrets());
        assert_eq!(with_html["body"], json!("<p>html</p>"));
    }

    #[test]
    fn pagination_reports_conservative_continuation() {
        let page = pagination(2, 30, 30, Some(100), None);
        assert_eq!(page["more_pages"], json!(true));
        assert_eq!(page["total"], json!(100));
        assert_eq!(page["next_page"], json!(3));
        let last = pagination(4, 30, 12, None, None);
        assert_eq!(last["more_pages"], json!(false));
        assert!(last.get("total").is_none());
        assert!(last.get("next_page").is_none());
        // The documented Link header wins when it advertises a next page,
        // even on a partial page; its absence never fakes an end on a full
        // page.
        let linked = pagination(1, 30, 7, None, Some(true));
        assert_eq!(linked["more_pages"], json!(true));
        assert_eq!(linked["next_page"], json!(2));
        let full_without_link = pagination(1, 30, 30, None, Some(false));
        assert_eq!(full_without_link["more_pages"], json!(true));
    }
}
