// pattern: Functional Core
//! Result budgeting: every tool result is measured as the complete compact
//! UTF-8 serialized MCP `CallToolResult` (text and structured representations
//! included, JSON-RPC envelope excluded). Inputs arrive already sanitized:
//! the server applies [`crate::sanitize::value`] before it measures or
//! spills, so the measured, persisted, and parsed-back content is always
//! the sanitized form. Reads that exceed the budget are
//! saved in full to the exchange directory as sanitized JSON and replaced by
//! a bounded receipt. Completed mutations never become retryable failures
//! because of response size: if their oversized response cannot be saved, a
//! bounded success note is returned instead.

use rmcp::model::{CallToolResult, ContentBlock};
use serde_json::Value;

use crate::error::Error;
use crate::exchange::Exchange;

/// Well-known list keys used to summarize spilled payloads.
const LIST_KEYS: [&str; 24] = [
    "tickets",
    "conversations",
    "tasks",
    "requesters",
    "agents",
    "agent_groups",
    "requester_groups",
    "groups",
    "departments",
    "locations",
    "workspaces",
    "items",
    "results",
    "records",
    "requested_items",
    "requested_for",
    "attachments",
    "fields",
    "choices",
    "companies",
    "products",
    "vendors",
    "assets",
    "service_items",
];

/// Pagination keys surfaced in spill receipts when present.
const PAGINATION_KEYS: [&str; 8] = [
    "page",
    "per_page",
    "total",
    "total_pages",
    "more_pages",
    "next_page",
    "count",
    "has_more",
];

/// Outcome of finalizing a tool result.
#[derive(Debug)]
pub enum Finalized {
    /// Fits the budget: return it directly.
    Fit(CallToolResult),
    /// Exceeded the budget and was saved: return the receipt.
    Spilled(CallToolResult),
    /// A completed write whose response could not be represented: return the
    /// bounded success note (never an error).
    WriteWithheld(CallToolResult),
}

/// Finalize a read result under the budget.
pub fn finalize_read(value: Value, budget: usize, exchange: &Exchange) -> Result<Finalized, Error> {
    let (result, measured) = measured_result(&value)?;
    if measured <= budget {
        return Ok(Finalized::Fit(result));
    }
    let receipt = spill_receipt(&value, measured, budget, exchange)?;
    Ok(Finalized::Spilled(receipt))
}

/// Finalize a completed write result under the budget.
///
/// `completed_note` describes the mutation in bounded text and is returned
/// when even the spill receipt cannot be produced: the mutation is complete
/// and is never reported as failed, and the caller must never retry it.
pub fn finalize_write(
    value: Value,
    budget: usize,
    exchange: &Exchange,
    completed_note: &'static str,
) -> Result<Finalized, Error> {
    let (result, measured) = measured_result(&value)?;
    if measured <= budget {
        return Ok(Finalized::Fit(result));
    }
    match spill_receipt(&value, measured, budget, exchange) {
        Ok(receipt) => Ok(Finalized::Spilled(receipt)),
        Err(_) => Ok(Finalized::WriteWithheld(success_note(completed_note))),
    }
}

/// Serialize one JSON value into the exact wire shape of a successful tool
/// result and measure the complete serialized `CallToolResult`.
pub(crate) fn measured_result(value: &Value) -> Result<(CallToolResult, usize), Error> {
    let text = serde_json::to_string(value).map_err(|_| Error::Schema {
        detail: "the tool result could not be serialized".to_owned(),
    })?;
    let structured = value.as_object().cloned().unwrap_or_default();
    let mut result = CallToolResult::structured(Value::Object(structured));
    result.content = vec![ContentBlock::text(text)];
    let measured = serde_json::to_vec(&result)
        .map_err(|_| Error::Schema {
            detail: "the tool result could not be measured".to_owned(),
        })?
        .len();
    Ok((result, measured))
}

/// Build the bounded spill receipt for a read or write value.
fn spill_receipt(
    value: &Value,
    measured: usize,
    budget: usize,
    exchange: &Exchange,
) -> Result<CallToolResult, Error> {
    let serialized = serde_json::to_string_pretty(value).map_err(|_| Error::SpillFailed {
        reason: "the value could not be serialized".to_owned(),
    })?;
    let published = exchange
        .publish_bytes("response.json", serialized.as_bytes())
        .map_err(|e| Error::SpillFailed {
            reason: e.to_string(),
        })?;
    let receipt = build_receipt(value, &published, measured, budget);
    let (result, receipt_size) = measured_result(&receipt)?;
    if receipt_size > budget {
        return Err(Error::SpillFailed {
            reason: format!(
                "the receipt ({receipt_size} bytes) does not fit the response budget; lower the budget pressure by narrowing the request"
            ),
        });
    }
    Ok(result)
}

/// Assemble the receipt value: bounded path, sizes, counts, pagination.
fn build_receipt(
    value: &Value,
    published: &crate::exchange::PublishedFile,
    measured: usize,
    budget: usize,
) -> Value {
    let mut receipt = serde_json::json!({
        "spilled": true,
        "saved_to": published.absolute_path.display().to_string(),
        "saved_bytes": published.byte_size,
        "result_bytes": measured,
        "budget_bytes": budget,
        "note": "the full sanitized JSON value was saved to the exchange directory at the path above; it is removed when the session ends unless the server was started with --attachment-dir",
    });
    let Some(object) = receipt.as_object_mut() else {
        return receipt;
    };
    if let Some(items) = content_summary(value) {
        object.insert("items".to_owned(), items);
    }
    if let Some(pagination) = pagination_context(value) {
        object.insert("pagination".to_owned(), pagination);
    }
    receipt
}

/// Summarize the list contents of a spilled value.
fn content_summary(value: &Value) -> Option<Value> {
    match value {
        Value::Array(items) => Some(serde_json::json!({"count": items.len()})),
        Value::Object(map) => {
            for key in LIST_KEYS {
                if let Some(items) = map.get(key).and_then(Value::as_array) {
                    return Some(serde_json::json!({"collection": key, "count": items.len()}));
                }
            }
            Some(serde_json::json!({"count": map.len()}))
        }
        _ => None,
    }
}

/// Extract the pagination context of a spilled value when present. Wrapped
/// list outputs nest their pagination object one level down; the nested keys
/// surface in the receipt so a spilled page keeps its continuation context.
fn pagination_context(value: &Value) -> Option<Value> {
    let object = value.as_object()?;
    let mut pagination = serde_json::Map::new();
    for key in PAGINATION_KEYS {
        if let Some(found) = object.get(key) {
            pagination.insert(key.to_owned(), found.clone());
        }
    }
    if let Some(nested) = object.get("pagination").and_then(Value::as_object) {
        for (key, found) in nested {
            pagination
                .entry(key.clone())
                .or_insert_with(|| found.clone());
        }
    }
    if pagination.is_empty() {
        None
    } else {
        Some(Value::Object(pagination))
    }
}

/// A bounded success note for a completed write whose response could not be
/// represented.
fn success_note(note: &'static str) -> CallToolResult {
    let text = format!(
        "{note} The full response exceeded the response budget and could not be saved or summarized. \
         The operation is complete; do not repeat it."
    );
    CallToolResult::success(vec![ContentBlock::text(text)])
}

/// Build a successful structured tool result for values already known to fit.
pub fn structured_result(value: Value) -> Result<CallToolResult, Error> {
    measured_result(&value).map(|(result, _)| result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rmcp::model::ContentBlock;

    fn big_value(items: usize) -> Value {
        serde_json::json!({
            "tickets": (0..items)
                .map(|i| serde_json::json!({
                    "id": i,
                    "subject": "synthetic subject with \"quotes\" and é multibyte".repeat(4),
                }))
                .collect::<Vec<_>>(),
            "page": 1,
            "per_page": 25,
        })
    }

    fn text_of(result: &CallToolResult) -> String {
        result
            .content
            .iter()
            .filter_map(|block| match block {
                ContentBlock::Text(text) => Some(text.text.clone()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn measurement_covers_text_and_structured_representations() {
        let value = big_value(2);
        let (result, measured) = measured_result(&value).expect("measured");
        // The measured size must equal the full serialized CallToolResult.
        let wire = serde_json::to_vec(&result).expect("serialize");
        assert_eq!(measured, wire.len());
        // It includes both the text block and the structured representation.
        assert!(measured >= 2 * serde_json::to_string(&value).unwrap().len());
        // A list value is object-shaped and carries structured content.
        assert!(result.structured_content.is_some());
    }

    #[test]
    fn below_at_above_budget_boundaries() {
        let exchange = Exchange::open_private().expect("exchange");
        let value = big_value(4);
        let (_, measured) = measured_result(&value).expect("measured");

        // Below: fits, no spill.
        let outcome = finalize_read(value.clone(), measured + 1, &exchange).expect("finalize");
        assert!(matches!(outcome, Finalized::Fit(_)));

        // At the exact boundary: fits.
        let outcome = finalize_read(value.clone(), measured, &exchange).expect("finalize");
        assert!(matches!(outcome, Finalized::Fit(_)));

        // Above: spills with a bounded receipt.
        let outcome = finalize_read(value.clone(), measured - 1, &exchange).expect("finalize");
        match outcome {
            Finalized::Spilled(result) => {
                let receipt: Value =
                    serde_json::from_str(&text_of(&result)).expect("receipt is JSON");
                assert_eq!(receipt["spilled"], serde_json::json!(true));
                let saved_to = receipt["saved_to"].as_str().expect("path");
                let saved = std::fs::read_to_string(saved_to).expect("spill file readable");
                let parsed: Value = serde_json::from_str(&saved).expect("spill parses");
                // The parsed spill equals the entire sanitized original.
                assert_eq!(parsed, value);
                assert_eq!(receipt["result_bytes"], serde_json::json!(measured));
                assert_eq!(receipt["items"]["collection"], serde_json::json!("tickets"));
                assert_eq!(receipt["items"]["count"], serde_json::json!(4));
                assert_eq!(receipt["pagination"]["page"], serde_json::json!(1));
            }
            other => panic!("expected spill, got {other:?}"),
        }
    }

    #[test]
    fn spill_parses_back_to_the_entire_sanitized_value_with_escapes() {
        let exchange = Exchange::open_private().expect("exchange");
        let fragment = serde_json::json!({
            "html": "<script>alert(\"x\")</script>\r\n\t\u{1}",
            "emoji": "🚀",
            "nested": {"a": [1, 2, {"b": null}]},
        });
        let value = serde_json::json!({
            "results": (0..6).map(|i| {
                let mut item = fragment.clone();
                item["index"] = serde_json::json!(i);
                item
            }).collect::<Vec<_>>(),
        });
        let (_, measured) = measured_result(&value).expect("measured");
        let outcome =
            finalize_read(value.clone(), measured.saturating_sub(1), &exchange).expect("finalize");
        let Finalized::Spilled(result) = outcome else {
            panic!("expected spill");
        };
        let receipt: Value = serde_json::from_str(&text_of(&result)).expect("receipt");
        let saved: Value = serde_json::from_str(
            &std::fs::read_to_string(receipt["saved_to"].as_str().unwrap()).unwrap(),
        )
        .expect("spill parses");
        assert_eq!(saved, value);
    }

    #[test]
    fn impossible_receipt_returns_a_bounded_error_for_reads() {
        let exchange = Exchange::open_private().expect("exchange");
        let value = serde_json::json!({"tickets": [1, 2, 3]});
        let outcome = finalize_read(value, 10, &exchange);
        let err = outcome.expect_err("a receipt that cannot fit is a bounded error");
        assert!(err.to_string().contains("does not fit"), "{err}");
    }

    #[test]
    fn spill_receipt_fits_the_budget_on_the_wire() {
        let exchange = Exchange::open_private().expect("exchange");
        let value = big_value(30);
        let (_, measured) = measured_result(&value).expect("measured");
        let Finalized::Spilled(result) =
            finalize_read(value, measured - 1, &exchange).expect("spill")
        else {
            panic!("expected spill");
        };
        // The returned receipt, serialized exactly as it would travel, must
        // fit the chosen budget.
        let wire = serde_json::to_vec(&result).expect("receipt serializes");
        assert!(
            wire.len() < measured,
            "receipt ({} bytes) exceeds budget {}",
            wire.len(),
            measured - 1
        );
        // The receipt must also fit the smallest supported startup budget.
        assert!(
            wire.len() <= crate::limits::MIN_RESPONSE_BUDGET,
            "receipt ({} bytes) cannot fit the minimum supported budget",
            wire.len()
        );
        assert_ne!(result.is_error, Some(true));
    }

    #[test]
    fn spill_receipt_stays_bounded_for_a_long_operator_root() {
        // A deep, long operator directory path must not blow up the receipt.
        let temp = tempfile::tempdir().expect("tempdir");
        let mut deep = temp.path().to_path_buf();
        for i in 0..24 {
            deep = deep.join(format!("level-{i:0>3}-directory-name"));
        }
        std::fs::create_dir_all(&deep).expect("deep dirs");
        let exchange = Exchange::open_operator(&deep).expect("open long root");
        let value = big_value(30);
        let (_, measured) = measured_result(&value).expect("measured");
        let Finalized::Spilled(result) =
            finalize_read(value, measured - 1, &exchange).expect("spill")
        else {
            panic!("expected spill");
        };
        let wire = serde_json::to_vec(&result).expect("receipt serializes");
        assert!(
            wire.len() < measured,
            "long-root receipt {} exceeds budget {}",
            wire.len(),
            measured - 1
        );
        // Compare the parsed saved_to VALUE: serialized JSON escapes
        // backslashes on Windows, so a raw contains() against the root can
        // never match there. The saved file must sit in the operator root.
        let receipt: serde_json::Value =
            serde_json::from_str(&text_of(&result)).expect("receipt parses");
        let saved_to = receipt["saved_to"].as_str().expect("saved_to is a string");
        let root = exchange.root().display().to_string();
        assert!(
            saved_to.starts_with(&root),
            "receipt path {saved_to:?} must sit inside the operator root {root:?}"
        );
    }

    #[test]
    // Windows keeps the exchange root open through a held handle that does
    // not share delete, so the operator directory cannot be removed while
    // the server runs — a stronger guarantee than this Unix-specific test
    // exercises (publishing fails because the directory vanished).
    #[cfg(not(windows))]
    fn completed_write_never_becomes_a_retryable_failure() {
        // A failing exchange: the operator directory is removed after open.
        let temp = tempfile::tempdir().expect("tempdir");
        let dir = temp.path().join("exchange");
        std::fs::create_dir(&dir).expect("create");
        let exchange = Exchange::open_operator(&dir).expect("open");
        std::fs::remove_dir_all(&dir).expect("remove dir to break publishing");

        let value = big_value(50);
        let (_, measured) = measured_result(&value).expect("measured");
        let outcome = finalize_write(value, measured - 1, &exchange, "The batch completed.")
            .expect("a completed write never errors");
        match outcome {
            Finalized::WriteWithheld(result) => {
                let text = text_of(&result);
                assert!(text.contains("The batch completed."), "{text}");
                assert!(text.contains("do not repeat"), "{text}");
                // The withheld note is a success result on the wire: not an
                // error flag, and small enough for any supported budget.
                assert_ne!(result.is_error, Some(true));
                let wire = serde_json::to_vec(&result).expect("withheld serializes");
                assert!(wire.len() <= crate::limits::MIN_RESPONSE_BUDGET);
            }
            other => panic!("expected withheld note, got {other:?}"),
        }

        // Receipt-overflow fallback (a budget too small for any receipt)
        // also returns a non-error withheld outcome, independent of any
        // filesystem failure.
        let exchange2 = Exchange::open_private().expect("exchange");
        let small = serde_json::json!({"tickets": [1]});
        let outcome = finalize_write(small, 10, &exchange2, "The change completed.")
            .expect("a completed write never errors even on receipt overflow");
        assert!(
            matches!(outcome, Finalized::WriteWithheld(_)),
            "receipt overflow must withhold, not error: {outcome:?}"
        );

        // A write that fits returns directly; a write that spills returns a receipt.
        let exchange3 = Exchange::open_private().expect("exchange");
        let small = serde_json::json!({"deleted": true});
        let outcome = finalize_write(small, 100_000, &exchange3, "unused").expect("fit");
        assert!(matches!(outcome, Finalized::Fit(_)));
        let big = big_value(30);
        let (_, measured) = measured_result(&big).expect("measured");
        let outcome = finalize_write(big, measured - 1, &exchange3, "The batch completed.")
            .expect("spill works");
        assert!(matches!(outcome, Finalized::Spilled(_)));
    }

    #[test]
    fn summary_counts_reflect_shape() {
        let exchange = Exchange::open_private().expect("exchange");
        // Array top level, large enough that the receipt fits the budget.
        let value = serde_json::json!((0..400).collect::<Vec<_>>());
        let (_, measured) = measured_result(&value).expect("measured");
        let Finalized::Spilled(result) =
            finalize_read(value, measured - 1, &exchange).expect("spill")
        else {
            panic!("expected spill");
        };
        let receipt: Value = serde_json::from_str(&text_of(&result)).expect("receipt");
        assert_eq!(receipt["items"]["count"], serde_json::json!(400));
        assert!(receipt["pagination"].is_null());
    }
}
