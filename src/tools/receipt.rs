// pattern: Functional Core
//! Typed mutation outcomes and pure receipt rendering.
//!
//! Every submitted mutation — single or batch item — is classified into
//! exactly one [`Outcome`]: definitive success (including 204 and 2xx
//! responses whose body could not be read), definitive item-level rejection,
//! or unknown (the dispatch outcome is uncertain). Receipts are rendered
//! from outcomes without I/O so a completed write can never be reported as
//! a retryable failure. Credentials, permission, throttling, and pre-dispatch
//! validation failures stay errors and never become receipts.

use serde_json::{Map, Value};

use crate::error::{Error, FieldError, sanitize_text};
use crate::http::ApiResponse;
use crate::limits::{MAX_BATCH_ITEMS, MAX_SANITIZED_TEXT};
use crate::sanitize::Secrets;

/// Guidance attached to every unknown outcome: the mutation may already have
/// been applied, so the caller must reconcile before retrying.
pub const RECONCILE_NOTE: &str =
    "do not repeat this operation; reconcile the resource state (read it back) before retrying";

/// The definitive outcome of one submitted mutation.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    /// Upstream confirmed the change (2xx, including 204). `data` carries
    /// the sanitized response body when one was available;
    /// `data_unavailable` reports why no body could be read otherwise.
    Success {
        status: u16,
        data: Option<Value>,
        data_unavailable: Option<&'static str>,
    },
    /// Definitive item-level rejection with sanitized field details.
    Rejected {
        status: u16,
        details: Vec<FieldError>,
    },
    /// The dispatch outcome is not known: transport failure, timeout,
    /// disconnect, or an upstream 5xx/408 that may have applied the change.
    /// `status` is the received HTTP status when one arrived (5xx/408), and
    /// `None` for lost responses.
    Unknown {
        reason: String,
        retry_after: Option<String>,
        status: Option<u16>,
    },
    /// Never dispatched because an earlier item stopped the batch.
    NotAttempted,
}

/// One ordered batch receipt.
#[derive(Debug, Clone, PartialEq)]
pub struct BatchReceipt {
    pub index: usize,
    pub ticket_id: u64,
    pub outcome: Outcome,
}

/// Classify one definitive upstream response into an outcome.
///
/// Auth, permission, throttling, and redirect statuses never reach here: the
/// transport reports them as errors. A received 2xx is definitive even when
/// the body was malformed, oversized, or stalled. 408 and 5xx may have been
/// applied upstream before failing, so they classify as unknown.
pub fn classify_response(api: ApiResponse, secrets: &Secrets) -> Outcome {
    if api.status < 300 {
        let data = api.value.map(|mut value| {
            crate::sanitize::value(&mut value, secrets);
            value
        });
        return Outcome::Success {
            status: api.status,
            data,
            data_unavailable: api.data_unavailable,
        };
    }
    let uncertain = || Outcome::Unknown {
        reason: format!(
            "upstream returned HTTP {}; the change may or may not have been applied",
            api.status
        ),
        retry_after: api.rate_limit.clone().and_then(|info| info.retry_after),
        status: Some(api.status),
    };
    // 408 is a 4xx status whose outcome is uncertain: the upstream may have
    // processed the mutation before timing out.
    if api.status == 408 || !(400..500).contains(&api.status) {
        return uncertain();
    }
    Outcome::Rejected {
        status: api.status,
        details: crate::http::validation_details(api.value.as_ref()),
    }
}

/// Map a dispatch error to an outcome when the mutation may already have
/// been applied; `None` for errors that must stop everything (credentials,
/// permission, throttling, and pre-dispatch validation).
pub fn error_outcome(error: &Error) -> Option<Outcome> {
    match error {
        Error::Connect
        | Error::Timeout
        | Error::Body
        | Error::BodyTooLarge { .. }
        | Error::MalformedJson
        | Error::Upstream { .. } => Some(Outcome::Unknown {
            reason: sanitize_text(&error.to_string(), MAX_SANITIZED_TEXT),
            retry_after: error.rate_limit().and_then(|info| info.retry_after.clone()),
            status: None,
        }),
        Error::UnexpectedRedirect { status } => Some(Outcome::Unknown {
            reason: sanitize_text(&error.to_string(), MAX_SANITIZED_TEXT),
            retry_after: error.rate_limit().and_then(|info| info.retry_after.clone()),
            status: Some(*status),
        }),
        _ => None,
    }
}

/// Render the receipt for one submitted single mutation.
///
/// Definitive responses classify directly; transport failures whose dispatch
/// outcome is uncertain classify as unknown receipts. Credentials, permission,
/// throttling, and pre-dispatch validation failures stay errors.
pub fn single_receipt(
    operation: &str,
    result: Result<ApiResponse, Error>,
    budget: usize,
    secrets: &Secrets,
) -> Result<Value, Error> {
    let outcome = match result {
        Ok(api) => classify_response(api, secrets),
        Err(error) => match error_outcome(&error) {
            Some(outcome) => outcome,
            None => return Err(error),
        },
    };
    render_single(operation, &outcome, budget)
}

/// Pure rendering of one single-mutation receipt under the response budget:
/// response data is omitted whole (never truncated) when it would not fit.
fn render_single(operation: &str, outcome: &Outcome, budget: usize) -> Result<Value, Error> {
    let mut receipt = Map::new();
    receipt.insert("operation".to_owned(), Value::from(operation));
    match outcome {
        Outcome::Success {
            status,
            data,
            data_unavailable,
        } => {
            receipt.insert("outcome".to_owned(), Value::from("success"));
            receipt.insert("status".to_owned(), Value::from(*status));
            if let Some(reason) = data_unavailable {
                receipt.insert("data_unavailable".to_owned(), Value::from(*reason));
            }
            if let Some(data) = data {
                receipt.insert("data".to_owned(), data.clone());
                if !fits_budget(&Value::Object(receipt.clone()), budget) {
                    receipt.remove("data");
                }
            }
        }
        Outcome::Rejected { status, details } => {
            receipt.insert("outcome".to_owned(), Value::from("rejected"));
            receipt.insert("status".to_owned(), Value::from(*status));
            if !details.is_empty() {
                receipt.insert("details".to_owned(), details_value(details));
            }
        }
        Outcome::Unknown {
            reason,
            retry_after,
            status,
        } => {
            receipt.insert("outcome".to_owned(), Value::from("unknown"));
            if let Some(status) = status {
                receipt.insert("status".to_owned(), Value::from(*status));
            }
            receipt.insert("reason".to_owned(), Value::from(reason.clone()));
            if let Some(retry_after) = retry_after {
                receipt.insert("retry_after".to_owned(), Value::from(retry_after.clone()));
            }
            receipt.insert("note".to_owned(), Value::from(RECONCILE_NOTE));
        }
        Outcome::NotAttempted => {
            // Unreachable for single mutations; kept exhaustive so a future
            // caller cannot silently mislabel an undispatched mutation.
            receipt.insert("outcome".to_owned(), Value::from("not_attempted"));
        }
    }
    Ok(Value::Object(receipt))
}

/// Render ordered batch receipts with explicit outcome counts, preserving
/// every item's status.
///
/// If detailed rejection errors would make the receipt exceed the response
/// budget, details are dropped but every item's index, ticket_id and outcome
/// label are retained (a compact all-item receipt always fits the minimum
/// supported budget: 25 items × ~80 bytes ≈ 2 KB < 16,384).
pub fn batch_receipts(receipts: &[BatchReceipt], total: usize, budget: usize) -> Value {
    let detailed = build_batch(receipts, total, true);
    if fits_budget(&detailed, budget) {
        return detailed;
    }
    build_batch(receipts, total, false)
}

/// Build one batch receipt value; `include_details` keeps or drops
/// item-level rejection details.
fn build_batch(receipts: &[BatchReceipt], total: usize, include_details: bool) -> Value {
    let items: Vec<Value> = receipts
        .iter()
        .map(|receipt| {
            let mut item = Map::new();
            item.insert("index".to_owned(), Value::from(receipt.index));
            item.insert("ticket_id".to_owned(), Value::from(receipt.ticket_id));
            item.insert(
                "outcome".to_owned(),
                Value::from(outcome_label(&receipt.outcome)),
            );
            match &receipt.outcome {
                Outcome::Success {
                    status,
                    data_unavailable,
                    ..
                } => {
                    item.insert("status".to_owned(), Value::from(*status));
                    if let Some(reason) = data_unavailable {
                        item.insert("data_unavailable".to_owned(), Value::from(*reason));
                    }
                }
                Outcome::Rejected { status, details } => {
                    item.insert("status".to_owned(), Value::from(*status));
                    if include_details && !details.is_empty() {
                        item.insert("details".to_owned(), details_value(details));
                    }
                }
                Outcome::Unknown {
                    reason,
                    retry_after,
                    status,
                } => {
                    if let Some(status) = status {
                        item.insert("status".to_owned(), Value::from(*status));
                    }
                    item.insert("reason".to_owned(), Value::from(reason.clone()));
                    if let Some(retry_after) = retry_after {
                        item.insert("retry_after".to_owned(), Value::from(retry_after.clone()));
                    }
                    item.insert("note".to_owned(), Value::from(RECONCILE_NOTE));
                }
                Outcome::NotAttempted => {}
            }
            Value::Object(item)
        })
        .collect();
    let counts = count_outcomes(receipts);
    serde_json::json!({
        "items": items,
        "total": total,
        "attempted": counts.attempted,
        "succeeded": counts.succeeded,
        "rejected": counts.rejected,
        "unknown": counts.unknown,
        "not_attempted": counts.not_attempted,
    })
}

/// Explicit outcome counts for a batch receipt.
struct BatchCounts {
    attempted: usize,
    succeeded: usize,
    rejected: usize,
    unknown: usize,
    not_attempted: usize,
}

fn count_outcomes(receipts: &[BatchReceipt]) -> BatchCounts {
    let mut counts = BatchCounts {
        attempted: 0,
        succeeded: 0,
        rejected: 0,
        unknown: 0,
        not_attempted: 0,
    };
    for receipt in receipts {
        match &receipt.outcome {
            Outcome::Success { .. } => counts.succeeded += 1,
            Outcome::Rejected { .. } => counts.rejected += 1,
            Outcome::Unknown { .. } => counts.unknown += 1,
            Outcome::NotAttempted => counts.not_attempted += 1,
        }
    }
    counts.attempted = counts.succeeded + counts.rejected + counts.unknown;
    counts
}

fn outcome_label(outcome: &Outcome) -> &'static str {
    match outcome {
        Outcome::Success { .. } => "success",
        Outcome::Rejected { .. } => "rejected",
        Outcome::Unknown { .. } => "unknown",
        Outcome::NotAttempted => "not_attempted",
    }
}

/// Sanitized field-level rejection details as a JSON array.
fn details_value(details: &[FieldError]) -> Value {
    Value::Array(
        details
            .iter()
            .map(|detail| {
                serde_json::json!({
                    "field": detail.field,
                    "message": detail.message,
                    "code": detail.code,
                })
            })
            .collect(),
    )
}

/// True when the value's complete serialized `CallToolResult` fits the
/// budget (text and structured representations included).
fn fits_budget(value: &Value, budget: usize) -> bool {
    matches!(
        crate::result_budget::measured_result(value),
        Ok((_, measured)) if measured <= budget
    )
}

/// Batch stop rules: an unknown outcome always stops; a rejection stops
/// unless `continue_on_error`; success never stops.
fn stops_batch(outcome: &Outcome, continue_on_error: bool) -> bool {
    match outcome {
        Outcome::Unknown { .. } => true,
        Outcome::Rejected { .. } => !continue_on_error,
        _ => false,
    }
}

/// The unknown outcome recorded for a batch item whose dispatch stopped the
/// batch (including auth, permission, and throttling errors): a sanitized,
/// bounded reason plus rate-limit retry metadata when the error carried it.
fn unknown_from_error(error: &Error) -> Outcome {
    let status = match error {
        Error::UnexpectedRedirect { status } => Some(*status),
        _ => None,
    };
    Outcome::Unknown {
        reason: sanitize_text(&error.to_string(), MAX_SANITIZED_TEXT),
        retry_after: error.rate_limit().and_then(|info| info.retry_after.clone()),
        status,
    }
}

/// Execute one ordered batch. `attempt` runs item `index`; it returns the
/// classified outcome for that item, or Err for stop-conditions (the current
/// item is then recorded unknown with the sanitized reason).
pub async fn run_batch<T, F, Fut>(
    items: &[T],
    continue_on_error: bool,
    budget: usize,
    mut attempt: F,
) -> Result<Vec<BatchReceipt>, Error>
where
    F: FnMut(usize, &T) -> Fut,
    Fut: std::future::Future<Output = Result<Outcome, Error>>,
{
    if items.is_empty() || items.len() > MAX_BATCH_ITEMS {
        return Err(Error::InvalidParameter {
            name: "batch",
            reason: format!("batch size must be 1..={MAX_BATCH_ITEMS}"),
        });
    }
    verify_batch_budget(items.len(), budget)?;
    let mut receipts = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        match attempt(index, item).await {
            Ok(outcome) => {
                let stop = stops_batch(&outcome, continue_on_error);
                receipts.push(BatchReceipt {
                    index,
                    ticket_id: 0,
                    outcome,
                });
                if stop {
                    break;
                }
            }
            Err(error) => {
                // Stop-condition: record unknown for this item, mark the
                // rest not attempted (finalize_receipts), and stop.
                receipts.push(BatchReceipt {
                    index,
                    ticket_id: 0,
                    outcome: unknown_from_error(&error),
                });
                break;
            }
        }
    }
    Ok(receipts)
}

/// Preflight the largest reachable compact receipt: one uncertain item stops
/// dispatch and leaves the remaining items not attempted. Detailed rejection
/// fields may be dropped by `batch_receipts` before final rendering.
fn verify_batch_budget(count: usize, budget: usize) -> Result<(), Error> {
    let mut worst_case: Vec<BatchReceipt> = (0..count)
        .map(|index| BatchReceipt {
            index,
            ticket_id: crate::limits::MAX_ID,
            outcome: Outcome::NotAttempted,
        })
        .collect();
    if let Some(first) = worst_case.first_mut() {
        first.outcome = Outcome::Unknown {
            reason: "w".repeat(crate::limits::MAX_SANITIZED_TEXT),
            retry_after: Some("9".repeat(crate::limits::MAX_RETRY_AFTER_DIGITS)),
            status: Some(599),
        };
    }
    let worst_receipt = build_batch(&worst_case, count, false);
    let (_, measured) = crate::result_budget::measured_result(&worst_receipt)?;
    if measured > budget {
        return Err(Error::InvalidParameter {
            name: "batch",
            reason: format!(
                "the batch receipt ({measured} bytes) cannot fit the response budget ({budget}); \
                 reduce the batch size"
            ),
        });
    }
    Ok(())
}

/// Fill ticket IDs and not-attempted tails into receipts.
pub fn finalize_receipts(mut receipts: Vec<BatchReceipt>, ids: &[u64]) -> Vec<BatchReceipt> {
    for (receipt, id) in receipts.iter_mut().zip(ids) {
        receipt.ticket_id = *id;
    }
    while receipts.len() < ids.len() {
        receipts.push(BatchReceipt {
            index: receipts.len(),
            ticket_id: ids[receipts.len()],
            outcome: Outcome::NotAttempted,
        });
    }
    receipts
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::RateLimitInfo;

    fn secrets() -> Secrets {
        Secrets::from_api_key("synthetic-key")
    }

    fn api_response(status: u16, value: Option<Value>) -> ApiResponse {
        ApiResponse {
            status,
            value,
            rate_limit: None,
            data_unavailable: None,
            link_next: false,
        }
    }

    #[test]
    fn classify_response_success_captures_sanitized_data() {
        let value = serde_json::json!({
            "ticket": {
                "id": 1,
                "attachments": [{"id": 2, "attachment_url": "https://s3/signed"}],
                "cloud_files": [{"url": "https://cloud/x"}],
            }
        });
        let outcome = classify_response(api_response(201, Some(value)), &secrets());
        match outcome {
            Outcome::Success {
                status,
                data,
                data_unavailable,
            } => {
                assert_eq!(status, 201);
                assert!(data_unavailable.is_none());
                let data = data.expect("sanitized data");
                assert!(
                    data["ticket"]["attachments"][0]
                        .get("attachment_url")
                        .is_none()
                );
                assert!(data["ticket"].get("cloud_files").is_none());
            }
            other => panic!("expected success, got {other:?}"),
        }
    }

    #[test]
    fn classify_response_2xx_with_unavailable_data_is_success() {
        let mut response = api_response(204, None);
        response.data_unavailable = None;
        assert!(matches!(
            classify_response(response, &secrets()),
            Outcome::Success {
                data: None,
                data_unavailable: None,
                ..
            }
        ));
        let mut response = api_response(200, None);
        response.data_unavailable = Some("the response body did not parse as JSON");
        match classify_response(response, &secrets()) {
            Outcome::Success {
                data_unavailable, ..
            } => assert_eq!(
                data_unavailable,
                Some("the response body did not parse as JSON")
            ),
            other => panic!("expected success, got {other:?}"),
        }
    }

    #[test]
    fn classify_response_rejects_item_level_4xx_with_details() {
        let body = serde_json::json!({
            "description": "Validation failed",
            "errors": [{"field": "status", "message": "is invalid", "code": "invalid_value"}],
        });
        for status in [400, 404, 409, 422] {
            let outcome = classify_response(api_response(status, Some(body.clone())), &secrets());
            match outcome {
                Outcome::Rejected { status: s, details } => {
                    assert_eq!(s, status);
                    assert!(details.iter().any(|d| d.field == "status"));
                }
                other => panic!("HTTP {status}: expected rejected, got {other:?}"),
            }
        }
    }

    #[test]
    fn classify_response_marks_408_and_5xx_unknown_with_rate_limit_retry() {
        let mut response = api_response(500, None);
        response.rate_limit = Some(RateLimitInfo {
            total: None,
            remaining: None,
            used: None,
            retry_after: Some("30".to_owned()),
        });
        match classify_response(response, &secrets()) {
            Outcome::Unknown {
                reason,
                retry_after,
                status,
            } => {
                assert!(
                    reason.contains("upstream returned HTTP 500")
                        && reason.contains("may or may not have been applied"),
                    "{reason}"
                );
                assert_eq!(retry_after.as_deref(), Some("30"));
                assert_eq!(status, Some(500));
            }
            other => panic!("expected unknown, got {other:?}"),
        }
        let outcome = classify_response(api_response(408, None), &secrets());
        match outcome {
            Outcome::Unknown {
                reason,
                retry_after,
                status,
            } => {
                assert!(reason.contains("HTTP 408"), "{reason}");
                assert!(retry_after.is_none());
                assert_eq!(status, Some(408));
            }
            other => panic!("expected unknown, got {other:?}"),
        }
    }

    #[test]
    fn error_outcome_maps_only_uncertain_transport_failures() {
        for uncertain in [
            Error::Connect,
            Error::Timeout,
            Error::Body,
            Error::MalformedJson,
            Error::UnexpectedRedirect { status: 302 },
            Error::Upstream { status: 503 },
        ] {
            match error_outcome(&uncertain) {
                Some(Outcome::Unknown {
                    reason,
                    retry_after,
                    ..
                }) => {
                    assert!(!reason.is_empty() && reason.len() <= MAX_SANITIZED_TEXT);
                    assert!(retry_after.is_none());
                }
                other => panic!("{uncertain}: expected unknown, got {other:?}"),
            }
        }
        for stop in [
            Error::Unauthorized,
            Error::Forbidden,
            Error::RateLimited { info: None },
            Error::InvalidParameter {
                name: "path",
                reason: "bad".to_owned(),
            },
        ] {
            assert!(
                error_outcome(&stop).is_none(),
                "{stop}: stop-conditions must stay errors"
            );
        }
    }

    #[test]
    fn single_receipt_success_includes_data_that_fits() {
        let value = serde_json::json!({"ticket": {"id": 7}});
        let response = api_response(201, Some(value));
        let receipt = single_receipt(
            "create ticket",
            Ok(response),
            crate::limits::DEFAULT_RESPONSE_BUDGET,
            &secrets(),
        )
        .expect("receipt");
        assert_eq!(receipt["operation"], Value::from("create ticket"));
        assert_eq!(receipt["outcome"], Value::from("success"));
        assert_eq!(receipt["status"], Value::from(201));
        assert_eq!(receipt["data"]["ticket"]["id"], Value::from(7));
    }

    #[test]
    fn single_receipt_omits_data_whole_when_over_budget() {
        let big = serde_json::json!({"ticket": {"description": "x".repeat(50_000)}});
        let response = api_response(201, Some(big));
        let receipt =
            single_receipt("create ticket", Ok(response), 2_000, &secrets()).expect("receipt");
        assert_eq!(receipt["outcome"], Value::from("success"));
        assert_eq!(receipt["status"], Value::from(201));
        assert!(
            receipt.get("data").is_none(),
            "oversized data must be omitted whole, not truncated: {receipt}"
        );
    }

    #[test]
    fn single_receipt_rejected_carries_bounded_details() {
        let body = serde_json::json!({
            "errors": [{"field": "status", "message": "is invalid"}],
        });
        let response = api_response(400, Some(body));
        let receipt =
            single_receipt("update ticket", Ok(response), 100_000, &secrets()).expect("receipt");
        assert_eq!(receipt["outcome"], Value::from("rejected"));
        assert_eq!(receipt["status"], Value::from(400));
        let details = receipt["details"].as_array().expect("details");
        assert!(details.iter().any(|d| d["field"] == "status"));
    }

    #[test]
    fn single_receipt_unknown_carries_reason_retry_and_note() {
        let receipt = single_receipt(
            "delete ticket",
            Err(Error::Connect),
            crate::limits::DEFAULT_RESPONSE_BUDGET,
            &secrets(),
        )
        .expect("an uncertain dispatch is a receipt, not an error");
        assert_eq!(receipt["outcome"], Value::from("unknown"));
        assert_eq!(receipt["reason"], Value::from(Error::Connect.to_string()));
        assert_eq!(receipt["note"], Value::from(RECONCILE_NOTE));
        assert!(receipt.get("status").is_none());
    }

    #[test]
    fn single_receipt_propagates_stop_errors() {
        for stop in [
            Error::Unauthorized,
            Error::Forbidden,
            Error::RateLimited { info: None },
        ] {
            let error = single_receipt("create ticket", Err(stop.clone()), 100_000, &secrets())
                .expect_err("stop-conditions stay errors");
            assert_eq!(error, stop);
        }
    }

    fn receipts_of(outcomes: Vec<Outcome>) -> Vec<BatchReceipt> {
        outcomes
            .into_iter()
            .enumerate()
            .map(|(index, outcome)| BatchReceipt {
                index,
                ticket_id: index as u64 + 1,
                outcome,
            })
            .collect()
    }

    fn success() -> Outcome {
        Outcome::Success {
            status: 200,
            data: None,
            data_unavailable: None,
        }
    }

    #[test]
    fn batch_receipts_counts_every_outcome() {
        let receipts = receipts_of(vec![
            success(),
            Outcome::Rejected {
                status: 400,
                details: vec![FieldError {
                    field: "status".to_owned(),
                    message: "is invalid".to_owned(),
                    code: None,
                }],
            },
            Outcome::Unknown {
                reason: "upstream returned HTTP 500".to_owned(),
                retry_after: None,
                status: Some(500),
            },
            Outcome::NotAttempted,
        ]);
        let receipt = batch_receipts(&receipts, 4, 100_000);
        assert_eq!(receipt["total"], Value::from(4));
        assert_eq!(receipt["attempted"], Value::from(3));
        assert_eq!(receipt["succeeded"], Value::from(1));
        assert_eq!(receipt["rejected"], Value::from(1));
        assert_eq!(receipt["unknown"], Value::from(1));
        assert_eq!(receipt["not_attempted"], Value::from(1));
        assert_eq!(receipt["items"].as_array().expect("items").len(), 4);
        assert_eq!(receipt["items"][3]["ticket_id"], Value::from(4));
    }

    #[test]
    fn batch_receipts_drops_details_before_labels_when_over_budget() {
        let details: Vec<FieldError> = (0..8)
            .map(|i| FieldError {
                field: format!("field_{i}"),
                message: "e".repeat(200),
                code: Some("invalid_value".to_owned()),
            })
            .collect();
        let receipts: Vec<BatchReceipt> = (0..25)
            .map(|index| BatchReceipt {
                index,
                ticket_id: index as u64 + 1,
                outcome: Outcome::Rejected {
                    status: 400,
                    details: details.clone(),
                },
            })
            .collect();
        let receipt = batch_receipts(&receipts, 25, crate::limits::MIN_RESPONSE_BUDGET);
        let items = receipt["items"].as_array().expect("items");
        assert_eq!(items.len(), 25, "every item is preserved");
        for item in items {
            assert_eq!(item["outcome"], Value::from("rejected"));
            assert!(
                item.get("details").is_none(),
                "details must drop under budget pressure"
            );
        }
        assert_eq!(receipt["rejected"], Value::from(25));
    }

    #[tokio::test]
    async fn run_batch_unknown_always_stops_and_rejections_honor_continue() {
        let attempt = |outcome: Outcome| {
            move |_index: usize, _item: &u8| {
                let outcome = outcome.clone();
                async move { Ok::<_, Error>(outcome) }
            }
        };
        // Unknown stops even with continue_on_error=true.
        let receipts = run_batch(
            &[1u8, 2, 3],
            true,
            100_000,
            attempt(Outcome::Unknown {
                reason: "lost".to_owned(),
                retry_after: None,
                status: None,
            }),
        )
        .await
        .expect("batch");
        assert_eq!(receipts.len(), 1);
        assert!(matches!(receipts[0].outcome, Outcome::Unknown { .. }));

        // Rejection continues with continue_on_error=true.
        let rejected = || Outcome::Rejected {
            status: 400,
            details: Vec::new(),
        };
        let receipts = run_batch(&[1u8, 2, 3], true, 100_000, attempt(rejected()))
            .await
            .expect("batch");
        assert_eq!(receipts.len(), 3);

        // Rejection stops with continue_on_error=false.
        let receipts = run_batch(&[1u8, 2, 3], false, 100_000, attempt(rejected()))
            .await
            .expect("batch");
        assert_eq!(receipts.len(), 1);
        assert!(matches!(receipts[0].outcome, Outcome::Rejected { .. }));

        // Success never stops.
        let receipts = run_batch(&[1u8, 2, 3], false, 100_000, attempt(success()))
            .await
            .expect("batch");
        assert_eq!(receipts.len(), 3);
    }

    #[tokio::test]
    async fn run_batch_error_records_unknown_current_item_and_stops() {
        let receipts = run_batch(&[1u8, 2], true, 100_000, |_index, _item| async {
            Err(Error::Unauthorized)
        })
        .await
        .expect("batch receipts despite the stop error");
        assert_eq!(receipts.len(), 1);
        match &receipts[0].outcome {
            Outcome::Unknown { reason, .. } => {
                assert!(reason.contains("credentials"), "{reason}")
            }
            other => panic!("expected unknown, got {other:?}"),
        }
        let finalized = finalize_receipts(receipts, &[10, 20]);
        assert_eq!(finalized.len(), 2);
        assert_eq!(finalized[0].ticket_id, 10);
        assert!(matches!(finalized[1].outcome, Outcome::NotAttempted));
        assert_eq!(finalized[1].ticket_id, 20);
    }

    #[tokio::test]
    async fn run_batch_preflight_bounds_the_worst_case_receipt() {
        // The 25-item worst case fits the minimum supported budget, so a
        // full-size batch at that budget passes preflight.
        let ok = run_batch(
            &(0..25).collect::<Vec<u8>>(),
            true,
            crate::limits::MIN_RESPONSE_BUDGET,
            |_index, _item| async { Ok::<_, Error>(success()) },
        )
        .await;
        assert!(
            ok.is_ok(),
            "the worst case must fit the minimum budget: {:?}",
            ok.err()
        );

        // A budget that cannot hold the worst case fails before any dispatch.
        let error = run_batch(
            &(0..25).collect::<Vec<u8>>(),
            true,
            1_000,
            |_index, _item| async { Ok::<_, Error>(success()) },
        )
        .await
        .expect_err("an unfittable worst-case receipt must fail preflight");
        assert!(error.to_string().contains("cannot fit"), "{error}");
    }
}
