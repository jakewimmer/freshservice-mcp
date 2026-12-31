//! Fixed operational limits and constants.
//!
//! These are compile-time constants, not configuration: the tenant origin
//! policy and the safety limits are deliberately not operator-adjustable.
//! The response budget is the one operator-adjustable bound and is clamped
//! here at startup.

use std::time::Duration;

/// Fixed path prefix of every Freshservice v2 API call.
pub const API_BASE_PATH: &str = "/api/v2";

/// Total deadline for one tool operation, including connect, response body,
/// and any attachment transfer inside it.
pub const OPERATION_DEADLINE: Duration = Duration::from_secs(60);

/// Hard connect timeout applied to every upstream connection.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum buffered bytes for one upstream JSON response body.
pub const JSON_BODY_LIMIT: usize = 16 * 1024 * 1024;

/// Maximum aggregate decoded attachment bytes for one operation, across all
/// files the operation touches (downloaded or uploaded).
pub const BINARY_AGGREGATE_LIMIT: usize = 40 * 1024 * 1024;

/// Maximum decoded bytes for one inline (base64 in the tool call) attachment.
pub const INLINE_ATTACHMENT_LIMIT: usize = 10 * 1024 * 1024;

/// Largest upstream page size this server will request or accept.
pub const MAX_PAGE_SIZE: u32 = 100;

/// Default upstream page requested when the caller does not specify one.
pub const DEFAULT_PAGE_SIZE: u32 = 25;

/// Default upstream page number.
pub const DEFAULT_PAGE: u32 = 1;

/// Default response budget: measured serialized CallToolResult bytes.
pub const DEFAULT_RESPONSE_BUDGET: usize = 131_072;

/// Smallest accepted response budget.
pub const MIN_RESPONSE_BUDGET: usize = 16_384;

/// Largest accepted response budget.
pub const MAX_RESPONSE_BUDGET: usize = 1_048_576;

/// Batch operations accept 1..=MAX_BATCH_ITEMS items.
pub const MAX_BATCH_ITEMS: usize = 25;

/// Positive Freshservice integer IDs stay within the JSON-safe integer range.
pub const MAX_ID: u64 = 9_007_199_254_740_991;

/// Longest accepted tenant path segment.
pub const MAX_PATH_SEGMENT_LEN: usize = 128;

/// Longest accepted structured-query value for api_read.
pub const MAX_QUERY_VALUE_LEN: usize = 1024;

/// Maximum number of structured query pairs for api_read.
pub const MAX_QUERY_PAIRS: usize = 32;

/// Longest accepted native filter query text.
pub const MAX_FILTER_QUERY_LEN: usize = 4096;

/// Longest accepted attachment file name component.
pub const MAX_ATTACHMENT_NAME_LEN: usize = 255;

/// Longest sanitized text fragment carried in an error message.
pub const MAX_SANITIZED_TEXT: usize = 200;

/// Retry-After values are accepted only as bounded digit strings.
pub const MAX_RETRY_AFTER_DIGITS: usize = 10;

/// Maximum concurrent attachment transfers inside one operation.
pub const MAX_CONCURRENT_TRANSFERS: usize = 4;

/// Number of random bytes in generated exchange file names.
pub const EXCHANGE_RANDOM_BYTES: usize = 8;
