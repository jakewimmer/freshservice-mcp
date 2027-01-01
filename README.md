# freshservice-mcp

`freshservice-mcp` is a [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) server over stdio for agents working with a [Freshservice](https://freshservice.com) v2 tenant. It covers tickets (reads and mutations), people, organization structure, and the service catalog, plus optional direct API access if you need endpoints outside the domain tools.

The main design goal is keeping agent tool calls predictable and safe: compact outputs, strict byte and time limits, fail-closed transport rules, and sanitized errors that don't leak credentials or raw upstream bodies.

## Building

```bash
cargo build --release --locked
```

You'll need Rust 1.100 or newer (`rust-toolchain.toml` pins `1.100.1`). A clean build needs network access to pull dependencies; once they're in your local Cargo cache, subsequent builds work offline.

Release builds are packaged for `x86_64-unknown-linux-gnu`, `aarch64-apple-darwin` (Apple Silicon), and `x86_64-pc-windows-msvc`.

## Configuration and startup

Credentials and the tenant domain come from environment variables; everything else is passed via CLI flags. Local configuration is validated up front, so a bad flag, missing env var, or invalid `--attachment-dir` fails before any protocol output or network activity.

| Source | Variable / flag | Details |
|---|---|---|
| env | `FRESHSERVICE_DOMAIN` | Tenant hostname or pasted `http`/`https` URL (e.g., `acme.freshservice.com` or `https://support.example.com`). Accepts either a canonical `<tenant>.freshservice.com` hostname or a custom portal hostname (see below). |
| env | `FRESHSERVICE_API_KEY` | Freshservice API key, sent as the HTTP Basic-auth username with password `X`. |
| env | `RUST_LOG` (optional) | Bare tracing level for `freshservice_mcp` stderr diagnostics (`info` by default; `off` disables it). Per-target directives and dependency crate logs are ignored so payloads never end up on stderr. |
| flag | `--categories` (required) | Comma-separated list of tool categories to expose. |
| flag | `--workspace-id` | Default positive integer workspace ID for domain calls that support one. An explicit workspace in the tool call wins; this is never treated as an authorization boundary and is never injected into direct `api_*` calls. |
| flag | `--attachment-dir` | Existing directory for published files (downloaded attachments and spilled reads). It persists across runs, so you own cleanup. If omitted, the server creates a private `0700` directory under the OS temp dir and removes it on graceful shutdown. |
| flag | `--max-response-bytes` | Serialized tool-result budget before oversized reads spill to the exchange directory. Accepted range is `16384..=1048576` (default `131072`, or 128 KiB). |

Never pass the API key as a CLI argument; always inject it through the environment. Run `freshservice-mcp --help` to see the full flag list.

### Canonical hostnames vs. custom portals

If `FRESHSERVICE_DOMAIN` is a canonical `<tenant>.freshservice.com` hostname (or a pasted URL pointing at one), startup finishes without making any network calls. URL paths, queries, fragments, and an optional `:443` are stripped down to the bare lowercase hostname; anything else (non-443 ports, userinfo, IP literals, the `freshservice.com` apex, nested subdomains, or lookalike hostnames) is rejected immediately.

If you configure a custom portal hostname (like `support.example.com`), the server runs a single anonymous `GET /support/login` at startup under a 5-second deadline to discover the underlying `<tenant>.freshservice.com` tenant from Freshservice's OAuth redirect. That said, those redirect hints aren't a formally documented API guarantee; if your portal doesn't match the expected shape, startup fails closed and tells you to set `FRESHSERVICE_DOMAIN` to the canonical `<tenant>.freshservice.com` hostname instead.

## Categories and tools

`--categories` controls the exact tool surface exposed to the MCP client. Duplicate tokens are deduplicated, and tools outside your selection aren't listed and are rejected before doing anything if called. Every tool's input schema is self-describing: action-style parameters are closed enums listed in the schema the MCP client gets from `tools/list`, and any argument that doesn't belong to the chosen action is rejected before dispatch (never silently ignored).

| Token | Tools |
|---|---|
| `tickets` | 10: `ticket_read`, `ticket_task_read`, `ticket_attachment_download`, `ticket_write`, `ticket_delete`, `ticket_note`, `ticket_note_delete`, `ticket_reply`, `ticket_task_write`, `ticket_task_delete` |
| `people` | 3: `requester_read`, `agent_read`, `group_read` |
| `organization` | 1: `organization_read` |
| `catalog` | 2: `catalog_read`, `catalog_order` |
| `all` | Expands to the four domain categories above (16 tools) |
| `api_read` | 1: `api_read` (direct `GET`) |
| `api_write` | 1: `api_write` (direct `POST`/`PUT`/`PATCH`) |
| `api_delete` | 1: `api_delete` (direct `DELETE`) |
| `api_all` | Expands to the three direct API tools (3 tools) |

### Side effects

| Tool | Tenant effect | Local effect |
|---|---|---|
| `ticket_read`, `ticket_task_read`, `requester_read`, `agent_read`, `group_read`, `organization_read`, `catalog_read`, `api_read` | None (read-only) | None |
| `ticket_attachment_download` | None (read-only) | **Writes a file** to the exchange directory (default file mode) |
| `ticket_write` | Creates/updates tickets and requested items | None |
| `ticket_delete` | **Deletes a ticket** (destructive) | None |
| `ticket_note` | Adds a private note | None |
| `ticket_note_delete` | **Deletes a private note** (destructive, verified first) | None |
| `ticket_reply` | Sends a public reply (visible to the requester) | None |
| `ticket_task_write` | Creates/updates a task | None |
| `ticket_task_delete` | **Deletes a task** (destructive) | None |
| `catalog_order` | **Creates a new service request** | None |
| `api_write` | **Arbitrary `POST`/`PUT`/`PATCH`** (destructive or public effects possible) | None |
| `api_delete` | **Arbitrary `DELETE`** (destructive) | None |

Side note: `ticket_attachment_download` is annotated `readOnly: false` because it writes to disk locally; it never mutates tenant data. Also keep in mind that `tickets`, `catalog`, and `all` include write/delete tools. If you want strictly read-only access across the tenant, stick to `--categories api_read` (or combine it with `people,organization`).

## Launch profiles

A few common starting configurations using synthetic values:

```bash
# Full 19-tool server (all domain categories + direct API)
FRESHSERVICE_DOMAIN=acme.freshservice.com \
FRESHSERVICE_API_KEY=your-api-key \
./target/release/freshservice-mcp --categories all,api_all

# Ticket-focused triage (10 tools; includes ticket writes, notes, replies, and deletes)
FRESHSERVICE_DOMAIN=acme.freshservice.com \
FRESHSERVICE_API_KEY=your-api-key \
./target/release/freshservice-mcp --categories tickets

# Strictly read-only access via direct GET
FRESHSERVICE_DOMAIN=acme.freshservice.com \
FRESHSERVICE_API_KEY=your-api-key \
./target/release/freshservice-mcp --categories api_read

# Direct API access only (3 tools)
FRESHSERVICE_DOMAIN=acme.freshservice.com \
FRESHSERVICE_API_KEY=your-api-key \
./target/release/freshservice-mcp --categories api_all

# Full surface with a default workspace and a persistent exchange directory
FRESHSERVICE_DOMAIN=acme.freshservice.com \
FRESHSERVICE_API_KEY=your-api-key \
./target/release/freshservice-mcp \
  --categories all,api_all \
  --workspace-id 3 \
  --attachment-dir /var/lib/freshservice-mcp/exchange
```

## Security and transport model

- **Fixed origin, no credential leakage:** Every tenant API call targets `https://<tenant>.freshservice.com/api/v2`. Redirects and proxies are disabled so your API key never leaves that origin.
- **Attachment parentage and fail-closed storage:** Before downloading any bytes, the server verifies that the requested attachment actually belongs to the named ticket or conversation. Ticket attachments hit the authenticated API route; if Freshservice redirects to external storage, the destination is validated and re-requested **without** credentials. Conversation attachments use their verified metadata URL.
- **Strict external storage allowlist:** Freshservice doesn't document a stable family of storage hosts, so the server fails closed. The only accepted external destination is `https://s3.amazonaws.com` on port 443 under `/cdn.freshgenie.com/data/helpdesk/attachments/production/` (the tuple from the official v2 examples). Dot segments (raw or percent-encoded), double encoding, userinfo, fragments, and non-443 ports are rejected before any connection is made.
- **Public DNS classification and pinning:** For both external attachment storage and custom portal discovery, every resolved DNS address must be public (mixed public/private answers are refused). Those validated addresses are pinned into the client so the dialer never re-resolves, while TLS still verifies the peer certificate against the original hostname.
- **Hard transfer and time limits:** Responses are streamed under fixed caps: 16 MiB for a JSON body, 40 MiB aggregate attachment bytes per operation, a 10-second connect timeout, and a 60-second total operation deadline (including body reads and transfers).
- **Sanitized failures and logs:** Upstream error bodies are stripped down to bounded field/message/code details. Signed URLs, credentials, and raw upstream bodies don't show up in tool errors, results, or stderr logs.

## Validation, filters, and batch behavior

- **Native filter queries:** Ticket filters and requester/agent queries are double-quoted once by the server; pass the raw expression (for example, `status:2 AND priority:3`). The documented 512-character limit is enforced.
- **Batch mutations (`ticket_write` `batch_update` and `ticket_note` batch):** Up to 25 items per call. Every item is validated before the first request goes out, so a single bad ticket ID results in zero writes. Items execute in order. `continue_on_error` (default `true`) only applies to item-level 4xx rejections; `401`/`403`, `429`, redirects, timeouts, disconnects, and `5xx` always stop the batch immediately. Each item gets an ordered receipt with `index`, `ticket_id`, and `outcome` (`success`, `rejected` with sanitized details, `unknown` when a transport error leaves the outcome uncertain, or `not_attempted` for items after a stop). An `unknown` outcome means the mutation may or may not have been applied upstream; read the resource back to reconcile its state before retrying, and never blind-retry. There's no rollback and no automatic replay.
- **Safe note deletion:** `ticket_note_delete` verifies that the note exists on the specified ticket, is private, and has `source=2` before sending `DELETE`. Public replies (`source=0`) and unknown notes are refused without touching the tenant.

## Response budget, spill, and attachments

Every tool response is measured as the complete serialized `CallToolResult` (both text and structured content, excluding the JSON-RPC envelope).

- **Automatic spill for large reads:** If a read exceeds `--max-response-bytes`, the server writes the full pretty-printed, sanitized JSON to the exchange directory and returns a compact receipt (file path, byte sizes, item counts, and pagination metadata).
- **Bounded mutations:** Completed mutations never turn into retryable failures just because the response is large; at worst, you get a bounded success note.
- **Downloads:** File mode (the default) writes the attachment into the exchange directory and returns its absolute path. Inline base64 is available on request, though only when the complete result fits within the response budget.
- **Uploads (notes and replies):** Accepts inline base64 (up to 10 MiB per file) or files already inside the exchange directory, with a 40 MiB aggregate limit per operation.
- **Cleanup caveat:** If you rely on the default private temp directory, it's cleaned up on graceful shutdown; an abnormal exit (crash or `SIGKILL`) can leave files behind. With `--attachment-dir`, cleanup is always up to you.

## Platform notes

File operations inside the exchange directory are confined to the opened root so symlinks and path swaps can't escape it:

- **Linux / Unix:** Uses directory-handle-rooted operations (`openat` with `O_NOFOLLOW`, plus `linkat` for no-clobber publication).
- **Windows:** Uses native equivalents (a held root handle, handle-relative `NtCreateFile` opens that refuse reparse points, and atomic no-replace POSIX rename via `SetFileInformationByHandle`).
- **Other platforms:** Fall back to checked `std` operations with narrower guarantees (documented in `src/exchange.rs`).

CI runs the full test suite natively on Linux and Windows, and builds and smoke-tests all three release targets (x86_64 Linux, Apple Silicon, and x86_64 Windows).

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| `invalid FRESHSERVICE_DOMAIN` | Use a valid `<tenant>.freshservice.com` hostname or custom portal hostname (no non-443 ports, userinfo, IP literals, or `freshservice.com` apex). If custom portal discovery fails, switch to the canonical `<tenant>.freshservice.com` hostname. |
| `failed to connect` | Check the hostname and network connectivity; proxies are intentionally disabled. |
| HTTP 429 with `retry_after=N` | You hit the tenant rate limit; wait `N` seconds before retrying. |
| `tool X is not enabled by the startup category selection` | Add the tool's category to `--categories` and restart the server. |
| `attachment destination is not allowed` | The storage URL fell outside the allowed S3 host/prefix tuple, so the server failed closed. |
| Reads keep spilling to disk | Lower `per_page`, narrow your filter query, or bump `--max-response-bytes` (up to `1048576`). |

## Local verification

```bash
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
```

All tests run completely offline using loopback HTTP journals, controlled TLS peers, synthetic credentials, and temporary directories; no live Freshservice tenant is needed or contacted.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.

## Eligibility smoke marker

This branch exists only to give the hosted Dependabot-merge workflow a real, ineligible pull request for its non-mutating hosted eligibility smoke. It is never merged.
