# freshservice-mcp

`freshservice-mcp` is a [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) server over stdio for agents operating a [Freshservice](https://freshservice.com) v2 tenant. It exposes tickets (reads and mutations), people, organization structure, the service catalog, and separately selectable direct API access, with compact outputs, bounded transfers, and sanitized failures.

## Build

```
cargo build --release --locked
```

Requires Rust 1.100+ (see `rust-toolchain.toml`). A clean build requires network access to fetch dependencies; after the first build, the local cache is sufficient.

## Environment and startup

| Source | Variable / flag | Meaning |
|---|---|---|
| env | `FRESHSERVICE_DOMAIN` | Bare tenant hostname, e.g. `mycompany.freshservice.com`. No URL, port, path, or credentials. |
| env | `FRESHSERVICE_API_KEY` | Freshservice API key (sent as Basic-auth username with password `X`). |
| flag | `--categories` (required) | Comma-separated tool categories (see below). |
| flag | `--workspace-id` | Default workspace for domain calls that support one; explicit input wins; never treated as authorization; never injected into direct API calls. |
| flag | `--attachment-dir` | Existing directory for published files (downloads, spilled reads). Persists; you own cleanup. Absent: a private OS-temp directory is created `0700` and removed on graceful shutdown. |
| flag | `--max-response-bytes` | Serialized tool-result budget before oversized reads spill to the exchange directory. Range 16384..=1048576, default 131072. |

Invalid startup fails before any protocol or network activity.

### Categories

| Token | Tools |
|---|---|
| `tickets` | 10: ticket_read, ticket_task_read, ticket_attachment_download, ticket_write, ticket_delete, ticket_note, ticket_note_delete, ticket_reply, ticket_task_write, ticket_task_delete |
| `people` | 3: requester_read, agent_read, group_read |
| `organization` | 1: organization_read |
| `catalog` | 2: catalog_read, catalog_order |
| `all` | the four domain categories above (16 tools) |
| `api_read` | 1: direct GET |
| `api_write` | 1: direct POST/PUT/PATCH |
| `api_delete` | 1: direct DELETE |
| `api_all` | the three direct tools |

Duplicates are deduplicated. Tools outside the selection are absent from listing and rejected on call before any effect.

## Tool and side-effect table

| Tool | Tenant effect | Local effect |
|---|---|---|
| ticket_read, ticket_task_read, requester_read, agent_read, group_read, organization_read, catalog_read, api_read | none (reads) | none |
| ticket_attachment_download | none (reads) | **writes a file** to the exchange directory (default mode) |
| ticket_write | creates/updates tickets and requested items | none |
| ticket_delete | **deletes a ticket** (destructive) | none |
| ticket_note | adds a private note | none |
| ticket_note_delete | **deletes a note** (destructive, verified first) | none |
| ticket_reply | sends a public reply (visible to the requester) | none |
| ticket_task_write | creates/updates a task | none |
| ticket_task_delete | **deletes a task** (destructive) | none |
| catalog_order | **creates a new service request** | none |
| api_write | **arbitrary POST/PUT/PATCH** (destructive/public effects possible) | none |
| api_delete | **arbitrary DELETE** (destructive) | none |

`ticket_attachment_download` is annotated `readOnly: false` because it writes a local file; it never mutates tenant data.

## Transport and security model

- Every request targets the fixed `https://<domain>/api/v2` origin. Redirects and proxies are disabled; tenant credentials never leave the origin.
- Attachment downloads verify parentage (the attachment must belong to the named ticket or conversation) before any byte fetch. Ticket attachments use the documented authenticated route; a redirect is validated against the strict storage policy and re-requested **without** credentials. Conversation attachments use their verified metadata URL.
- The only accepted external storage destination is `https://s3.amazonaws.com` on port 443 under the literal prefix `/cdn.freshgenie.com/data/helpdesk/attachments/production/` (the documented attachment example). Dot segments (raw or encoded), double encoding, userinfo, fragments, and non-443 ports are rejected before any connection.
- DNS answers for the storage host are classified: every address must be public; mixed answers are refused. The validated addresses are pinned so the dialer never re-resolves. TLS verifies the peer certificate against the original hostname.
- Response bodies are streamed under hard limits (16 MiB JSON, 40 MiB aggregate attachments per operation). Every operation runs under a 60-second deadline that includes the body read.
- Upstream error bodies are reduced to sanitized, bounded field/message/code details. Signed links, credentials, and raw bodies never appear in errors, logs, or results.

## Validation and batch recovery

- Native filter queries (ticket filter, requester/agent query) are double-quoted exactly once by the server; pass the raw expression (`status:2 AND priority:3`). The documented 512-character cap applies.
- `ticket_write` `batch_update` and `ticket_note` batch modes: all inputs are prevalidated before the first dispatch (an invalid ticket ID anywhere means zero writes). Items execute in order. `continue_on_error` (default true) applies only to item-level 4xx rejections; 401/403/429, redirects, timeouts, disconnects, and 5xx always stop the batch. Ordered receipts carry `index`, `ticket_id`, and `outcome` (`success`, `rejected` with sanitized details, `unknown` for uncertain transport outcomes, `not_attempted` for items after a stop). There is no rollback and no replay.
- `ticket_note_delete` verifies the note exists on the named ticket, is private, and carries `source=2` before sending any DELETE. Replies (`source=0`) and unknown notes are refused without a DELETE.

## Result budget and automatic spill

Every tool result is measured as the complete serialized `CallToolResult` (text + structured representations, excluding the JSON-RPC envelope). Reads that exceed `--max-response-bytes` are saved in full as pretty-printed sanitized JSON to the exchange directory, and the tool returns a bounded receipt (path, sizes, item counts, pagination). Completed mutations never become retryable failures because of response size — the worst case is a bounded success note.

Spilled files live in the exchange directory (private temp root by default, removed on graceful shutdown; `--attachment-dir` persists and you own cleanup). Abnormal termination can leave files behind.

## Attachments

- Downloads: file mode (default) writes into the exchange directory and returns the absolute path; inline base64 is available on request only when the complete result fits the budget.
- Uploads (notes and replies): inline base64 (≤ 10 MiB each) or files inside the exchange directory (`--attachment-dir` or the private temp root). Aggregate attachment bytes per operation are bounded at 40 MiB.

## Platform notes

Unix (Linux) uses directory-handle-rooted file operations (`openat` with `O_NOFOLLOW`, `linkat` no-clobber publication); Windows uses equivalent native primitives (a held root handle, handle-relative `NtCreateFile` child opens that refuse reparse points, and an atomic no-replace POSIX rename of the staged handle). Other platforms fall back to checked std operations with narrower guarantees documented in the source. CI builds and smokes all three release targets (x86_64 Linux, Apple Silicon, x86_64 Windows).

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| `invalid FRESHSERVICE_DOMAIN` | The value must be a bare `<tenant>.freshservice.com` hostname — no `https://`, port, or path. |
| `failed to connect` | Check the domain and network; the server never uses proxies. |
| HTTP 429 with `retry_after=N` | The tenant rate limit was hit; retry after N seconds. |
| `tool X is not enabled by the startup category selection` | Add the category to `--categories`. |
| `attachment destination is not allowed` | The storage URL is outside the documented tuple; the server fails closed. |
| Spilled reads | Lower `per_page`, narrow filters, or raise `--max-response-bytes`. |

## Launch profiles

```bash
# Full 19-tool server (all domain + direct API categories)
FRESHSERVICE_DOMAIN=mycompany.freshservice.com \
FRESHSERVICE_API_KEY=your-key-here \
./target/release/freshservice-mcp --categories all,api_all

# Ticket-focused triage (10 tools, no writes beyond ticket ops)
FRESHSERVICE_DOMAIN=mycompany.freshservice.com \
FRESHSERVICE_API_KEY=your-key-here \
./target/release/freshservice-mcp --categories tickets

# Full domain surface (16 tools including mutations)
# NOTE: this selection includes write and delete tools;
# for genuinely read-only access use --categories api_read only
FRESHSERVICE_DOMAIN=mycompany.freshservice.com \
FRESHSERVICE_API_KEY=your-key-here \
./target/release/freshservice-mcp --categories tickets,people,organization,catalog

# Direct API access only (3 tools)
FRESHSERVICE_DOMAIN=mycompany.freshservice.com \
FRESHSERVICE_API_KEY=your-key-here \
./target/release/freshservice-mcp --categories api_all

# With a default workspace and a persistent attachment directory
FRESHSERVICE_DOMAIN=mycompany.freshservice.com \
FRESHSERVICE_API_KEY=your-key-here \
./target/release/freshservice-mcp \
  --categories all,api_all \
  --workspace-id 3 \
  --attachment-dir /var/lib/freshservice-mcp/exchange
```

Never pass the API key as a CLI argument; always inject it through the environment. The `--help` flag lists all accepted flags.

## Local verification

```
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
```

All tests are offline: loopback HTTP journals, controlled TLS peers, synthetic credentials, and temporary directories. No tenant access is required or attempted.
