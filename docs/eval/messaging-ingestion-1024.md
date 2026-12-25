# Standalone Messaging Ingestion (#1024)

This note records the design, security boundaries, and observed offline demo
output for the standalone stdlib-only messaging ingestion module introduced in
`pipeline/messaging_ingest.py` and its inspection CLI
`scripts/inspect_messaging_ingest.py`.

> **Scope caveat.** This change is intentionally standalone: Stage 1
> (`pipeline/stage1_ingestion.py`), `SUPPORTED_EXTENSIONS`, the HTTP API
> (`api/`), and the recorded contracts (`contract/`) are unchanged. Callers
> must invoke `pipeline.messaging_ingest` or `scripts/inspect_messaging_ingest.py`
> explicitly. See [pipeline.md](../pipeline.md) and
> [support-policy.md](../support-policy.md) for what the main ingestion path
> currently supports.

## Supported Formats

| Format key | Source format | Body handling | Attachments |
|---|---|---|---|
| `eml` | RFC 5322 email (`.eml`) | `text/plain` preferred in `multipart/alternative`; `text/html` converted with stdlib `html.parser` stripping `<script>`, `<style>`, `<noscript>`, `<head>`, and `<title>` | Quarantined in memory with SHA-256; nested `message/rfc822`/`.eml` parsed up to `max_nesting_depth` |
| `slack_json` | Slack channel export JSON list (or `{"messages": [...]}`) | Ordered chronologically, replies grouped under `thread_ts`, formatted as `participant-N @ ISO-8601 : text` | `files` / `attachments` recorded as metadata-only (`status="reference_only"`); never fetched |
| `teams_json` | Microsoft Teams JSON message list (or `{"value": [...]}` / `{"messages": [...]}`) | Ordered chronologically; HTML bodies converted safely via `html_to_plain_text` | `attachments` recorded as metadata-only (`status="reference_only"`); never fetched |
| `teams_html` | Microsoft Teams HTML export | Active tags stripped via `html.parser`; block and `<br>` tags converted to clean newlines | Not embedded in HTML exports (`attachments=()`) |

### Explicit `.msg` MVP Limitation

Outlook OLE2 Compound File Binary `.msg` files (detected by the `.msg` extension
or the `D0 CF 11 E0 A1 B1 1A E1` magic header) return format
`"msg_unsupported"` from `detect_messaging_format` and raise `ValueError` from
`ingest_messaging_bytes` and `parse_teams_export`:

> `MSG format requires optional external parser and is not supported in the stdlib MVP. Convert the message to .eml before ingestion.`

No external dependency (such as `extract-msg`) is added.

## Attachment Quarantine and Safety Limits

All parsers enforce strict bounds via the frozen `IngestLimits` dataclass. No
attachment payload is ever written to disk, executed, or fetched over the
network.

| Limit | Default | Behavior when exceeded |
|---|---:|---|
| `max_attachments` | `20` | Recorded with `status="rejected_count"` and warning; nested payloads are skipped |
| `max_nesting_depth` | `2` | Outer email is depth `0`; depth `1` and `2` are parsed, depth `3`+ is recorded with `status="rejected_depth"` |
| `max_single_attachment_bytes` | `5 MiB` (`5242880`) | Recorded with `status="rejected_single_size"` and warning |
| `max_total_bytes` | `10 MiB` (`10485760`) | Shared across recursive `.eml` parses; excess entries are recorded with `status="rejected_total_size"` |

Filename sanitization (`sanitize_attachment_filename`) strips POSIX (`/`) and
Windows (`\`) directory components, Windows drive prefixes (e.g. `C:`), NUL and
ASCII control characters, NTFS alternate data stream colons, `..` sequences, and
leading dots/spaces, bounds length to 120 characters (preserving extensions up
to 20 characters), and falls back to `"attachment.bin"`. `QuarantinedAttachment`
also rejects unsafe filenames at construction time.

## ADR-0063 Date Anchor and Provenance Isolation

Consistent with [ADR-0063](../adr/0063-relationship-dates-keep-what-the-source-said.md):

- **Source publication anchor (`x_source_published`).** RFC 2822 `Date`
  headers, Slack epoch timestamps, Teams `createdDateTime` values, and Teams
  HTML `<meta>` / `<time datetime="...">` attributes are normalized to UTC
  ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`). Multi-message Slack and Teams exports use
  the earliest normalized timestamp.
- **Provenance-only author rule.** Email headers (`From`, `Reply-To`, `To`,
  `Cc`), Slack authors (`user_profile.real_name`, `username`, `user`), Teams
  JSON senders, and Teams HTML author metadata (`<meta name="author">`,
  `data-tid="message-author-name"`, `data-author`) are stored strictly in
  `result.provenance` as `ProvenanceNote` records and never mixed into
  extractable entity text.
- **Slack and Teams JSON speaker labels.** To preserve turn-taking and thread
  structure without leaking real names or handles into downstream NER text,
  each message line uses a stable neutral token (`participant-1`,
  `participant-2`, ...) in the `participant-N @ ISO-8601 : text` format.

## Observed `--demo` CLI Output

Command executed from the repository root with Python 3.12:

```text
python scripts/inspect_messaging_ingest.py --demo
```

Observed output:

```text
[eml] format=eml x_source_published=2026-01-10T09:15:00Z provenance=2 attachments=2 att_bytes=323 warnings=0 text_length=169
  attachment: notes.txt status=quarantined depth=1 bytes=32 sha256=a1e35729123f...
  attachment: forwarded.eml status=parsed_nested depth=1 bytes=291 sha256=cd9648bc482f...
[slack_json] format=slack_json x_source_published=2026-01-10T09:15:00Z provenance=3 attachments=1 att_bytes=0 warnings=0 text_length=276
  attachment: triage-notes.pdf status=reference_only depth=1 bytes=4096 sha256=676e1e21f964...
[teams_json] format=teams_json x_source_published=2026-01-11T10:05:00Z provenance=2 attachments=1 att_bytes=0 warnings=0 text_length=183
  attachment: timeline.csv status=reference_only depth=1 bytes=0 sha256=e2c867c7f8f3...
[teams_html] format=teams_html x_source_published=2026-01-12T08:00:00Z provenance=1 attachments=0 att_bytes=0 warnings=0 text_length=76
```

All demo payloads are synthetic and use RFC 2606 domains (`example.org`,
`example.com`, `example.net`) and RFC 5737 documentation IP addresses.
