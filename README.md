# webhook-guard

Webhook providers retry on timeouts, deliver duplicates concurrently, and reuse event IDs in buggy client scripts. Naive receivers either verify signatures against re-serialized JSON (breaking HMAC checks), drop transient downstream errors on the floor, or silently return `200 OK` when an `event_id` is reused with an altered payload.

`webhook-guard` is a standalone FastAPI + SQLite WAL webhook receiver that combines constant-time HMAC-SHA256 verification, replay-window checks, atomic `INSERT OR IGNORE` idempotency with SHA-256 payload conflict detection (`409 Conflict`), and Dead-Letter Queue (DLQ) capture with idempotent replay.

## Architecture and Guarantees

| Module | Responsibility | Production Guarantee |
|---|---|---|
| `webhook_guard.security` | HMAC-SHA256 + timestamp verification | Constant-time `hmac.compare_digest` over `{timestamp}.{raw_body}`, rotated `v1=` header support, 300s replay limit, 60s future skew limit. |
| `webhook_guard.store` | SQLite WAL persistence (`webhook_events`, `dlq_events`) | `BEGIN IMMEDIATE` + `INSERT OR IGNORE` on `event_id` PK executes concurrent duplicates strictly once; SHA-256 mismatch returns `409 Conflict`. |
| `webhook_guard.processor` | Deterministic event handler registry | Typed context dispatch (`invoice.paid`, `subscription.renewed`, `payout.completed`, `customer.updated`) + optional transient-fault injection. |
| `webhook_guard.app` | FastAPI endpoints & lifecycle | Authenticates raw bytes *before* parsing JSON; handles `POST /webhooks/events`, `GET /webhooks/dlq`, `POST /webhooks/dlq/{event_id}/replay`, `GET /health`. |
| `webhook_guard.cli` | End-to-end demo & server launcher | `webhook-guard demo` exercises all 9 HTTP states against an isolated SQLite WAL database; `webhook-guard serve` runs Uvicorn. |

## HTTP API

| Endpoint | Outcome / Status Codes |
|---|---|
| `GET /health` | `200 OK` — SQLite WAL journal check plus `events_total`, `events_processed`, `dlq_pending`, `dlq_replayed`. |
| `POST /webhooks/events` | `200 processed` (new valid event), `200 duplicate` (exact retry or in-flight duplicate), `202 queued_dlq` (transient handler failure captured to DLQ), `401` (bad/missing HMAC or stale/future timestamp), `409 payload_mismatch` (reused `event_id` with different payload digest), `422` (invalid JSON or unsupported `event_type`). |
| `GET /webhooks/dlq` | `200 OK` — inspect dead-lettered events with optional `?status=pending\|replaying\|replayed` filter. |
| `POST /webhooks/dlq/{event_id}/replay` | `200 replayed` (recovered), `200 already_replayed` (idempotent double-replay guard), `404` (unknown DLQ event), `409` (concurrent replay in flight), `502` (transient downstream error recurred; `retry_count` incremented). |

## Quickstart

Requires Python 3.11+.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install ".[dev]"
pytest -v
```

Run the local end-to-end demo (creates a temporary SQLite WAL database and cleans up automatically):

```bash
python3 -m webhook_guard demo
python3 -m webhook_guard demo --json
```

Start the live ASGI server:

```bash
WEBHOOK_GUARD_SECRET="replace-with-strong-secret" \
WEBHOOK_GUARD_DB_PATH="./webhook_guard.db" \
python3 -m webhook_guard serve --host 127.0.0.1 --port 8000
```

## Real CLI and Test Output

Captured verbatim on macOS (Python 3.13.5, `35 passed`) in [`VERIFIED_OUTPUT.txt`](./VERIFIED_OUTPUT.txt):

```text
$ webhook-guard demo
webhook-guard :: end-to-end verification demo
--------------------------------------------------------------------------------------------------
[200] 1. Health check (SQLite WAL)            | GET /health                                  -> ok (journal_mode=wal)
[200] 2. Signed valid event                   | POST /webhooks/events                        -> processed
[200] 3. Exact duplicate delivery             | POST /webhooks/events                        -> duplicate (duplicate=True)
[409] 4. Reused event_id with altered payload | POST /webhooks/events                        -> payload_mismatch
[401] 5. Bad HMAC signature rejected          | POST /webhooks/events                        -> invalid_signature
[202] 6. Transient downstream failure -> DLQ  | POST /webhooks/events                        -> queued_dlq
[200] 7. Inspect pending DLQ                  | GET /webhooks/dlq?status=pending             -> pending=1 (evt_payout_dlq_001)
[200] 8. Replay DLQ event succeeds            | POST /webhooks/dlq/evt_payout_dlq_001/replay -> replayed (retry_count=1)
[200] 9. Idempotent double-replay guard       | POST /webhooks/dlq/evt_payout_dlq_001/replay -> already_replayed (duplicate=True)
--------------------------------------------------------------------------------------------------
Final Store State: journal_mode=wal events_total=2 events_processed=2 dlq_pending=0 dlq_replayed=1
```

## Signing Contract

Sign every request with `X-Webhook-Timestamp` (Unix epoch seconds) and `X-Webhook-Signature` (`v1=<hex>`), where the HMAC-SHA256 input is `f"{timestamp}.".encode("utf-8") + raw_body_bytes`:

```python
import json
from webhook_guard import build_signed_headers

body = json.dumps(
    {
        "event_id": "evt_inv_1001",
        "event_type": "invoice.paid",
        "data": {"invoice_id": "inv_1001", "amount_cents": 4900, "currency": "USD"},
    },
    separators=(",", ":"),
).encode("utf-8")

headers = build_signed_headers("your-secret", body)
```

## Two Traps Worth Knowing

1. **Deferred SQLite transactions bypass `busy_timeout` on lock upgrades.** In WAL mode, if two threads open a default `DEFERRED` transaction, run a `SELECT`, and then try `INSERT` or `UPDATE`, SQLite immediately raises `database is locked` without waiting for `busy_timeout` because neither snapshot can upgrade to a write lock. `WebhookStore` uses `isolation_level=None` with explicit `BEGIN IMMEDIATE`, so writers serialize cleanly on `busy_timeout=5000` under concurrent load.
2. **Sign the raw wire bytes, hash canonical JSON for idempotency.** HMAC signatures must be computed against exact raw HTTP body bytes (and the timestamp header!) before touching `json.loads()`, otherwise whitespace differences break verification and an attacker can rewrite an expired timestamp header. Once verified, `webhook-guard` hashes canonicalized JSON (`sort_keys=True`) for the idempotency check so benign key-reordering retries return `200 duplicate` while any changed value triggers `409 Conflict`.

## Docker

The `Dockerfile` uses `python:3.12-slim`, installs the package and test dependencies, executes `pytest -v` during image build, and runs `webhook-guard demo` by default:

```bash
docker build -t webhook-guard .
docker run --rm webhook-guard
docker run --rm -p 8000:8000 -e WEBHOOK_GUARD_SECRET="prod-secret" webhook-guard serve --host 0.0.0.0 --port 8000
```
