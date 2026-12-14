"""End-to-end FastAPI TestClient suite for webhook verification, idempotency, and DLQ replay."""

from __future__ import annotations

import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from webhook_guard.app import create_app
from webhook_guard.processor import EventContext, EventProcessor
from webhook_guard.security import SIGNATURE_HEADER, TIMESTAMP_HEADER, build_signed_headers

SECRET = "test-api-hmac-secret"
NOW = 1_700_001_000


def _sign_and_post(
    client: TestClient,
    payload: dict[str, Any] | bytes,
    *,
    timestamp: int = NOW,
    secret: str = SECRET,
    headers_override: dict[str, str] | None = None,
) -> Any:
    raw = (
        payload
        if isinstance(payload, bytes)
        else json.dumps(payload, separators=(",", ":")).encode("utf-8")
    )
    headers = build_signed_headers(secret, raw, timestamp=timestamp)
    headers["Content-Type"] = "application/json"
    if headers_override:
        headers.update(headers_override)
    return client.post("/webhooks/events", content=raw, headers=headers)


def test_health_reports_wal_and_counts(tmp_path: Path) -> None:
    app = create_app(secret=SECRET, db_path=tmp_path / "app.db", clock=lambda: NOW)
    with TestClient(app) as client:
        res = client.get("/health")
        assert res.status_code == 200
        body = res.json()
        assert body == {
            "status": "ok",
            "service": "webhook-guard",
            "journal_mode": "wal",
            "events_total": 0,
            "events_processed": 0,
            "events_dlq": 0,
            "dlq_total": 0,
            "dlq_pending": 0,
            "dlq_replayed": 0,
        }


def test_valid_delivery_exact_duplicate_and_key_order_idempotency(tmp_path: Path) -> None:
    calls = 0
    processor = EventProcessor()

    def count_invoice(ctx: EventContext) -> dict[str, Any]:
        nonlocal calls
        calls += 1
        return {"handled_by": "custom", "invoice_id": ctx.data.get("invoice_id"), "calls": calls}

    processor.register("invoice.paid", count_invoice)
    app = create_app(
        secret=SECRET,
        db_path=tmp_path / "idempotent.db",
        clock=lambda: NOW,
        processor=processor,
    )

    payload = {
        "event_id": "evt_101",
        "event_type": "invoice.paid",
        "data": {"invoice_id": "inv_101", "amount_cents": 4900},
    }

    with TestClient(app) as client:
        r1 = _sign_and_post(client, payload)
        assert r1.status_code == 200
        b1 = r1.json()
        assert b1["status"] == "processed"
        assert b1["duplicate"] is False
        assert b1["result"] == {"handled_by": "custom", "invoice_id": "inv_101", "calls": 1}

        r2 = _sign_and_post(client, payload)
        assert r2.status_code == 200
        b2 = r2.json()
        assert b2["status"] == "duplicate"
        assert b2["duplicate"] is True
        assert b2["result"] == {"handled_by": "custom", "invoice_id": "inv_101", "calls": 1}

        # Reordered keys with identical semantics must still be idempotent, not 409.
        reordered = {
            "data": {"amount_cents": 4900, "invoice_id": "inv_101"},
            "event_type": "invoice.paid",
            "event_id": "evt_101",
        }
        r3 = _sign_and_post(client, reordered)
        assert r3.status_code == 200
        assert r3.json()["status"] == "duplicate"

    assert calls == 1


def test_payload_mismatch_returns_409_conflict(tmp_path: Path) -> None:
    app = create_app(secret=SECRET, db_path=tmp_path / "conflict.db", clock=lambda: NOW)
    original = {
        "event_id": "evt_conflict_1",
        "event_type": "invoice.paid",
        "data": {"invoice_id": "inv_1", "amount_cents": 2000},
    }
    tampered = {
        "event_id": "evt_conflict_1",
        "event_type": "invoice.paid",
        "data": {"invoice_id": "inv_1", "amount_cents": 9999},
    }

    with TestClient(app) as client:
        ok = _sign_and_post(client, original)
        assert ok.status_code == 200

        conflict = _sign_and_post(client, tampered)
        assert conflict.status_code == 409
        detail = conflict.json()["detail"]
        assert detail["error"] == "payload_mismatch"
        assert detail["event_id"] == "evt_conflict_1"
        assert detail["expected_sha256"] != detail["received_sha256"]


def test_bad_missing_hmac_and_stale_timestamp_return_401(tmp_path: Path) -> None:
    app = create_app(secret=SECRET, db_path=tmp_path / "auth.db", clock=lambda: NOW)
    payload = {
        "event_id": "evt_auth_1",
        "event_type": "invoice.paid",
        "data": {"invoice_id": "inv_auth"},
    }

    with TestClient(app) as client:
        # Missing headers
        no_headers = client.post("/webhooks/events", json=payload)
        assert no_headers.status_code == 401

        # Missing signature header only
        missing_sig = client.post(
            "/webhooks/events",
            json=payload,
            headers={TIMESTAMP_HEADER: str(NOW)},
        )
        assert missing_sig.status_code == 401
        assert missing_sig.json()["detail"]["error"] == "missing_signature"

        # Invalid HMAC signature
        bad_sig = _sign_and_post(
            client,
            payload,
            headers_override={SIGNATURE_HEADER: "v1=" + ("f" * 64)},
        )
        assert bad_sig.status_code == 401
        assert bad_sig.json()["detail"]["error"] == "invalid_signature"

        # Stale replay timestamp (> 300s old)
        stale = _sign_and_post(client, payload, timestamp=NOW - 301)
        assert stale.status_code == 401
        assert stale.json()["detail"]["error"] == "timestamp_expired"

        # Future replay timestamp (> 60s skew)
        future = _sign_and_post(client, payload, timestamp=NOW + 61)
        assert future.status_code == 401
        assert future.json()["detail"]["error"] == "timestamp_future"

        # Exact 300s boundary succeeds and proves rejected requests never polluted DB.
        boundary = _sign_and_post(client, payload, timestamp=NOW - 300)
        assert boundary.status_code == 200
        assert boundary.json()["status"] == "processed"


def test_invalid_json_and_unsupported_event_type_rejected_cleanly(tmp_path: Path) -> None:
    app = create_app(secret=SECRET, db_path=tmp_path / "validation.db", clock=lambda: NOW)
    with TestClient(app) as client:
        bad_json = _sign_and_post(client, b"{not-json")
        assert bad_json.status_code == 422
        assert bad_json.json()["detail"]["error"] == "invalid_json"

        unsupported = _sign_and_post(
            client,
            {"event_id": "evt_unk", "event_type": "unknown.topic", "data": {}},
        )
        assert unsupported.status_code == 422
        assert unsupported.json()["detail"]["error"] == "unsupported_event_type"

        assert client.get("/health").json()["events_total"] == 0


def test_concurrent_api_duplicate_delivery_executes_handler_once(tmp_path: Path) -> None:
    lock = threading.Lock()
    executions = 0
    processor = EventProcessor()

    def slow_handler(ctx: EventContext) -> dict[str, Any]:
        nonlocal executions
        time.sleep(0.02)
        with lock:
            executions += 1
        return {"invoice_id": ctx.data.get("invoice_id"), "executions": executions}

    processor.register("invoice.paid", slow_handler)
    app = create_app(
        secret=SECRET,
        db_path=tmp_path / "concurrent_api.db",
        clock=lambda: NOW,
        processor=processor,
    )
    payload = {
        "event_id": "evt_concurrent_1",
        "event_type": "invoice.paid",
        "data": {"invoice_id": "inv_race"},
    }
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    headers = build_signed_headers(SECRET, raw, timestamp=NOW)
    headers["Content-Type"] = "application/json"

    with TestClient(app) as client:
        def send_once(_: int) -> tuple[int, str]:
            response = client.post("/webhooks/events", content=raw, headers=headers)
            return response.status_code, response.json()["status"]

        with ThreadPoolExecutor(max_workers=12) as pool:
            results = list(pool.map(send_once, range(12)))

    assert executions == 1
    assert all(code == 200 for code, _ in results)
    statuses = [status for _, status in results]
    assert statuses.count("processed") == 1
    assert statuses.count("duplicate") == 11


def test_dlq_capture_retry_replay_and_idempotent_double_replay(tmp_path: Path) -> None:
    handler_calls = 0
    processor = EventProcessor(allow_fault_simulation=True)

    def monitored_payout(ctx: EventContext) -> dict[str, Any]:
        nonlocal handler_calls
        handler_calls += 1
        return {
            "action": "payout.disbursed",
            "payout_id": ctx.data["payout_id"],
            "attempt": ctx.attempt,
            "replayed": ctx.is_replay,
        }

    processor.register("payout.completed", monitored_payout)
    app = create_app(
        secret=SECRET,
        db_path=tmp_path / "dlq_flow.db",
        clock=lambda: NOW,
        processor=processor,
    )

    payload = {
        "event_id": "evt_dlq_500",
        "event_type": "payout.completed",
        "data": {"payout_id": "po_500", "simulate_transient_failures": 2},
    }

    with TestClient(app) as client:
        # Attempt 1 fails transiently -> queued to DLQ (202)
        ingest = _sign_and_post(client, payload)
        assert ingest.status_code == 202
        ingest_body = ingest.json()
        assert ingest_body["status"] == "queued_dlq"
        assert ingest_body["dlq"] is True
        assert ingest_body["retry_count"] == 0
        assert handler_calls == 0

        # Redelivery while in DLQ stays idempotent (no duplicate DLQ row)
        dup_ingest = _sign_and_post(client, payload)
        assert dup_ingest.status_code == 200
        assert dup_ingest.json()["status"] == "duplicate"
        assert dup_ingest.json()["processing_state"] == "queued_dlq"

        # Inspect DLQ
        dlq = client.get("/webhooks/dlq?status=pending").json()
        assert dlq["count"] == 1
        assert dlq["pending_count"] == 1
        assert dlq["events"][0]["event_id"] == "evt_dlq_500"
        assert dlq["events"][0]["retry_count"] == 0

        # Replay attempt 2 still fails transiently -> 502, retry_count=1
        replay_fail = client.post("/webhooks/dlq/evt_dlq_500/replay")
        assert replay_fail.status_code == 502
        assert replay_fail.json()["detail"]["error"] == "replay_failed"
        assert replay_fail.json()["detail"]["retry_count"] == 1

        # Replay attempt 3 succeeds -> 200 replayed, retry_count=2
        replay_ok = client.post("/webhooks/dlq/evt_dlq_500/replay")
        assert replay_ok.status_code == 200
        ok_body = replay_ok.json()
        assert ok_body["status"] == "replayed"
        assert ok_body["replayed"] is True
        assert ok_body["duplicate"] is False
        assert ok_body["retry_count"] == 2
        assert ok_body["result"]["attempt"] == 3
        assert ok_body["result"]["replayed"] is True
        assert handler_calls == 1

        # Idempotent double-replay returns 200 already_replayed without re-running handler
        replay_again = client.post("/webhooks/dlq/evt_dlq_500/replay")
        assert replay_again.status_code == 200
        again_body = replay_again.json()
        assert again_body["status"] == "already_replayed"
        assert again_body["replayed"] is False
        assert again_body["duplicate"] is True
        assert again_body["retry_count"] == 2
        assert again_body["result"] == ok_body["result"]
        assert handler_calls == 1

        # Pending DLQ is now empty; replayed filter shows the event
        assert client.get("/webhooks/dlq?status=pending").json()["count"] == 0
        replayed_list = client.get("/webhooks/dlq?status=replayed").json()
        assert replayed_list["count"] == 1
        assert replayed_list["events"][0]["last_error"] is None

        # Unknown DLQ event -> 404
        missing = client.post("/webhooks/dlq/evt_missing/replay")
        assert missing.status_code == 404


def test_disabling_fault_simulation_ignores_payload_directive(tmp_path: Path) -> None:
    app = create_app(
        secret=SECRET,
        db_path=tmp_path / "prod.db",
        clock=lambda: NOW,
        allow_fault_simulation=False,
    )
    payload = {
        "event_id": "evt_prod_1",
        "event_type": "invoice.paid",
        "data": {"invoice_id": "inv_prod", "simulate_transient_failures": 3},
    }
    with TestClient(app) as client:
        res = _sign_and_post(client, payload)
        assert res.status_code == 200
        assert res.json()["status"] == "processed"


def test_lazy_app_proxy_reads_env_config(tmp_path: Path, monkeypatch) -> None:
    from webhook_guard.app import _LazyAppProxy

    db_path = tmp_path / "env_proxy.db"
    monkeypatch.setenv("WEBHOOK_GUARD_DB_PATH", str(db_path))
    monkeypatch.setenv("WEBHOOK_GUARD_SECRET", SECRET)

    proxy = _LazyAppProxy()
    assert not db_path.exists()

    with TestClient(proxy) as client:
        res = client.get("/health")
        assert res.status_code == 200
        assert res.json()["journal_mode"] == "wal"

    assert db_path.exists()
