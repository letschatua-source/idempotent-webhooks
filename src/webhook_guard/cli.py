"""CLI entrypoint for running the end-to-end webhook replay demo or HTTP server."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import uvicorn
from fastapi.testclient import TestClient

from .app import create_app
from .security import SIGNATURE_HEADER, TIMESTAMP_HEADER, build_signed_headers


def _expect(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(f"Demo verification failed: {message}")


def _post_signed(
    client: TestClient,
    secret: str,
    payload: dict[str, Any],
    *,
    timestamp: int,
    override_signature: str | None = None,
) -> Any:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    headers = build_signed_headers(secret, raw, timestamp=timestamp)
    if override_signature is not None:
        headers[SIGNATURE_HEADER] = override_signature
    headers["Content-Type"] = "application/json"
    return client.post("/webhooks/events", content=raw, headers=headers)


def run_demo(*, as_json: bool = False) -> dict[str, Any]:
    """Execute a full end-to-end HMAC + idempotency + DLQ replay walkthrough."""
    secret = "demo-hmac-secret-2026"
    fixed_now = int(time.time())
    steps: list[dict[str, Any]] = []

    def record(step: str, method: str, response: Any, outcome: str) -> dict[str, Any]:
        body = response.json()
        steps.append(
            {
                "step": step,
                "method": method,
                "http_status": response.status_code,
                "outcome": outcome,
                "body": body,
            }
        )
        return body

    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "demo_webhooks.db"
        app = create_app(
            secret=secret,
            db_path=db_path,
            clock=lambda: fixed_now,
            allow_fault_simulation=True,
        )

        with TestClient(app) as client:
            health_res = client.get("/health")
            health_body = health_res.json()
            _expect(
                health_res.status_code == 200 and health_body["journal_mode"] == "wal",
                f"expected 200 WAL health response, got {health_res.status_code}: {health_body}",
            )
            record(
                "1. Health check (SQLite WAL)",
                "GET /health",
                health_res,
                f"{health_body['status']} (journal_mode={health_body['journal_mode']})",
            )

            valid_payload = {
                "event_id": "evt_inv_1001",
                "event_type": "invoice.paid",
                "data": {"invoice_id": "inv_1001", "amount_cents": 4900, "currency": "USD"},
            }
            res1 = _post_signed(client, secret, valid_payload, timestamp=fixed_now)
            body1 = res1.json()
            _expect(
                res1.status_code == 200 and body1["status"] == "processed",
                f"expected 200 processed, got {res1.status_code}: {body1}",
            )
            record("2. Signed valid event", "POST /webhooks/events", res1, body1["status"])

            res2 = _post_signed(client, secret, valid_payload, timestamp=fixed_now)
            body2 = res2.json()
            _expect(
                res2.status_code == 200 and body2["status"] == "duplicate",
                f"expected 200 duplicate, got {res2.status_code}: {body2}",
            )
            record(
                "3. Exact duplicate delivery",
                "POST /webhooks/events",
                res2,
                f"{body2['status']} (duplicate={body2['duplicate']})",
            )

            tampered_payload = {
                "event_id": "evt_inv_1001",
                "event_type": "invoice.paid",
                "data": {"invoice_id": "inv_1001", "amount_cents": 9900, "currency": "USD"},
            }
            res3 = _post_signed(client, secret, tampered_payload, timestamp=fixed_now)
            body3 = res3.json()
            _expect(
                res3.status_code == 409 and body3["detail"]["error"] == "payload_mismatch",
                f"expected 409 payload_mismatch, got {res3.status_code}: {body3}",
            )
            record(
                "4. Reused event_id with altered payload",
                "POST /webhooks/events",
                res3,
                body3["detail"]["error"],
            )

            bad_sig_payload = {
                "event_id": "evt_bad_sig_001",
                "event_type": "invoice.paid",
                "data": {"invoice_id": "inv_9999", "amount_cents": 1000},
            }
            res4 = _post_signed(
                client,
                secret,
                bad_sig_payload,
                timestamp=fixed_now,
                override_signature="v1=" + ("0" * 64),
            )
            body4 = res4.json()
            _expect(
                res4.status_code == 401 and body4["detail"]["error"] == "invalid_signature",
                f"expected 401 invalid_signature, got {res4.status_code}: {body4}",
            )
            record(
                "5. Bad HMAC signature rejected",
                "POST /webhooks/events",
                res4,
                body4["detail"]["error"],
            )

            flaky_payload = {
                "event_id": "evt_payout_dlq_001",
                "event_type": "payout.completed",
                "data": {
                    "payout_id": "po_771",
                    "amount_cents": 125000,
                    "currency": "USD",
                    "simulate_transient_failures": 1,
                },
            }
            res5 = _post_signed(client, secret, flaky_payload, timestamp=fixed_now)
            body5 = res5.json()
            _expect(
                res5.status_code == 202 and body5["status"] == "queued_dlq",
                f"expected 202 queued_dlq, got {res5.status_code}: {body5}",
            )
            record(
                "6. Transient downstream failure -> DLQ",
                "POST /webhooks/events",
                res5,
                body5["status"],
            )

            dlq_list_res = client.get("/webhooks/dlq?status=pending")
            dlq_list_body = dlq_list_res.json()
            _expect(
                dlq_list_res.status_code == 200 and dlq_list_body["count"] == 1,
                f"expected 1 pending DLQ event, got {dlq_list_res.status_code}: {dlq_list_body}",
            )
            record(
                "7. Inspect pending DLQ",
                "GET /webhooks/dlq?status=pending",
                dlq_list_res,
                f"pending={dlq_list_body['pending_count']} ({dlq_list_body['events'][0]['event_id']})",
            )

            replay_res = client.post("/webhooks/dlq/evt_payout_dlq_001/replay")
            replay_body = replay_res.json()
            _expect(
                replay_res.status_code == 200 and replay_body["status"] == "replayed",
                f"expected 200 replayed, got {replay_res.status_code}: {replay_body}",
            )
            record(
                "8. Replay DLQ event succeeds",
                "POST /webhooks/dlq/evt_payout_dlq_001/replay",
                replay_res,
                f"{replay_body['status']} (retry_count={replay_body['retry_count']})",
            )

            double_replay_res = client.post("/webhooks/dlq/evt_payout_dlq_001/replay")
            double_replay_body = double_replay_res.json()
            _expect(
                double_replay_res.status_code == 200
                and double_replay_body["status"] == "already_replayed",
                f"expected 200 already_replayed, got {double_replay_res.status_code}: {double_replay_body}",
            )
            record(
                "9. Idempotent double-replay guard",
                "POST /webhooks/dlq/evt_payout_dlq_001/replay",
                double_replay_res,
                f"{double_replay_body['status']} (duplicate={double_replay_body['duplicate']})",
            )

            final_health = client.get("/health").json()

    report = {
        "service": "webhook-guard",
        "headers": [TIMESTAMP_HEADER, SIGNATURE_HEADER],
        "steps": steps,
        "final_stats": final_health,
    }

    if as_json:
        print(json.dumps(report, indent=2))
    else:
        print("webhook-guard :: end-to-end verification demo")
        print("-" * 98)
        for item in steps:
            print(
                f"[{item['http_status']}] {item['step']:<39} | "
                f"{item['method']:<44} -> {item['outcome']}"
            )
        print("-" * 98)
        print(
            "Final Store State: "
            f"journal_mode={final_health['journal_mode']} "
            f"events_total={final_health['events_total']} "
            f"events_processed={final_health['events_processed']} "
            f"dlq_pending={final_health['dlq_pending']} "
            f"dlq_replayed={final_health['dlq_replayed']}"
        )

    return report


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="webhook-guard",
        description="Run the webhook-guard end-to-end demo or launch the FastAPI server.",
    )
    subparsers = parser.add_subparsers(dest="command")

    demo_parser = subparsers.add_parser(
        "demo",
        help="Run the local end-to-end signed ingestion, idempotency, and DLQ replay demo.",
    )
    demo_parser.add_argument(
        "--json",
        action="store_true",
        help="Emit structured JSON output instead of the formatted summary.",
    )

    serve_parser = subparsers.add_parser(
        "serve",
        help="Start the live FastAPI server via uvicorn.",
    )
    serve_parser.add_argument("--host", default="127.0.0.1", help="Bind host.")
    serve_parser.add_argument("--port", type=int, default=8000, help="Bind port.")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command in (None, "demo"):
        as_json = bool(getattr(args, "json", False))
        run_demo(as_json=as_json)
        return 0

    if args.command == "serve":
        uvicorn.run(
            "webhook_guard.app:create_app",
            factory=True,
            host=args.host,
            port=args.port,
        )
        return 0

    parser.print_help(sys.stderr)
    return 2
