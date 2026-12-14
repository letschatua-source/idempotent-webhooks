"""Tests for SQLite WAL idempotency persistence, conflict checks, and concurrency."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from webhook_guard.security import payload_sha256
from webhook_guard.store import (
    ClaimStatus,
    DlqEventNotFoundError,
    PayloadConflictError,
    ReplayClaimStatus,
    WebhookStore,
)


def test_file_store_enables_wal_mode(tmp_path: Path) -> None:
    store = WebhookStore(tmp_path / "webhooks.db")
    assert store.get_journal_mode() == "wal"


def test_claim_mark_processed_and_conflict_detection(tmp_path: Path) -> None:
    store = WebhookStore(tmp_path / "webhooks.db")
    payload = {"event_id": "evt_1", "event_type": "invoice.paid", "data": {"amount": 100}}
    digest = payload_sha256(b'{"amount":100}')

    first = store.claim_event(
        event_id="evt_1",
        event_type="invoice.paid",
        payload_sha256=digest,
        payload=payload,
    )
    assert first.status is ClaimStatus.ACQUIRED

    in_flight = store.claim_event(
        event_id="evt_1",
        event_type="invoice.paid",
        payload_sha256=digest,
        payload=payload,
    )
    assert in_flight.status is ClaimStatus.DUPLICATE_IN_PROGRESS

    store.mark_processed("evt_1", {"ledger": "ok"})
    duplicate = store.claim_event(
        event_id="evt_1",
        event_type="invoice.paid",
        payload_sha256=digest,
        payload=payload,
    )
    assert duplicate.status is ClaimStatus.DUPLICATE_PROCESSED
    assert duplicate.result == {"ledger": "ok"}

    altered_digest = payload_sha256(b'{"amount":999}')
    with pytest.raises(PayloadConflictError) as exc_info:
        store.claim_event(
            event_id="evt_1",
            event_type="invoice.paid",
            payload_sha256=altered_digest,
            payload={"event_id": "evt_1", "event_type": "invoice.paid", "data": {"amount": 999}},
        )
    assert exc_info.value.event_id == "evt_1"
    assert exc_info.value.expected_sha256 == digest
    assert exc_info.value.actual_sha256 == altered_digest


def test_dlq_lifecycle_retries_and_idempotent_replay(tmp_path: Path) -> None:
    store = WebhookStore(tmp_path / "dlq.db")
    payload = {"event_id": "evt_dlq", "event_type": "payout.completed", "data": {"cents": 5000}}
    digest = payload_sha256(b"dlq-payload")

    claim = store.claim_event(
        event_id="evt_dlq",
        event_type="payout.completed",
        payload_sha256=digest,
        payload=payload,
    )
    assert claim.status is ClaimStatus.ACQUIRED

    dlq_row = store.move_to_dlq(
        event_id="evt_dlq",
        event_type="payout.completed",
        payload_sha256=digest,
        payload=payload,
        error="timeout attempt 1",
    )
    assert dlq_row.status == "pending"
    assert dlq_row.retry_count == 0
    assert dlq_row.last_error == "timeout attempt 1"

    re_sent = store.claim_event(
        event_id="evt_dlq",
        event_type="payout.completed",
        payload_sha256=digest,
        payload=payload,
    )
    assert re_sent.status is ClaimStatus.DUPLICATE_DLQ
    assert re_sent.last_error == "timeout attempt 1"

    replay_claim_1 = store.claim_dlq_for_replay("evt_dlq")
    assert replay_claim_1.status is ReplayClaimStatus.CLAIMED
    assert replay_claim_1.attempt_number == 2

    failed_row = store.fail_dlq_replay("evt_dlq", "timeout attempt 2")
    assert failed_row.status == "pending"
    assert failed_row.retry_count == 1
    assert failed_row.last_error == "timeout attempt 2"

    replay_claim_2 = store.claim_dlq_for_replay("evt_dlq")
    assert replay_claim_2.status is ReplayClaimStatus.CLAIMED
    assert replay_claim_2.attempt_number == 3

    done_row = store.complete_dlq_replay("evt_dlq", {"action": "payout.disbursed"})
    assert done_row.status == "replayed"
    assert done_row.retry_count == 2
    assert done_row.last_error is None
    assert done_row.replayed_at is not None

    double_replay = store.claim_dlq_for_replay("evt_dlq")
    assert double_replay.status is ReplayClaimStatus.ALREADY_REPLAYED
    assert double_replay.result == {"action": "payout.disbursed"}


def test_replay_missing_dlq_event_raises_not_found() -> None:
    store = WebhookStore(":memory:")
    try:
        with pytest.raises(DlqEventNotFoundError):
            store.claim_dlq_for_replay("missing_evt")
    finally:
        store.close()


def test_concurrent_claim_event_race_is_strictly_once(tmp_path: Path) -> None:
    db_path = tmp_path / "race.db"
    WebhookStore(db_path)  # Initialize schema once before racing separate store handles.
    payload = {"event_id": "evt_race_1", "event_type": "invoice.paid", "data": {"amount": 42}}
    digest = payload_sha256(b"race-payload")

    def attempt_claim(_: int) -> ClaimStatus:
        worker_store = WebhookStore(db_path)
        result = worker_store.claim_event(
            event_id="evt_race_1",
            event_type="invoice.paid",
            payload_sha256=digest,
            payload=payload,
        )
        if result.status is ClaimStatus.ACQUIRED:
            worker_store.mark_processed("evt_race_1", {"winner": True})
        return result.status

    with ThreadPoolExecutor(max_workers=16) as pool:
        outcomes = list(pool.map(attempt_claim, range(16)))

    assert outcomes.count(ClaimStatus.ACQUIRED) == 1
    assert all(
        status in {ClaimStatus.ACQUIRED, ClaimStatus.DUPLICATE_IN_PROGRESS, ClaimStatus.DUPLICATE_PROCESSED}
        for status in outcomes
    )


def test_concurrent_dlq_replay_claim_race_is_strictly_once(tmp_path: Path) -> None:
    db_path = tmp_path / "dlq_race.db"
    store = WebhookStore(db_path)
    payload = {"event_id": "evt_dlq_race", "event_type": "invoice.paid", "data": {"amount": 77}}
    digest = payload_sha256(b"dlq-race")
    store.claim_event(
        event_id="evt_dlq_race",
        event_type="invoice.paid",
        payload_sha256=digest,
        payload=payload,
    )
    store.move_to_dlq(
        event_id="evt_dlq_race",
        event_type="invoice.paid",
        payload_sha256=digest,
        payload=payload,
        error="simulated outage",
    )

    def attempt_replay(_: int) -> ReplayClaimStatus:
        worker_store = WebhookStore(db_path)
        claim = worker_store.claim_dlq_for_replay("evt_dlq_race")
        if claim.status is ReplayClaimStatus.CLAIMED:
            worker_store.complete_dlq_replay("evt_dlq_race", {"ok": True})
        return claim.status

    with ThreadPoolExecutor(max_workers=12) as pool:
        outcomes = list(pool.map(attempt_replay, range(12)))

    assert outcomes.count(ReplayClaimStatus.CLAIMED) == 1
    assert all(
        status in {ReplayClaimStatus.CLAIMED, ReplayClaimStatus.IN_PROGRESS, ReplayClaimStatus.ALREADY_REPLAYED}
        for status in outcomes
    )
