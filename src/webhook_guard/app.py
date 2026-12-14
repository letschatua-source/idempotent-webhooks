"""FastAPI application for verified, idempotent webhook ingestion and DLQ replay."""

from __future__ import annotations

import hashlib
import json
import os
import time
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from .processor import EventContext, EventProcessor
from .security import (
    DEFAULT_MAX_FUTURE_SKEW_SECONDS,
    DEFAULT_TOLERANCE_SECONDS,
    SIGNATURE_HEADER,
    TIMESTAMP_HEADER,
    WebhookAuthError,
    verify_webhook_signature,
)
from .store import (
    ClaimStatus,
    DlqEventNotFoundError,
    DlqRecord,
    PayloadConflictError,
    ReplayClaimStatus,
    WebhookStore,
)


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _canonical_json_sha256(obj: dict[str, Any]) -> str:
    """Hash canonicalized JSON so benign key reordering retries remain idempotent."""
    canonical = json.dumps(obj, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _error_response(
    status_code: int,
    error: str,
    message: str,
    **extra: Any,
) -> JSONResponse:
    detail: dict[str, Any] = {"error": error, "message": message, **extra}
    return JSONResponse(status_code=status_code, content={"detail": detail})


def _serialize_dlq_record(record: DlqRecord) -> dict[str, Any]:
    return {
        "event_id": record.event_id,
        "event_type": record.event_type,
        "payload_sha256": record.payload_sha256,
        "status": record.status,
        "retry_count": record.retry_count,
        "last_error": record.last_error,
        "created_at": record.created_at,
        "updated_at": record.updated_at,
        "replayed_at": record.replayed_at,
    }


class WebhookEventIn(BaseModel):
    """Validated webhook envelope."""

    model_config = ConfigDict(extra="allow")

    event_id: str = Field(..., min_length=1, max_length=128)
    event_type: str = Field(..., min_length=1, max_length=128)
    data: dict[str, Any] = Field(default_factory=dict)

    @field_validator("event_id", "event_type")
    @classmethod
    def _reject_blank(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("must not be empty or whitespace")
        return cleaned


def create_app(
    *,
    secret: str | None = None,
    db_path: str | Path | None = None,
    tolerance_seconds: int | None = None,
    max_future_skew_seconds: int = DEFAULT_MAX_FUTURE_SKEW_SECONDS,
    allow_fault_simulation: bool | None = None,
    clock: Callable[[], int] | None = None,
    processor: EventProcessor | None = None,
) -> FastAPI:
    """Build a configured FastAPI webhook receiver with SQLite WAL persistence."""
    resolved_secret = secret if secret is not None else os.getenv(
        "WEBHOOK_GUARD_SECRET", "dev-webhook-secret-change-me"
    )
    resolved_db_path: str | Path = (
        db_path
        if db_path is not None
        else os.getenv("WEBHOOK_GUARD_DB_PATH", "webhook_guard.db")
    )
    resolved_tolerance = (
        tolerance_seconds
        if tolerance_seconds is not None
        else int(os.getenv("WEBHOOK_GUARD_TOLERANCE_SECONDS", str(DEFAULT_TOLERANCE_SECONDS)))
    )
    resolved_fault_sim = (
        allow_fault_simulation
        if allow_fault_simulation is not None
        else _env_bool("WEBHOOK_GUARD_ALLOW_FAULT_SIMULATION", True)
    )
    now_fn: Callable[[], int] = clock if clock is not None else (lambda: int(time.time()))

    store = WebhookStore(resolved_db_path)
    event_processor = (
        processor
        if processor is not None
        else EventProcessor(allow_fault_simulation=resolved_fault_sim)
    )

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            store.close()

    app = FastAPI(
        title="webhook-guard",
        version="0.1.0",
        description="HMAC-SHA256 verified, idempotent webhook receiver with SQLite WAL DLQ replay.",
        lifespan=lifespan,
    )
    app.state.store = store
    app.state.processor = event_processor

    @app.get("/health")
    def health() -> dict[str, Any]:
        metrics = store.stats()
        return {
            "status": "ok",
            "service": "webhook-guard",
            **metrics,
        }

    @app.post("/webhooks/events")
    async def ingest_webhook(request: Request) -> JSONResponse:
        raw_body = await request.body()

        # Authenticate raw bytes before parsing untrusted JSON.
        try:
            verify_webhook_signature(
                secret=resolved_secret,
                payload=raw_body,
                signature_header=request.headers.get(SIGNATURE_HEADER),
                timestamp_header=request.headers.get(TIMESTAMP_HEADER),
                tolerance_seconds=resolved_tolerance,
                max_future_skew_seconds=max_future_skew_seconds,
                now=now_fn(),
            )
        except WebhookAuthError as exc:
            return _error_response(401, exc.error_code, exc.message)

        try:
            decoded = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return _error_response(422, "invalid_json", "Request body must be valid UTF-8 JSON.")

        if not isinstance(decoded, dict):
            return _error_response(422, "invalid_payload", "JSON payload must be an object.")

        try:
            event = WebhookEventIn.model_validate(decoded)
        except ValidationError as exc:
            return _error_response(
                422,
                "validation_error",
                "Webhook payload failed schema validation.",
                validation_errors=exc.errors(),
            )

        if not event_processor.supports(event.event_type):
            return _error_response(
                422,
                "unsupported_event_type",
                f"Unsupported event_type '{event.event_type}'.",
                supported_types=list(event_processor.supported_event_types()),
            )

        payload_digest = _canonical_json_sha256(decoded)

        try:
            claim = store.claim_event(
                event_id=event.event_id,
                event_type=event.event_type,
                payload_sha256=payload_digest,
                payload=decoded,
            )
        except PayloadConflictError as exc:
            return _error_response(
                409,
                "payload_mismatch",
                str(exc),
                event_id=exc.event_id,
                expected_sha256=exc.expected_sha256,
                received_sha256=exc.actual_sha256,
            )

        if claim.status is ClaimStatus.DUPLICATE_PROCESSED:
            return JSONResponse(
                status_code=200,
                content={
                    "status": "duplicate",
                    "event_id": claim.event_id,
                    "event_type": claim.event_type,
                    "duplicate": True,
                    "dlq": False,
                    "processing_state": "processed",
                    "result": claim.result,
                },
            )

        if claim.status is ClaimStatus.DUPLICATE_IN_PROGRESS:
            return JSONResponse(
                status_code=200,
                content={
                    "status": "duplicate",
                    "event_id": claim.event_id,
                    "event_type": claim.event_type,
                    "duplicate": True,
                    "dlq": False,
                    "processing_state": "in_progress",
                    "result": None,
                },
            )

        if claim.status is ClaimStatus.DUPLICATE_DLQ:
            return JSONResponse(
                status_code=200,
                content={
                    "status": "duplicate",
                    "event_id": claim.event_id,
                    "event_type": claim.event_type,
                    "duplicate": True,
                    "dlq": True,
                    "processing_state": "queued_dlq",
                    "last_error": claim.last_error,
                    "result": None,
                },
            )

        # ClaimStatus.ACQUIRED: strictly one caller reaches handler execution.
        try:
            result = event_processor.process(
                EventContext(
                    event_id=event.event_id,
                    event_type=event.event_type,
                    data=event.data,
                    attempt=claim.attempts,
                    is_replay=False,
                )
            )
        except Exception as exc:
            dlq_record = store.move_to_dlq(
                event_id=event.event_id,
                event_type=event.event_type,
                payload_sha256=payload_digest,
                payload=decoded,
                error=str(exc),
            )
            return JSONResponse(
                status_code=202,
                content={
                    "status": "queued_dlq",
                    "event_id": event.event_id,
                    "event_type": event.event_type,
                    "duplicate": False,
                    "dlq": True,
                    "retry_count": dlq_record.retry_count,
                    "error": dlq_record.last_error,
                },
            )

        store.mark_processed(event.event_id, result)
        return JSONResponse(
            status_code=200,
            content={
                "status": "processed",
                "event_id": event.event_id,
                "event_type": event.event_type,
                "duplicate": False,
                "dlq": False,
                "result": result,
            },
        )

    @app.get("/webhooks/dlq")
    def list_dlq_events(
        status: str | None = Query(
            default=None,
            pattern="^(pending|replaying|replayed)$",
        ),
    ) -> dict[str, Any]:
        records = store.list_dlq(status=status)
        metrics = store.stats()
        return {
            "count": len(records),
            "pending_count": metrics["dlq_pending"],
            "replayed_count": metrics["dlq_replayed"],
            "events": [_serialize_dlq_record(record) for record in records],
        }

    @app.post("/webhooks/dlq/{event_id}/replay")
    def replay_dlq_event(event_id: str) -> JSONResponse:
        try:
            claim = store.claim_dlq_for_replay(event_id)
        except DlqEventNotFoundError as exc:
            return _error_response(404, "dlq_event_not_found", str(exc), event_id=event_id)

        if claim.status is ReplayClaimStatus.ALREADY_REPLAYED:
            return JSONResponse(
                status_code=200,
                content={
                    "status": "already_replayed",
                    "event_id": claim.record.event_id,
                    "event_type": claim.record.event_type,
                    "replayed": False,
                    "duplicate": True,
                    "retry_count": claim.record.retry_count,
                    "replayed_at": claim.record.replayed_at,
                    "result": claim.result,
                },
            )

        if claim.status is ReplayClaimStatus.IN_PROGRESS:
            return _error_response(
                409,
                "replay_in_progress",
                f"Replay for '{event_id}' is already in progress.",
                event_id=event_id,
            )

        raw_data = claim.record.payload.get("data")
        data = raw_data if isinstance(raw_data, dict) else {}

        try:
            result = event_processor.process(
                EventContext(
                    event_id=claim.record.event_id,
                    event_type=claim.record.event_type,
                    data=data,
                    attempt=claim.attempt_number,
                    is_replay=True,
                )
            )
        except Exception as exc:
            updated = store.fail_dlq_replay(event_id, str(exc))
            return _error_response(
                502,
                "replay_failed",
                str(exc),
                event_id=event_id,
                retry_count=updated.retry_count,
            )

        updated = store.complete_dlq_replay(event_id, result)
        return JSONResponse(
            status_code=200,
            content={
                "status": "replayed",
                "event_id": updated.event_id,
                "event_type": updated.event_type,
                "replayed": True,
                "duplicate": False,
                "retry_count": updated.retry_count,
                "replayed_at": updated.replayed_at,
                "result": result,
            },
        )

    return app


class _LazyAppProxy:
    """Defer default app/DB creation until the first ASGI invocation."""

    def __init__(self) -> None:
        self._app: FastAPI | None = None

    def _get_app(self) -> FastAPI:
        if self._app is None:
            self._app = create_app()
        return self._app

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        await self._get_app()(scope, receive, send)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._get_app(), name)


app = _LazyAppProxy()
