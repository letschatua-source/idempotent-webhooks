"""Idempotent webhook ingestion with HMAC-SHA256 verification and SQLite DLQ replay."""

from .app import app, create_app
from .processor import EventContext, EventProcessor, TransientProcessingError, UnknownEventTypeError
from .security import (
    DEFAULT_MAX_FUTURE_SKEW_SECONDS,
    DEFAULT_TOLERANCE_SECONDS,
    SIGNATURE_HEADER,
    TIMESTAMP_HEADER,
    VerifiedSignature,
    WebhookAuthError,
    build_signed_headers,
    compute_signature,
    payload_sha256,
    verify_webhook_signature,
)
from .store import (
    ClaimResult,
    ClaimStatus,
    DlqEventNotFoundError,
    DlqRecord,
    PayloadConflictError,
    ReplayClaim,
    ReplayClaimStatus,
    WebhookStore,
)

__all__ = [
    "ClaimResult",
    "ClaimStatus",
    "DEFAULT_MAX_FUTURE_SKEW_SECONDS",
    "DEFAULT_TOLERANCE_SECONDS",
    "DlqEventNotFoundError",
    "DlqRecord",
    "EventContext",
    "EventProcessor",
    "PayloadConflictError",
    "ReplayClaim",
    "ReplayClaimStatus",
    "SIGNATURE_HEADER",
    "TIMESTAMP_HEADER",
    "TransientProcessingError",
    "UnknownEventTypeError",
    "VerifiedSignature",
    "WebhookAuthError",
    "WebhookStore",
    "app",
    "build_signed_headers",
    "compute_signature",
    "create_app",
    "payload_sha256",
    "verify_webhook_signature",
]
