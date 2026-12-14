"""HMAC-SHA256 webhook signature verification and replay-window validation."""

from __future__ import annotations

import hashlib
import hmac
import re
import time
from dataclasses import dataclass

SIGNATURE_HEADER = "X-Webhook-Signature"
TIMESTAMP_HEADER = "X-Webhook-Timestamp"
DEFAULT_TOLERANCE_SECONDS = 300
DEFAULT_MAX_FUTURE_SKEW_SECONDS = 60

_TIMESTAMP_RE = re.compile(r"^\d+$")
_V1_SEGMENT_RE = re.compile(r"^v1=([0-9a-fA-F]{64})$")


class WebhookAuthError(Exception):
    """Raised when webhook authentication or replay-window validation fails."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message


@dataclass(frozen=True, slots=True)
class VerifiedSignature:
    """Verified webhook authentication metadata."""

    timestamp: int
    age_seconds: int
    payload_sha256: str


def _coerce_secret(secret: str | bytes) -> bytes:
    """Convert a signing secret to non-empty UTF-8 bytes."""
    raw = secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)
    if not raw:
        raise ValueError("Webhook signing secret must not be empty.")
    return raw


def payload_sha256(payload: bytes) -> str:
    """Return the lowercase hex SHA-256 digest of raw webhook payload bytes."""
    return hashlib.sha256(payload).hexdigest()


def compute_signature(secret: str | bytes, timestamp: int, payload: bytes) -> str:
    """Compute a versioned ``v1=<hex>`` HMAC-SHA256 signature over ``timestamp.payload``."""
    if isinstance(timestamp, bool) or not isinstance(timestamp, int) or timestamp < 0:
        raise ValueError("Timestamp must be a non-negative integer.")
    secret_bytes = _coerce_secret(secret)
    signed_content = f"{timestamp}.".encode("utf-8") + payload
    digest = hmac.new(secret_bytes, signed_content, hashlib.sha256).hexdigest()
    return f"v1={digest}"


def build_signed_headers(
    secret: str | bytes,
    payload: bytes,
    *,
    timestamp: int | None = None,
) -> dict[str, str]:
    """Build signed webhook headers for a raw payload body."""
    ts = int(time.time()) if timestamp is None else timestamp
    return {
        TIMESTAMP_HEADER: str(ts),
        SIGNATURE_HEADER: compute_signature(secret, ts, payload),
    }


def _parse_timestamp(raw_timestamp: str | None) -> int:
    """Parse strict unsigned integer epoch seconds from the timestamp header."""
    if raw_timestamp is None or not raw_timestamp.strip():
        raise WebhookAuthError("missing_timestamp", f"Missing {TIMESTAMP_HEADER} header.")
    cleaned = raw_timestamp.strip()
    if not _TIMESTAMP_RE.match(cleaned):
        raise WebhookAuthError(
            "invalid_timestamp",
            f"Invalid {TIMESTAMP_HEADER} value; expected Unix epoch seconds.",
        )
    return int(cleaned)


def _extract_v1_digests(signature_header: str | None) -> list[str]:
    """Extract all ``v1=<64-hex>`` candidate digests from a signature header."""
    if signature_header is None or not signature_header.strip():
        raise WebhookAuthError("missing_signature", f"Missing {SIGNATURE_HEADER} header.")
    digests: list[str] = []
    for raw_part in signature_header.split(","):
        part = raw_part.strip()
        if not part:
            continue
        match = _V1_SEGMENT_RE.match(part)
        if match:
            digests.append(match.group(1).lower())
    if not digests:
        raise WebhookAuthError(
            "invalid_signature_format",
            f"Malformed {SIGNATURE_HEADER} header; expected 'v1=<64-hex-digest>'.",
        )
    return digests


def verify_webhook_signature(
    *,
    secret: str | bytes,
    payload: bytes,
    signature_header: str | None,
    timestamp_header: str | None,
    tolerance_seconds: int = DEFAULT_TOLERANCE_SECONDS,
    max_future_skew_seconds: int = DEFAULT_MAX_FUTURE_SKEW_SECONDS,
    now: int | None = None,
) -> VerifiedSignature:
    """Verify HMAC-SHA256 signature and timestamp replay window in constant time."""
    if tolerance_seconds < 0:
        raise ValueError("tolerance_seconds must be non-negative.")
    if max_future_skew_seconds < 0:
        raise ValueError("max_future_skew_seconds must be non-negative.")

    timestamp = _parse_timestamp(timestamp_header)
    current_ts = int(time.time()) if now is None else now
    age_seconds = current_ts - timestamp

    if age_seconds > tolerance_seconds:
        raise WebhookAuthError(
            "timestamp_expired",
            f"Webhook timestamp expired ({age_seconds}s old; tolerance is {tolerance_seconds}s).",
        )
    if age_seconds < -max_future_skew_seconds:
        raise WebhookAuthError(
            "timestamp_future",
            f"Webhook timestamp is {-age_seconds}s in the future (skew limit is {max_future_skew_seconds}s).",
        )

    candidates = _extract_v1_digests(signature_header)
    expected_hex = compute_signature(secret, timestamp, payload).removeprefix("v1=")

    matched = False
    for candidate in candidates:
        if hmac.compare_digest(candidate, expected_hex):
            matched = True

    if not matched:
        raise WebhookAuthError(
            "invalid_signature",
            "Webhook HMAC-SHA256 signature verification failed.",
        )

    return VerifiedSignature(
        timestamp=timestamp,
        age_seconds=age_seconds,
        payload_sha256=payload_sha256(payload),
    )
