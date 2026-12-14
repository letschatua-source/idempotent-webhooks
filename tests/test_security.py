"""Tests for HMAC-SHA256 verification and timestamp replay window guards."""

from __future__ import annotations

import pytest

from webhook_guard.security import (
    SIGNATURE_HEADER,
    TIMESTAMP_HEADER,
    WebhookAuthError,
    build_signed_headers,
    compute_signature,
    payload_sha256,
    verify_webhook_signature,
)

SECRET = "whsec_test_secret_key"
BODY = b'{"event_id":"evt_1","event_type":"invoice.paid","data":{"amount_cents":2500}}'
NOW = 1_700_000_500


def test_valid_signature_within_window() -> None:
    headers = build_signed_headers(SECRET, BODY, timestamp=NOW - 45)
    verified = verify_webhook_signature(
        secret=SECRET,
        payload=BODY,
        signature_header=headers[SIGNATURE_HEADER],
        timestamp_header=headers[TIMESTAMP_HEADER],
        now=NOW,
    )
    assert verified.timestamp == NOW - 45
    assert verified.age_seconds == 45
    assert verified.payload_sha256 == payload_sha256(BODY)


def test_supports_rotated_multiple_v1_signatures() -> None:
    ts = NOW - 10
    valid_sig = compute_signature(SECRET, ts, BODY)
    valid_hex_upper = f"v1={valid_sig.removeprefix('v1=').upper()}"
    stale_sig = compute_signature("old-rotated-secret", ts, BODY)
    verified = verify_webhook_signature(
        secret=SECRET,
        payload=BODY,
        signature_header=f"v0=deadbeef, {stale_sig}, {valid_hex_upper}",
        timestamp_header=str(ts),
        now=NOW,
    )
    assert verified.timestamp == ts


def test_exact_300s_boundary_passes_and_301s_fails() -> None:
    boundary_ts = NOW - 300
    sig = compute_signature(SECRET, boundary_ts, BODY)
    verified = verify_webhook_signature(
        secret=SECRET,
        payload=BODY,
        signature_header=sig,
        timestamp_header=str(boundary_ts),
        tolerance_seconds=300,
        now=NOW,
    )
    assert verified.age_seconds == 300

    expired_ts = NOW - 301
    expired_sig = compute_signature(SECRET, expired_ts, BODY)
    with pytest.raises(WebhookAuthError) as exc_info:
        verify_webhook_signature(
            secret=SECRET,
            payload=BODY,
            signature_header=expired_sig,
            timestamp_header=str(expired_ts),
            tolerance_seconds=300,
            now=NOW,
        )
    assert exc_info.value.error_code == "timestamp_expired"


def test_future_timestamp_beyond_skew_rejected() -> None:
    ok_future = NOW + 60
    verify_webhook_signature(
        secret=SECRET,
        payload=BODY,
        signature_header=compute_signature(SECRET, ok_future, BODY),
        timestamp_header=str(ok_future),
        now=NOW,
    )

    too_future = NOW + 61
    with pytest.raises(WebhookAuthError) as exc_info:
        verify_webhook_signature(
            secret=SECRET,
            payload=BODY,
            signature_header=compute_signature(SECRET, too_future, BODY),
            timestamp_header=str(too_future),
            now=NOW,
        )
    assert exc_info.value.error_code == "timestamp_future"


@pytest.mark.parametrize(
    ("sig_header", "ts_header", "expected_code"),
    [
        (None, str(NOW), "missing_signature"),
        ("   ", str(NOW), "missing_signature"),
        ("invalid", str(NOW), "invalid_signature_format"),
        ("v2=" + ("a" * 64), str(NOW), "invalid_signature_format"),
        ("v1=short", str(NOW), "invalid_signature_format"),
        ("v1=" + ("a" * 64), str(NOW), "invalid_signature"),
        ("v1=" + ("a" * 64), None, "missing_timestamp"),
        ("v1=" + ("a" * 64), "", "missing_timestamp"),
        ("v1=" + ("a" * 64), "-10", "invalid_timestamp"),
        ("v1=" + ("a" * 64), "1_700", "invalid_timestamp"),
        ("v1=" + ("a" * 64), "+1700", "invalid_timestamp"),
        ("v1=" + ("a" * 64), "abc", "invalid_timestamp"),
    ],
)
def test_rejects_missing_or_malformed_auth_headers(
    sig_header: str | None,
    ts_header: str | None,
    expected_code: str,
) -> None:
    with pytest.raises(WebhookAuthError) as exc_info:
        verify_webhook_signature(
            secret=SECRET,
            payload=BODY,
            signature_header=sig_header,
            timestamp_header=ts_header,
            now=NOW,
        )
    assert exc_info.value.error_code == expected_code


def test_tampered_body_or_timestamp_invalidates_signature() -> None:
    ts = NOW - 5
    sig = compute_signature(SECRET, ts, BODY)

    with pytest.raises(WebhookAuthError) as body_err:
        verify_webhook_signature(
            secret=SECRET,
            payload=BODY.replace(b"2500", b"9900"),
            signature_header=sig,
            timestamp_header=str(ts),
            now=NOW,
        )
    assert body_err.value.error_code == "invalid_signature"

    # Re-sending an old signature under a newer timestamp fails because ts is signed.
    with pytest.raises(WebhookAuthError) as ts_err:
        verify_webhook_signature(
            secret=SECRET,
            payload=BODY,
            signature_header=sig,
            timestamp_header=str(NOW),
            now=NOW,
        )
    assert ts_err.value.error_code == "invalid_signature"


def test_empty_secret_raises_value_error() -> None:
    with pytest.raises(ValueError, match="must not be empty"):
        compute_signature("", NOW, BODY)
