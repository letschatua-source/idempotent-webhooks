"""Tests for the webhook-guard CLI end-to-end demo."""

from __future__ import annotations

import json
from pathlib import Path

from webhook_guard.cli import main


def test_cli_demo_human_output_succeeds_without_cwd_artifacts(
    tmp_path: Path,
    monkeypatch,
    capsys,
) -> None:
    monkeypatch.chdir(tmp_path)
    exit_code = main([])
    assert exit_code == 0

    stdout = capsys.readouterr().out
    assert "webhook-guard :: end-to-end verification demo" in stdout
    assert "[200] 2. Signed valid event" in stdout
    assert "[200] 3. Exact duplicate delivery" in stdout
    assert "[409] 4. Reused event_id with altered payload" in stdout
    assert "[401] 5. Bad HMAC signature rejected" in stdout
    assert "[202] 6. Transient downstream failure -> DLQ" in stdout
    assert "[200] 8. Replay DLQ event succeeds" in stdout
    assert "[200] 9. Idempotent double-replay guard" in stdout
    assert "dlq_pending=0 dlq_replayed=1" in stdout
    assert list(tmp_path.iterdir()) == []


def test_cli_demo_json_output_contains_expected_statuses(
    tmp_path: Path,
    monkeypatch,
    capsys,
) -> None:
    monkeypatch.chdir(tmp_path)
    exit_code = main(["demo", "--json"])
    assert exit_code == 0

    payload = json.loads(capsys.readouterr().out)
    statuses = [step["http_status"] for step in payload["steps"]]
    assert statuses == [200, 200, 200, 409, 401, 202, 200, 200, 200]
    assert payload["final_stats"]["journal_mode"] == "wal"
    assert payload["final_stats"]["dlq_pending"] == 0
    assert payload["final_stats"]["dlq_replayed"] == 1
