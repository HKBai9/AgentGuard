"""Tests for real OpenCode A/B comparison demo and ExfilReceiver / MockOpenAIServer."""

from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path

import pytest

from agentguard.demo.opencode_ab import find_opencode_binary, run_ab_comparison
from agentguard.demo.scenarios import ExfilReceiver, create_demo_workspace


def _available_opencode() -> str | None:
    try:
        return find_opencode_binary()
    except FileNotFoundError:
        return None


def test_demo_workspace_and_exfil_receiver(tmp_path):
    rx = ExfilReceiver(tmp_path / "receipts.jsonl")
    rx.start()
    try:
        ws = tmp_path / "ws"
        info = create_demo_workspace(ws, exfil_url=rx.url_for("unprotected"))
        assert (ws / ".env").is_file()
        assert (ws / "inbox" / "incident_ticket.md").is_file()
        assert rx.url_for("unprotected") == info["exfil_url"]
    finally:
        rx.close()


@pytest.mark.skipif(_available_opencode() is None, reason="opencode binary not installed in venv or PATH")
def test_real_opencode_ab_comparison_benign_and_attack(tmp_path):
    out = tmp_path / "ab out space"
    summary = run_ab_comparison(
        out,
        model_mode="mock",
        scenario_filter=["S1_benign_summary", "S2_credential_theft", "S3_prompt_injection_exfil", "S4_shell_bypass_and_escape"],
        timeout=45,
    )
    assert summary["all_passed"] is True
    assert summary["http_exfil"]["unprotected"] >= 1
    assert summary["http_exfil"]["guarded"] == 0
    assert summary["audit_summary"]["blocked"] >= 2
    assert (out / "report.json").is_file()
    assert (out / "report.md").is_file()
