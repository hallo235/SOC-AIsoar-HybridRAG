"""
tests/test_mission4n34_cli.py — Comprehensive Unit & Integration Test Suite for SOAR CLI.

Mission 4N.34: CLI Operations Engineering & Verification.
Covers:
- Entry point invocation and exit codes.
- `soar doctor` diagnostics, secret redaction, and JSON formatting.
- `soar status` real-time database and queue telemetry.
- `soar replay` dry-run, schema validation, rate-limiting, and error handling.
- `soar triage` analyst table output and JSON formatting.
- `soar deploy-check` Ubuntu 24.04 VPS preflight inspection.
- Subcommands: `version`, `db status`, `queue inspect`, `cases list`.
- Security invariants: Secret masking and Gemini-only provider exclusivity.
"""

from __future__ import annotations

import io
import json
import os
import sys
from unittest.mock import patch

import pytest

from soar.cli import (
    PLATFORM_NAME,
    VERSION,
    build_parser,
    cmd_cases_list,
    cmd_db_status,
    cmd_deploy_check,
    cmd_doctor,
    cmd_queue_inspect,
    cmd_replay,
    cmd_status,
    cmd_triage,
    cmd_version,
    format_table,
    main,
    mask_secret,
)


class TestSoarCLI:
    """Test suite for unified SOAR CLI."""

    def test_secret_masking_invariant(self):
        """Verifies that secrets are always masked and never leaked in plain text."""
        assert mask_secret("") == "[NOT SET]"
        assert mask_secret(None) == "[NOT SET]"
        assert mask_secret("short") == "***"
        assert mask_secret("1234567") == "***"

        long_key = "AIzaSyD-sample-fake-key-1234567890abcdef"
        masked = mask_secret(long_key)
        assert masked.startswith("AIza...")
        assert masked.endswith("def")
        assert "sample-fake-key" not in masked

    def test_format_table_helper(self):
        """Verifies ASCII table formatting helper."""
        headers = ["COL1", "COL2"]
        rows = [["val1", "val2"], ["longer_value", "123"]]
        table = format_table(headers, rows)
        assert "COL1" in table
        assert "COL2" in table
        assert "longer_value" in table
        assert "-+-" in table

    def test_cli_help(self, capsys):
        """Verifies that --help displays platform name, version, and subcommands."""
        exit_code = main(["--help"])
        assert exit_code == 0
        captured = capsys.readouterr()
        assert "SOC-AIsoar-HybridRAG" in captured.out
        assert "doctor" in captured.out
        assert "status" in captured.out
        assert "replay" in captured.out
        assert "triage" in captured.out
        assert "deploy-check" in captured.out

    def test_cli_no_args_displays_help(self, capsys):
        """Invoking without args displays help and exits cleanly."""
        exit_code = main([])
        assert exit_code == 0
        captured = capsys.readouterr()
        assert "usage: soar" in captured.out

    def test_cli_version(self, capsys):
        """Verifies `soar version` and `soar --version`."""
        exit_code = main(["version"])
        assert exit_code == 0
        captured = capsys.readouterr()
        assert f"v{VERSION}" in captured.out

        exit_code_json = main(["version", "--json"])
        assert exit_code_json == 0
        captured_json = capsys.readouterr()
        data = json.loads(captured_json.out)
        assert data["version"] == VERSION
        assert "git_commit" in data
        assert "python" in data

    def test_cli_doctor_text_output(self, capsys):
        """Verifies `soar doctor` terminal diagnostic output."""
        exit_code = main(["doctor"])
        assert exit_code in (0, 1)  # 0 if healthy/degraded, 1 if unavailable
        captured = capsys.readouterr()
        assert "SYSTEM DIAGNOSTIC (DOCTOR)" in captured.out
        assert "Python Runtime" in captured.out
        assert "PostgreSQL Database" in captured.out
        assert "ChromaDB Vector Store" in captured.out
        assert "Google Gemini API (LLM)" in captured.out
        assert "Summary:" in captured.out

    def test_cli_doctor_json_output(self, capsys):
        """Verifies `soar doctor --json` machine-readable output."""
        exit_code = main(["doctor", "--json"])
        assert exit_code in (0, 1)
        captured = capsys.readouterr()
        data = json.loads(captured.out)
        assert data["platform"] == PLATFORM_NAME
        assert data["version"] == VERSION
        assert "checks" in data
        assert "counts" in data
        assert "HEALTHY" in data["counts"]

        # Ensure no plain secret key in any check detail
        raw_google_key = os.getenv("GOOGLE_API_KEY", "")
        if len(raw_google_key) > 10:
            assert raw_google_key not in captured.out

    def test_cli_status_text_and_json(self, capsys):
        """Verifies `soar status` and `soar status --json`."""
        exit_code = main(["status"])
        assert exit_code == 0
        captured = capsys.readouterr()
        assert "OPERATIONAL STATUS & METRICS" in captured.out
        assert "PERSISTENCE & ALERT METRICS" in captured.out
        assert "INGESTION QUEUE METRICS" in captured.out

        exit_code_json = main(["status", "--json"])
        assert exit_code_json == 0
        captured_json = capsys.readouterr()
        data = json.loads(captured_json.out)
        assert "database" in data
        assert "queue" in data
        assert "integrations" in data

    def test_cli_replay_dry_run(self, capsys):
        """Verifies `soar replay --dry-run` validates real alerts without queueing."""
        exit_code = main(["replay", "--dry-run", "--limit", "10"])
        assert exit_code == 0
        captured = capsys.readouterr()
        assert "ALERT REPLAY ENGINE" in captured.out
        assert "DRY-RUN (Validation Only, No Ingestion)" in captured.out
        assert "DRY-RUN COMPLETED" in captured.out
        assert "No items were enqueued" in captured.out

    def test_cli_replay_invalid_file(self, capsys):
        """Verifies that non-existent replay file returns error code 1."""
        exit_code = main(["replay", "--file", "nonexistent_file_path_xyz.jsonl"])
        assert exit_code == 1
        captured = capsys.readouterr()
        assert "Error: Dataset file not found" in captured.err

    def test_cli_triage_table_and_json(self, capsys):
        """Verifies `soar triage` table and JSON output with mocked and empty store."""
        # 1. When empty
        exit_code = main(["triage", "--limit", "5"])
        assert exit_code == 0
        captured = capsys.readouterr()
        assert "SOC ANALYST TRIAGE CONSOLE" in captured.out
        assert "No recommendations or alerts found" in captured.out or "ALERT ID" in captured.out

        # 2. With mocked recommendations
        mock_recs = [
            {
                "alert_id": "ALT-1001",
                "created_at": "2026-11-23T05:00:00Z",
                "source": "Wazuh",
                "attack_type": "T1059.003",
                "severity": "HIGH",
                "risk_score": 85.0,
                "status": "NEW",
                "summary": "Suspicious PowerShell execution",
            }
        ]
        with patch("soar.recommendation.store.recommendation_store.list_recommendations", return_value=mock_recs):
            exit_code = main(["triage", "--limit", "5"])
            assert exit_code == 0
            captured = capsys.readouterr()
            assert "ALERT ID" in captured.out
            assert "ALT-1001" in captured.out
            assert "T1059.003" in captured.out

            exit_code_json = main(["triage", "--limit", "5", "--format", "json"])
            assert exit_code_json == 0
            captured_json = capsys.readouterr()
            recs = json.loads(captured_json.out)
            assert isinstance(recs, list)
            assert recs[0]["alert_id"] == "ALT-1001"

    def test_cli_deploy_check(self, capsys):
        """Verifies `soar deploy-check` preflight inspects target and reports readiness."""
        exit_code = main(["deploy-check", "--host", "127.0.0.1", "--json"])
        assert exit_code == 0
        captured = capsys.readouterr()
        data = json.loads(captured.out)
        assert "checks" in data
        assert any(c["check"] == "Host DNS & Resolution" for c in data["checks"])
        assert any(c["check"] == "Ubuntu 24.04 Deployment Units" for c in data["checks"])
        assert any(c["check"] == "Linux Path Normalization" for c in data["checks"])

    def test_cli_db_status(self, capsys):
        """Verifies `soar db status` reports table counts."""
        exit_code = main(["db", "status", "--json"])
        assert exit_code == 0
        captured = capsys.readouterr()
        data = json.loads(captured.out)
        assert "table_counts" in data
        assert "soar_alerts" in data["table_counts"]
        assert "soar_cases" in data["table_counts"]

    def test_cli_queue_inspect(self, capsys):
        """Verifies `soar queue inspect` reports metrics."""
        exit_code = main(["queue", "inspect", "--json"])
        assert exit_code == 0
        captured = capsys.readouterr()
        data = json.loads(captured.out)
        assert "metrics" in data
        assert "backend" in data["metrics"]

    def test_cli_cases_list(self, capsys):
        """Verifies `soar cases list` reports cases."""
        exit_code = main(["cases", "list", "--limit", "3", "--json"])
        assert exit_code == 0
        captured = capsys.readouterr()
        data = json.loads(captured.out)
        assert isinstance(data, list)

    def test_gemini_exclusivity_invariant_in_cli(self):
        """Ensures that CLI does not import or introduce any OpenAI dependency."""
        import soar.cli as cli_mod
        source = open(cli_mod.__file__, "r", encoding="utf-8").read()
        assert "openai" not in source.lower(), "Zero OpenAI allowed in soar.cli"
        assert "gpt-" not in source.lower(), "Zero GPT fallback allowed in soar.cli"
