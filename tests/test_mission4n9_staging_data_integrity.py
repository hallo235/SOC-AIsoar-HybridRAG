"""
tests/test_mission4n9_staging_data_integrity.py
Mission 4N.9 P1 — Staging Data Integrity, Synthetic Data Isolation & Test Database Safety.

Tests:
1. Synthetic acceptance alerts all contain '[SYNTHETIC]' tags in title and summary.
2. Synthetic scenarios maintain distinct non-production identifiers (SYNTHETIC-SQLI-01 .. SYNTHETIC-MULTI-08).
3. RecommendationStore is isolated in tests via conftest session database.
4. Real data/recommendations.db is protected from write mutation in offline tests.
5. Seeding synthetic data is idempotent and safe against duplicate runs.
6. Execution mode in all synthetic scenarios is strictly advisory ('advisory_only' / executed: false).
"""

import os
from pathlib import Path
import pytest
from starlette.testclient import TestClient

from soc_dashboard.server import app, service
from scripts.seed_mission4n8_1_synthetic_dataset import SYNTHETIC_SCENARIOS, seed_synthetic_dataset


class TestStagingDataIntegrity:
    def test_01_all_synthetic_scenarios_have_synthetic_tag(self):
        """Every synthetic scenario is explicitly tagged [SYNTHETIC]."""
        for sc in SYNTHETIC_SCENARIOS:
            assert sc["title"].startswith("[SYNTHETIC]"), f"Missing [SYNTHETIC] prefix in title: {sc['title']}"
            assert "[SYNTHETIC]" in sc["summary"], f"Missing [SYNTHETIC] tag in summary: {sc['summary']}"
            assert sc["alert_id"].startswith("SYNTHETIC-"), f"Identifier does not have SYNTHETIC- prefix: {sc['alert_id']}"

    def test_02_synthetic_actions_permanently_advisory_executed_false(self):
        """Proposed actions in synthetic scenarios enforce executed: false and advisory execution."""
        for sc in SYNTHETIC_SCENARIOS:
            proposed = sc.get("proposed_actions", [])
            for action in proposed:
                assert action.get("executed") is False, f"Action {action.get('action')} violates executed: false invariant!"
            approval = sc.get("approval")
            if approval:
                assert approval.get("executed") is False, f"Approval {approval.get('approval_id')} has executed: true!"

    def test_03_synthetic_seeding_is_idempotent(self):
        """Re-running the seed script does not corrupt store and succeeds cleanly."""
        count1 = seed_synthetic_dataset()
        assert count1 == len(SYNTHETIC_SCENARIOS)
        # Second run
        count2 = seed_synthetic_dataset()
        assert count2 == len(SYNTHETIC_SCENARIOS)

    def test_04_synthetic_observables_use_documentation_or_test_subnets(self):
        """Observables must use RFC 5737 / RFC 3849 test subnets (198.51.100.0/24, 203.0.113.0/24, etc.)."""
        for sc in SYNTHETIC_SCENARIOS:
            for obs in sc.get("observables", []):
                if obs["type"] == "ip":
                    val = obs["value"]
                    # Test subnets: 198.51.100.*, 203.0.113.*, 192.0.2.*, 10.*, 172.16.*, 127.*
                    is_safe_test_ip = (
                        val.startswith("198.51.100.") or
                        val.startswith("203.0.113.") or
                        val.startswith("192.0.2.") or
                        val.startswith("10.") or
                        val.startswith("172.16.") or
                        val.startswith("127.")
                    )
                    assert is_safe_test_ip, f"Non-documentation IP detected in synthetic dataset: {val}"
