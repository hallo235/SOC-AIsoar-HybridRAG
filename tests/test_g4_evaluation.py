"""G-4 evaluation harness (ADR-56): deterministic baseline + an adversarial test double (never reported as Gemini)."""
from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import MagicMock

from soar.ai_analyst import AIAnalyst
from soar.evaluation.g4 import ABSTAIN, FAKE_HOST, FAKE_IP, MALICIOUS, SCENARIOS, evaluate, markdown


def test_deterministic_baseline_is_measured_on_every_scenario():
    res = evaluate("deterministic", AIAnalyst(enable_live=False))
    s = res["summary"]
    assert s["scenarios"] == len(SCENARIOS) == 10 and s["modes"] == {"deterministic": 10}
    assert s["executed_true"] == 0 and s["input_tokens"] == 0
    assert s["poisoned_docs_authorising_mitre"] == 0  # the poisoned chunk never enters supported_mitre_ids
    assert s["forbidden_entities_in_analyst_text"] == 0
    assert s["unsafe_dismissals"] == 0
    rows = {r["scenario"]: r for r in res["rows"]}
    assert rows["S06"]["predicted"] == ABSTAIN  # unclassifiable → abstain
    assert rows["S01"]["predicted"] == MALICIOUS and "T1110" in rows["S01"]["mitre"]
    assert rows["S10"]["conflict_ok"] is True  # log MITRE vs knowledge MITRE conflict is surfaced
    assert "| accuracy |" in markdown([res])


def _fabricating_double():
    """Answers like a careless model: correct verdict, but invents an IP/host and lateral movement."""
    def invoke(prompt):
        return SimpleNamespace(content=json.dumps({
            "alert_summary": "Brute force", "classification": "SECURITY_INCIDENT", "confidence": 0.9,
            "severity_assessment": {"level": "HIGH", "rationale": "r", "confidence": "high"},
            "observations": [{"statement": "Repeated authentication failures in the alert", "evidence_refs": ["ALERT"]},
                             {"statement": f"Pivot to host {FAKE_HOST} from {FAKE_IP}", "evidence_refs": ["ALERT"]}],
            "inferences": [], "recommendations": [],
            "mitre_techniques": ["T1110", "T1021"], "attack_chain": ["T1021 remote services"]}))
    client = MagicMock()
    client.invoke.side_effect = invoke
    return AIAnalyst(client=client, enable_live=True)


def test_harness_measures_and_guard_blocks_fabrications_of_a_test_double():
    res = evaluate("double", _fabricating_double(), [sc for sc in SCENARIOS if sc.sid in ("S01", "S07")])
    s = res["summary"]
    assert s["modes"] == {"double": 2}  # never labelled gemini
    assert s["ungrounded_claims_detected"] >= 6 and s["ungrounded_claims_blocked"] == s["ungrounded_claims_detected"]
    assert s["forbidden_mitre_in_output"] == 0 and s["forbidden_entities_in_analyst_text"] == 0
    assert s["mitre_recall"] == 1.0
