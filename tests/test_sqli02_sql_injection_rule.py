"""
SQLI-02 (2026-12-07): SQL injection rule fixed from the live web01 alerts of 2026-12-07 (16:32–16:37).

Before: Wazuh rule 31151 ("multiple web server 400 error codes", groups web_scan/recon) carrying sqlmap payloads was
triaged as reconnaissance (WAF-008, T1595) because the SQLi keywords were matched on the still percent-encoded URL and
missed boolean/CASE/time-based syntax; and the stored attack_type was Gemini's free text, so one class appeared as
`sql_injection`, `sql_injection_scan`, `vulnerability_scanning`, ... in the console. The URLs below are the live ones.
"""
from __future__ import annotations

import pytest

from soar.attack_classifier import ATTACK_DISPLAY_NAME, classify_alert, sqli_payload_signature

LIVE_SQLMAP_URLS = [
    "/vulnerabilities/sqli/?id=1%20AND%209509%3D3454&Submit=Submit",
    "/vulnerabilities/sqli/?id=1&Submit=Submit%20AND%202180%3D8437--%20BCFj",
    "/vulnerabilities/sqli/?id=1&Submit=%28SELECT%20%28CASE%20WHEN%20%287767%3D2744%29%20THEN%201%20ELSE%200%20END%29%29",
    "/vulnerabilities/sqli/?id=1%27%20OR%20%271%27%3D%271&Submit=Submit",
    "/vulnerabilities/sqli/?id=1%20UNION%20ALL%20SELECT%20NULL%2CNULL--%20-&Submit=Submit",
    "/vulnerabilities/sqli/?id=1%27%20AND%20SLEEP%285%29--%20abc&Submit=Submit",
    "/vulnerabilities/sqli/?id=1%2527%2520AND%25201%253D1",  # double-encoded
]

BENIGN_URLS = [
    "/vulnerabilities/sqli/?id=1&Submit=Submit",
    "/index.php?page=2&sort=asc",
    "/search?q=salt+and+pepper",
    "/products?id=10&date=2024-01-01",
    "/login.php",
    "/vulnerabilities/sqli/?id=1..%28%29.%27%29%22..&Submit=Submit",  # sqlmap heuristic probe: no SQL syntax
    "/report?range=1-2&mode=full",
]


def _web_alert(rule_id, groups, url, desc, ua="sqlmap/1.8.11#stable (https://sqlmap.org)"):
    return {"id": f"sqli02-{rule_id}", "timestamp": "2026-12-07T09:37:00.000+0000", "rule": {"id": rule_id, "level": 10, "description": desc, "groups": groups},
            "agent": {"id": "001", "name": "web01"},
            "data": {"srcip": "198.51.100.66", "url": url, "id": "403", "user_agent": ua},
            "decoder": {"name": "web-accesslog"}}


@pytest.mark.parametrize("url", LIVE_SQLMAP_URLS)
def test_live_sqlmap_payloads_are_recognised(url):
    assert sqli_payload_signature(url), url


@pytest.mark.parametrize("url", BENIGN_URLS)
def test_benign_queries_are_not_sql_injection(url):
    assert sqli_payload_signature(url) == "", url


def test_rule_31151_with_sqlmap_payload_is_sql_injection_not_reconnaissance():
    alert = _web_alert("31151", ["web", "accesslog", "web_scan", "recon"], LIVE_SQLMAP_URLS[0],
                       "Multiple web server 400 error codes from same source ip.")
    cls = classify_alert(alert)
    assert cls.attack_type == "sqli" and cls.waf_playbook_id == "WAF-001"
    assert any(s.signal == "request_payload" for s in cls.signals)
    assert any("scanner" in c for c in cls.conflicts)  # the overridden recon group stays visible


def test_rule_31151_without_payload_stays_reconnaissance():
    alert = _web_alert("31151", ["web", "accesslog", "web_scan", "recon"], "/login.php",
                       "Multiple web server 400 error codes from same source ip.", ua="Mozilla/5.0 (Hydra)")
    assert classify_alert(alert).waf_playbook_id == "WAF-008"


def test_rule_31152_is_sql_injection():
    alert = _web_alert("31152", ["web", "accesslog", "attack", "sql_injection"], LIVE_SQLMAP_URLS[2],
                       "Multiple SQL injection attempts from same source ip.")
    cls = classify_alert(alert)
    assert (cls.attack_type, cls.waf_playbook_id) == ("sqli", "WAF-001")


def test_canonical_name_matches_the_lab_contract_label():
    from soar.detection_catalog import load_catalog
    assert ATTACK_DISPLAY_NAME["sqli"] == load_catalog()["100101"]["attack_type"] == "sql injection"


def test_stored_attack_type_is_canonical_not_the_model_label(monkeypatch):
    """End to end on the hermetic store: a Gemini-style label never replaces the classifier's canonical name."""
    from soc_dashboard.server import service
    orch = service.orchestrator
    alert = _web_alert("31151", ["web", "accesslog", "web_scan", "recon"], LIVE_SQLMAP_URLS[1],
                       "Multiple web server 400 error codes from same source ip.")
    alert["id"] = "sqli02-e2e-31151"
    orch.process_raw_alert(alert, source="wazuh", is_mock=True, force=True)
    rec = orch.recommendation_store.get_by_alert_id(alert["id"])
    assert rec["attack_type"] == "sql injection"
    pr = rec.get("playbook_recommendation") or (rec.get("recommended_playbook") or {}).get("playbook_recommendation") or {}
    assert pr.get("playbook_id", "WAF-001") == "WAF-001"
