"""
tests/test_soc_l1_workflow.py
Regression tests cho Mission 2 (SOC L1 workflow & operational readiness):
- Hybrid RAG: tri thức chưa xác minh không vượt bằng chứng alert, không cấp phép ID; dedup giữ nguồn tin cậy hơn.
- Ingestion: không dùng agent.ip làm IP tấn công.
- Orchestrator: lưu analysis (ghi rõ mode), pipeline stages có duration, audit trail.
- soc_view: KPI từ dữ liệu thật, queue ưu tiên, workspace phân biệt OBSERVED/RETRIEVED/INFERENCE/UNKNOWN,
  không bịa giá trị mặc định, escalation guidance, phát hiện bản ghi cũ lệch engine hiện tại.
- system_health: phân biệt reachable/authenticated/operational/verified, không ghi DB.
"""

from typing import Any
import json
from pathlib import Path

import pytest

from soar.attack_classifier import classify_alert
from soar.hybrid_rag import EvidenceItem, RetrieverReport, fuse_evidence
from soar.ingestion import ingest_wazuh_alert
from soar.schemas import NormalizedAlert

ROOT = Path(__file__).resolve().parent.parent


def _alert(**overrides):
    base: dict[str, Any] = dict(
        alert_id="t-1", event_id="t-1", trace_id="tr-1", correlation_id="tr-1", timestamp="2026-11-06T00:00:00Z",
        source="wazuh", source_type="wazuh", source_alert_id="t-1", original_source={}, rule_id="999999",
        rule_level="5", severity="5", description="Generic event", agent="a", host="h", user="unknown",
        ip="203.0.113.5", process="unknown", raw_event={},
    )
    base.update(overrides)
    return NormalizedAlert(**base)


# Alert chỉ có tín hiệu keyword (medium) -> log evidence relevance 0.7
KEYWORD_SQLI = _alert(description="Suspicious request", url_path="/item?id=1 union select password from users")


def _log_item():
    return EvidenceItem("log-1", "alert_log", "operational_log", "url", "url=/item?id=1 union select", 0.7,
                        entities={"mitre": []})


def _unverified_item():
    return EvidenceItem("vec-unv", "vector_lexical", "unverified_knowledge", "chroma doc",
                        "PowerShell T1059.001 execution guidance for Windows hosts T1190", 1.0,
                        entities={"mitre": ["T1059.001", "T1190"]})


def _static_item():
    return EvidenceItem("st-1", "static_mapping", "curated_static_mapping", "T1190",
                        "MITRE T1190 Exploit Public-Facing Application", 0.9, entities={"mitre": ["T1190"]})


# ── Hybrid RAG trust ──────────────────────────────────────────────────────────
def test_unverified_knowledge_never_outranks_direct_alert_evidence():
    cls = classify_alert(KEYWORD_SQLI)
    res = fuse_evidence(cls, [(RetrieverReport("x", "SUCCESS"), [_log_item(), _unverified_item(), _static_item()])])
    order = [e.evidence_id for e in res.evidence]
    assert order.index("log-1") < order.index("vec-unv"), order


def test_unverified_knowledge_does_not_authorize_mitre_ids():
    cls = classify_alert(KEYWORD_SQLI)
    res = fuse_evidence(cls, [(RetrieverReport("x", "SUCCESS"), [_log_item(), _unverified_item(), _static_item()])])
    assert "T1059.001" not in res.supported_mitre_ids
    assert "T1190" in res.supported_mitre_ids  # vẫn được hỗ trợ bởi mapping curated


def test_only_unverified_knowledge_is_degraded_not_success():
    cls = classify_alert(KEYWORD_SQLI)
    res = fuse_evidence(cls, [(RetrieverReport("x", "SUCCESS"), [_log_item(), _unverified_item()])])
    assert res.status == "DEGRADED"
    assert any("chưa xác minh" in r for r in res.status_reasons)


def test_dedup_keeps_most_trusted_origin_as_representative():
    cls = classify_alert(KEYWORD_SQLI)
    weak = EvidenceItem("a", "vector_lexical", "unverified_knowledge", "t", "Same content T1190", 1.0, entities={"mitre": ["T1190"]})
    strong = EvidenceItem("b", "graph_live", "curated_knowledge", "t", "same   content t1190", 0.9, entities={"mitre": ["T1190"]})
    res = fuse_evidence(cls, [(RetrieverReport("x", "SUCCESS"), [weak, strong])])
    kept = next(e for e in res.evidence if e.evidence_id in ("a", "b"))
    assert kept.evidence_id == "b" and kept.origin == "graph_live"
    assert set(kept.supporting_origins) == {"vector_lexical", "graph_live"}
    assert res.dropped_duplicates == 1


# ── Ingestion ─────────────────────────────────────────────────────────────────
def test_agent_ip_is_not_used_as_attacker_ip():
    raw = {"id": "a-1", "timestamp": "2026-11-06T00:00:00Z",
           "rule": {"id": "5156", "level": 3, "description": "WFP connection"},
           "agent": {"id": "002", "name": "win-host", "ip": "10.0.0.25"}, "data": {}}
    res = ingest_wazuh_alert(raw, source="wazuh", is_mock=False, seen_alerts=set())
    assert res["normalized_alert"]["ip"] == "unknown"


def test_dataset_normalizer_does_not_use_agent_ip():
    from soar.normalizer import normalize_wazuh_dataset_record
    rec = {"timestamp": "2026-11-06T00:00:00Z", "rule": {"id": "100201", "level": 8, "description": "x"},
           "agent": {"id": "000", "name": "wazuh-server", "ip": "10.0.0.1"}, "data": {"url": "/"}}
    assert normalize_wazuh_dataset_record(rec)["data"]["srcip"] == "unknown"


# ── shared fixtures (datatest -> orchestrator -> temp store) ──────────────────
import hashlib
import zipfile

from soar import soc_view as sv
from soar import system_health as sh
from soar.orchestrator import SOAROrchestrator
from soar.recommendation.store import RecommendationStore

DATATEST = ROOT / "datatest.zip"
GROUND_TRUTH = {
    "100201": {"WAF-001"}, "100202": {"WAF-002"}, "100203": {"WAF-003"}, "100204": {"WAF-004", "WAF-006"},
    "100206": {"WAF-008"}, "100210": {"WAF-001"}, "100220": {"WAF-004", "WAF-006"}, "31106": {"WAF-001"},
}


def _datatest_records():
    if not DATATEST.exists():
        pytest.skip("datatest.zip không có trong workspace")
    lines = zipfile.ZipFile(DATATEST).read("mau/samples/alerts/alerts-samples.jsonl").decode("utf-8").splitlines()
    return [json.loads(line) for line in lines if line.strip()]


@pytest.fixture(scope="module")
def processed(tmp_path_factory):
    db = tmp_path_factory.mktemp("soc") / "rec.db"
    store = RecommendationStore(db)
    orc = SOAROrchestrator(recommendation_store=store, live_enrichment_enabled=False)
    out = {}
    for raw in _datatest_records():
        res = orc.process_raw_alert(raw, is_mock=False)
        out[str(raw["rule"]["id"])] = (res, store.get_recommendation(res.recommendation["recommendation_id"]))
    return store, out


# ── orchestrator persistence ──────────────────────────────────────────────────
def test_orchestrator_persists_offline_analysis_labelled_as_deterministic(processed):
    _, out = processed
    _, rec = out["100201"]
    assert rec["analysis"]["mode"] == "deterministic_offline"
    assert "KHÔNG phải kết quả LLM" in rec["analysis"]["note"]
    assert rec["analysis"]["result"]["playbook_id"] == "WAF-001"
    assert rec["recommended_playbook"]["confidence_source"] == "rule_engine"


def test_orchestrator_persists_pipeline_stages_with_duration_and_normalized_status(processed):
    _, out = processed
    res, rec = out["100206"]
    stages = rec["pipeline_stages"]
    assert [s["stage"] for s in stages][:2] == ["INGESTION", "GRAPH_ENRICHMENT"]
    assert all("duration_ms" in s and s["duration_ms"] >= 0 for s in stages)
    norm = {s["stage"]: s["normalized_status"] for s in stages}
    assert norm["AI_REASONING"] == "SKIPPED"
    assert set(norm.values()) <= {"SUCCESS", "DEGRADED", "SKIPPED", "FAILED", "NOT_RUN"}
    # kết quả trả về cũng có duration và không còn khóa nội bộ
    assert all("duration_ms" in s and "_started" not in s for s in res.pipeline_stages)


def test_orchestrator_persists_audit_trail(processed):
    _, out = processed
    _, rec = out["100203"]
    actions = [a["action"] for a in rec["audit_trail"]]
    assert "ingest_and_normalize" in actions and "execute_playbook" in actions


def test_datatest_end_to_end_playbook_and_no_brute_force_for_100210(processed):
    _, out = processed
    for rule_id, (_, rec) in out.items():
        assert rec["playbook_recommendation"]["playbook_id"] in GROUND_TRUTH[rule_id], rule_id
        assert rec["playbook_recommendation"]["requires_human_approval"] is True
        assert all(a["executed"] is False for a in rec["proposed_actions"])
    assert out["100210"][1]["playbook_recommendation"]["playbook_id"] != "WAF-009"


# ── soc_view: KPI / queue ─────────────────────────────────────────────────────
def test_kpis_count_only_real_records_and_gemini_only_for_ai_analyzed(processed):
    store, _ = processed
    recs = store.list_recommendations(limit=100)
    kpi = sv.compute_kpis(recs)
    assert kpi["total"] == len(recs) == 8
    assert kpi["ai_analyzed"] == 0, "offline deterministic analysis must not count as AI analyzed"
    assert kpi["critical"] + kpi["high"] + kpi["medium_low"] == 8
    assert sv.compute_kpis([]) == {"total": 0, "critical": 0, "high": 0, "medium_low": 0, "pending": 0,
                                   "ai_analyzed": 0, "escalated": 0}


def test_queue_puts_open_high_priority_first_and_closed_last():
    def rec(i, sev, status, ts):
        return {"recommendation_id": f"r{i}", "alert_id": f"a{i}", "severity": sev, "status": status,
                "source_alert": {"timestamp": ts, "rule_id": "1", "raw_event": {}}}
    recs = [rec(1, "LOW", "NEW", "2026-01-01T00:00:00Z"), rec(2, "CRITICAL", "RESOLVED", "2026-01-03T00:00:00Z"),
            rec(3, "HIGH", "NEW", "2026-01-02T00:00:00Z"), rec(4, "CRITICAL", "NEW", "2026-01-01T00:00:00Z")]
    order = [r["Alert ID"] for r in sv.sort_queue([sv.queue_row(r) for r in recs])]
    assert order == ["a4", "a3", "a1", "a2"]


def test_queue_filters(processed):
    store, _ = processed
    rows = [sv.queue_row(r) for r in store.list_recommendations(limit=100)]
    assert all(r["Rule ID"] == "100210" for r in sv.filter_queue(rows, rule_ids=["100210"]))
    assert len(sv.filter_queue(rows, text="boot.ini")) == 1
    from datetime import datetime, timezone
    assert sv.filter_queue(rows, since=datetime(2030, 1, 1, tzinfo=timezone.utc)) == []
    assert len(sv.filter_queue(rows, since=datetime(2020, 1, 1, tzinfo=timezone.utc))) == 8


# ── soc_view: workspace ───────────────────────────────────────────────────────
def test_workspace_does_not_invent_defaults_for_missing_fields():
    rec = {"recommendation_id": "r1", "alert_id": "a1", "severity": "HIGH", "status": "NEW",
           "source_alert": {"alert_id": "a1", "rule_id": "5501", "description": "PAM: Login session opened.",
                            "ip": "unknown", "host": "unknown", "raw_event": {"rule": {"id": "5501"}}},
           "recommended_playbook": {}}
    ws = sv.build_workspace(rec, trace=None)
    f = ws["facts"]
    assert f["dst_port"] is None and f["agent_name"] is None and f["src_ip"] is None and f["http_status"] is None
    assert ws["playbook"]["playbook_id"] is None, "no fabricated WAF-001 default"
    assert ws["assessment"]["mode"] == "none"
    assert ws["mitre"] == []
    assert ws["playbook"]["states"]["executed"] is False


def test_workspace_labels_observed_vs_inference_and_offline_mode(processed):
    _, out = processed
    _, rec = out["31106"]
    ws = sv.build_workspace(rec, sv.reevaluate(rec))
    asm = ws["assessment"]
    assert asm["mode"] == "deterministic_offline" and asm["status"].startswith("DETERMINISTIC_ONLY")
    assert all(s["kind"] == sv.OBSERVED for s in asm["what_happened"])
    assert any(s["kind"] == sv.INFERENCE and "CÓ THỂ" in s["text"] for s in asm["why_it_matters"])
    kinds = {s["kind"] for s in asm["missing_information"]}
    assert kinds == {sv.UNKNOWN}
    assert any("graph_rag" in s["text"] for s in asm["missing_information"]), "graph SKIPPED must be surfaced"


def test_escalation_guidance_rules(processed):
    _, out = processed
    decisions = {rid: sv.build_workspace(rec, sv.reevaluate(rec))["escalation"] for rid, (_, rec) in out.items()}
    assert decisions["31106"]["decision"] == "ESCALATE"      # HTTP 200: tấn công có thể thành công
    assert decisions["100220"]["decision"] == "ESCALATE"     # rule tương quan (frequency)
    assert decisions["100203"]["decision"] == "ESCALATE"     # RCE
    # firedtimes là bộ đếm manager -> không được coi là "lặp lại" (100204 có firedtimes=330)
    rep = next(c for c in decisions["100204"]["criteria"] if c["criterion"].startswith("Tấn công lặp lại"))
    assert rep["status"] == "NOT_MET"
    # lệch MITRE T1190 (tag Wazuh) vs T1083 (tri thức) là REVIEW, không phải MET
    assert all(c["status"] != "MET" for c in decisions["100204"]["criteria"])
    assert any(c["status"] == "REVIEW" for c in decisions["100204"]["criteria"])
    assert all(c["status"] == "UNKNOWN" for c in decisions["100201"]["criteria"] if c["criterion"].startswith("[Playbook]"))


def test_staleness_detects_legacy_misclassification_but_not_equivalent_ids():
    raw = next(r for r in _datatest_records() if r["rule"]["id"] == "100210")
    legacy = {"recommendation_id": "old", "alert_id": "old", "severity": "HIGH", "status": "NEW",
              "recommended_playbook": {"playbook_id": "PB-WEB-001"},
              "source_alert": {"raw_event": raw, "rule_id": "100210"}}
    st_ = sv.staleness(legacy, sv.reevaluate(legacy))
    assert st_["legacy_record"] is True and st_["differences"], st_
    raw_lfi = next(r for r in _datatest_records() if r["rule"]["id"] == "100204")
    same = {**legacy, "recommended_playbook": {"playbook_id": "PB-WEB-LFI"},
            "source_alert": {"raw_event": raw_lfi, "rule_id": "100204"}}
    assert sv.staleness(same, sv.reevaluate(same))["differences"] == []


def test_mitre_rows_exclude_unverified_knowledge():
    facts = sv.alert_facts({"source_alert": {"raw_event": {"rule": {"mitre": {"id": ["T1190"]}}}}})
    hybrid = {"supported_mitre_ids": ["T1190"], "evidence": [
        {"evidence_id": "u", "origin": "vector_lexical", "knowledge_class": "unverified_knowledge", "entities": {"mitre": ["T1059.001"]}},
        {"evidence_id": "s", "origin": "static_mapping", "knowledge_class": "curated_static_mapping", "entities": {"mitre": ["T1190"]}},
    ]}
    rows = sv.mitre_rows(facts, hybrid)
    assert [r["technique"] for r in rows] == ["T1190"] and rows[0]["kind"] == sv.OBSERVED


def test_evidence_rows_mark_type_and_verification(processed):
    _, out = processed
    _, rec = out["100201"]
    rows = sv.evidence_rows(rec["hybrid_rag"], rec["alert_id"])
    types = {r["type"] for r in rows}
    assert "Log evidence" in types and "Playbook evidence" in types
    assert all(r["verification"] in {"OBSERVED_LOG", "CURATED", "UNVERIFIED"} for r in rows)
    assert all(r["method"] and r["provenance"] for r in rows)


def test_playbook_states_separate_recommendation_approval_execution(processed, tmp_path):
    store = RecommendationStore(tmp_path / "x.db")
    _, out = processed
    _, rec = out["100201"]
    store.save_recommendation(dict(rec))
    ws = sv.build_workspace(store.get_recommendation(rec["recommendation_id"]))
    assert ws["playbook"]["states"] == {"ai_recommendation": True, "analyst_approved": False,
                                        "analyst_decision": ws["playbook"]["states"]["analyst_decision"], "executed": False}
    store.update_status(rec["recommendation_id"], status="IN_REVIEW", reviewed_by="t",
                        decision_note="x", case_note=f"{sv.APPROVAL_NOTE_MARKER} approved")
    store.update_status(rec["recommendation_id"], status="ESCALATED", reviewed_by="t", decision_note="later action")
    ws2 = sv.build_workspace(store.get_recommendation(rec["recommendation_id"]))
    assert ws2["playbook"]["states"]["analyst_approved"] is True, "approval must survive later status changes"
    assert ws2["playbook"]["states"]["executed"] is False


# ── system health ─────────────────────────────────────────────────────────────
def test_health_sqlite_is_read_only(tmp_path):
    db = tmp_path / "h.db"
    RecommendationStore(db)
    before = hashlib.sha256(db.read_bytes()).hexdigest()
    hc = sh.check_sqlite(db)
    assert hc.reachable == sh.YES and hc.operational == sh.YES and "read-only" in hc.detail
    assert hashlib.sha256(db.read_bytes()).hexdigest() == before


def test_health_webhook_probe_uses_get_and_405_means_route_exists():
    calls = []

    def fake_get(url, timeout=2.0):
        calls.append(url)
        return 405, b"", 1.0, None
    hc = sh.check_webhook("http://127.0.0.1:9", http_get=fake_get)
    assert hc.operational == sh.YES and hc.integration_verified == sh.NOT_CHECKED
    assert calls == ["http://127.0.0.1:9/api/webhook/wazuh"]


def test_health_reachable_is_not_operational():
    hc = sh.check_starlette("http://x", http_get=lambda u, timeout=2.0: (500, b"", 1.0, None))
    assert hc.reachable == sh.YES and hc.operational == sh.NO and hc.overall == "FAILED"
    down = sh.check_streamlit("http://x", http_get=lambda u, timeout=2.0: (None, b"", 1.0, "ConnectionRefusedError"))
    assert down.reachable == sh.NO and down.overall == "FAILED"


def test_health_neo4j_not_probed_by_default_and_auth_failure_is_distinguished(monkeypatch):
    monkeypatch.setenv("NEO4J_URI", "neo4j://example.invalid:7687")
    monkeypatch.setenv("NEO4J_USER", "u")
    monkeypatch.setenv("NEO4J_PASSWORD", "pw-Zq8-SECRET")
    hc = sh.check_neo4j(probe=False, driver_factory=lambda *a, **k: (_ for _ in ()).throw(AssertionError("no connect")))
    assert hc.reachable == sh.NOT_CHECKED

    class AuthError(Exception):
        pass

    class Drv:
        def verify_connectivity(self):
            raise AuthError("bad credentials")

        def close(self):
            pass
    hc2 = sh.check_neo4j(probe=True, driver_factory=lambda *a, **k: Drv())
    assert hc2.authenticated == sh.NO and hc2.operational == sh.NO and "AuthError" in hc2.last_error
    assert "pw-Zq8-SECRET" not in json.dumps(hc2.to_dict())  # secret value never surfaced


def test_health_gemini_never_calls_api_and_is_not_verified(monkeypatch):
    monkeypatch.setenv("GOOGLE_API_KEY", "sk-test-secret-value")
    hc = sh.check_gemini()
    assert hc.configured == sh.YES and hc.operational == sh.NOT_CHECKED and hc.integration_verified == sh.NOT_CHECKED
    assert "sk-test-secret-value" not in json.dumps(hc.to_dict())


# ── Streamlit UI (headless) ───────────────────────────────────────────────────
def test_streamlit_console_renders_and_writes_only_to_injected_store(processed, monkeypatch):
    from streamlit.testing.v1 import AppTest
    import soar.recommendation.store as store_mod
    store, _ = processed
    real_db = store_mod.DEFAULT_DB_PATH
    real_hash = hashlib.sha256(real_db.read_bytes()).hexdigest() if real_db.exists() else None
    monkeypatch.setattr(store_mod, "recommendation_store", store)
    at = AppTest.from_file(str(ROOT / "soc_ui.py"), default_timeout=180)
    at.run()
    assert not at.exception, [e.value for e in at.exception]
    metrics = {m.label: m.value for m in at.metric}
    assert metrics["Total alerts"] == "8" and metrics["AI analyzed"] == "0"
    text = " ".join(m.value for m in at.markdown)
    for section in ("1 · Alert summary", "9 · AI Analyst", "10 · Evidence", "12 · Recommended playbook", "14 · Escalation", "15 · Audit"):
        assert section in text
    assert "Simulate Block" not in text and "blocked in WAF" not in text
    rec_id = at.selectbox(key="ws_pick").value
    at.button(key=f"ack-{rec_id}").click().run()
    assert not at.exception
    assert store.get_recommendation(rec_id)["status"] == "ACKNOWLEDGED"
    if real_hash:
        assert hashlib.sha256(real_db.read_bytes()).hexdigest() == real_hash


# ── test hermeticity ──────────────────────────────────────────────────────────
def _conftest_module():
    import os
    import sys
    suffix = os.path.join("tests", "conftest.py")
    return next(m for m in list(sys.modules.values()) if str(getattr(m, "__file__", "") or "").endswith(suffix))


def test_suite_isolation_guards_block_live_access_and_real_data():
    import os
    import socket
    import sqlite3
    cf = _conftest_module()
    if cf.LIVE_MODE:
        pytest.skip("live mode: guards intentionally disabled")
    n_before = len(cf.VIOLATIONS)
    try:
        with pytest.raises(cf.LiveServiceBlocked):
            socket.getaddrinfo("generativelanguage.googleapis.com", 443)
        import neo4j
        with pytest.raises(cf.LiveServiceBlocked):
            neo4j.GraphDatabase.driver("neo4j+s://example.invalid", auth=("u", "p"))
        with pytest.raises(cf.LiveServiceBlocked):
            sqlite3.connect(str(cf.REAL_DB))            # read-write open of the real DB
        if cf.REAL_DB.exists():                          # read-only open is allowed
            sqlite3.connect(f"file:{cf.REAL_DB.as_posix()}?mode=ro", uri=True).close()
        assert len(cf.VIOLATIONS) - n_before == 3
    finally:
        # các vi phạm có chủ đích của test này không được tính
        del cf.VIOLATIONS[n_before:]
        cf._CURRENT["v"] = []
    # env được đặt trước mọi import dự án
    import graph_rag
    from soar.recommendation import store as store_mod
    assert not Path(graph_rag.DB_DIR).exists(), "graph_rag must not open the real chroma_db during tests"
    assert os.environ["SOAR_RECOMMENDATION_DB"] != str(cf.REAL_DB)
    assert os.environ["SOAR_ENABLE_LIVE_ENRICHMENT"] == "false"
    assert Path(store_mod.recommendation_store.db_path).resolve() != cf.REAL_DB


def test_recommendation_store_singleton_is_lazy_and_does_not_open_db_on_import():
    import subprocess
    import sys
    code = ("import sqlite3; opened=[]; _c=sqlite3.connect\n"
            "sqlite3.connect=lambda *a,**k: (opened.append(a[0]), _c(*a,**k))[1]\n"
            "import soar, soar.orchestrator, soc_dashboard.server\n"
            "print('OPENED', len(opened))")
    out = subprocess.run([sys.executable, "-c", code], cwd=str(ROOT), capture_output=True, text=True, timeout=120,
                         env={**__import__('os').environ, "PYTHONPATH": str(ROOT)})
    assert "OPENED 0" in out.stdout, out.stdout + out.stderr[-500:]
