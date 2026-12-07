"""
Mission 4N.33 — Khóa hồi quy cho các lỗi tìm thấy khi chạy Gemini THẬT trên alert THẬT:
F33-01 router không bao giờ gọi Gemini (cổng is_authenticated luôn False)
F33-02 catalog ghi nhầm model thật là "Synthetic DEPRECATED"; 404 model không được phân loại
F33-03 alert endpoint (Sysmon/Windows) bị gán playbook web WAF-003/WAF-009
F33-04 giá trị bịa: confidence 0.85, classification SECURITY_INCIDENT, rationale FP viết sẵn; 0.0 bị đổi thành 0.4
F33-05 orchestrator gắn nhãn "gemini" cho kết quả fallback khi Gemini lỗi
F33-06 prompt cũ không cho LLM thấy command line / tiến trình cha / tài khoản đích
F33-07 không có chính sách che bí mật trước khi gửi dữ liệu ra Gemini
F33-08 RAG không truy xuất tri thức cho alert endpoint (chỉ theo lớp WAF); node placeholder T0000; evidence_id trùng
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from soar.ai_analyst import AIAnalyst, _valid_waf_ids, classify_llm_error, list_playbooks_for_llm
from soar.attack_classifier import classify_alert, detect_alert_domain
from soar.ingestion import normalize_wazuh_alert
from soar.llm_data_policy import apply_outbound_policy, redact_secrets
from soar.prompts.investigation_v3 import build_alert_view, normalize_verdict

pytestmark = pytest.mark.security
ROOT = Path(__file__).resolve().parent.parent


def _lab(rule_id: str):
    for line in (ROOT / "data/replay/wazuh_demo_20261111/alerts.jsonl").read_text(encoding="utf-8").splitlines():
        r = json.loads(line)
        if r["rule"]["id"] == rule_id:
            r.pop("ground_truth", None)
            return r
    raise KeyError(rule_id)


class FakeLLM:
    def __init__(self, payload=None, error=None):
        self.payload, self.error, self.prompts = payload, error, []

    def invoke(self, prompt):
        self.prompts.append(prompt)
        if self.error:
            raise self.error
        return SimpleNamespace(content=json.dumps(self.payload), usage_metadata={"input_tokens": 10, "output_tokens": 5, "total_tokens": 15},
                               response_metadata={"model_name": "gemini-test"})


# F33-01
def test_router_attempts_gemini_when_configured_even_if_not_yet_authenticated(monkeypatch):
    from soar.llm_providers.base import LLMResponse, ProviderType, TokenUsage
    from soar.llm_providers.gemini_provider import GeminiProvider
    from soar.model_router import ModelRouter
    from soar.llm_providers.base import TaskType

    prov = GeminiProvider(api_key="AIzaSyDummyKeyForTestingPurposes123")
    assert prov.health_check().is_authenticated is False  # vẫn trung thực trước request thật
    called = {}

    def fake_generate(**kw):
        called["yes"] = True
        return LLMResponse(content="{}", provider="gemini", model=kw.get("model"), usage=TokenUsage(1, 1, 2))

    monkeypatch.setattr(prov, "generate", lambda prompt, **kw: fake_generate(**kw))
    router = ModelRouter()
    router.providers[ProviderType.GEMINI] = prov
    res = router.execute_task(TaskType.SIMPLE_TRIAGE, prompt="x")
    assert called.get("yes") and res.fallback_used is False


def test_router_tier_model_override_from_env(monkeypatch):
    from soar.llm_providers.base import ProviderType, TaskType
    from soar.model_router import ModelRouter
    monkeypatch.setenv("GEMINI_MODEL_FAST", "gemini-3.1-flash-lite")
    assert ModelRouter().resolve_model_for_task(TaskType.SIMPLE_TRIAGE, ProviderType.GEMINI) == "models/gemini-3.1-flash-lite"
    monkeypatch.setenv("GEMINI_MODEL_FAST", "gpt-4o")  # không phải Gemini -> bỏ qua
    assert "gemini" in ModelRouter().resolve_model_for_task(TaskType.SIMPLE_TRIAGE, ProviderType.GEMINI)


# F33-02
def test_model_not_found_404_classified_as_model_unavailable_and_degraded():
    exc = RuntimeError("Error calling model 'models/gemini-2.5-flash' (NOT_FOUND): 404 NOT_FOUND. no longer available to new users")
    assert classify_llm_error(exc) == "model_unavailable"
    res = AIAnalyst(client=FakeLLM(error=exc), enable_live=True).analyze(normalize_wazuh_alert(_lab("100201")), {"evidence": []})
    assert res.status == "AI_DEGRADED" and res.model_metadata["llm_succeeded"] is False


def test_analyst_default_model_is_live_verified(monkeypatch):
    """Gemini model migration (2026-11-26): default comes from soar/gemini_models.py (Stable 3.5-flash-lite, the
    strongest model verified live with this key); a retired GEMINI_MODEL value (e.g. the old .env value
    gemini-2.5-flash, 404 for this key) is ignored, not used."""
    for var in ("GEMINI_MODEL", "GEMINI_MODEL_INVESTIGATION", "GEMINI_MODEL_HIGH"):
        monkeypatch.delenv(var, raising=False)
    assert AIAnalyst(enable_live=False).model == "models/gemini-3.5-flash-lite"
    monkeypatch.setenv("GEMINI_MODEL", "gemini-2.5-flash")  # retired -> ignored, default applies
    assert AIAnalyst(enable_live=False).model == "models/gemini-3.5-flash-lite"
    monkeypatch.setenv("GEMINI_MODEL", "gemini-3.8-flash")
    assert AIAnalyst(enable_live=False).model == "models/gemini-3.8-flash"
    monkeypatch.setenv("GEMINI_MODEL", "gemini-3.5-flash-lite")
    assert AIAnalyst(enable_live=False).model == "models/gemini-3.5-flash-lite"


# F33-03
@pytest.mark.parametrize("rule_id", ["92004", "92052", "92201", "100210", "100201", "100200", "92057"])
def test_endpoint_alerts_never_get_web_waf_playbooks(rule_id):
    a = normalize_wazuh_alert(_lab(rule_id))
    cls = classify_alert(a)
    assert cls.domain == "endpoint"
    assert not cls.waf_playbook_id
    assert cls.attack_type != "command_injection"


def test_web_waf_alert_still_classified_as_web():
    raw = {"id": "w1", "timestamp": "2026-10-15T21:53:50Z", "rule": {"id": "100201", "groups": ["modsecurity", "sqli"]},
           "data": {"srcip": "1.2.3.4", "url": "/?id=1' or '1'='1", "modsec_id": "942100"}}
    cls = classify_alert(normalize_wazuh_alert(raw))
    assert cls.domain == "web" and cls.waf_playbook_id == "WAF-001"


def test_llm_cannot_force_waf_playbook_on_endpoint_alert():
    payload = {"verdict": "TRUE_POSITIVE", "confidence": 0.8, "playbook_id": "WAF-003", "observations": [{"statement": "x", "evidence_refs": ["ALERT"]}]}
    res = AIAnalyst(client=FakeLLM(payload), enable_live=True).analyze(normalize_wazuh_alert(_lab("92004")), {"evidence": []})
    # WAF-003 tồn tại trong manifest nhưng sai miền — backend loại và ghi chú
    assert res.playbook_id == ""
    assert any("sai miền" in lim for lim in res.limitations)
    assert "EDR-001" in _valid_waf_ids() and any(p["domain"] == "endpoint" for p in list_playbooks_for_llm())


# F33-04
def test_missing_confidence_is_not_fabricated():
    payload = {"verdict": "TRUE_POSITIVE", "observations": [{"statement": "x", "evidence_refs": ["ALERT"]}]}
    res = AIAnalyst(client=FakeLLM(payload), enable_live=True).analyze(normalize_wazuh_alert(_lab("100201")), {"evidence": []})
    assert res.confidence == 0.0 and res.status == "INSUFFICIENT_EVIDENCE"
    assert res.ai_extensions["confidence_missing"] is True


def test_zero_confidence_preserved_and_classification_not_defaulted():
    payload = {"confidence": 0.0, "observations": [{"statement": "x", "evidence_refs": ["ALERT"]}]}
    res = AIAnalyst(client=FakeLLM(payload), enable_live=True).analyze(normalize_wazuh_alert(_lab("100201")), {"evidence": []})
    assert res.confidence == 0.0
    assert res.classification == "UNKNOWN"
    assert res.false_positive_assessment["is_likely_false_positive"] is None
    assert "ModSecurity" not in res.false_positive_assessment["rationale"]


def test_grounding_counters_and_alert_self_reference():
    payload = {"verdict": "BENIGN", "confidence": 0.9,
               "observations": [{"statement": "a", "evidence_refs": ["ALERT"]}, {"statement": "b", "evidence_refs": ["ev-fake-404"]}],
               "mitre_techniques": ["T1059.003", "T9999"]}
    res = AIAnalyst(client=FakeLLM(payload), enable_live=True).analyze(normalize_wazuh_alert(_lab("92004")), {"evidence": []})
    g = res.ai_extensions["grounding"]
    assert g["statements_total"] == 2 and g["statements_grounded"] == 1 and g["refs_dropped"] == 1
    assert "T9999" not in res.mitre_techniques and g["mitre_dropped"] == 1
    assert res.ai_extensions["verdict"] == "BENIGN"


def test_verdict_normalization():
    assert normalize_verdict({"verdict": "suspicious"}) == "SUSPICIOUS"
    assert normalize_verdict({"classification": "SECURITY_INCIDENT"}) == "TRUE_POSITIVE"
    assert normalize_verdict({"classification": "INSUFFICIENT_EVIDENCE"}) == "INSUFFICIENT_EVIDENCE"
    assert normalize_verdict({"classification": "X", "false_positive_assessment": {"is_likely_false_positive": True}}) == "FALSE_POSITIVE"


# F33-05
def test_orchestrator_does_not_label_failed_gemini_call_as_gemini(tmp_path, mock_gemini, mock_neo4j_driver):
    mock_neo4j_driver(records=[])
    from soar.orchestrator import SOAROrchestrator
    from soar.recommendation.store import RecommendationStore
    orc = SOAROrchestrator(recommendation_store=RecommendationStore(tmp_path / "r.db"), live_enrichment_enabled=True,
                           ai_analyst=AIAnalyst(client=FakeLLM(error=TimeoutError("deadline exceeded")), enable_live=True))
    res = orc.process_raw_alert(_lab("100201"), is_mock=False)
    text = json.dumps(res.recommendation, ensure_ascii=False, default=str)
    assert '"mode": "gemini"' not in text
    assert "ai_degraded" in text or "deterministic_offline" in text


# F33-06 + F33-07
def test_v3_prompt_contains_event_fields_redacted_and_no_ground_truth():
    raw = _lab("100211")
    raw["data"]["win"]["eventdata"]["commandLine"] = '"C:\\Windows\\system32\\net.exe" user lab-backdoor P@ssw0rd1 /add'
    raw["ground_truth"] = {"label": "true_positive"}  # nếu lọt vào raw, prompt vẫn không được chứa
    llm = FakeLLM({"verdict": "TRUE_POSITIVE", "confidence": 0.8})
    analyst = AIAnalyst(client=llm, enable_live=True)
    analyst.prompt_version = "3.0.0"
    analyst.analyze(normalize_wazuh_alert(raw), {"evidence": []})
    prompt = llm.prompts[0]
    assert "parentCommandLine" in prompt and "net.exe" in prompt
    assert "P@ssw0rd1" not in prompt and "[REDACTED]" in prompt
    assert "true_positive" not in prompt.lower().replace("true_positive:", "").replace("- true_positive", "") or "ground_truth" not in prompt
    assert "ground_truth" not in prompt
    assert "<<<UNTRUSTED_DATA>>>" in prompt and "<<<END_UNTRUSTED_DATA>>>" in prompt
    assert analyst.last_prompt_meta["data_policy"]["secrets_redacted_total"] >= 1


@pytest.mark.parametrize("text,secret", [
    ("Authorization: Bearer abcdefghijklmnopqrstu", "abcdefghijklmnopqrstu"),
    ("mysql -u root -p Sup3rSecret db", "Sup3rSecret"),
    ("https://admin:hunter22@intranet/x", "hunter22"),
    ("api_key=AIzaSyA1234567890abcdefghijklmnopqrstuv", "AIzaSyA1234567890abcdefghijklmnopqrstuv"),  # gitleaks:allow (synthetic test fixture, not a credential)
    ("token: ghp_0123456789abcdefghijklmnopqrstuvwxyz", "ghp_0123456789abcdefghijklmnopqrstuvwxyz"),
])
def test_secret_redaction(text, secret):
    assert secret not in redact_secrets(text)


def test_pseudonymization_is_consistent_and_keeps_system_accounts():
    view, rep = apply_outbound_policy({"user": "VM4\\alice", "eventdata": {"targetUserName": "alice", "subjectUserName": "SYSTEM"},
                                       "note": "alice created account"}, pseudonymize=True)
    s = json.dumps(view)
    assert "alice" not in s and "user_1" in s and "SYSTEM" in s
    assert rep.users_pseudonymized == 1


def test_alert_view_whitelists_fields():
    v = build_alert_view(normalize_wazuh_alert(_lab("92004")))
    assert "event_fields" in v and "commandLine" in v["event_fields"]
    assert "manager" not in v and "ground_truth" not in json.dumps(v)


# F33-08
def test_graph_retrieval_by_wazuh_mitre_for_endpoint_alert_and_placeholder_filtered(monkeypatch):
    from soar import knowledge_retriever as kr
    r = kr.Neo4jKnowledgeRetriever(uri="neo4j://x", user="u", password="p")

    def fake_query(tid, ip=None, process=None):
        r._last_scenarios = [{"id": "SD-1", "title": "Scenario", "description": "desc", "source": "Security-Datasets-Atomic",
                              "platform": "Windows", "technique": tid}]
        techs = [{"id": tid, "title": "t", "tactics": ["Execution", "Execution"], "tools": []}]
        return techs, [], []

    monkeypatch.setattr(r, "_query_live_neo4j", fake_query)
    alert = normalize_wazuh_alert(_lab("92004"))  # T1059.003, không thuộc lớp WAF
    kb = r.retrieve_for_alert(alert, allow_live=True)
    ids = [e.evidence_id for e in kb.evidence]
    assert kb.status == "SUCCESS" and kb.is_live_graph
    assert len(ids) == len(set(ids)), "evidence_id không được trùng"
    assert any(i.startswith("ev-scenario-") for i in ids)
    assert "T0000" in kr.INVALID_TECHNIQUE_IDS
