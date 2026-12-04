"""
tests/test_mission4n32_agent_tools.py
Mission 4N.32 — tool AI Agent: đúng chức năng, không bịa dữ liệu, fail-closed cho dữ liệu vận hành, timeout thật.

F-09  search_sigma_bm25 gọi search(top_k=) (chữ ký là k=) và đọc h.chunk trên tuple -> luôn ERROR.
F-10  search_knowledge_chroma bỏ qua query và đọc ch.source (không tồn tại) -> luôn ERROR / không liên quan.
F-11  get_case_evidence / get_alert_context trả dữ liệu hard-code như thể đọc từ CSDL (bằng chứng bịa cho AI).
F-12  execute_tool bỏ qua kiểm tra quyền khi không truyền caller_permissions (fail-open) cho dữ liệu vận hành.
F-13  timeout_seconds chỉ được khai báo, không được áp dụng.
"""

from __future__ import annotations

import time
import uuid

import pytest

from soar import hybrid_rag
from soar.hybrid_rag import CorpusChunk
from soar.recommendation.store import recommendation_store
from soar.tool_registry import AgentPolicyViolationError, BoundedToolRegistry

ANALYST_PERMS = {"rag.query", "case.view", "alert.view"}


def test_sigma_bm25_tool_returns_ranked_results():
    res = BoundedToolRegistry().execute_tool("search_sigma_bm25", {"query": "sql injection union select", "limit": 3})
    assert res["status"] == "SUCCESS", res
    out = res["output"]
    assert out["method"] == "lexical_bm25"
    assert out["results"], "corpus WAF playbook cục bộ phải có kết quả cho truy vấn SQLi"
    scores = [r["score"] for r in out["results"]]
    assert scores == sorted(scores, reverse=True)


def test_chroma_tool_ranks_by_query_not_by_storage_order(monkeypatch):
    chunks = [
        CorpusChunk("c-1", "d-1", "Kerberoasting", "kerberos service ticket rc4 encryption", "curated_knowledge", {}),
        CorpusChunk("c-2", "d-2", "SQL injection", "union select sql injection payload in query string", "curated_knowledge", {}),
    ]
    monkeypatch.setattr(hybrid_rag, "load_chroma_chunks", lambda *a, **k: chunks)
    res = BoundedToolRegistry().execute_tool("search_knowledge_chroma", {"query": "sql injection", "limit": 2})
    assert res["status"] == "SUCCESS", res
    out = res["output"]
    assert out["method"] == "lexical_bm25_over_chroma_chunks"  # không tự nhận là semantic
    assert [r["chunk_id"] for r in out["results"]] == ["c-2"]


@pytest.mark.parametrize("tool,args", [("get_case_evidence", {"case_id": "CASE-x"}), ("get_alert_context", {"alert_id": "x"})])
def test_operational_data_tools_fail_closed_without_caller_identity(tool, args):
    with pytest.raises(AgentPolicyViolationError, match="danh tính"):
        BoundedToolRegistry().execute_tool(tool, args)


@pytest.mark.parametrize("tool,args", [("get_case_evidence", {"case_id": "CASE-x"}), ("get_alert_context", {"alert_id": "x"})])
def test_operational_data_tools_require_matching_permission(tool, args):
    with pytest.raises(AgentPolicyViolationError, match="lacks required permission"):
        BoundedToolRegistry().execute_tool(tool, args, caller_permissions={"rag.query"})


def test_alert_and_case_tools_return_real_records_or_not_found():
    reg = BoundedToolRegistry()
    missing = reg.execute_tool("get_alert_context", {"alert_id": "does-not-exist"}, caller_permissions=ANALYST_PERMS)
    assert missing["output"]["status"] == "NOT_FOUND"

    alert_id = f"m4n32-tool-{uuid.uuid4().hex[:8]}"
    recommendation_store.save_recommendation({
        "recommendation_id": f"rec-{alert_id}", "alert_id": alert_id, "correlation_id": f"corr-{alert_id}",
        "status": "RECOMMENDED", "severity": "HIGH", "attack_type": "sql_injection", "summary": "SQLi on /login",
        "analyst_review": {"case_file": {"case_id": f"CASE-{alert_id}", "status": "OPEN", "severity": "HIGH",
                                         "observables": [{"type": "ip", "value": "203.0.113.4"}]}},
    })
    alert = reg.execute_tool("get_alert_context", {"alert_id": alert_id}, caller_permissions=ANALYST_PERMS)["output"]
    assert alert["summary"] == "SQLi on /login" and alert["severity"] == "HIGH"
    assert alert["provenance"] == "recommendation_store"
    case = reg.execute_tool("get_case_evidence", {"case_id": f"CASE-{alert_id}"}, caller_permissions=ANALYST_PERMS)["output"]
    assert case["observables"] == [{"type": "ip", "value": "203.0.113.4"}]
    assert "evidence_count" not in case  # không còn giá trị bịa


def test_tool_timeout_is_enforced(monkeypatch):
    reg = BoundedToolRegistry()
    reg.register_tool("search_sigma_bm25", lambda query, **kw: time.sleep(2) or {"late": True})
    monkeypatch.setattr(reg.TOOL_METADATA["search_sigma_bm25"], "timeout_seconds", 0.2)
    started = time.monotonic()
    res = reg.execute_tool("search_sigma_bm25", {"query": "x"})
    assert time.monotonic() - started < 1.5
    assert res["status"] == "ERROR" and "timeout" in res["error"].lower()
    assert reg.get_audit_trail()[-1]["status"] == "ERROR"
