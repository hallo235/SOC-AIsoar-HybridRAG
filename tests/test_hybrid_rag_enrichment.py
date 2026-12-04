"""
tests/test_hybrid_rag_enrichment.py
Kiểm thử mở rộng cho Hybrid RAG: Tra cứu MITRE ATT&CK cho RCE và SSRF,
xác minh nguồn gốc (provenance), và cơ chế suy thoái mềm dẻo (Graceful Degradation).
"""

import pytest
from soar.knowledge_retriever import knowledge_retriever, WAF_ATTACK_MITRE_MAPPING
from soar.schemas import NormalizedAlert


class TestHybridRAGEnrichment:
    def test_rce_mitre_mapping_resolution(self):
        """Kiểm tra tra cứu tri thức tấn công RCE ánh xạ đúng MITRE T1190 và T1059."""
        mapping = WAF_ATTACK_MITRE_MAPPING.get("rce")
        assert mapping is not None
        assert mapping["technique_id"] == "T1190"
        assert mapping["secondary_technique_id"] == "T1059"
        assert mapping["risk_level"] == "CRITICAL"
        assert mapping["recommended_action"] == "BLOCK"

    def test_ssrf_mitre_mapping_resolution(self):
        """Kiểm tra tra cứu tri thức tấn công SSRF ánh xạ đúng MITRE T1190."""
        mapping = WAF_ATTACK_MITRE_MAPPING.get("ssrf")
        assert mapping is not None
        assert mapping["technique_id"] == "T1190"
        assert mapping["tactic_name"] == "Initial Access"
        assert mapping["risk_level"] == "HIGH"

    def test_knowledge_retriever_offline_fallback_provenance(self):
        """Kiểm tra khi offline, knowledge_retriever trả về evidence tĩnh có đầy đủ provenance."""
        raw_alert = {
            "id": "alert-rce-test",
            "rule": {"id": "100203", "description": "Remote command execution attempt"},
            "timestamp": "2026-11-09T01:00:00Z",
            "data": {"srcip": "10.0.0.5", "url": "/cgi-bin/test.sh?cmd=cat%20/etc/passwd"},
        }
        alert = NormalizedAlert.from_raw_alert(raw_alert, source="wazuh")
        result = knowledge_retriever.retrieve_for_alert(alert, allow_live=False)

        assert result.status in ("SUCCESS", "FALLBACK")
        assert len(result.evidence) >= 1
        for ev in result.evidence:
            assert ev.source in ("static_mapping", "local_kb_fallback")
            assert "provenance" in ev.metadata
            assert "soar/knowledge_retriever.py" in ev.metadata["provenance"]
