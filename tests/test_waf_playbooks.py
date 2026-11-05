"""
tests/test_waf_playbooks.py
Kiểm thử chuyên sâu cho toàn bộ 10 WAF Playbooks và Playbook Engine:
1. Manifest tải thành công 10 Playbooks (WAF-001 đến WAF-010).
2. Từng Playbook YAML định dạng chuẩn có đủ 16 mục bắt buộc.
3. Playbook Engine ánh xạ và chạy được từng Playbook ở chế độ Advisory.
4. Mọi khuyến nghị (BLOCK_IP, ISOLATE, RATE_LIMIT) đều an toàn (executed: False).
"""

from pathlib import Path
import pytest
import yaml

from soar.schemas import NormalizedAlert
from soar.playbook_engine import (
    playbook_engine,
    SQLInjectionPlaybook,
    XSSAttackPlaybook,
    CommandInjectionPlaybook,
    PathTraversalPlaybook,
    HTTPFloodPlaybook,
    DirectoryTraversalPlaybook,
    FileUploadPlaybook,
    WebScannerPlaybook,
    AuthenticationAttackPlaybook,
    WAFEvasionPlaybook,
)


REQUIRED_YAML_FIELDS = [
    "playbook_id",
    "name",
    "purpose",
    "severity",
    "trigger_conditions",
    "required_alert_fields",
    "detection_logic",
    "analysis_steps",
    "evidence_requirements",
    "false_positive_checks",
    "mitre_attack",
    "recommended_actions",
    "escalation_conditions",
    "verification_steps",
    "closure_criteria",
    "audit_requirements",
]


def test_01_manifest_contains_10_playbooks():
    manifest = playbook_engine.get_waf_manifest()
    assert manifest is not None
    assert manifest.get("category") == "Web Application Firewall (WAF) Incident Response"
    playbooks = manifest.get("playbooks", [])
    assert len(playbooks) == 10

    ids = [pb["id"] for pb in playbooks]
    expected_ids = [f"WAF-{i:03d}" for i in range(1, 11)]
    assert ids == expected_ids


def test_02_all_10_yaml_playbooks_have_16_mandatory_sections():
    manifest = playbook_engine.get_waf_manifest()
    base_dir = Path("playbooks/waf")

    for pb_entry in manifest.get("playbooks", []):
        file_name = pb_entry["file"]
        file_path = base_dir / file_name
        assert file_path.exists(), f"Playbook file {file_name} must exist"

        data = yaml.safe_load(file_path.read_text(encoding="utf-8"))
        assert isinstance(data, dict), f"{file_name} must parse as YAML dictionary"

        for field in REQUIRED_YAML_FIELDS:
            assert field in data, f"{file_name} missing mandatory section: {field}"
            assert data[field] is not None, f"{file_name} section {field} cannot be empty"

        # Check MITRE mapping
        mitre = data["mitre_attack"]
        assert "tactic" in mitre and "technique" in mitre and "technique_id" in mitre

        # Check recommended actions safety
        actions = data["recommended_actions"]
        assert len(actions) >= 1
        for act in actions:
            assert "action" in act
            assert "description" in act
            assert act.get("risk") in ("LOW", "MEDIUM", "HIGH")


def test_03_playbook_engine_retrieves_yaml_spec():
    for i in range(1, 11):
        waf_id = f"WAF-{i:03d}"
        spec = playbook_engine.get_waf_playbook_yaml(waf_id)
        assert spec is not None
        assert spec["playbook_id"] == waf_id
        assert "MITRE" in str(spec) or "mitre_attack" in spec


def test_04_waf_playbook_classes_match_and_execute_safely():
    cases = [
        (SQLInjectionPlaybook(), "100201", "WAF: SQL Injection attack detected", "/login?id=1' OR 1=1--", "WAF-001", "BLOCK"),
        (XSSAttackPlaybook(), "100202", "WAF: Cross-Site Scripting XSS", "/search?q=<script>alert(1)</script>", "WAF-002", "MONITOR"),
        (CommandInjectionPlaybook(), "100203", "WAF: Remote Command Execution RCE", "/ping?ip=127.0.0.1;cat /etc/passwd", "WAF-003", "BLOCK"),
        (PathTraversalPlaybook(), "100204", "WAF: Local File Inclusion LFI", "/view?file=../../../../etc/passwd", "WAF-004", "BLOCK"),
        (HTTPFloodPlaybook(), "100205", "WAF: HTTP Flood rate limit exceeded", "/api/v1/search", "WAF-005", "RATE_LIMIT"),
        (DirectoryTraversalPlaybook(), "100206", "WAF: Directory Traversal attack", "/c:/boot.ini", "WAF-006", "BLOCK"),
        (FileUploadPlaybook(), "100207", "WAF: Malicious File Upload Webshell", "/uploads/shell.php", "WAF-007", "ISOLATE"),
        (WebScannerPlaybook(), "100208", "WAF: Nikto scanner detected", "/nikto_test.html", "WAF-008", "MONITOR"),
        (AuthenticationAttackPlaybook(), "100210", "WAF: Multiple authentication failed attempts", "/wp-login.php", "WAF-009", "BLOCK"),
        (WAFEvasionPlaybook(), "100220", "WAF: Tấn công dồn dập Anomaly Score Exceeded", "/wx/s.dll?d=/boot.ini", "WAF-010", "BLOCK"),
    ]

    for pb, rule_id, desc, url, expected_waf_id, expected_action in cases:
        alert = NormalizedAlert(
            alert_id=f"alert-{expected_waf_id}",
            event_id=f"evt-{expected_waf_id}",
            trace_id=f"tr-{expected_waf_id}",
            correlation_id=f"tr-{expected_waf_id}",
            timestamp="2026-10-16T01:00:00Z",
            source="wazuh",
            source_type="wazuh",
            source_alert_id=f"src-{expected_waf_id}",
            original_source={},
            rule_id=rule_id,
            rule_level="10",
            severity="HIGH",
            description=desc,
            agent="web-server-01",
            host="192.168.100.20",
            user="victim",
            ip="192.168.100.10",
            process="nginx",
            url_path=url,
            raw_event={"rule": {"id": rule_id, "description": desc}, "data": {"srcip": "192.168.100.10", "url": url}},
        )

        assert pb.matches(alert) is True
        assert pb.waf_playbook_id == expected_waf_id

        res = pb.execute(alert)
        assert res.waf_playbook_id == expected_waf_id
        assert res.recommended_action == expected_action
        assert res.action_dispatch.get("executed") is False
        assert res.action_dispatch.get("status") == "RECOMMENDED_ONLY"
        assert len(res.steps) >= 3
