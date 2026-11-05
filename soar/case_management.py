"""
soar/case_management.py
Native SOC Level 1 Incident & Case Management Engine.
Thay thế hoàn toàn TheHive bên ngoài bằng hệ thống quản lý Case nội bộ độc lập,
tối ưu cho SOC Level 1 Analyst thao tác trực tiếp trên Dashboard.
"""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from .schemas import NormalizedAlert, utc_now_iso


@dataclass
class SOC1CaseResult:
    """Kết quả tạo hoặc đồng bộ hồ sơ sự cố (Incident Case) nội bộ."""
    status: str
    case_id: str
    alert_id: str
    title: str
    severity: int
    details: Dict[str, Any] = field(default_factory=dict)
    observables: List[Dict[str, Any]] = field(default_factory=list)
    tasks: List[Dict[str, Any]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    is_mock: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class SOC1CaseManager:
    """
    Bộ quản lý hồ sơ sự cố (Case Manager) nội bộ cho SOAR Platform.
    Không phụ thuộc vào bất kỳ dịch vụ bên ngoài nào (như TheHive).
    Tự động khởi tạo nhiệm vụ điều tra chuẩn SOC L1 và trích xuất IOCs/Observables.
    """

    def __init__(self, is_mock: bool = False) -> None:
        self.is_mock = is_mock
        self.cases: Dict[str, Dict[str, Any]] = {}

    def extract_observables(self, alert: NormalizedAlert) -> List[Dict[str, Any]]:
        """Trích xuất tự động danh sách các chỉ số tấn công (Observables/IOCs) từ alert."""
        observables: List[Dict[str, Any]] = []
        if alert.ip and alert.ip != "unknown":
            observables.append({
                "type": "ip",
                "value": alert.ip,
                "role": "Source Attacker IP",
                "ioc": True,
            })
        if alert.host and alert.host != "unknown":
            observables.append({
                "type": "hostname",
                "value": alert.host,
                "role": "Target Web Host",
                "ioc": False,
            })
        if getattr(alert, "url_path", None):
            observables.append({
                "type": "uri",
                "value": alert.url_path,
                "role": "Attack URL / Payload",
                "ioc": True,
            })
        if getattr(alert, "rule_id", None):
            observables.append({
                "type": "rule",
                "value": f"Rule {alert.rule_id} (Level {alert.rule_level})",
                "role": "Wazuh Detection Rule",
                "ioc": False,
            })
        return observables

    def get_default_tasks(self) -> List[Dict[str, Any]]:
        """Quy trình danh mục 6 nhiệm vụ điều tra chuẩn cho SOC Level 1."""
        return [
            {"task_id": "TSK-01", "title": "Tiếp nhận & Trích xuất IOCs (IP, URI, Rule)", "status": "COMPLETED", "completed_by": "SOAR Auto"},
            {"task_id": "TSK-02", "title": "Đối chiếu GraphRAG & Tri thức MITRE ATT&CK", "status": "COMPLETED", "completed_by": "SOAR AI"},
            {"task_id": "TSK-03", "title": "Thẩm định tính hợp lệ (True Positive vs False Positive)", "status": "PENDING", "completed_by": None},
            {"task_id": "TSK-04", "title": "Đánh giá mức độ ảnh hưởng hệ thống (Impact Analysis)", "status": "PENDING", "completed_by": None},
            {"task_id": "TSK-05", "title": "Thực thi biện pháp ngăn chặn (Block IP / WAF Rule / Isolate)", "status": "PENDING", "completed_by": None},
            {"task_id": "TSK-06", "title": "Kết luận & Đóng hồ sơ sự cố (Final Verdict & Closure)", "status": "PENDING", "completed_by": None},
        ]

    def create_case(
        self,
        alert: NormalizedAlert,
        template: Optional[Dict[str, Any]] = None,
        *,
        mitre_techniques: Optional[List[str]] = None,
        summary: Optional[str] = None,
    ) -> SOC1CaseResult:
        template = template or {}
        event_id = alert.event_id or alert.alert_id
        case_id = f"CASE-{event_id}"
        title = template.get("title") or f"[SOC L1] {summary or alert.description} ({alert.host})"
        
        severity_map = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
        severity_num = template.get("severity") or severity_map.get(str(alert.severity).upper(), 2)

        observables = self.extract_observables(alert)
        if mitre_techniques:
            for tech in mitre_techniques:
                observables.append({
                    "type": "technique",
                    "value": tech,
                    "role": "MITRE ATT&CK Technique",
                    "ioc": False,
                })

        tasks = self.get_default_tasks()

        case_record = {
            "case_id": case_id,
            "alert_id": alert.alert_id,
            "title": title,
            "tlp": template.get("tlp", "TLP:AMBER"),
            "pap": template.get("pap", "PAP:GREEN"),
            "priority": "P1" if severity_num >= 3 else "P2",
            "severity": severity_num,
            "owner": "SOC1 Analyst",
            "status": "OPEN",
            "observables": observables,
            "tasks": tasks,
            "notes": [],
            "verdict": None,
            "created_at": utc_now_iso(),
            "updated_at": utc_now_iso(),
        }

        self.cases[case_id] = case_record

        return SOC1CaseResult(
            status="INTERNALIZED_IN_SOC1",
            case_id=case_id,
            alert_id=alert.alert_id,
            title=title,
            severity=severity_num,
            details={
                "mode": "INTERNAL_SOC1_CASE",
                "note": "Native SOC1 Case Management active. No external TheHive dependency.",
                "tags": template.get("tags", ["soar", f"rule-{alert.rule_id}"]),
                "artifacts_count": len(observables),
                "tasks_count": len(tasks),
            },
            observables=observables,
            tasks=tasks,
            is_mock=self.is_mock,
        )


# Singleton case manager
case_manager = SOC1CaseManager()
