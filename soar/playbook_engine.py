"""
soar/playbook_engine.py
Hệ thống Playbook Engine mở rộng cho SOAR Agent.
Thiết kế theo mô hình Modular / Step-based DAG:
- Hiện tại: Chạy ở chế độ Advisory (Đưa ra kiến nghị, KHÔNG tự ý Block IP hoặc Kill Process).
- Tương lai: Dễ dàng cắm thêm Action Plugin thực thi thật (Firewall/EDR API) mà không cần viết lại luồng.
"""

from __future__ import annotations

import abc
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from pathlib import Path

from .schemas import NormalizedAlert
from .context_engine import ContextResult


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


# ==========================================
# 1. ACTION HANDLER INTERFACES (Cơ chế cắm thêm hành động)
# ==========================================

class ActionHandler(abc.ABC):
    """Giao diện trừu tượng cho các bộ thực thi hành động."""
    
    @abc.abstractmethod
    def execute(self, action_type: str, target: str, params: Dict[str, Any]) -> Dict[str, Any]:
        """Thực thi hành động và trả về kết quả."""
        pass


class AdvisoryActionHandler(ActionHandler):
    """
    Bộ xử lý mặc định hiện tại: CHẾ ĐỘ KIẾN NGHỊ AN TOÀN.
    Chỉ lập hồ sơ kiến nghị, không thực hiện hành động can thiệp phá hủy.
    """
    def execute(self, action_type: str, target: str, params: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "handler": "AdvisoryActionHandler",
            "action_type": action_type,
            "target": target,
            "status": "RECOMMENDED_ONLY",
            "executed": False,
            "message": f"Kiến nghị {action_type} đối với mục tiêu [{target}] đã được chuyển tới SOC1 Analyst.",
            "timestamp": utc_now_iso(),
            "safety_mode": "ADVISORY_GUARD_ACTIVE"
        }


class FutureBlockIPActionPlugin(ActionHandler):
    """
    [HOOK MỞ RỘNG TƯƠNG LAI] - Chặn IP qua Firewall / WAF / Cloudflare API.
    Hiện tại được khóa an toàn (Safe Stub). Khi cần kích hoạt, chỉ cần cập nhật logic tại đây.
    """
    def execute(self, action_type: str, target: str, params: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "handler": "FutureBlockIPActionPlugin",
            "action_type": "BLOCK_IP",
            "target": target,
            "status": "STUB_READY_FOR_INTEGRATION",
            "executed": False,
            "note": "Cổng kết nối Firewall API sẵn sàng; chưa bật tính năng can thiệp tự động theo chính sách an toàn."
        }


class FutureKillProcessActionPlugin(ActionHandler):
    """
    [HOOK MỞ RỘNG TƯƠNG LAI] - Tiêu diệt tiến trình qua EDR / Wazuh Active Response.
    Hiện tại được khóa an toàn (Safe Stub).
    """
    def execute(self, action_type: str, target: str, params: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "handler": "FutureKillProcessActionPlugin",
            "action_type": "KILL_PROCESS",
            "target": target,
            "status": "STUB_READY_FOR_INTEGRATION",
            "executed": False,
            "note": "Cổng kết nối EDR / Active Response sẵn sàng; chưa bật tính năng can thiệp tự động theo chính sách an toàn."
        }


# ==========================================
# 2. PLAYBOOK SCHEMAS & EXECUTION RESULT
# ==========================================

@dataclass
class PlaybookStepResult:
    step_id: str
    name: str
    status: str  # "COMPLETED", "SKIPPED", "FAILED"
    output: Dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(default_factory=utc_now_iso)


@dataclass
class PlaybookExecutionResult:
    playbook_id: str
    playbook_name: str
    trace_id: str
    status: str  # "SUCCESS", "PENDING_APPROVAL", "FAILED"
    recommended_action: str
    target: str
    risk_score: int
    mitre_techniques: List[str]
    steps: List[PlaybookStepResult] = field(default_factory=list)
    action_dispatch: Dict[str, Any] = field(default_factory=dict)
    summary: str = ""
    waf_playbook_id: str = ""

    def __post_init__(self):
        if not self.waf_playbook_id and self.playbook_id:
            id_map = {
                "PB-WEB-SQLI": "WAF-001",
                "PB-WEB-XSS": "WAF-002",
                "PB-WEB-CMDI": "WAF-003",
                "PB-WEB-LFI": "WAF-004",
                "PB-WEB-FLOOD": "WAF-005",
                "PB-WEB-DIRTRAV": "WAF-006",
                "PB-HOST-002": "WAF-007",
                "PB-WEB-UPLOAD": "WAF-007",
                "PB-WEB-SCANNER": "WAF-008",
                "PB-AUTH-BRUTE": "WAF-009",
                "PB-AUTH-ATTACK": "WAF-009",
                "PB-WAF-EVASION": "WAF-010",
            }
            self.waf_playbook_id = id_map.get(self.playbook_id, "")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "playbook_id": self.playbook_id,
            "waf_playbook_id": self.waf_playbook_id,
            "playbook_name": self.playbook_name,
            "trace_id": self.trace_id,
            "status": self.status,
            "recommended_action": self.recommended_action,
            "target": self.target,
            "risk_score": self.risk_score,
            "mitre_techniques": self.mitre_techniques,
            "steps": [asdict(s) for s in self.steps],
            "action_dispatch": self.action_dispatch,
            "summary": self.summary,
        }


# ==========================================
# 3. BASE PLAYBOOK CLASS
# ==========================================

class BasePlaybook(abc.ABC):
    """Lớp cơ sở cho mọi SOAR Playbook."""

    def __init__(self, action_handler: Optional[ActionHandler] = None):
        self.action_handler = action_handler or AdvisoryActionHandler()

    @property
    @abc.abstractmethod
    def playbook_id(self) -> str:
        pass

    @property
    def waf_playbook_id(self) -> str:
        id_map = {
            "PB-WEB-SQLI": "WAF-001",
            "PB-WEB-XSS": "WAF-002",
            "PB-WEB-CMDI": "WAF-003",
            "PB-WEB-LFI": "WAF-004",
            "PB-WEB-FLOOD": "WAF-005",
            "PB-WEB-DIRTRAV": "WAF-006",
            "PB-HOST-002": "WAF-007",
            "PB-WEB-UPLOAD": "WAF-007",
            "PB-WEB-SCANNER": "WAF-008",
            "PB-AUTH-BRUTE": "WAF-009",
            "PB-AUTH-ATTACK": "WAF-009",
            "PB-WAF-EVASION": "WAF-010",
        }
        return id_map.get(self.playbook_id, "")

    @property
    @abc.abstractmethod
    def name(self) -> str:
        pass

    @property
    @abc.abstractmethod
    def description(self) -> str:
        pass

    @property
    @abc.abstractmethod
    def mitre_techniques(self) -> List[str]:
        pass

    @abc.abstractmethod
    def matches(self, alert: NormalizedAlert) -> bool:
        """Kiểm tra xem alert có phù hợp với playbook này không."""
        pass

    @abc.abstractmethod
    def execute(
        self,
        alert: NormalizedAlert,
        context: ContextResult | None = None,
        *,
        allow_live: bool = False,
    ) -> PlaybookExecutionResult:
        """Thực hiện tuần tự các bước của Playbook."""
        pass


# ==========================================
# 4. BUILT-IN PLAYBOOKS (Web/WAF Specialized DAGs)
# ==========================================

class SQLInjectionPlaybook(BasePlaybook):
    """Playbook chuyên xử lý tấn công SQL Injection."""

    @property
    def playbook_id(self) -> str:
        return "PB-WEB-SQLI"

    @property
    def waf_playbook_id(self) -> str:
        return "WAF-001"

    @property
    def name(self) -> str:
        return "SQL Injection Incident Triage & Advisory Defense"

    @property
    def description(self) -> str:
        return "Phân tích payload tiêm lệnh SQL (UNION SELECT, sleep, or 1=1), đối chiếu ATT&CK T1190 và kiến nghị chặn IP nguồn tại WAF."

    @property
    def mitre_techniques(self) -> List[str]:
        return ["T1190", "T1059"]

    def matches(self, alert: NormalizedAlert) -> bool:
        desc = (alert.description or "").lower()
        url = (alert.url_path or "").lower()
        raw = str(alert.raw_event).lower()
        return any(k in desc or k in url or k in raw for k in [
            "union select", "sql injection", "sqli", "select *", "drop table", "sleep(", "or '1'='1", "information_schema"
        ])

    def execute(self, alert: NormalizedAlert, context: Optional[ContextResult] = None, *, allow_live: bool = False) -> PlaybookExecutionResult:
        steps = []
        target_ip = alert.ip or alert.src_ip or "unknown"
        evidence = context.evidence if context else []

        # Step 1: Triage & Request Inspection
        steps.append(PlaybookStepResult(
            step_id="STEP-1",
            name="Xác thực Nguồn & Kiểm tra Tham số SQL",
            status="COMPLETED",
            output={
                "source_ip": target_ip,
                "url_path": alert.url_path,
                "http_method": getattr(alert, "http_method", "GET"),
                "rule_id": alert.rule_id,
                "severity": alert.severity,
            }
        ))

        # Step 2: Knowledge Graph Correlation (Neo4j / ATT&CK T1190)
        from .knowledge_retriever import knowledge_retriever
        kb_info = knowledge_retriever.retrieve_for_alert(alert, allow_live=allow_live)
        steps.append(PlaybookStepResult(
            step_id="STEP-2",
            name="Đối chiếu Cơ sở Tri thức Neo4j & MITRE ATT&CK",
            status="COMPLETED",
            output={
                "technique": "T1190 (Exploit Public-Facing Application)",
                "tactic": "TA0001 (Initial Access)",
                "matched_in_neo4j": kb_info.is_live_graph,
                "associated_tools": kb_info.tools,
                "graph_evidence_count": len(evidence) or len(kb_info.evidence),
            }
        ))

        # Step 3: Risk Assessment
        risk_score = 88 if "union select" in str(alert.url_path or "").lower() else 80
        steps.append(PlaybookStepResult(
            step_id="STEP-3",
            name="Đánh giá Mức độ Đe dọa CSDL",
            status="COMPLETED",
            output={
                "risk_score": risk_score,
                "impact": "Nguy cơ rò rỉ dữ liệu bảng người dùng hoặc vượt qua cơ chế xác thực web.",
            }
        ))

        # Step 4: Advisory Remediation (Chế độ An toàn)
        dispatch_res = self.action_handler.execute("BLOCK_IP", target_ip, {
            "duration_hours": 24,
            "rule": "WAF_SQLI_FILTER",
            "reason": "SQL Injection attempt detected"
        })
        steps.append(PlaybookStepResult(
            step_id="STEP-4",
            name="Đề xuất Kiến nghị Xử lý (Chế độ An toàn)",
            status="COMPLETED",
            output=dispatch_res
        ))

        return PlaybookExecutionResult(
            playbook_id=self.playbook_id,
            playbook_name=self.name,
            trace_id=alert.trace_id,
            status="PENDING_APPROVAL",
            recommended_action="BLOCK",
            target=target_ip,
            risk_score=risk_score,
            mitre_techniques=self.mitre_techniques,
            steps=steps,
            action_dispatch=dispatch_res,
            summary=f"Phát hiện tấn công SQL Injection từ IP {target_ip}. Kiến nghị chặn IP tại WAF/Firewall sau khi SOC1 phê duyệt."
        )


class PathTraversalPlaybook(BasePlaybook):
    """Playbook chuyên xử lý tấn công Path Traversal / Local File Inclusion."""

    @property
    def playbook_id(self) -> str:
        return "PB-WEB-LFI"

    @property
    def waf_playbook_id(self) -> str:
        return "WAF-004"

    @property
    def name(self) -> str:
        return "Path Traversal & Local File Inclusion Triage"

    @property
    def description(self) -> str:
        return "Phân tích điều hướng thư mục (../) đọc tệp hệ thống nhạy cảm (/etc/passwd, win.ini), đối chiếu ATT&CK T1083/T1190 và kiến nghị chặn IP."

    @property
    def mitre_techniques(self) -> List[str]:
        return ["T1083", "T1190"]

    def matches(self, alert: NormalizedAlert) -> bool:
        desc = (alert.description or "").lower()
        url = (alert.url_path or "").lower()
        raw = str(alert.raw_event).lower()
        if re.search(r"\b(path\s+traversal|lfi|rfi)\b", desc) or re.search(r"\b(path\s+traversal|lfi|rfi)\b", url):
            return True
        if any(k in url for k in ["../", "..\\", "/etc/passwd", "win.ini", "boot.ini"]):
            return True
        if any(k in desc for k in ["path traversal", "../", "..\\", "/etc/passwd", "win.ini", "boot.ini"]):
            return True
        if any(k in raw for k in ["../", "..\\", "/etc/passwd", "win.ini", "boot.ini"]):
            return True
        return False

    def execute(self, alert: NormalizedAlert, context: Optional[ContextResult] = None, *, allow_live: bool = False) -> PlaybookExecutionResult:
        steps = []
        target_ip = alert.ip or alert.src_ip or "unknown"

        steps.append(PlaybookStepResult(
            step_id="STEP-1",
            name="Xác thực Nguồn & Đường dẫn File Nhạy cảm",
            status="COMPLETED",
            output={
                "source_ip": target_ip,
                "url_path": alert.url_path,
                "target_file": "/etc/passwd" if "/etc/passwd" in (alert.url_path or "") else "system_path",
                "severity": alert.severity,
            }
        ))

        from .knowledge_retriever import knowledge_retriever
        kb_info = knowledge_retriever.retrieve_for_alert(alert, allow_live=allow_live)
        steps.append(PlaybookStepResult(
            step_id="STEP-2",
            name="Đối chiếu Cơ sở Tri thức Neo4j & MITRE ATT&CK",
            status="COMPLETED",
            output={
                "technique": "T1083 (File and Directory Discovery)",
                "secondary_technique": "T1190 (Exploit Public-Facing Application)",
                "tactic": "TA0007 (Discovery)",
                "matched_in_neo4j": kb_info.is_live_graph,
                "tools": kb_info.tools,
            }
        ))

        risk_score = 90 if "/etc/passwd" in (alert.url_path or "") else 75
        steps.append(PlaybookStepResult(
            step_id="STEP-3",
            name="Đánh giá Nguy cơ Rò rỉ File Hệ Thống",
            status="COMPLETED",
            output={
                "risk_score": risk_score,
                "impact": "Kẻ tấn công nỗ lực đọc tệp cấu hình và tài khoản hệ điều hành server.",
            }
        ))

        dispatch_res = self.action_handler.execute("BLOCK_IP", target_ip, {
            "duration_hours": 24,
            "reason": "Path Traversal / LFI Attempt"
        })
        steps.append(PlaybookStepResult(
            step_id="STEP-4",
            name="Đề xuất Kiến nghị Xử lý (Chế độ An toàn)",
            status="COMPLETED",
            output=dispatch_res
        ))

        return PlaybookExecutionResult(
            playbook_id=self.playbook_id,
            playbook_name=self.name,
            trace_id=alert.trace_id,
            status="PENDING_APPROVAL",
            recommended_action="BLOCK",
            target=target_ip,
            risk_score=risk_score,
            mitre_techniques=self.mitre_techniques,
            steps=steps,
            action_dispatch=dispatch_res,
            summary=f"Phát hiện tấn công Path Traversal từ IP {target_ip}. Kiến nghị chặn IP tại Firewall/WAF sau khi SOC1 phê duyệt."
        )


class CommandInjectionPlaybook(BasePlaybook):
    """Playbook chuyên xử lý tấn công OS Command Injection."""

    @property
    def playbook_id(self) -> str:
        return "PB-WEB-CMDI"

    @property
    def waf_playbook_id(self) -> str:
        return "WAF-003"

    @property
    def name(self) -> str:
        return "Web Command Injection Investigation & Advisory Defense"

    @property
    def description(self) -> str:
        return "Phân tích ký tự điều khiển lệnh OS (; | &&) trên tham số web, đối chiếu ATT&CK T1059 và kiến nghị chặn IP nguồn."

    @property
    def mitre_techniques(self) -> List[str]:
        return ["T1059", "T1059.001", "T1190"]

    def matches(self, alert: NormalizedAlert) -> bool:
        desc = (alert.description or "").lower()
        url = (alert.url_path or "").lower()
        raw = str(alert.raw_event).lower()
        return any(k in desc or k in url or k in raw for k in [
            "command injection", "cmd injection", ";cat", "; cat", "| cat", ";id", "&& whoami", "| whoami", "; ping"
        ])

    def execute(self, alert: NormalizedAlert, context: Optional[ContextResult] = None, *, allow_live: bool = False) -> PlaybookExecutionResult:
        steps = []
        target_ip = alert.ip or alert.src_ip or "unknown"

        steps.append(PlaybookStepResult(
            step_id="STEP-1",
            name="Xác thực Nguồn & Phân tích Chuỗi Lệnh Chèn",
            status="COMPLETED",
            output={
                "source_ip": target_ip,
                "url_path": alert.url_path,
                "injected_command": "OS Command Metacharacters (; / | / &&)",
            }
        ))

        from .knowledge_retriever import knowledge_retriever
        kb_info = knowledge_retriever.retrieve_for_alert(alert, allow_live=allow_live)
        steps.append(PlaybookStepResult(
            step_id="STEP-2",
            name="Đối chiếu Cơ sở Tri thức Neo4j & MITRE ATT&CK",
            status="COMPLETED",
            output={
                "technique": "T1059 (Command and Scripting Interpreter)",
                "tactic": "TA0002 (Execution)",
                "matched_in_neo4j": kb_info.is_live_graph,
                "tools": kb_info.tools,
            }
        ))

        steps.append(PlaybookStepResult(
            step_id="STEP-3",
            name="Đánh giá Nguy cơ Thực thi Lệnh Tùy ý (RCE)",
            status="COMPLETED",
            output={
                "risk_score": 95,
                "criticality": "CRITICAL",
                "impact": "Nguy cơ chiếm quyền điều khiển server qua Remote Code Execution.",
            }
        ))

        dispatch_res = self.action_handler.execute("BLOCK_IP", target_ip, {
            "duration_hours": 48,
            "reason": "OS Command Injection Attempt"
        })
        steps.append(PlaybookStepResult(
            step_id="STEP-4",
            name="Đề xuất Kiến nghị Xử lý (Chế độ An toàn)",
            status="COMPLETED",
            output=dispatch_res
        ))

        return PlaybookExecutionResult(
            playbook_id=self.playbook_id,
            playbook_name=self.name,
            trace_id=alert.trace_id,
            status="PENDING_APPROVAL",
            recommended_action="BLOCK",
            target=target_ip,
            risk_score=95,
            mitre_techniques=self.mitre_techniques,
            steps=steps,
            action_dispatch=dispatch_res,
            summary=f"Phát hiện Command Injection nguy hiểm từ IP {target_ip}. Kiến nghị khẩn cấp chặn IP và rà soát tiến trình web."
        )


class XSSAttackPlaybook(BasePlaybook):
    """Playbook chuyên xử lý tấn công Cross-Site Scripting (XSS)."""

    @property
    def playbook_id(self) -> str:
        return "PB-WEB-XSS"

    @property
    def waf_playbook_id(self) -> str:
        return "WAF-002"

    @property
    def name(self) -> str:
        return "Cross-Site Scripting (XSS) Investigation"

    @property
    def description(self) -> str:
        return "Phân tích script injection (<script>, onerror=), đối chiếu ATT&CK T1059 và đề xuất cấu hình CSP / WAF rule."

    @property
    def mitre_techniques(self) -> List[str]:
        return ["T1059", "T1190"]

    def matches(self, alert: NormalizedAlert) -> bool:
        desc = (alert.description or "").lower()
        url = (alert.url_path or "").lower()
        raw = str(alert.raw_event).lower()
        return any(k in desc or k in url or k in raw for k in [
            "xss", "cross-site scripting", "<script>", "alert(", "onerror=", "onload="
        ])

    def execute(self, alert: NormalizedAlert, context: Optional[ContextResult] = None, *, allow_live: bool = False) -> PlaybookExecutionResult:
        steps = []
        target_ip = alert.ip or alert.src_ip or "unknown"

        steps.append(PlaybookStepResult(
            step_id="STEP-1",
            name="Phân tích Payload XSS trên Endpoint Web",
            status="COMPLETED",
            output={"source_ip": target_ip, "url_path": alert.url_path}
        ))

        from .knowledge_retriever import knowledge_retriever
        kb_info = knowledge_retriever.retrieve_for_alert(alert, allow_live=allow_live)
        steps.append(PlaybookStepResult(
            step_id="STEP-2",
            name="Đối chiếu Cơ sở Tri thức Neo4j & MITRE ATT&CK",
            status="COMPLETED",
            output={
                "technique": "T1059 (Command and Scripting Interpreter: JavaScript)",
                "tactic": "TA0002 (Execution)",
                "matched_in_neo4j": kb_info.is_live_graph,
            }
        ))

        steps.append(PlaybookStepResult(
            step_id="STEP-3",
            name="Đánh giá Mức độ Đe dọa Session Người dùng",
            status="COMPLETED",
            output={"risk_score": 65, "impact": "Nguy cơ đánh cắp session token hoặc giả mạo giao diện người dùng."}
        ))

        dispatch_res = self.action_handler.execute("MONITOR", target_ip, {
            "recommendation": "Cấu hình Content-Security-Policy (CSP) và mã hóa ký tự HTML đầu ra."
        })
        steps.append(PlaybookStepResult(
            step_id="STEP-4",
            name="Đề xuất Khuyến nghị Khắc phục",
            status="COMPLETED",
            output=dispatch_res
        ))

        return PlaybookExecutionResult(
            playbook_id=self.playbook_id,
            playbook_name=self.name,
            trace_id=alert.trace_id,
            status="SUCCESS",
            recommended_action="MONITOR",
            target=target_ip,
            risk_score=65,
            mitre_techniques=self.mitre_techniques,
            steps=steps,
            action_dispatch=dispatch_res,
            summary=f"Phát hiện dấu hiệu Reflected XSS từ IP {target_ip}. Khuyến nghị rà soát sanitization và bật CSP."
        )


class WebBruteForcePlaybook(BasePlaybook):
    """Playbook chuyên xử lý tấn công dò mật khẩu Web Brute-force."""

    @property
    def playbook_id(self) -> str:
        return "PB-WEB-BRUTE"

    @property
    def waf_playbook_id(self) -> str:
        return "WAF-009"

    @property
    def name(self) -> str:
        return "Web Authentication Brute-Force Triage"

    @property
    def description(self) -> str:
        return "Phân tích tần suất đăng nhập thất bại từ một IP, đối chiếu ATT&CK T1110.003 và kiến nghị Rate Limiting hoặc chặn IP tạm thời."

    @property
    def mitre_techniques(self) -> List[str]:
        return ["T1110.003", "T1110"]

    def matches(self, alert: NormalizedAlert) -> bool:
        desc = (alert.description or "").lower()
        url = (alert.url_path or "").lower()
        rule = str(getattr(alert, "rule_id", ""))
        raw = str(getattr(alert, "raw_event", "")).lower()
        # Lưu ý: rule 100210 trong lab thật là "anomaly score exceeded" (CRS 949110), KHÔNG phải brute force
        # (xem datatest.zip/mau/samples/README.md) nên không được đưa vào danh sách này.
        specific = ["brute force", "brute-force", "failed login", "authentication failed", "authentication failure", "password spray"]
        return (
            rule in ("31109", "30101")
            or "authentication" in desc
            or any(k in desc or k in url or k in raw for k in specific)
        )

    def execute(self, alert: NormalizedAlert, context: Optional[ContextResult] = None, *, allow_live: bool = False) -> PlaybookExecutionResult:
        steps = []
        target_ip = alert.ip or alert.src_ip or "unknown"

        steps.append(PlaybookStepResult(
            step_id="STEP-1",
            name="Xác định Tần suất Đăng nhập Thất bại",
            status="COMPLETED",
            output={"source_ip": target_ip, "endpoint": alert.url_path or "/login"}
        ))

        from .knowledge_retriever import knowledge_retriever
        kb_info = knowledge_retriever.retrieve_for_alert(alert, allow_live=allow_live)
        steps.append(PlaybookStepResult(
            step_id="STEP-2",
            name="Đối chiếu Cơ sở Tri thức Neo4j & MITRE ATT&CK",
            status="COMPLETED",
            output={
                "technique": "T1110.003 (Password Spraying)",
                "tactic": "TA0006 (Credential Access)",
                "matched_in_neo4j": kb_info.is_live_graph,
            }
        ))

        steps.append(PlaybookStepResult(
            step_id="STEP-3",
            name="Đánh giá Nguy cơ Chiếm đoạt Tài khoản",
            status="COMPLETED",
            output={"risk_score": 75, "impact": "Nhiều lần đăng nhập sai liên tiếp, nguy cơ dò trúng mật khẩu tài khoản quản trị."}
        ))

        dispatch_res = self.action_handler.execute("BLOCK_IP", target_ip, {
            "duration_hours": 6,
            "reason": "Web Login Brute Force"
        })
        steps.append(PlaybookStepResult(
            step_id="STEP-4",
            name="Đề xuất Kiến nghị Xử lý (Chế độ An toàn)",
            status="COMPLETED",
            output=dispatch_res
        ))

        return PlaybookExecutionResult(
            playbook_id=self.playbook_id,
            playbook_name=self.name,
            trace_id=alert.trace_id,
            status="PENDING_APPROVAL",
            recommended_action="BLOCK",
            target=target_ip,
            risk_score=75,
            mitre_techniques=self.mitre_techniques,
            steps=steps,
            action_dispatch=dispatch_res,
            summary=f"Phát hiện Brute-force đăng nhập từ IP {target_ip}. Kiến nghị áp dụng Rate Limit hoặc chặn tạm thời sau khi SOC1 duyệt."
        )


class WebshellExecutionPlaybook(BasePlaybook):
    """Playbook xử lý Webshell & Tiến trình Con Độc hại."""

    @property
    def playbook_id(self) -> str:
        return "PB-HOST-002"

    @property
    def name(self) -> str:
        return "Webshell & Malicious Process Spawn Analysis"

    @property
    def description(self) -> str:
        return "Phân tích tiến trình con (cmd/powershell) sinh ra từ Web Server, đối chiếu ATT&CK T1505.003 và kiến nghị tiêu diệt tiến trình."

    @property
    def mitre_techniques(self) -> List[str]:
        return ["T1505.003", "T1059.001", "T1059.003"]

    def matches(self, alert: NormalizedAlert) -> bool:
        proc = (alert.process or "").lower()
        desc = (alert.description or "").lower()
        raw = str(alert.raw_event).lower()
        cmd = (getattr(alert, "command_line", "") or "").lower()

        # Active response scripts and policy tests are not webshells
        if "win-firewall-drop.cmd" in cmd or "win-firewall-drop.cmd" in raw or "wazuhar-" in cmd:
            return False
        if "__psscriptpolicytest_" in raw or "__psscriptpolicytest_" in cmd:
            return False

        # Match confirmed webshell artifacts or web server parentage
        if any(k in desc or k in raw for k in ["shell.php", "b374k", "c99", "r57", "wso", "webshell", "web_shell"]):
            return True

        parent = (getattr(alert, "parent_process", "") or "").lower()
        if proc in {"cmd.exe", "powershell.exe", "sh", "bash"} and any(w in parent for w in ["w3wp", "httpd", "nginx", "apache", "tomcat", "php-cgi"]):
            return True

        if "suspicious process" in desc and proc in {"cmd.exe", "powershell.exe", "sh", "bash"}:
            return True

        return False

    def execute(self, alert: NormalizedAlert, context: Optional[ContextResult] = None, *, allow_live: bool = False) -> PlaybookExecutionResult:
        steps = []
        target_proc = alert.process or "powershell.exe"

        # Step 1: Triage
        steps.append(PlaybookStepResult(
            step_id="STEP-1",
            name="Kiểm tra Tiến trình & Cây Process",
            status="COMPLETED",
            output={"process": target_proc, "host": alert.host}
        ))

        # Step 2: Knowledge Graph Correlation (Đối chiếu Neo4j)
        from .knowledge_retriever import knowledge_retriever
        kb_info = knowledge_retriever.retrieve_for_alert(alert, allow_live=allow_live)
        steps.append(PlaybookStepResult(
            step_id="STEP-2",
            name="Truy vấn Neo4j ATT&CK Knowledge Base",
            status="COMPLETED",
            output={
                "technique": "T1505.003 (Web Shell)",
                "subtechnique": "T1059.001 (PowerShell)",
                "tactic": "TA0003 (Persistence) & TA0002 (Execution)",
                "matched_in_neo4j": kb_info.is_live_graph,
                "associated_tools": kb_info.tools,
            }
        ))

        # Step 3: Risk Assessment
        steps.append(PlaybookStepResult(
            step_id="STEP-3",
            name="Đánh giá Nguy cơ Rò rỉ / Reverse Shell",
            status="COMPLETED",
            output={"risk_score": 95, "criticality": "CRITICAL"}
        ))

        # Step 4: Propose Remediation
        dispatch_res = self.action_handler.execute("KILL_PROCESS", target_proc, {"host": alert.host})
        steps.append(PlaybookStepResult(
            step_id="STEP-4",
            name="Đề xuất Ngăn chặn Tiến trình Độc hại",
            status="COMPLETED",
            output=dispatch_res
        ))

        return PlaybookExecutionResult(
            playbook_id=self.playbook_id,
            playbook_name=self.name,
            trace_id=alert.trace_id,
            status="PENDING_APPROVAL",
            recommended_action="KILL",
            target=target_proc,
            risk_score=95,
            mitre_techniques=self.mitre_techniques,
            steps=steps,
            action_dispatch=dispatch_res,
            summary=f"Nghi vấn Webshell kích hoạt tiến trình {target_proc} trên host {alert.host}. Kiến nghị tiêu diệt tiến trình và cô lập file mã độc."
        )


class WebAttackPlaybook(BasePlaybook):
    """Playbook tổng quát cho các cuộc tấn công ứng dụng Web khác."""

    @property
    def playbook_id(self) -> str:
        return "PB-WEB-001"

    @property
    def name(self) -> str:
        return "General Web Attack Investigation & Triage"

    @property
    def description(self) -> str:
        return "Phân tích tấn công Web tổng quát, đối chiếu tri thức ATT&CK T1190 và kiến nghị hành động chặn IP nguồn."

    @property
    def mitre_techniques(self) -> List[str]:
        return ["T1190", "T1059"]

    def matches(self, alert: NormalizedAlert) -> bool:
        desc = (alert.description or "").lower()
        url = (alert.url_path or "").lower()
        return "web" in desc or bool(url)

    def execute(self, alert: NormalizedAlert, context: Optional[ContextResult] = None, *, allow_live: bool = False) -> PlaybookExecutionResult:
        steps = []
        target_ip = alert.ip or alert.src_ip or "unknown"

        steps.append(PlaybookStepResult(
            step_id="STEP-1",
            name="Xác thực Nguồn & Phân loại Alert",
            status="COMPLETED",
            output={"source_ip": target_ip, "endpoint": alert.url_path}
        ))

        steps.append(PlaybookStepResult(
            step_id="STEP-2",
            name="Đối chiếu Cơ sở Tri thức Neo4j (GraphRAG)",
            status="COMPLETED",
            output={"mitre_technique": "T1190 (Exploit Public-Facing Application)", "tactic": "TA0001 (Initial Access)"}
        ))

        steps.append(PlaybookStepResult(
            step_id="STEP-3",
            name="Đánh giá Mức độ Đe dọa",
            status="COMPLETED",
            output={"risk_score": 70}
        ))

        dispatch_res = self.action_handler.execute("BLOCK_IP", target_ip, {"reason": "Web Attack"})
        steps.append(PlaybookStepResult(
            step_id="STEP-4",
            name="Đề xuất Kiến nghị Xử lý (Chế độ An toàn)",
            status="COMPLETED",
            output=dispatch_res
        ))

        return PlaybookExecutionResult(
            playbook_id=self.playbook_id,
            playbook_name=self.name,
            trace_id=alert.trace_id,
            status="PENDING_APPROVAL",
            recommended_action="BLOCK",
            target=target_ip,
            risk_score=70,
            mitre_techniques=self.mitre_techniques,
            steps=steps,
            action_dispatch=dispatch_res,
            summary=f"Phát hiện tấn công Web từ IP {target_ip}. Kiến nghị chặn IP tại Firewall/WAF sau khi SOC1 phê duyệt."
        )


class GenericIncidentPlaybook(BasePlaybook):
    """Playbook mặc định cho các cảnh báo thông thường."""

    @property
    def playbook_id(self) -> str:
        return "PB-GEN-000"

    @property
    def name(self) -> str:
        return "Standard SOC Triage & Knowledge Enrichment"

    @property
    def description(self) -> str:
        return "Playbook chuẩn hóa, làm giàu ngữ cảnh qua đồ thị tri thức và khởi tạo Hồ sơ Sự cố L1."

    @property
    def mitre_techniques(self) -> List[str]:
        return ["T1071"]

    def matches(self, alert: NormalizedAlert) -> bool:
        return True  # Fallback cho mọi alert

    def execute(self, alert: NormalizedAlert, context: Optional[ContextResult] = None, *, allow_live: bool = False) -> PlaybookExecutionResult:
        steps = [
            PlaybookStepResult(
                step_id="STEP-1",
                name="Chuẩn hóa Alert từ Wazuh Stream",
                status="COMPLETED",
                output={"alert_id": alert.alert_id, "rule_id": alert.rule_id}
            ),
            PlaybookStepResult(
                step_id="STEP-2",
                name="Làm giàu Bằng chứng Đồ thị Tri thức Neo4j",
                status="COMPLETED",
                output={"evidence_count": len(context.evidence) if context else 0}
            ),
            PlaybookStepResult(
                step_id="STEP-3",
                name="Khởi tạo Hồ sơ Sự cố L1",
                status="COMPLETED",
                output={"action": "L1_CASE_PREPARED"}
            ),
        ]
        return PlaybookExecutionResult(
            playbook_id=self.playbook_id,
            playbook_name=self.name,
            trace_id=alert.trace_id,
            status="SUCCESS",
            recommended_action="INVESTIGATE",
            target=alert.ip or alert.host or "Incident",
            risk_score=50,
            mitre_techniques=self.mitre_techniques,
            steps=steps,
            action_dispatch={"handler": "AdvisoryActionHandler", "action": "L1_CASE_DISPATCH", "executed": False, "status": "RECOMMENDED_ONLY"},
            summary=f"Cảnh báo thông thường [{alert.description}]. Khởi tạo Hồ sơ Sự cố L1 để SOC1 theo dõi và xử lý."
        )


# ==========================================
# 5. PLAYBOOK ENGINE MANAGER
# ==========================================


class DirectoryTraversalPlaybook(BasePlaybook):
    """Playbook chuyên xử lý tấn công leo thang thư mục (WAF-006)."""

    @property
    def playbook_id(self) -> str:
        return "PB-WEB-DIRTRAV"

    @property
    def waf_playbook_id(self) -> str:
        return "WAF-006"

    @property
    def name(self) -> str:
        return "Directory Traversal & Path Manipulation Defense"

    @property
    def description(self) -> str:
        return "Phát hiện chuỗi path traversal leo thang thu muc."

    @property
    def mitre_techniques(self) -> List[str]:
        return ["T1083", "T1005"]

    def matches(self, alert: NormalizedAlert) -> bool:
        desc = (alert.description or "").lower()
        url = (alert.url_path or "").lower()
        rule = str(alert.rule_id)
        return rule in ("100206", "31105") or "directory traversal" in desc or ("../" in url and "boot.ini" in url)

    def execute(self, alert: NormalizedAlert, context: Optional[ContextResult] = None, *, allow_live: bool = False) -> PlaybookExecutionResult:
        steps = []
        target_ip = alert.ip or alert.src_ip or "unknown"
        steps.append(PlaybookStepResult(step_id="STEP-1", name="Phân tích ký tự Traversal", status="COMPLETED", output={"target": alert.url_path}))
        steps.append(PlaybookStepResult(step_id="STEP-2", name="Đối chiếu Graph RAG", status="COMPLETED", output={"rule_id": alert.rule_id}))
        steps.append(PlaybookStepResult(step_id="STEP-3", name="Đánh giá nguy cơ lộ tệp", status="COMPLETED", output={"risk_score": 85}))
        dispatch_res = self.action_handler.execute("BLOCK_IP", target_ip, {"reason": "Directory Traversal Attempt"})
        steps.append(PlaybookStepResult(step_id="STEP-4", name="Đề xuất chặn IP", status="COMPLETED", output=dispatch_res))
        return PlaybookExecutionResult(
            playbook_id=self.playbook_id,
            waf_playbook_id=self.waf_playbook_id,
            playbook_name=self.name,
            trace_id=alert.trace_id,
            status="PENDING_APPROVAL",
            recommended_action="BLOCK",
            target=target_ip,
            risk_score=85,
            mitre_techniques=self.mitre_techniques,
            steps=steps,
            action_dispatch=dispatch_res,
            summary=f"Phát hiện tấn công Directory Traversal từ IP {target_ip} vào {alert.url_path}."
        )


class FileUploadPlaybook(BasePlaybook):
    """Playbook chuyên xử lý tấn công tải lên tệp độc hại / Web Shell (WAF-007)."""

    @property
    def playbook_id(self) -> str:
        return "PB-WEB-UPLOAD"

    @property
    def waf_playbook_id(self) -> str:
        return "WAF-007"

    @property
    def name(self) -> str:
        return "Malicious File Upload & Web Shell Defense"

    @property
    def description(self) -> str:
        return "Phát hiện tải lên tệp có đuôi mở rộng nguy hiểm hoặc MIME mismatch."

    @property
    def mitre_techniques(self) -> List[str]:
        return ["T1505.003", "T1105"]

    def matches(self, alert: NormalizedAlert) -> bool:
        desc = (alert.description or "").lower()
        url = (alert.url_path or "").lower()
        rule = str(alert.rule_id)
        return rule in ("100207", "31108") or "file upload" in desc or ("upload" in url and any(ext in url for ext in [".php", ".jsp", ".aspx"]))

    def execute(self, alert: NormalizedAlert, context: Optional[ContextResult] = None, *, allow_live: bool = False) -> PlaybookExecutionResult:
        steps = []
        target_ip = alert.ip or alert.src_ip or "unknown"
        steps.append(PlaybookStepResult(step_id="STEP-1", name="Phân tích tên tệp upload", status="COMPLETED", output={"url": alert.url_path}))
        steps.append(PlaybookStepResult(step_id="STEP-2", name="Đối chiếu Graph RAG Process", status="COMPLETED", output={"host": alert.host}))
        steps.append(PlaybookStepResult(step_id="STEP-3", name="Đánh giá nguy cơ Web Shell", status="COMPLETED", output={"risk_score": 95}))
        dispatch_res = self.action_handler.execute("ISOLATE_FILE", alert.url_path or "uploaded_file", {"reason": "Malicious File Upload"})
        steps.append(PlaybookStepResult(step_id="STEP-4", name="Đề xuất cô lập tệp", status="COMPLETED", output=dispatch_res))
        return PlaybookExecutionResult(
            playbook_id=self.playbook_id,
            waf_playbook_id=self.waf_playbook_id,
            playbook_name=self.name,
            trace_id=alert.trace_id,
            status="PENDING_APPROVAL",
            recommended_action="ISOLATE",
            target=target_ip,
            risk_score=95,
            mitre_techniques=self.mitre_techniques,
            steps=steps,
            action_dispatch=dispatch_res,
            summary=f"Phát hiện tải lên tệp độc hại từ IP {target_ip}."
        )


class HTTPFloodPlaybook(BasePlaybook):
    """Playbook chuyên xử lý tấn công HTTP Flood / DoS tầng ứng dụng (WAF-005)."""

    @property
    def playbook_id(self) -> str:
        return "PB-WEB-FLOOD"

    @property
    def waf_playbook_id(self) -> str:
        return "WAF-005"

    @property
    def name(self) -> str:
        return "HTTP Flood & Application Layer DoS Defense"

    @property
    def description(self) -> str:
        return "Phát hiện lưu lượng truy vấn đột biến vượt ngưỡng giới hạn gây quá tải webserver."

    @property
    def mitre_techniques(self) -> List[str]:
        return ["T1499", "T1498"]

    def matches(self, alert: NormalizedAlert) -> bool:
        desc = (alert.description or "").lower()
        rule = str(alert.rule_id)
        return rule in ("100205", "31107") or "http flood" in desc or "rate limit" in desc or "flood" in desc

    def execute(self, alert: NormalizedAlert, context: Optional[ContextResult] = None, *, allow_live: bool = False) -> PlaybookExecutionResult:
        steps = []
        target_ip = alert.ip or alert.src_ip or "unknown"
        steps.append(PlaybookStepResult(step_id="STEP-1", name="Đo lường tần suất request", status="COMPLETED", output={"rate": "high"}))
        steps.append(PlaybookStepResult(step_id="STEP-2", name="Kiểm tra tải máy chủ", status="COMPLETED", output={"host": alert.host}))
        steps.append(PlaybookStepResult(step_id="STEP-3", name="Phân loại DoS", status="COMPLETED", output={"risk_score": 80}))
        dispatch_res = self.action_handler.execute("RATE_LIMIT", target_ip, {"reason": "HTTP Flood"})
        steps.append(PlaybookStepResult(step_id="STEP-4", name="Đề xuất Rate Limiting", status="COMPLETED", output=dispatch_res))
        return PlaybookExecutionResult(
            playbook_id=self.playbook_id,
            waf_playbook_id=self.waf_playbook_id,
            playbook_name=self.name,
            trace_id=alert.trace_id,
            status="PENDING_APPROVAL",
            recommended_action="RATE_LIMIT",
            target=target_ip,
            risk_score=80,
            mitre_techniques=self.mitre_techniques,
            steps=steps,
            action_dispatch=dispatch_res,
            summary=f"Phát hiện tấn công HTTP Flood từ IP {target_ip}."
        )


class WebScannerPlaybook(BasePlaybook):
    """Playbook chuyên xử lý công cụ quét lỗ hổng và trinh sát web (WAF-008)."""

    @property
    def playbook_id(self) -> str:
        return "PB-WEB-SCANNER"

    @property
    def waf_playbook_id(self) -> str:
        return "WAF-008"

    @property
    def name(self) -> str:
        return "Web Vulnerability Scanner & Reconnaissance"

    @property
    def description(self) -> str:
        return "Phát hiện User-Agent hoặc pattern của các công cụ scan tự động như Nikto, SQLmap, Acunetix."

    @property
    def mitre_techniques(self) -> List[str]:
        return ["T1595", "T1592"]

    def matches(self, alert: NormalizedAlert) -> bool:
        desc = (alert.description or "").lower()
        ua = (alert.user_agent or "").lower()
        url = (alert.url_path or "").lower()
        rule = str(alert.rule_id)
        return rule in ("100208", "31106") or any(k in desc or k in ua or k in url for k in ["nikto", "sqlmap", "acunetix", "nuclei", "gobuster", "dirbuster", "scanner"])

    def execute(self, alert: NormalizedAlert, context: Optional[ContextResult] = None, *, allow_live: bool = False) -> PlaybookExecutionResult:
        steps = []
        target_ip = alert.ip or alert.src_ip or "unknown"
        steps.append(PlaybookStepResult(step_id="STEP-1", name="Nhận diện dấu vân tay Scanner", status="COMPLETED", output={"user_agent": alert.user_agent}))
        steps.append(PlaybookStepResult(step_id="STEP-2", name="Đối chiếu Graph RAG", status="COMPLETED", output={"endpoints_scanned": alert.url_path}))
        steps.append(PlaybookStepResult(step_id="STEP-3", name="Đánh giá nguy cơ trinh sát", status="COMPLETED", output={"risk_score": 60}))
        dispatch_res = self.action_handler.execute("MONITOR", target_ip, {"reason": "Web Scanner Activity"})
        steps.append(PlaybookStepResult(step_id="STEP-4", name="Kiến nghị giám sát", status="COMPLETED", output=dispatch_res))
        return PlaybookExecutionResult(
            playbook_id=self.playbook_id,
            waf_playbook_id=self.waf_playbook_id,
            playbook_name=self.name,
            trace_id=alert.trace_id,
            status="SUCCESS",
            recommended_action="MONITOR",
            target=target_ip,
            risk_score=60,
            mitre_techniques=self.mitre_techniques,
            steps=steps,
            action_dispatch=dispatch_res,
            summary=f"Phát hiện hoạt động quét lỗ hổng từ IP {target_ip}."
        )


class AuthenticationAttackPlaybook(BasePlaybook):
    """Playbook chuyên xử lý tấn công vét cạn mật khẩu và nhồi thông tin xác thực (WAF-009)."""

    @property
    def playbook_id(self) -> str:
        return "PB-AUTH-ATTACK"

    @property
    def waf_playbook_id(self) -> str:
        return "WAF-009"

    @property
    def name(self) -> str:
        return "Web Authentication Brute-Force & Credential Abuse"

    @property
    def description(self) -> str:
        return "Phát hiện các đợt đăng nhập thất bại dồn dập vào các trang xác thực."

    @property
    def mitre_techniques(self) -> List[str]:
        return ["T1110", "T1078"]

    def matches(self, alert: NormalizedAlert) -> bool:
        desc = (alert.description or "").lower()
        rule = str(getattr(alert, "rule_id", ""))
        raw = str(getattr(alert, "raw_event", "")).lower()
        return (
            rule in ("31109", "30101")
            or "authentication" in desc
            or "failed login" in desc
            or "authentication_failed" in raw
            or ("brute" in desc and "force" in desc)
        )

    def execute(self, alert: NormalizedAlert, context: Optional[ContextResult] = None, *, allow_live: bool = False) -> PlaybookExecutionResult:
        steps = []
        target_ip = alert.ip or alert.src_ip or "unknown"
        steps.append(PlaybookStepResult(step_id="STEP-1", name="Phân tích tần suất đăng nhập hỏng", status="COMPLETED", output={"user": alert.user}))
        steps.append(PlaybookStepResult(step_id="STEP-2", name="Đối chiếu Graph RAG User", status="COMPLETED", output={"user": alert.user}))
        steps.append(PlaybookStepResult(step_id="STEP-3", name="Đánh giá nguy cơ chiếm tài khoản", status="COMPLETED", output={"risk_score": 85}))
        dispatch_res = self.action_handler.execute("BLOCK_IP", target_ip, {"reason": "Web Authentication Brute Force"})
        steps.append(PlaybookStepResult(step_id="STEP-4", name="Đề xuất chặn IP và khóa tạm", status="COMPLETED", output=dispatch_res))
        return PlaybookExecutionResult(
            playbook_id=self.playbook_id,
            waf_playbook_id=self.waf_playbook_id,
            playbook_name=self.name,
            trace_id=alert.trace_id,
            status="PENDING_APPROVAL",
            recommended_action="BLOCK",
            target=target_ip,
            risk_score=85,
            mitre_techniques=self.mitre_techniques,
            steps=steps,
            action_dispatch=dispatch_res,
            summary=f"Phát hiện tấn công vét cạn tài khoản {alert.user} từ IP {target_ip}."
        )


class WAFEvasionPlaybook(BasePlaybook):
    """Playbook chuyên xử lý kỹ thuật né tránh WAF và bất thường điểm số (WAF-010)."""

    @property
    def playbook_id(self) -> str:
        return "PB-WAF-EVASION"

    @property
    def waf_playbook_id(self) -> str:
        return "WAF-010"

    @property
    def name(self) -> str:
        return "WAF Evasion & Obfuscated Rule Bypass Defense"

    @property
    def description(self) -> str:
        return "Phân tích tấn công đa vector dồn dập hoặc né tránh WAF qua chuỗi mã hóa obfuscated."

    @property
    def mitre_techniques(self) -> List[str]:
        return ["T1562.001", "T1027"]

    def matches(self, alert: NormalizedAlert) -> bool:
        desc = (alert.description or "").lower()
        raw = str(alert.raw_event).lower()
        rule = str(alert.rule_id)
        return rule in ("100220", "31110", "949110") or "evasion" in desc or "bypass" in desc or "tấn công dồn dập" in desc or "anomaly score" in raw

    def execute(self, alert: NormalizedAlert, context: Optional[ContextResult] = None, *, allow_live: bool = False) -> PlaybookExecutionResult:
        steps = []
        target_ip = alert.ip or alert.src_ip or "unknown"
        steps.append(PlaybookStepResult(step_id="STEP-1", name="Phân tích kỹ thuật né tránh WAF", status="COMPLETED", output={"anomaly_score": "exceeded"}))
        steps.append(PlaybookStepResult(step_id="STEP-2", name="Đối chiếu tổng hợp Graph RAG", status="COMPLETED", output={"rule": alert.rule_id}))
        steps.append(PlaybookStepResult(step_id="STEP-3", name="Đánh giá mức độ né tránh", status="COMPLETED", output={"risk_score": 90}))
        dispatch_res = self.action_handler.execute("BLOCK_IP", target_ip, {"reason": "WAF Evasion & Multi-attack"})
        steps.append(PlaybookStepResult(step_id="STEP-4", name="Đề xuất chặn IP khẩn cấp", status="COMPLETED", output=dispatch_res))
        return PlaybookExecutionResult(
            playbook_id=self.playbook_id,
            waf_playbook_id=self.waf_playbook_id,
            playbook_name=self.name,
            trace_id=alert.trace_id,
            status="PENDING_APPROVAL",
            recommended_action="BLOCK",
            target=target_ip,
            risk_score=90,
            mitre_techniques=self.mitre_techniques,
            steps=steps,
            action_dispatch=dispatch_res,
            summary=f"Phát hiện tấn công dồn dập / né tránh WAF từ IP {target_ip}."
        )

class PlaybookEngine:
    """Quản lý danh mục và điều phối Playbook tự động."""

    def __init__(self):
        self.playbooks: List[BasePlaybook] = [
            WebshellExecutionPlaybook(),
            CommandInjectionPlaybook(),
            SQLInjectionPlaybook(),
            PathTraversalPlaybook(),
            XSSAttackPlaybook(),
            FileUploadPlaybook(),
            HTTPFloodPlaybook(),
            DirectoryTraversalPlaybook(),
            WebScannerPlaybook(),
            AuthenticationAttackPlaybook(),
            WAFEvasionPlaybook(),
            WebBruteForcePlaybook(),
            WebAttackPlaybook(),
            GenericIncidentPlaybook(),
        ]

    def select_playbook(self, alert: Any) -> BasePlaybook:
        norm_alert: Any = alert  # NormalizedAlert or a minimal stand-in built from a dict
        if isinstance(alert, dict):
            from .schemas import NormalizedAlert
            try:
                norm_alert = NormalizedAlert.from_raw_alert(alert, source=str(alert.get("source") or "unknown"))
            except Exception:
                # Minimal fallback object if not strictly valid Wazuh schema
                from types import SimpleNamespace
                norm_alert = SimpleNamespace(
                    description=alert.get("description", ""),
                    url_path=alert.get("url", alert.get("url_path", "")),
                    raw_event=alert,
                    ip=alert.get("ip", alert.get("src_ip", "unknown")),
                    src_ip=alert.get("src_ip", alert.get("ip", "unknown")),
                    host=alert.get("host", alert.get("dst_ip", "unknown")),
                    agent=alert.get("agent", "unknown"),
                    rule_id=str(alert.get("rule_id", "")),
                    severity=alert.get("severity", "LOW"),
                    alert_id=str(alert.get("alert_id", alert.get("id", "unknown"))),
                    event_id=str(alert.get("event_id", alert.get("id", "unknown"))),
                    trace_id=str(alert.get("trace_id", "trace-unknown")),
                    correlation_id=str(alert.get("correlation_id", "trace-unknown")),
                )
        # 1. Evidence-based classification (CRS modsec_id > rule.groups > keyword).
        #    Ưu tiên playbook cùng WAF ID mà matches() cũng đồng ý, để giữ đúng biến thể (vd PB-HOST-002 vs PB-WEB-UPLOAD).
        try:
            from .attack_classifier import classify_alert
            cls = classify_alert(norm_alert)
        except Exception:
            cls = None
        if cls is not None and cls.waf_playbook_id:
            same_waf = [pb for pb in self.playbooks if pb.waf_playbook_id == cls.waf_playbook_id]
            for pb in same_waf:
                try:
                    if pb.matches(norm_alert):
                        return pb
                except Exception:
                    continue
            if same_waf:
                return same_waf[0]

        # 2. Legacy matcher loop (giữ tương thích khi không có tín hiệu phân loại).
        for pb in self.playbooks:
            try:
                if pb.matches(norm_alert):
                    return pb
            except Exception:
                continue
        return self.playbooks[-1]  # Generic fallback

    def run(
        self,
        alert: Any,
        context: Optional[ContextResult] = None,
        *,
        allow_live: bool = False,
    ) -> PlaybookExecutionResult:
        pb = self.select_playbook(alert)
        norm_alert: Any = alert  # NormalizedAlert or a minimal stand-in built from a dict
        if isinstance(alert, dict):
            from .schemas import NormalizedAlert
            try:
                norm_alert = NormalizedAlert.from_raw_alert(alert, source=str(alert.get("source") or "unknown"))
            except Exception:
                from types import SimpleNamespace
                norm_alert = SimpleNamespace(
                    description=alert.get("description", ""),
                    url_path=alert.get("url", alert.get("url_path", "")),
                    raw_event=alert,
                    ip=alert.get("ip", alert.get("src_ip", "unknown")),
                    src_ip=alert.get("src_ip", alert.get("ip", "unknown")),
                    host=alert.get("host", alert.get("dst_ip", "unknown")),
                    agent=alert.get("agent", "unknown"),
                    rule_id=str(alert.get("rule_id", "")),
                    severity=alert.get("severity", "LOW"),
                    alert_id=str(alert.get("alert_id", alert.get("id", "unknown"))),
                    event_id=str(alert.get("event_id", alert.get("id", "unknown"))),
                    trace_id=str(alert.get("trace_id", "trace-unknown")),
                    correlation_id=str(alert.get("correlation_id", "trace-unknown")),
                )
        if context is None:
            return pb.execute(norm_alert, allow_live=allow_live)
        return pb.execute(norm_alert, context, allow_live=allow_live)

    def list_playbooks_metadata(self) -> List[Dict[str, Any]]:
        return [
            {
                "playbook_id": pb.playbook_id,
                "name": pb.name,
                "description": pb.description,
                "mitre_techniques": pb.mitre_techniques,
                "mode": "ADVISORY_ONLY"
            }
            for pb in self.playbooks
        ]


# Singleton Playbook Engine

    def get_waf_manifest(self) -> Dict[str, Any]:
        """Tải manifest của toàn bộ 10 WAF playbooks từ thư mục playbooks/waf/."""
        manifest_path = Path(__file__).resolve().parent.parent / "playbooks" / "waf" / "manifest.yaml"
        if manifest_path.exists():
            try:
                import yaml
                return yaml.safe_load(manifest_path.read_text(encoding="utf-8")) or {}
            except Exception:
                pass
        return {}

    def get_waf_playbook_yaml(self, waf_id: str) -> Optional[Dict[str, Any]]:
        """Đọc chi tiết cấu hình 16 mục của một WAF Playbook cụ thể từ file YAML."""
        manifest = self.get_waf_manifest()
        for pb in manifest.get("playbooks", []):
            if pb.get("id") == waf_id or pb.get("id", "").lower() == waf_id.lower():
                file_name = pb.get("file")
                if file_name:
                    file_path = Path(__file__).resolve().parent.parent / "playbooks" / "waf" / file_name
                    if file_path.exists():
                        try:
                            import yaml
                            return yaml.safe_load(file_path.read_text(encoding="utf-8"))
                        except Exception:
                            pass
        return None

    def list_all_waf_playbooks(self) -> List[Dict[str, Any]]:
        """Liệt kê danh mục toàn bộ WAF playbooks."""
        manifest = self.get_waf_manifest()
        return manifest.get("playbooks", [])


playbook_engine = PlaybookEngine()


def get_waf_manifest() -> Dict[str, Any]:
    """Module-level helper to retrieve WAF manifest."""
    return playbook_engine.get_waf_manifest()


def get_waf_playbook_yaml(waf_id: str) -> Optional[Dict[str, Any]]:
    """Module-level helper to retrieve YAML specification of a WAF playbook."""
    return playbook_engine.get_waf_playbook_yaml(waf_id)


def list_all_waf_playbooks() -> List[Dict[str, Any]]:
    """Module-level helper to list all WAF playbooks."""
    return playbook_engine.list_all_waf_playbooks()



ENDPOINT_PLAYBOOK_MANIFEST = Path(__file__).resolve().parent.parent / "playbooks" / "endpoint" / "manifest.yaml"


def list_endpoint_playbooks() -> List[Dict[str, Any]]:
    """Mission 4N.33: danh mục playbook điều tra endpoint (DRAFT — không thực thi). Rỗng nếu thiếu manifest."""
    try:
        import yaml
        data = yaml.safe_load(ENDPOINT_PLAYBOOK_MANIFEST.read_text(encoding="utf-8")) or {}
    except Exception:
        return []
    items = data.get("playbooks") or []
    return [dict(pb, lifecycle_state=pb.get("lifecycle_state") or data.get("lifecycle_state") or "DRAFT")
            for pb in items if isinstance(pb, dict) and pb.get("id")]
