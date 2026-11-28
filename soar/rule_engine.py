"""
soar/rule_engine.py
Context-Aware Deterministic SOAR Decision Engine with Response Safety Hardening.

Features:
- Structured Windows Sysmon, Security Event, and WAF telemetry evaluation.
- Context-aware process analysis: parent process, command-line arguments, execution context.
- Elimination of blind rule-level inheritance (calibrated Rule 92213, 60154, 92057).
- Elimination of greedy raw-text regex false positives on legitimate administrative tools.
- Detection of SIEM active response scripts and PowerShell execution policy probes.
- Stateful sliding-window brute-force authentication correlation (Rule 100200 & 100201).
- Clear conceptual separation: Detection Verdict, Confidence, Severity, Risk Score, Response Class.
- Human-in-the-loop safety: Destructive containment actions require authorized approval.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import logging
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .correlation import brute_force_correlator
from .schemas import NormalizedAlert

logger = logging.getLogger("soar.rule_engine")

# RFC 1918 Enterprise Private Networks (Not including documentation TEST-NETs)
RFC1918_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)

# Common Web and Host Attack Signature Patterns (Specific signatures, not generic executables)
PATTERNS_WEBSHELL = [
    re.compile(r'(?i)\b(c99|r57|wso|b374k|web_shell|eval\s*\(\s*base64_decode)\b'),
    re.compile(r'(?i)\b(nc\s+-e|ncat\s+-e|bash\s+-i\s+>&|python\s+-c\s+.*socket)\b'),
]

PATTERNS_CRED_DUMP = [
    re.compile(r'(?i)\b(sekurlsa::logonpasswords|mimikatz|procdump.*lsass|comsvcs.*minidump)\b'),
]

PATTERNS_LFI_RFI = [
    re.compile(r'(?i)(\.\./|\.\.\\)'),
    re.compile(r'(?i)(/etc/passwd|/etc/shadow|boot\.ini|win\.ini|windows/system32)'),
    re.compile(r'(?i)(php://filter|php://input|data://text/plain|expect://)'),
]

PATTERNS_SQLI = [
    re.compile(r'(?i)\b(union\s+select|select\s+.*\s+from|insert\s+into|drop\s+table)\b'),
    re.compile(r'(?i)[\'"]\s*(or|and)\s*[\'"]?\d+[\'"]?\s*=\s*[\'"]?\d+'),
    re.compile(r'(?i)\b(sleep\s*\(\s*\d+\s*\)|benchmark\s*\(\s*\d+)\b'),
]

PATTERNS_CMDI = [
    re.compile(r'(?i)(;\s*(cat|ls|id|whoami|ping|curl|wget)\b)'),
    re.compile(r'(?i)(\|\s*(cat|ls|id|whoami|bash|sh)\b)'),
    re.compile(r'(?i)(&&\s*(whoami|id|cat|echo)\b)'),
]

PATTERNS_XSS = [
    re.compile(r'(?i)(<script\b[^>]*>|javascript:|alert\(|onerror\s*=|onload\s*=|<img\s+src=[^>]*onerror)'),
]

PATTERNS_BRUTE = [
    re.compile(r'(?i)(multiple\s+failed\s+logins|authentication\s+failed|password\s+spray)'),
]

# Known Web Server Process Names (for webshell parentage verification)
WEB_SERVER_PROCESSES = {
    "w3wp.exe",
    "httpd.exe",
    "nginx.exe",
    "apache.exe",
    "apache2",
    "tomcat.exe",
    "php-cgi.exe",
    "node.exe",
}

DANGEROUS_PORTS = {'4444', '4445', '1337', '9999', '31337', '5555', '6666', '7777', '8888'}


def decode_powershell_encoded_command(cmdline: str) -> Optional[str]:
    """Extracts and decodes base64 UTF-16LE payload from PowerShell command line."""
    if not cmdline:
        return None
    match = re.search(r'(?i)-(?:encodedcommand|enc|e)\s+([A-Za-z0-9+/=]+)', cmdline)
    if not match:
        return None
    b64_str = match.group(1)
    try:
        decoded_bytes = base64.b64decode(b64_str)
        # Windows PowerShell encodes commands as UTF-16LE
        decoded_text = decoded_bytes.decode("utf-16le", errors="ignore").strip()
        return decoded_text
    except Exception:
        return None


@dataclass
class RuleDecision:
    verdict: str  # "KILL", "BLOCK", "INVESTIGATE", "MONITOR"
    severity: str  # "CRITICAL", "HIGH", "MEDIUM", "LOW"
    confidence: str  # "HIGH", "MEDIUM", "LOW"
    risk_score: int  # 1 - 100
    reason: str
    target: str
    requires_approval: bool
    matched_patterns: List[str] = field(default_factory=list)
    case_template: Dict[str, Any] = field(default_factory=dict)
    thehive_case_template: Dict[str, Any] = field(default_factory=dict)
    response_class: str = "MONITOR"  # "MONITOR", "INVESTIGATE", "ESCALATE", "CONTAINMENT_PENDING_APPROVAL"
    execution_status: str = "NOT_EXECUTED"

    def __post_init__(self):
        if not self.case_template and self.thehive_case_template:
            self.case_template = dict(self.thehive_case_template)
        elif not self.thehive_case_template and self.case_template:
            self.thehive_case_template = dict(self.case_template)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "verdict": self.verdict,
            "severity": self.severity,
            "confidence": self.confidence,
            "risk_score": self.risk_score,
            "reason": self.reason,
            "target": self.target,
            "requires_approval": self.requires_approval,
            "matched_patterns": list(self.matched_patterns),
            "case_template": dict(self.case_template),
            "thehive_case_template": dict(self.thehive_case_template),
            "response_class": self.response_class,
            "execution_status": self.execution_status,
        }


class RuleEngine:
    """Context-Aware Deterministic Decision Engine for SOAR alerts (0 LLM cost)."""

    def __init__(self, allowlisted_ips: Optional[Sequence[str]] = None):
        self.allowlisted_ips = set(allowlisted_ips or [
            "127.0.0.1",
            "::1",
            "localhost",
        ])

    def is_private_or_allowlisted(self, ip_str: Optional[str]) -> bool:
        if not ip_str or ip_str.lower() in {"unknown", "n/a", "none"}:
            return False
        clean_ip = ip_str.strip()
        if clean_ip in self.allowlisted_ips:
            return True
        try:
            ip_obj = ipaddress.ip_address(clean_ip)
            if ip_obj.is_loopback:
                return True
            return any(ip_obj in net for net in RFC1918_NETWORKS)
        except ValueError:
            return False

    def evaluate(self, alert: NormalizedAlert, graph_evidence: Optional[Sequence[Any]] = None) -> RuleDecision:
        desc = (alert.description or "").lower()
        proc = (getattr(alert, "process", "") or "").lower()
        parent_proc = (getattr(alert, "parent_process", "") or "").lower()
        cmdline = (getattr(alert, "command_line", "") or "").lower()
        target_file = (getattr(alert, "target_filename", "") or "").lower()
        rule_id = str(alert.rule_id or "").strip()
        ip = alert.ip or "unknown"
        user = (alert.user or "unknown").lower()
        url = (alert.url_path or "").lower()

        raw_event = alert.raw_event if isinstance(alert.raw_event, dict) else {}
        raw_text = f"{desc} {proc} {parent_proc} {cmdline} {target_file} {url}"

        matched: List[str] = []
        rule_level = 0
        try:
            rule_level = int(str(alert.rule_level))
        except (ValueError, TypeError):
            rule_level = 0

        is_internal = self.is_private_or_allowlisted(ip)

        # ----------------------------------------------------------------------
        # Context Check 1: Wazuh Active Response Self-Activity Filtering
        # Active response scripts (win-firewall-drop.cmd, netsh WazuhAR, wazuh-agent.exe)
        # must NEVER be classified as malicious attacks.
        # ----------------------------------------------------------------------
        is_active_response = (
            "win-firewall-drop.cmd" in cmdline
            or "win-firewall-drop.cmd" in raw_text
            or "active-response/bin/win-firewall-drop.cmd" in cmdline
            or "wazuh-agent.exe" in parent_proc
            or "ossec-agent" in parent_proc
            or "wazuh-agent.exe" in proc
            or "name=wazuhar-" in cmdline
            or ("netsh.exe" in proc and "advfirewall" in cmdline and "wazuh" in cmdline)
        )
        if is_active_response:
            return RuleDecision(
                verdict="MONITOR",
                severity="LOW",
                confidence="HIGH",
                risk_score=15,
                reason="Hoạt động thực thi tự động của Wazuh Active Response (Wazuh SIEM Agent internal script).",
                target=ip if ip != "unknown" else alert.host,
                requires_approval=False,
                matched_patterns=["SIEM_ACTIVE_RESPONSE"],
                response_class="MONITOR",
                execution_status="NOT_EXECUTED",
            )

        # ----------------------------------------------------------------------
        # Context Check 2: PowerShell Execution Policy Probe (__PSScriptPolicyTest)
        # Standard benign probe created automatically by Windows PowerShell engine.
        # ----------------------------------------------------------------------
        is_policy_probe = (
            "__psscriptpolicytest_" in target_file
            or "__psscriptpolicytest_" in cmdline
            or "__psscriptpolicytest_" in raw_text
        )
        if is_policy_probe:
            return RuleDecision(
                verdict="MONITOR",
                severity="LOW",
                confidence="HIGH",
                risk_score=10,
                reason="PowerShell kiểm tra execution policy an toàn (__PSScriptPolicyTest probe file). Hoạt động nền hệ thống.",
                target=alert.host,
                requires_approval=False,
                matched_patterns=["POWERSHELL_POLICY_PROBE"],
                response_class="MONITOR",
                execution_status="NOT_EXECUTED",
            )

        # ----------------------------------------------------------------------
        # Context Check 3: Encoded PowerShell Command Inspection
        # Distinguish benign test scripts from malicious obfuscated payloads.
        # ----------------------------------------------------------------------
        decoded_cmd = decode_powershell_encoded_command(getattr(alert, "command_line", "") or "")
        is_benign_encoded_test = False
        if decoded_cmd:
            dec_lower = decoded_cmd.lower()
            if "write-output 'wazuh-lab-test'" in dec_lower and not any(
                term in dec_lower for term in ("http", "download", "webclient", "iex", "socket", "sekurlsa")
            ):
                # Benign diagnostic echo script
                is_benign_encoded_test = True

        if is_benign_encoded_test and rule_id == "92057":
            # Out-of-the-box Wazuh Rule 92057 triggered on lab test echo command
            return RuleDecision(
                verdict="INVESTIGATE",
                severity="LOW",
                confidence="HIGH",
                risk_score=25,
                reason=f"Phát hiện PowerShell encoded command chẩn đoán nội bộ ({decoded_cmd}). Không có dấu hiệu mã độc.",
                target=alert.host,
                requires_approval=False,
                matched_patterns=["POWERSHELL_DIAGNOSTIC_ECHO"],
                response_class="INVESTIGATE",
                execution_status="NOT_EXECUTED",
            )

        # ----------------------------------------------------------------------
        # Context Check 4: Wazuh Rule 92213 Calibration
        # Executable file dropped in folder commonly used by malware.
        # ----------------------------------------------------------------------
        if rule_id == "92213":
            # If not a policy probe, check if an actual executable payload was dropped
            if not is_policy_probe:
                return RuleDecision(
                    verdict="INVESTIGATE",
                    severity="MEDIUM",
                    confidence="MEDIUM",
                    risk_score=45,
                    reason=f"Tệp tạo trong thư mục Temp ({target_file or 'unknown'}). Đề xuất SOC1 kiểm tra nguồn gốc.",
                    target=alert.host,
                    requires_approval=False,
                    matched_patterns=["TEMP_FILE_DROP"],
                    response_class="INVESTIGATE",
                    execution_status="NOT_EXECUTED",
                )

        # ----------------------------------------------------------------------
        # Context Check 5: Windows User / Group Membership Changes
        # ----------------------------------------------------------------------
        if rule_id in ("60160", "60170"):
            return RuleDecision(
                verdict="MONITOR",
                severity="LOW",
                confidence="LOW",
                risk_score=20,
                reason=f"Thay đổi nhóm người dùng cục bộ ({alert.description or 'group changed'}).",
                target=alert.host,
                requires_approval=False,
                matched_patterns=["LOCAL_GROUP_CHANGE"],
                response_class="MONITOR",
                execution_status="NOT_EXECUTED",
            )

        if rule_id == "60154":
            # Administrators group changed without backdoor account indicator
            if "lab-backdoor" not in raw_text and "backdoor" not in raw_text:
                return RuleDecision(
                    verdict="INVESTIGATE",
                    severity="MEDIUM",
                    confidence="MEDIUM",
                    risk_score=40,
                    reason="Thay đổi nhóm Administrators quản trị. Cần SOC1 kiểm tra đối chiếu tài khoản thực hiện.",
                    target=alert.host,
                    requires_approval=False,
                    matched_patterns=["ADMIN_GROUP_AUDIT"],
                    response_class="INVESTIGATE",
                    execution_status="NOT_EXECUTED",
                )

        # ----------------------------------------------------------------------
        # Threat Detection Check A: Credential Dumping (Mimikatz / LSASS)
        # ----------------------------------------------------------------------
        for pattern in PATTERNS_CRED_DUMP:
            if pattern.search(raw_text) or pattern.search(cmdline):
                matched.append(f"CREDENTIAL_DUMPING:{pattern.pattern}")

        if any(m.startswith("CREDENTIAL_DUMPING") for m in matched) or rule_id == "100212":
            return RuleDecision(
                verdict="KILL",
                severity="CRITICAL",
                confidence="HIGH",
                risk_score=95,
                reason=f"Phát hiện dấu hiệu tấn công trích xuất mật khẩu LSASS/Mimikatz: {cmdline or desc}. Yêu cầu tiêu diệt tiến trình khẩn cấp.",
                target=proc or alert.host,
                requires_approval=True,
                matched_patterns=["CREDENTIAL_DUMPING:sekurlsa"],
                response_class="CONTAINMENT_PENDING_APPROVAL",
                execution_status="NOT_EXECUTED",
            )

        # ----------------------------------------------------------------------
        # Threat Detection Check B: Suspicious PowerShell Script Block / Payload Execution
        # ----------------------------------------------------------------------
        if rule_id == "100213" or "iex" in cmdline or "downloadstring" in cmdline:
            return RuleDecision(
                verdict="KILL",
                severity="CRITICAL",
                confidence="HIGH",
                risk_score=90,
                reason="Phát hiện thực thi PowerShell script block nguy hiểm (IEX / WebClient download / obfuscation). Yêu cầu cô lập.",
                target=proc or alert.host,
                requires_approval=True,
                matched_patterns=["SUSPICIOUS_SCRIPT_BLOCK"],
                response_class="CONTAINMENT_PENDING_APPROVAL",
                execution_status="NOT_EXECUTED",
            )

        # ----------------------------------------------------------------------
        # Threat Detection Check C: Command Shell Chaining to Encoded PowerShell (Rule 100210)
        # ----------------------------------------------------------------------
        if rule_id == "100210" or ("cmd.exe" in parent_proc and "powershell.exe" in proc and ("-enc" in cmdline or "-e" in cmdline)):
            return RuleDecision(
                verdict="KILL",
                severity="CRITICAL",
                confidence="HIGH",
                risk_score=90,
                reason="Phát hiện tiến trình Command Shell (cmd.exe) kích hoạt PowerShell chạy EncodedCommand. Hành vi che giấu mã lệnh.",
                target=proc or alert.host,
                requires_approval=True,
                matched_patterns=["CMD_SPAWNED_ENCODED_POWERSHELL"],
                response_class="CONTAINMENT_PENDING_APPROVAL",
                execution_status="NOT_EXECUTED",
            )

        # ----------------------------------------------------------------------
        # Threat Detection Check D: Account Tampering & Backdoor Creation (Rule 100211, 100202, 100203)
        # ----------------------------------------------------------------------
        if rule_id in ("100211", "100202", "100203", "60109", "60110", "60111"):
            if "lab-backdoor" in raw_text or "lab-backdoor" in cmdline or "/add" in cmdline:
                is_admin_escalation = "administrators" in cmdline or rule_id == "100203"
                return RuleDecision(
                    verdict="KILL" if "/add" in cmdline else "INVESTIGATE",
                    severity="CRITICAL" if is_admin_escalation else "HIGH",
                    confidence="HIGH",
                    risk_score=90 if is_admin_escalation else 80,
                    reason=f"Phát hiện hành vi thao túng tài khoản backdoor ({cmdline or desc}). Khởi tạo Hồ sơ Sự cố L1 và đề xuất ngăn chặn.",
                    target=proc or alert.host,
                    requires_approval=True,
                    matched_patterns=["BACKDOOR_ACCOUNT_TAMPERING"],
                    response_class="CONTAINMENT_PENDING_APPROVAL",
                    execution_status="NOT_EXECUTED",
                )

        # ----------------------------------------------------------------------
        # Threat Detection Check E: Authentication & Brute-Force Correlation (Rule 100200 & 100201)
        # ----------------------------------------------------------------------
        if rule_id in ("100200", "100201"):
            is_confirmed = (rule_id == "100201")
            eid = getattr(alert, "event_id", "") or ""
            aid = getattr(alert, "alert_id", "") or ""
            ev_key = f"{eid}:{aid}" if (eid and aid) else (eid or aid or None)
            corr = brute_force_correlator.record_failed_attempt(
                source_ip=ip,
                target_user=alert.user,
                timestamp=alert.timestamp,
                is_external_confirmed=is_confirmed,
                event_id=ev_key,
            )
            if corr.is_brute_force:
                return RuleDecision(
                    verdict="BLOCK",
                    severity="HIGH",
                    confidence="HIGH",
                    risk_score=85,
                    reason=corr.explanation,
                    target=ip,
                    requires_approval=True,
                    matched_patterns=["BRUTE_FORCE_THRESHOLD_BREACHED"],
                    response_class="CONTAINMENT_PENDING_APPROVAL",
                    execution_status="NOT_EXECUTED",
                )
            else:
                return RuleDecision(
                    verdict="MONITOR",
                    severity="LOW",
                    confidence="MEDIUM",
                    risk_score=30,
                    reason=corr.explanation,
                    target=ip,
                    requires_approval=False,
                    matched_patterns=["AUTH_FAILURE_SUB_THRESHOLD"],
                    response_class="MONITOR",
                    execution_status="NOT_EXECUTED",
                )

        # ----------------------------------------------------------------------
        # Threat Detection Check F: Web Attacks (SQLi, CMDi, XSS, Path Traversal)
        # ----------------------------------------------------------------------
        for pattern in PATTERNS_WEBSHELL:
            if pattern.search(raw_text):
                matched.append(f"KILL_SIGNATURE:{pattern.pattern}")

        for pattern in PATTERNS_LFI_RFI:
            if pattern.search(url) or pattern.search(desc):
                matched.append(f"PATH_TRAVERSAL:{pattern.pattern}")

        for pattern in PATTERNS_SQLI:
            if pattern.search(url) or pattern.search(desc):
                matched.append(f"SQL_INJECTION:{pattern.pattern}")

        for pattern in PATTERNS_CMDI:
            if pattern.search(url) or pattern.search(desc) or pattern.search(raw_text):
                matched.append(f"COMMAND_INJECTION:{pattern.pattern}")

        for pattern in PATTERNS_XSS:
            if pattern.search(url) or pattern.search(desc) or pattern.search(raw_text):
                matched.append(f"XSS_SIGNATURE:{pattern.pattern}")

        for pattern in PATTERNS_BRUTE:
            if pattern.search(desc) or pattern.search(raw_text):
                matched.append(f"BRUTE_FORCE:{pattern.pattern}")

        if graph_evidence:
            for ev in graph_evidence:
                val = str(getattr(ev, 'entity_value', '') or '').strip()
                if val in DANGEROUS_PORTS:
                    matched.append(f"GRAPH_DANGEROUS_PORT:{val}")

        # Webshell process execution check (Web server spawning shell)
        is_webshell_parent = any(web_proc in parent_proc for web_proc in WEB_SERVER_PROCESSES)
        is_shell_proc = proc in {"cmd.exe", "powershell.exe", "sh", "bash"}
        is_explicit_suspicious_shell = is_shell_proc and ("suspicious process" in desc or is_webshell_parent)

        if any(m.startswith("KILL_SIGNATURE") for m in matched) or is_explicit_suspicious_shell:
            verdict = "KILL"
            severity = "CRITICAL"
            confidence = "HIGH"
            risk_score = 95
            reason = f"Phát hiện tiến trình spawn shell/backdoor ({proc or 'web shell'}). Yêu cầu tiêu diệt tiến trình khẩn cấp."
            target = proc or alert.host
            requires_approval = True
            response_class = "CONTAINMENT_PENDING_APPROVAL"

        # BLOCK check (External web attack)
        elif matched and not is_internal:
            verdict = "BLOCK"
            severity = "CRITICAL" if rule_level >= 12 else "HIGH"
            confidence = "HIGH" if matched else "MEDIUM"
            risk_score = 85
            match_summary = ", ".join(m.split(":")[0] for m in matched)
            reason = f"Tấn công web từ IP bên ngoài ({ip}) phù hợp dấu hiệu: {match_summary}. Đề xuất chặn IP tại WAF/Firewall."
            target = ip
            requires_approval = True
            response_class = "CONTAINMENT_PENDING_APPROVAL"

        # Internal / Moderate threat -> ESCALATE TO SOC1 L1 CASE INVESTIGATION
        elif matched or rule_level >= 8:
            verdict = "INVESTIGATE"
            severity = "HIGH" if (rule_level >= 10 or matched) else "MEDIUM"
            confidence = "HIGH" if matched else "MEDIUM"
            risk_score = 65
            if is_internal and matched:
                reason = f"Phát hiện dấu hiệu tấn công từ IP nội bộ ({ip}). Không chặn tự động; khởi tạo Hồ sơ Sự cố L1 để SOC1 điều tra máy bị chiếm quyền (compromised host) và thẩm tra bằng chứng GraphRAG."
            else:
                reason = f"Sự kiện bất thường (Rule {alert.rule_id}, Level {rule_level}). Khởi tạo Hồ sơ Sự cố L1 để SOC1 phân tích và xử lý trực tiếp."
            target = ip if ip != 'unknown' else alert.host
            requires_approval = True
            response_class = "INVESTIGATE"

        # Low level -> MONITOR
        else:
            verdict = "MONITOR"
            severity = "LOW"
            confidence = "LOW"
            risk_score = 25
            reason = f"Cảnh báo mức thấp (Rule level {rule_level}). Chỉ ghi nhận log giám sát."
            target = ip if ip != 'unknown' else alert.host
            requires_approval = False
            response_class = "MONITOR"

        # Build TheHive Case Template
        case_template = {
            "title": f"[SOAR-{verdict}] {alert.description or 'Security Event'} ({target})",
            "description": f"Phát hiện bởi Wazuh Rule {alert.rule_id} (Level {rule_level}) tại host {alert.host}. Lý do: {reason}",
            "severity": 3 if severity in ("CRITICAL", "HIGH") else 2 if severity == "MEDIUM" else 1,
            "tags": ["soar-agent", f"rule-{alert.rule_id}", verdict.lower(), severity.lower()],
            "source": "Wazuh SOAR Agent",
            "sourceRef": alert.alert_id,
            "observables": [
                {"dataType": "ip", "data": ip} if ip and ip != "unknown" else None,
                {"dataType": "hostname", "data": alert.host} if alert.host and alert.host != "unknown" else None,
            ],
        }
        case_template["observables"] = [obs for obs in case_template["observables"] if obs]

        return RuleDecision(
            verdict=verdict,
            severity=severity,
            confidence=confidence,
            risk_score=risk_score,
            reason=reason,
            target=target,
            requires_approval=requires_approval,
            matched_patterns=matched,
            thehive_case_template=case_template,
            response_class=response_class,
            execution_status="NOT_EXECUTED",
        )
