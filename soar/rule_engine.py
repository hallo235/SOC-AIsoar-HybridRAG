from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence

from .schemas import NormalizedAlert


# RFC 1918 Enterprise Private Networks (Not including documentation TEST-NETs)
RFC1918_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)

# Common Web and Host Attack Signature Patterns
PATTERNS_KILL = [
    re.compile(r'(?i)\b(cmd\.exe|powershell\.exe|/bin/sh|/bin/bash)\b'),
    re.compile(r'(?i)\b(c99|r57|wso|b374k|web_shell|eval\s*\(\s*base64_decode)\b'),
    re.compile(r'(?i)\b(nc\s+-e|ncat\s+-e|bash\s+-i\s+>&|python\s+-c\s+.*socket)\b'),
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
    re.compile(r'(?i)(multiple\s+failed\s+logins|authentication\s+failed|brute\s*force|password\s+spray)'),
]

DANGEROUS_PORTS = {'4444', '4445', '1337', '9999', '31337', '5555', '6666', '7777', '8888'}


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
        }


class RuleEngine:
    """Deterministic Decision Engine for SOAR alerts (0 LLM cost)."""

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
        proc = (alert.process or "").lower()
        url = (alert.url_path or "").lower()
        ip = alert.ip or "unknown"
        raw_text = f"{desc} {proc} {url} {alert.raw_event}"

        matched: List[str] = []
        rule_level = 0
        try:
            rule_level = int(str(alert.rule_level))
        except (ValueError, TypeError):
            rule_level = 0

        # Check KILL criteria (shell execution or webshell backdoor)
        for pattern in PATTERNS_KILL:
            if pattern.search(raw_text):
                matched.append(f"KILL_SIGNATURE:{pattern.pattern}")

        # Check LFI / Path traversal
        for pattern in PATTERNS_LFI_RFI:
            if pattern.search(url) or pattern.search(desc):
                matched.append(f"PATH_TRAVERSAL:{pattern.pattern}")

        # Check SQL Injection
        for pattern in PATTERNS_SQLI:
            if pattern.search(url) or pattern.search(desc):
                matched.append(f"SQL_INJECTION:{pattern.pattern}")

        # Check Command Injection
        for pattern in PATTERNS_CMDI:
            if pattern.search(url) or pattern.search(desc) or pattern.search(raw_text):
                matched.append(f"COMMAND_INJECTION:{pattern.pattern}")

        # Check XSS
        for pattern in PATTERNS_XSS:
            if pattern.search(url) or pattern.search(desc) or pattern.search(raw_text):
                matched.append(f"XSS_SIGNATURE:{pattern.pattern}")

        # Check Brute Force
        for pattern in PATTERNS_BRUTE:
            if pattern.search(desc) or pattern.search(raw_text):
                matched.append(f"BRUTE_FORCE:{pattern.pattern}")

        # Check graph evidence for dangerous ports or malicious relationships
        if graph_evidence:
            for ev in graph_evidence:
                val = str(getattr(ev, 'entity_value', '') or '').strip()
                if val in DANGEROUS_PORTS:
                    matched.append(f"GRAPH_DANGEROUS_PORT:{val}")

        is_internal = self.is_private_or_allowlisted(ip)

        # Decision Logic:
        # 1. KILL check
        if any(m.startswith("KILL_SIGNATURE") for m in matched) or (proc in {"cmd.exe", "powershell.exe", "sh", "bash"} and rule_level >= 10):
            verdict = "KILL"
            severity = "CRITICAL"
            confidence = "HIGH"
            risk_score = 95
            reason = f"Phát hiện tiến trình spawn shell/backdoor ({proc or 'web shell'}). Yêu cầu tiêu diệt tiến trình khẩn cấp."
            target = proc or alert.host
            requires_approval = True

        # 2. BLOCK check (External high-severity attack)
        elif (matched or rule_level >= 10) and not is_internal:
            verdict = "BLOCK"
            severity = "CRITICAL" if rule_level >= 12 else "HIGH"
            confidence = "HIGH" if matched else "MEDIUM"
            risk_score = 85 if matched else 75
            match_summary = ", ".join(m.split(":")[0] for m in matched) or "Wazuh rule level cao"
            reason = f"Tấn công web từ IP bên ngoài ({ip}) phù hợp dấu hiệu: {match_summary}. Đề xuất chặn IP tại WAF/Firewall."
            target = ip
            requires_approval = True

        # 3. Internal / Complex / Moderate threat -> ESCALATE TO SOC1 L1 CASE INVESTIGATION
        elif rule_level >= 6 or matched or (is_internal and rule_level >= 8):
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

        # 4. Low level -> MONITOR
        else:
            verdict = "MONITOR"
            severity = "LOW"
            confidence = "LOW"
            risk_score = 25
            reason = f"Cảnh báo mức thấp (Rule level {rule_level}). Chỉ ghi nhận log giám sát."
            target = ip
            requires_approval = False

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
        )
