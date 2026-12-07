"""
soar/attack_classifier.py
Bộ phân loại tấn công Web/WAF dựa trên bằng chứng (evidence-based), dùng chung cho
PlaybookEngine, KnowledgeRetriever, AIAnalyst offline và Hybrid RAG.

Thứ tự ưu tiên tín hiệu (mạnh → yếu):
  1. ``data.modsec_id`` theo dải rule OWASP CRS (942xxx SQLi, 941xxx XSS, ...).
  2. ``rule.groups`` của Wazuh (sqli, xss, rce, lfi, scanner, ...).
  3. Từ khóa trong URL / description / process (fallback heuristic).

Nguyên tắc: không bao giờ "đoán" khi không có tín hiệu — trả ``attack_type="unknown"``
và ``waf_playbook_id=""`` để tầng trên báo ``INSUFFICIENT_EVIDENCE``.
``match_strength`` là thang heuristic thứ tự (strong/medium/weak), KHÔNG phải xác suất.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Tuple

# attack_type -> WAF playbook trong playbooks/waf/manifest.yaml
ATTACK_TO_WAF_PLAYBOOK: Dict[str, str] = {
    "sqli": "WAF-001",
    "xss": "WAF-002",
    "command_injection": "WAF-003",
    "lfi": "WAF-004",
    "http_flood": "WAF-005",
    "directory_traversal": "WAF-006",
    "webshell": "WAF-007",
    "file_upload": "WAF-007",
    "scanner": "WAF-008",
    "brute_force": "WAF-009",
    "waf_evasion": "WAF-010",
}

# Dải rule OWASP CRS v3/v4 (3 chữ số đầu của rule id) -> attack_type.
# 949xxx/959xxx/980xxx là rule tổng hợp điểm anomaly — không mang lớp tấn công.
CRS_RANGE_TO_ATTACK: Dict[str, str] = {
    "913": "scanner",
    "930": "lfi",
    "931": "lfi",  # RFI — xử lý cùng playbook file-inclusion
    "932": "command_injection",
    "933": "command_injection",  # PHP injection -> thực thi mã
    "941": "xss",
    "942": "sqli",
}
CRS_AGGREGATE_RANGES = {"949", "959", "980"}

GROUP_TO_ATTACK: Dict[str, str] = {
    "sqli": "sqli", "sql_injection": "sqli",
    "xss": "xss",
    "rce": "command_injection", "command_injection": "command_injection", "command_execution": "command_injection",
    "lfi": "lfi", "rfi": "lfi", "path_traversal": "lfi", "local_file_inclusion": "lfi",
    "directory_traversal": "directory_traversal",
    "scanner": "scanner", "recon": "scanner", "web_scan": "scanner",
    "authentication_failed": "brute_force", "authentication_failures": "brute_force", "brute_force": "brute_force",
    "win_logon_failure": "brute_force", "windows_logon_failure": "brute_force", "logon_failure": "brute_force",
    "win_execution": "command_injection", "windows_execution": "command_injection", "powershell": "command_injection",
    "webshell": "webshell",
    "file_upload": "file_upload",
    "dos": "http_flood", "flood": "http_flood", "rate_limit": "http_flood",
    "evasion": "waf_evasion", "waf_evasion": "waf_evasion",
}

MITRE_TECHNIQUE_TO_ATTACK: Dict[str, Tuple[str, str]] = {
    "T1110": ("brute_force", "strong"),
    "T1059": ("command_injection", "strong"),
    "T1046": ("scanner", "medium"),
    "T1071": ("command_injection", "medium"),
    "T1078": ("brute_force", "weak"),
}

# (attack_type, keywords, fields) — thứ tự quan trọng: tín hiệu đặc thù hơn đứng trước.
KEYWORD_RULES: List[Tuple[str, Tuple[str, ...], Tuple[str, ...]]] = [
    ("webshell", ("shell.php", "b374k", "c99.php", "webshell"), ("url", "desc", "process")),
    ("command_injection", (";cat", "; cat", "| cat", ";id", "&& whoami", "| whoami", "; ping", ";ping",
                           "command injection", "remote command execution", "powershell", "script block", "encodedcommand"), ("url", "desc")),
    ("sqli", ("union select", "union+select", "union%20select", "drop table", "or '1'='1", "or%20%271%27=%271",
              "%27%20or%20", "' or 1=1", "sql injection", "sqli"), ("url", "desc")),
    ("xss", ("<script", "%3cscript", "onerror=", "onload=", "javascript:", "cross-site scripting", "xss"), ("url", "desc")),
    ("lfi", ("../", "..\\", "..%2f", "%2e%2e", "/etc/passwd", "win.ini", "boot.ini", "path traversal",
             "local file inclusion", "lfi"), ("url", "desc")),
    ("scanner", ("nikto", "sqlmap", "nmap", "acunetix", "dirbuster", "security scanner", "scanner"), ("url", "desc", "ua")),
    ("http_flood", ("http flood", "rate limit exceeded", "flood", "ddos"), ("desc",)),
    ("brute_force", ("brute force", "brute-force", "failed login", "failed logon", "authentication failed",
                     "authentication failure", "logon failure", "logontype 3", "password spray"), ("desc",)),
    ("waf_evasion", ("waf evasion", "waf bypass", "obfuscat"), ("desc",)),
]

STRENGTH_ORDER = {"strong": 3, "medium": 2, "weak": 1, "none": 0}

# SQLI-02 (2026-12-07): SQL injection syntax in the decoded request itself is the strongest web evidence. Live alerts
# of Wazuh rule 31151 ("multiple web server 400 error codes", groups web_scan/recon) carried sqlmap payloads such as
# `id=1 AND 9509=3454` or `(SELECT (CASE WHEN (7767=2744) ...`, yet were triaged as reconnaissance (WAF-008) because the
# keyword list missed them (it read the URL still percent-encoded) and a strong group outranks a keyword.
SQLI_PAYLOAD_PATTERNS: Tuple[Tuple[str, str], ...] = (
    ("boolean_tautology", r"(?:'|\"|\)|\b)\s*(?:and|or|&&|\|\|)\s+'?\d+'?\s*(?:=|<>|!=|>|<)\s*'?\d+'?"),
    ("string_tautology", r"'\s*(?:and|or)\s+'[^']*'\s*=\s*'"),
    ("union_select", r"\bunion(?:\s+all)?\s+select\b"),
    ("subquery_case", r"\(\s*select\s+[\s\S]{0,80}?\b(?:case\s+when|from|chr\(|char\(|concat)"),
    ("time_based", r"\b(?:sleep|pg_sleep|benchmark)\s*\(|\bwaitfor\s+delay\b|\bdbms_pipe\.receive_message\b"),
    ("error_based", r"\b(?:extractvalue|updatexml|exp)\s*\(|\bconvert\s*\(\s*int\b"),
    ("stacked_query", r";\s*(?:select|drop|insert|update|delete|exec|declare)\b"),
    ("comment_terminator", r"(?:'|\d)\s*(?:--|#|/\*)"),
    ("schema_probe", r"\binformation_schema\b|\bsysobjects\b|\bpg_catalog\b|@@version\b"),
)
_SQLI_RE = [(name, re.compile(rx, re.IGNORECASE)) for name, rx in SQLI_PAYLOAD_PATTERNS]

# One canonical, human-readable name per attack class: the label stored on the recommendation and grouped by the
# console. Before, the free-text label chosen by Gemini was stored (`sql_injection`, `sql_injection_scan`,
# `vulnerability_scanning`, ...), so one attack class showed up as several groups.
ATTACK_DISPLAY_NAME: Dict[str, str] = {
    "sqli": "sql injection", "xss": "cross-site scripting", "command_injection": "command injection",
    "lfi": "file inclusion", "http_flood": "http flood", "directory_traversal": "directory traversal",
    "webshell": "webshell", "file_upload": "malicious file upload", "scanner": "web vulnerability scanning",
    "brute_force": "brute force", "waf_evasion": "waf evasion", "script_execution": "script execution",
}


def sqli_payload_signature(url: str) -> str:
    """Name of the first SQL injection syntax found in the percent-decoded URL/query, or "" when none."""
    if not url:
        return ""
    from urllib.parse import unquote_plus
    text = unquote_plus(unquote_plus(url))  # sqlmap often double-encodes
    query = text.split("?", 1)[1] if "?" in text else text
    for name, rx in _SQLI_RE:
        if rx.search(query):
            return name
    return ""


@dataclass
class ClassificationSignal:
    signal: str        # "crs_rule_range" | "wazuh_rule_group" | "keyword" | "aggregate_rule" | "http_success"
    field: str         # trường log nguồn, ví dụ "data.modsec_id"
    value: str         # giá trị quan sát được trong log
    attack_type: str   # lớp tấn công mà tín hiệu chỉ ra ("" nếu chỉ là ngữ cảnh)
    strength: str      # "strong" | "medium" | "weak"

    def to_dict(self) -> Dict[str, Any]:
        return {"signal": self.signal, "field": self.field, "value": self.value,
                "attack_type": self.attack_type, "strength": self.strength}


@dataclass
class AttackClassification:
    attack_type: str
    waf_playbook_id: str
    match_strength: str
    signals: List[ClassificationSignal] = field(default_factory=list)
    alert_mitre_ids: List[str] = field(default_factory=list)
    conflicts: List[str] = field(default_factory=list)
    attack_succeeded: bool = False
    # Miền của alert (Mission 4N.33): "web" | "endpoint" | "unknown". Playbook WAF chỉ áp dụng cho miền web.
    domain: str = "unknown"
    # KB-LAB-01: MITRE IDs of the partner's detection contract for a lab rule Wazuh tagged none — retrieval anchors
    # (curated contract knowledge), never MITRE observed in the telemetry. Filled by HybridRAGRetriever.gather.
    contract_mitre_ids: List[str] = field(default_factory=list)

    @property
    def is_known(self) -> bool:
        return self.attack_type != "unknown"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "attack_type": self.attack_type,
            "waf_playbook_id": self.waf_playbook_id,
            "match_strength": self.match_strength,
            "signals": [s.to_dict() for s in self.signals],
            "alert_mitre_ids": list(self.alert_mitre_ids),
            "contract_mitre_ids": list(self.contract_mitre_ids),
            "conflicts": list(self.conflicts),
            "attack_succeeded": self.attack_succeeded,
            "domain": self.domain,
        }


def _get(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _raw_event(alert: Any) -> Dict[str, Any]:
    raw = _get(alert, "raw_event")
    if isinstance(raw, dict) and raw:
        return raw
    orig = _get(alert, "original_source")
    if isinstance(orig, dict) and orig:
        return orig
    return alert if isinstance(alert, dict) else {}


def extract_alert_mitre_ids(alert: Any) -> List[str]:
    """MITRE IDs được chính Wazuh gắn vào rule (bằng chứng từ log, không phải suy luận)."""
    raw = _raw_event(alert)
    rule = raw.get("rule") if isinstance(raw.get("rule"), dict) else {}
    mitre = rule.get("mitre") if isinstance(rule.get("mitre"), dict) else {}
    ids = mitre.get("id") or []
    if isinstance(ids, str):
        ids = [ids]
    return [str(i).strip() for i in ids if str(i).strip()]


def lab_contract_mitre_ids(alert: Any) -> List[str]:
    """KB-LAB-01: MITRE IDs that the partner's detection contract (playbooks/lab/detection_catalog.yaml, ADR-42) assigns
    to a lab rule. The lab rules carry no `rule.mitre` (S8 100304/100305 on 2026-12-07), so without this the graph
    channel had nothing to look up. Curated contract knowledge: used only as retrieval anchors, never reported as
    MITRE observed in the telemetry (that stays `extract_alert_mitre_ids`)."""
    try:
        from .detection_catalog import match_detection
        det = match_detection(alert)
    except Exception:
        return []
    return [str(t).strip() for t in (det.mitre if det else []) if str(t).strip()]


def retrieval_mitre_anchors(alert: Any) -> List[str]:
    """Wazuh-tagged MITRE IDs, or the lab contract's IDs when Wazuh tagged none."""
    return extract_alert_mitre_ids(alert) or lab_contract_mitre_ids(alert)


WEB_DECODERS = {"modsecurity", "web-accesslog", "apache-errorlog", "apache-accesslog", "nginx-errorlog", "nginx-accesslog"}
WEB_GROUPS = {"web", "accesslog", "modsecurity", "waf", "web_scan", "sqli", "xss"}
ENDPOINT_DECODERS = {"windows_eventchannel", "sysmon", "auditd", "syscheck", "ossec", "rootcheck", "sca"}
ENDPOINT_GROUPS = {"windows", "sysmon", "sysmon_eid1_detections", "windows_security", "authentication_success",
                   "group_changed", "adduser", "account_changed", "syscheck", "audit", "pam", "sshd"}

# Lớp tấn công "web" bị gán nhầm cho alert endpoint (vd. Sysmon T1059 "PowerShell spawned cmd") được đổi tên theo
# đúng miền endpoint; KHÔNG trả về playbook WAF (Mission 4N.33 — trước đây Wazuh active-response bị gán WAF-003 RCE).
ENDPOINT_ATTACK_RENAME: Dict[str, str] = {
    "command_injection": "script_execution",
    "webshell": "script_execution",
}


def detect_alert_domain(alert: Any) -> str:
    """Xác định miền telemetry từ cấu trúc alert (không dựa vào nội dung do attacker kiểm soát)."""
    raw = _raw_event(alert)
    data = raw.get("data") if isinstance(raw.get("data"), dict) else {}
    rule = raw.get("rule") if isinstance(raw.get("rule"), dict) else {}
    decoder = raw.get("decoder") if isinstance(raw.get("decoder"), dict) else {}
    dec_name = str(decoder.get("name") or decoder.get("parent") or "").lower()
    groups = rule.get("groups") or []
    if isinstance(groups, str):
        groups = [groups]
    groups_l = {str(g).strip().lower() for g in groups}
    web_markers = bool(
        data.get("modsec_id") or data.get("url") or data.get("url_path") or data.get("http_method")
        or _get(alert, "url_path") or _get(alert, "http_method")
    )
    if web_markers or dec_name in WEB_DECODERS or (groups_l & WEB_GROUPS):
        return "web"
    if (isinstance(data.get("win"), dict) or dec_name in ENDPOINT_DECODERS or (groups_l & ENDPOINT_GROUPS)
            or str(_get(alert, "source_type") or "").lower() in {"sysmon", "windows", "windows_security", "edr", "endpoint"}):
        return "endpoint"
    return "unknown"


def classify_alert(alert: Any) -> AttackClassification:
    result = _classify_alert_signals(alert)
    result.domain = detect_alert_domain(alert)
    if result.domain == "endpoint" and result.is_known:
        renamed = ENDPOINT_ATTACK_RENAME.get(result.attack_type)
        if renamed:
            result.conflicts.append(
                f"Lớp '{result.attack_type}' (web) không áp dụng cho alert endpoint; dùng '{renamed}'.")
            result.attack_type = renamed
        if result.waf_playbook_id:
            result.conflicts.append(
                f"Playbook WAF {result.waf_playbook_id} chỉ áp dụng cho alert web/WAF; alert endpoint không được gán playbook WAF.")
            result.waf_playbook_id = ""
    return result


def _classify_alert_signals(alert: Any) -> AttackClassification:
    raw = _raw_event(alert)
    rule = raw.get("rule") if isinstance(raw.get("rule"), dict) else {}
    data = raw.get("data") if isinstance(raw.get("data"), dict) else {}

    signals: List[ClassificationSignal] = []

    # 1. CRS rule range
    modsec_id = str(data.get("modsec_id") or "").strip()
    if modsec_id[:3].isdigit():
        prefix = modsec_id[:3]
        if prefix in CRS_RANGE_TO_ATTACK:
            signals.append(ClassificationSignal("crs_rule_range", "data.modsec_id", modsec_id,
                                                CRS_RANGE_TO_ATTACK[prefix], "strong"))
        elif prefix in CRS_AGGREGATE_RANGES:
            signals.append(ClassificationSignal("aggregate_rule", "data.modsec_id", modsec_id, "", "weak"))

    # 1b. SQLI-02: SQL injection syntax in the decoded request — evidence from the request itself, listed before the
    # rule groups so it wins a tie with an aggregate "scan/recon" group of equal strength.
    raw_url = str(_get(alert, "url_path") or data.get("url") or data.get("url_path") or "")
    sqli_sig = sqli_payload_signature(raw_url)
    if sqli_sig:
        signals.append(ClassificationSignal("request_payload", "data.url", sqli_sig, "sqli", "strong"))

    # 2. Wazuh rule groups
    groups = rule.get("groups") or []
    if isinstance(groups, str):
        groups = [groups]
    for g in groups:
        key = str(g).strip().lower()
        if key in GROUP_TO_ATTACK:
            signals.append(ClassificationSignal("wazuh_rule_group", "rule.groups", key, GROUP_TO_ATTACK[key], "strong"))
        elif key in {"correlation", "blocked"}:
            signals.append(ClassificationSignal("aggregate_rule", "rule.groups", key, "", "weak"))

    # 3. Keyword heuristics
    from urllib.parse import unquote_plus
    texts = {
        "url": unquote_plus(raw_url).lower(),
        "desc": str(_get(alert, "description") or rule.get("description") or "").lower(),
        "process": str(_get(alert, "process") or "").lower(),
        "ua": str(_get(alert, "user_agent") or data.get("user_agent") or "").lower(),
    }
    field_names = {"url": "data.url", "desc": "rule.description", "process": "process", "ua": "user_agent"}
    for attack_type, keywords, fields in KEYWORD_RULES:
        hit = next(((f, k) for f in fields for k in keywords if k in texts.get(f, "")), None)
        if hit:
            signals.append(ClassificationSignal("keyword", field_names[hit[0]], hit[1], attack_type, "medium"))

    # 4. MITRE ATT&CK technique signals
    mitre_ids = extract_alert_mitre_ids(alert)
    for tid in mitre_ids:
        prefix = tid.split(".")[0].upper()
        if prefix in MITRE_TECHNIQUE_TO_ATTACK:
            attack_type, strength = MITRE_TECHNIQUE_TO_ATTACK[prefix]
            signals.append(ClassificationSignal(
                "mitre_technique", "rule.mitre.id", tid,
                attack_type, strength
            ))

    # Attack returned HTTP 200 => có thể đã lọt qua WAF
    status = str(_get(alert, "http_status") or data.get("id") or data.get("status") or "")
    attack_succeeded = status == "200" and any(s.attack_type for s in signals)
    if attack_succeeded:
        signals.append(ClassificationSignal("http_success", "data.id/status", status, "", "medium"))

    # Chọn lớp tấn công: mạnh nhất thắng; trong cùng mức, tín hiệu xuất hiện trước thắng.
    typed = [s for s in signals if s.attack_type]
    if not typed:
        return AttackClassification("unknown", "", "none", signals, extract_alert_mitre_ids(alert), [], False)

    best = max(typed, key=lambda s: STRENGTH_ORDER[s.strength])
    strong_types = {s.attack_type for s in typed if s.strength == best.strength}
    conflicts: List[str] = []
    if len(strong_types) > 1:
        conflicts.append(
            f"Nhiều tín hiệu cùng mức '{best.strength}' chỉ ra lớp khác nhau: {sorted(strong_types)}; chọn '{best.attack_type}' theo thứ tự ưu tiên trường."
        )
    weaker = {s.attack_type for s in typed if STRENGTH_ORDER[s.strength] < STRENGTH_ORDER[best.strength]} - {best.attack_type}
    if weaker:
        conflicts.append(
            f"Tín hiệu yếu hơn gợi ý {sorted(weaker)} nhưng bị ghi đè bởi {best.signal}={best.value}."
        )

    return AttackClassification(
        attack_type=best.attack_type,
        waf_playbook_id=ATTACK_TO_WAF_PLAYBOOK.get(best.attack_type, ""),
        match_strength=best.strength,
        signals=signals,
        alert_mitre_ids=extract_alert_mitre_ids(alert),
        conflicts=conflicts,
        attack_succeeded=attack_succeeded,
    )
