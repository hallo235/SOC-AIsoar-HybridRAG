"""
soar/knowledge_retriever.py
Lớp truy xuất tri thức an ninh từ Neo4j Knowledge Graph (GraphRAG Layer).
Thiết kế theo các nguyên tắc an toàn:
1. Truy vấn Cypher có tham số (Parameterized Cypher, chống injection).
2. Read-only strictly, có timeout (3.0s) và giới hạn số lượng kết quả (LIMIT).
3. Phân biệt rõ tri thức có sẵn trong đồ thị (Neo4j facts) và suy luận của Agent.
4. Fallback an toàn sang Local Security Knowledge Base khi Neo4j Aura offline/lỗi mạng.
5. Hỗ trợ đối chiếu MITRE ATT&CK techniques, tactics, tools cho các kịch bản Web/WAF.
"""

from __future__ import annotations

import logging
import os
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple, Union

from dotenv import load_dotenv

from .schemas import NormalizedAlert
from .typing_utils import dict_or

logger = logging.getLogger("soar.knowledge_retriever")

# Timeout cho mỗi truy vấn Cypher tới Neo4j (giây)
DEFAULT_QUERY_TIMEOUT = 3.5

# Mapping giữa các loại tấn công Web/WAF và Kỹ thuật MITRE ATT&CK chuẩn
WAF_ATTACK_MITRE_MAPPING: Dict[str, Dict[str, Any]] = {
    "sqli": {
        "technique_id": "T1190",
        "technique_title": "Exploit Public-Facing Application",
        "tactic_id": "TA0001",
        "tactic_name": "Initial Access",
        "tools": ["sqlmap", "Burp Suite", "curl"],
        "category": "SQL Injection",
        "description": "Khai thác lỗ hổng tiêm lệnh SQL thông qua các tham số HTTP trên ứng dụng web public-facing.",
        "recommended_action": "BLOCK",
        "risk_level": "HIGH",
    },
    "lfi": {
        "technique_id": "T1083",
        "secondary_technique_id": "T1190",
        "technique_title": "File and Directory Discovery",
        "tactic_id": "TA0007",
        "tactic_name": "Discovery",
        "tools": ["Burp Suite", "curl", "dirsearch"],
        "category": "Path Traversal / Local File Inclusion",
        "description": "Khai thác điều hướng thư mục (../) để đọc tệp cấu hình hoặc dữ liệu hệ thống nhạy cảm (/etc/passwd, win.ini).",
        "recommended_action": "BLOCK",
        "risk_level": "HIGH",
    },
    "xss": {
        "technique_id": "T1059.007",
        "technique_title": "Command and Scripting Interpreter: JavaScript",
        "tactic_id": "TA0002",
        "tactic_name": "Execution",
        "tools": ["Burp Suite", "Browser"],
        "category": "Cross-Site Scripting (XSS)",
        "description": "Tiêm mã kịch bản độc hại vào ngữ cảnh trình duyệt của người dùng để đánh cắp session cookie hoặc giả mạo thao tác.",
        "recommended_action": "MONITOR",
        "risk_level": "MEDIUM",
    },
    "command_injection": {
        "technique_id": "T1059",
        "secondary_technique_id": "T1059.001",
        "technique_title": "Command and Scripting Interpreter",
        "tactic_id": "TA0002",
        "tactic_name": "Execution",
        "tools": ["sh", "bash", "cmd", "powershell"],
        "category": "OS Command Injection",
        "description": "Tiêm ký tự điều khiển lệnh hệ điều hành (; | &&) qua tham số web để thực thi lệnh trực tiếp trên server.",
        "recommended_action": "BLOCK",
        "risk_level": "CRITICAL",
    },
    "brute_force": {
        "technique_id": "T1110.003",
        "technique_title": "Brute Force: Password Spraying",
        "tactic_id": "TA0006",
        "tactic_name": "Credential Access",
        "tools": ["Hydra", "Burp Suite", "ffuf"],
        "category": "Web Authentication Brute-Force",
        "description": "Thử nghiệm nhiều cặp thông tin đăng nhập hoặc dò mật khẩu trên form đăng nhập của ứng dụng web.",
        "recommended_action": "BLOCK",
        "risk_level": "HIGH",
    },
    "webshell": {
        "technique_id": "T1505.003",
        "secondary_technique_id": "T1059.001",
        "technique_title": "Server Software Component: Web Shell",
        "tactic_id": "TA0003",
        "tactic_name": "Persistence",
        "tools": ["powershell", "cmd", "sh", "b374k", "c99", "China Chopper"],
        "category": "Web Shell Execution",
        "description": "Mã độc webshell kích hoạt tiến trình con của hệ thống (cmd/powershell/sh) phục vụ duy trì truy cập và điều khiển từ xa.",
        "recommended_action": "KILL",
        "risk_level": "CRITICAL",
    },
    "scanner": {
        "technique_id": "T1595",
        "technique_title": "Active Scanning",
        "tactic_id": "TA0043",
        "tactic_name": "Reconnaissance",
        "tools": ["Nikto", "Nmap", "sqlmap", "dirbuster"],
        "category": "Web Vulnerability Scanner / Reconnaissance",
        "description": "Quét chủ động ứng dụng web bằng công cụ tự động để dò lỗ hổng trước khi khai thác.",
        "recommended_action": "MONITOR",
        "risk_level": "MEDIUM",
    },
    "http_flood": {
        "technique_id": "T1499",
        "technique_title": "Endpoint Denial of Service",
        "tactic_id": "TA0040",
        "tactic_name": "Impact",
        "tools": ["LOIC", "slowloris", "hping3"],
        "category": "HTTP Flood / Application-layer DoS",
        "description": "Gửi lượng lớn request HTTP để làm cạn tài nguyên ứng dụng web.",
        "recommended_action": "RATE_LIMIT",
        "risk_level": "HIGH",
    },
    "directory_traversal": {
        "technique_id": "T1083",
        "technique_title": "File and Directory Discovery",
        "tactic_id": "TA0007",
        "tactic_name": "Discovery",
        "tools": ["dirsearch", "curl"],
        "category": "Directory Traversal",
        "description": "Thao túng đường dẫn để liệt kê hoặc truy cập thư mục ngoài web root.",
        "recommended_action": "BLOCK",
        "risk_level": "HIGH",
    },
    "waf_evasion": {
        "technique_id": "T1027",
        "technique_title": "Obfuscated Files or Information",
        "tactic_id": "TA0005",
        "tactic_name": "Defense Evasion",
        "tools": ["Burp Suite", "custom encoders"],
        "category": "WAF Evasion / Obfuscation",
        "description": "Mã hóa/che giấu payload để vượt qua chữ ký WAF.",
        "recommended_action": "INVESTIGATE",
        "risk_level": "HIGH",
    },
}
WAF_ATTACK_MITRE_MAPPING["file_upload"] = WAF_ATTACK_MITRE_MAPPING["webshell"]
WAF_ATTACK_MITRE_MAPPING["rce"] = {
    "technique_id": "T1190",
    "secondary_technique_id": "T1059",
    "technique_title": "Exploit Public-Facing Application: Remote Code Execution",
    "tactic_id": "TA0001",
    "tactic_name": "Initial Access",
    "tools": ["curl", "Burp Suite", "custom exploits"],
    "category": "Remote Code Execution (RCE)",
    "description": "Khai thác lỗ hổng thực thi mã từ xa trên ứng dụng web public-facing để chiếm quyền điều khiển hệ thống.",
    "recommended_action": "BLOCK",
    "risk_level": "CRITICAL",
}
WAF_ATTACK_MITRE_MAPPING["ssrf"] = {
    "technique_id": "T1190",
    "technique_title": "Server-Side Request Forgery",
    "tactic_id": "TA0001",
    "tactic_name": "Initial Access",
    "tools": ["curl", "Burp Suite"],
    "category": "Server-Side Request Forgery (SSRF)",
    "description": "Thao túng máy chủ web gửi request tới tài nguyên nội bộ trái phép (metadata service, localhost, internal network).",
    "recommended_action": "BLOCK",
    "risk_level": "HIGH",
}

# Nguồn gốc của bảng mapping tĩnh — được ghi vào metadata evidence để phân biệt với dữ liệu Neo4j live.
STATIC_MAPPING_PROVENANCE = "soar/knowledge_retriever.py:WAF_ATTACK_MITRE_MAPPING (curated, MITRE ATT&CK Enterprise IDs)"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


@dataclass
class GraphEvidenceItem:
    evidence_id: str
    source: str  # "neo4j_graph" hoặc "local_kb_fallback"
    entity_type: str  # "Technique", "AttackTactic", "Tool", "IPAddress", "Process"
    entity_value: str
    relationship: str
    target_value: str
    description: str
    retrieved_at: str = field(default_factory=utc_now_iso)
    confidence: float = 0.9
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "source": self.source,
            "entity_type": self.entity_type,
            "entity_value": self.entity_value,
            "relationship": self.relationship,
            "target_value": self.target_value,
            "description": self.description,
            "retrieved_at": self.retrieved_at,
            "confidence": self.confidence,
            "metadata": self.metadata,
        }


@dataclass
class RetrievedKnowledge:
    status: str  # "SUCCESS", "NOT_FOUND", "PARTIAL", "FALLBACK"
    source: str  # "neo4j_graph" hoặc "local_kb_fallback"
    matched_techniques: List[Dict[str, Any]] = field(default_factory=list)
    tactics: List[str] = field(default_factory=list)
    tools: List[str] = field(default_factory=list)
    evidence: List[GraphEvidenceItem] = field(default_factory=list)
    historical_ip_activity: List[Dict[str, Any]] = field(default_factory=list)
    is_live_graph: bool = False
    query_duration_ms: float = 0.0
    summary: str = ""
    errors: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "source": self.source,
            "matched_techniques": self.matched_techniques,
            "tactics": self.tactics,
            "tools": self.tools,
            "evidence": [e.to_dict() for e in self.evidence],
            "historical_ip_activity": self.historical_ip_activity,
            "is_live_graph": self.is_live_graph,
            "query_duration_ms": self.query_duration_ms,
            "summary": self.summary,
            "errors": self.errors,
        }


# Node Technique không phải ID ATT&CK thật nhưng tồn tại trong SKG với source "MITRE ATT&CK" (Mission 4N.33 audit).
INVALID_TECHNIQUE_IDS = {"T0000"}
SCENARIO_EVIDENCE_LIMIT = 3
MITIGATION_EVIDENCE_LIMIT = 3
TECHNIQUE_DESCRIPTION_CHARS = 320


def _technique_detail(tech: Dict[str, Any]) -> str:
    """Mô tả ATT&CK (đã làm sạch khi nạp STIX) + mitigation, gắn một lần cho mỗi kỹ thuật; rỗng nếu node không có."""
    parts: List[str] = []
    desc = str(tech.get("description") or "").strip()
    if desc:
        if len(desc) > TECHNIQUE_DESCRIPTION_CHARS:
            desc = desc[:TECHNIQUE_DESCRIPTION_CHARS].rsplit(" ", 1)[0].rstrip(" ,;:") + " …"
        parts.append(f"Mô tả ATT&CK: {desc}")
    mitigations = [m for m in (tech.get("mitigations") or []) if m]
    if mitigations:
        parts.append("Biện pháp giảm thiểu ATT&CK: " + "; ".join(mitigations) + ".")
    return (" " + " ".join(parts)) if parts else ""


class Neo4jKnowledgeRetriever:
    """
    Lớp truy xuất tri thức từ Neo4j Aura / Local Neo4j instance.
    Hỗ trợ parameterized query, auto-reconnect và fallback an toàn.
    """

    def __init__(self, uri: Optional[str] = None, user: Optional[str] = None, password: Optional[str] = None, timeout: float = DEFAULT_QUERY_TIMEOUT):
        load_dotenv()
        self.uri = uri or os.getenv("NEO4J_URI")
        self.user = user or os.getenv("NEO4J_USER")
        self.password = password or os.getenv("NEO4J_PASSWORD")
        self.database = os.getenv("NEO4J_DATABASE")
        self.timeout = timeout
        self._driver: Any = None  # neo4j Driver, opened lazily

    def _get_driver(self):
        if self._driver is not None:
            return self._driver
        if not (self.uri and self.user and self.password):
            return None
        try:
            from neo4j import GraphDatabase
            if getattr(GraphDatabase.driver, "__name__", "") == "_blocked_driver":
                return None
            from soar.neo4j_tls import open_verified_driver
            # TLS luôn được xác minh; KHÔNG còn hạ xuống neo4j+ssc (CLAUDE.md §3) — xem soar/neo4j_tls.py.
            driver = open_verified_driver(
                self.uri, self.user, self.password,
                max_connection_lifetime=300,
                connection_timeout=self.timeout,
            )
            self._driver = driver
            return self._driver
        except Exception as exc:
            logger.warning("Không thể khởi tạo Neo4j driver: %s", exc)
            return None

    def close(self):
        if self._driver is not None:
            try:
                self._driver.close()
            except Exception:
                pass
            self._driver = None

    def is_connected(self) -> bool:
        driver = self._get_driver()
        if not driver:
            return False
        try:
            driver.verify_connectivity()
            return True
        except Exception:
            return False

    def detect_attack_type(self, alert: Union[NormalizedAlert, Dict[str, Any]]) -> str:
        """Nhận diện kịch bản Web/WAF bằng bộ phân loại dựa trên bằng chứng dùng chung."""
        from .attack_classifier import classify_alert
        return classify_alert(alert).attack_type

    def _query_live_neo4j(self, technique_id: str, ip: Optional[str] = None, process: Optional[str] = None) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[str]]:
        """Truy vấn thực tế trên Neo4j bằng parameterized Cypher."""
        driver = self._get_driver()
        if not driver:
            raise ConnectionError("Neo4j driver không khả dụng")

        matched_techs = []
        ip_activities = []
        tools_found = []

        from neo4j import Query
        # READ access mode: Neo4j từ chối mọi thao tác ghi ở phía server (lớp bảo vệ thứ 2 sau query cố định).
        with driver.session(database=self.database, default_access_mode="READ") as session:
            # 1. Truy vấn Technique và Tactic liên kết
            # Chỉ kỹ thuật được hỏi + kỹ thuật cha của nó (không kéo các sub-technique "anh em" mà alert không chỉ ra —
            # SKG nạp đủ ATT&CK Enterprise từ STIX, xem scripts/ingest_attack_stix.py). Kỹ thuật khớp đúng ID đứng đầu.
            tech_cypher = """
            MATCH (t:Technique)
            WHERE t.id = $tech_id OR t.id = $tech_prefix
            OPTIONAL MATCH (t)-[:HAS_TACTIC]->(tac:AttackTactic)
            OPTIONAL MATCH (sc:AttackScenario)-[:USES_TECHNIQUE]->(t)
            OPTIONAL MATCH (sc)-[:USES_TOOL]->(tl:Tool)
            OPTIONAL MATCH (m:Mitigation)-[:MITIGATES]->(t)
            WITH t, collect(DISTINCT tac.name) AS tactics, collect(DISTINCT tl.name) AS tools,
                 collect(DISTINCT CASE WHEN m IS NULL THEN NULL ELSE m.id + ' ' + m.name END) AS mitigations
            RETURN t.id AS id, t.title AS title, t.description AS description, tactics, tools,
                   mitigations[0..$mitigation_limit] AS mitigations
            ORDER BY CASE WHEN t.id = $tech_id THEN 0 ELSE 1 END, t.id
            LIMIT 5
            """
            prefix = technique_id.split(".")[0] if "." in technique_id else technique_id
            tech_result = session.run(Query(tech_cypher, timeout=self.timeout), tech_id=technique_id, tech_prefix=prefix,
                                      mitigation_limit=MITIGATION_EVIDENCE_LIMIT)
            self._last_scenarios = []
            for rec in tech_result:
                if str(rec["id"]) in INVALID_TECHNIQUE_IDS:
                    continue  # placeholder không phải ATT&CK thật (vd. T0000) — không dùng làm bằng chứng
                tech_data = {
                    "id": rec["id"],
                    "title": rec["title"] or f"ATT&CK Technique {rec['id']}",
                    "description": str(rec["description"] or ""),
                    "mitigations": [m for m in (rec["mitigations"] or []) if m],
                    "tactics": [t for t in rec["tactics"] if t],
                    "tools": [t for t in rec["tools"] if t],
                }
                matched_techs.append(tech_data)
                for tool in rec["tools"]:
                    if tool and tool not in tools_found:
                        tools_found.append(tool)

            # 1b. Kịch bản tấn công (Security-Datasets) dùng kỹ thuật này — nội dung mô tả THẬT duy nhất trong SKG
            #     (tiêu đề Technique trong graph là placeholder "ATT&CK Technique Txxxx", không có mô tả — Mission 4N.33).
            sc_cypher = (
                "MATCH (sc:AttackScenario)-[:USES_TECHNIQUE]->(t:Technique) "
                "WHERE t.id = $tech_id OR t.id STARTS WITH $tech_prefix "
                "RETURN DISTINCT sc.id AS id, sc.title AS title, sc.description AS description, sc.source AS source, "
                "sc.platform AS platform, t.id AS technique LIMIT $limit"
            )
            for rec in session.run(Query(sc_cypher, timeout=self.timeout), tech_id=technique_id, tech_prefix=prefix,
                                   limit=SCENARIO_EVIDENCE_LIMIT):
                self._last_scenarios.append(dict(rec))

            # 2. Truy vấn lịch sử hoạt động của IP nếu có
            if ip and ip.lower() not in {"unknown", "n/a", "none"}:
                ip_cypher = """
                MATCH (nc:NetworkConnection)-[:FROM_IP]->(ip_node:IPAddress {ip: $ip})
                MATCH (p:Process)-[:TRIGGERED]->(nc)
                OPTIONAL MATCH (nc)-[:TO_PORT]->(pt:Port)
                RETURN p.name AS process, pt.number AS port, nc.direction AS direction, p.source AS source
                LIMIT 5
                """
                ip_result = session.run(Query(ip_cypher, timeout=self.timeout), ip=ip)
                for rec in ip_result:
                    ip_activities.append({
                        "process": rec["process"],
                        "port": rec["port"],
                        "direction": rec["direction"],
                        "source": rec["source"],
                    })

        return matched_techs, ip_activities, tools_found

    def retrieve_for_alert(self, alert: Union[NormalizedAlert, Dict[str, Any]], *, allow_live: bool = False) -> RetrievedKnowledge:
        """
        Phương thức chính: Truy xuất tri thức an ninh phù hợp cho cảnh báo.
        Tự động fallback khi Neo4j Aura offline/lỗi mạng.
        """
        start_time = time.time()
        attack_type = self.detect_attack_type(alert)
        spec = WAF_ATTACK_MITRE_MAPPING.get(attack_type)
        if spec is None and allow_live:
            # Mission 4N.33: alert ngoài miền WAF (vd. Sysmon/Windows) — truy xuất theo MITRE ID do CHÍNH Wazuh gắn
            # vào rule (telemetry, không phải suy luận). Nhánh này không có mapping tĩnh.
            # KB-LAB-01: the lab contract's MITRE IDs when Wazuh tagged none (lab rules carry no rule.mitre).
            from .attack_classifier import retrieval_mitre_anchors
            alert_ids = [t for t in retrieval_mitre_anchors(alert) if t not in INVALID_TECHNIQUE_IDS]
            if alert_ids:
                return self._retrieve_by_alert_mitre(alert, alert_ids, start_time)
        if spec is None:
            # Không có tín hiệu phân loại -> KHÔNG gán kỹ thuật mặc định (trước đây mặc định SQLi/T1190).
            return RetrievedKnowledge(
                status="NOT_FOUND",
                source="none",
                tactics=[],
                tools=[],
                query_duration_ms=round((time.time() - start_time) * 1000, 2),
                summary="Không đủ tín hiệu trong alert để xác định lớp tấn công; không truy xuất kỹ thuật MITRE.",
                errors=[],
            )
        technique_id = spec["technique_id"]
        ip = getattr(alert, "ip", None) or getattr(alert, "src_ip", None)
        process = getattr(alert, "process", None)
        if isinstance(alert, dict):
            data = dict_or(alert.get("data"))
            ip = ip or alert.get("ip") or alert.get("src_ip") or data.get("srcip")
            process = process or alert.get("process")

        evidence_items: List[GraphEvidenceItem] = []
        matched_techs: List[Dict[str, Any]] = []
        historical_ip: List[Dict[str, Any]] = []
        tools: List[str] = []
        errors: List[str] = []
        is_live = False

        def add_local_fallback() -> None:
            matched_techs[:] = [{
                "id": spec["technique_id"],
                "title": spec["technique_title"],
                "tactics": [spec["tactic_name"]],
                "tools": spec["tools"],
            }]
            tools[:] = list(spec["tools"])
            evidence_items.append(GraphEvidenceItem(
                evidence_id=f"ev-fallback-{spec['technique_id']}",
                source="local_kb_fallback",
                entity_type="Technique",
                entity_value=spec["technique_id"],
                relationship="HAS_TACTIC",
                target_value=spec["tactic_name"],
                description=f"Đối chiếu tri thức MITRE ATT&CK: Kỹ thuật {spec['technique_id']} ({spec['technique_title']}) thuộc chiến thuật {spec['tactic_name']} ({spec['tactic_id']}). {spec['description']}",
                confidence=0.75,
                metadata={
                    "attack_type": attack_type,
                    "category": spec["category"],
                    "knowledge_class": "curated_static_mapping",
                    "provenance": STATIC_MAPPING_PROVENANCE,
                },
            ))

        if allow_live:
            try:
                live_techs, live_ip_act, live_tools = self._query_live_neo4j(technique_id, ip=ip, process=process)
                is_live = True
                matched_techs = live_techs
                historical_ip = live_ip_act
                tools = live_tools

                for tech in matched_techs:
                    for idx, tactic in enumerate(tech.get("tactics", [])):
                        evidence_items.append(GraphEvidenceItem(
                            evidence_id=f"ev-tech-{tech['id']}-{_slug(tactic)}",
                            source="neo4j_graph",
                            entity_type="Technique",
                            entity_value=tech["id"],
                            relationship="HAS_TACTIC",
                            target_value=tactic,
                            description=(f"Kỹ thuật {tech['id']} ({tech['title']}) thuộc chiến thuật {tactic} trong MITRE ATT&CK."
                                         + (_technique_detail(tech) if idx == 0 else "")),
                            confidence=0.95,
                        ))

                evidence_items.extend(self._scenario_evidence())
                for act in historical_ip:
                    evidence_items.append(GraphEvidenceItem(
                        evidence_id=f"ev-ip-{ip}-{act.get('port')}",
                        source="neo4j_graph",
                        entity_type="IPAddress",
                        entity_value=ip or "unknown",
                        relationship="TRIGGERED_BY",
                        target_value=str(act.get("process") or "network_event"),
                        description=f"IP {ip} từng kích hoạt kết nối tới port {act.get('port')} bởi tiến trình {act.get('process')}.",
                        confidence=0.85,
                    ))

                if not matched_techs:
                    add_local_fallback()
            except Exception as exc:
                errors.append(f"Neo4j live query fallback: {type(exc).__name__}: {exc}")
                add_local_fallback()
        else:
            add_local_fallback()

        duration_ms = round((time.time() - start_time) * 1000, 2)
        all_tactics = list(set(
            t for tech in matched_techs for t in tech.get("tactics", [])
        )) or [spec["tactic_name"]]

        used_fallback = any(e.source == "local_kb_fallback" for e in evidence_items)
        has_graph_evidence = any(e.source == "neo4j_graph" for e in evidence_items)
        if used_fallback and not has_graph_evidence:
            # Neo4j live không trả kết quả (hoặc lỗi) -> nội dung là mapping tĩnh, không được gắn nhãn là graph live.
            is_live = False
        status = "SUCCESS" if is_live and matched_techs else ("FALLBACK" if matched_techs else "NOT_FOUND")
        summary_txt = (
            f"Đã đối chiếu thành công kỹ thuật {technique_id} ({spec['technique_title']}) "
            f"thuộc chiến thuật {', '.join(all_tactics)} từ {'Neo4j Live Aura' if is_live else 'Local Knowledge Base'}."
        )

        return RetrievedKnowledge(
            status=status,
            source="neo4j_graph" if is_live else "local_kb_fallback",
            matched_techniques=matched_techs,
            tactics=all_tactics,
            tools=tools or spec["tools"],
            evidence=evidence_items,
            historical_ip_activity=historical_ip,
            is_live_graph=is_live,
            query_duration_ms=duration_ms,
            summary=summary_txt,
            errors=errors,
        )


    def _scenario_evidence(self) -> List[GraphEvidenceItem]:
        items: List[GraphEvidenceItem] = []
        for sc in getattr(self, "_last_scenarios", None) or []:
            desc = str(sc.get("description") or "").strip()
            if not desc:
                continue
            items.append(GraphEvidenceItem(
                evidence_id=f"ev-scenario-{sc.get('id')}",
                source="neo4j_graph",
                entity_type="AttackScenario",
                entity_value=str(sc.get("id")),
                relationship="USES_TECHNIQUE",
                target_value=str(sc.get("technique")),
                description=(f"Kịch bản '{sc.get('title')}' ({sc.get('source')}, platform={sc.get('platform')}) "
                             f"sử dụng kỹ thuật {sc.get('technique')}: {desc[:400]}"),
                confidence=0.7,
                metadata={"provenance": {"source_name": str(sc.get("source") or "unknown"), "node_id": sc.get("id")},
                          "category": "attack_scenario"},
            ))
        return items

    def _retrieve_by_alert_mitre(self, alert: Union[NormalizedAlert, Dict[str, Any]], technique_ids: List[str], start_time: float) -> RetrievedKnowledge:
        evidence_items: List[GraphEvidenceItem] = []
        matched: List[Dict[str, Any]] = []
        tools: List[str] = []
        errors: List[str] = []
        seen_ids: set = set()
        for tid in technique_ids[:3]:
            try:
                techs, _ip, _tl = self._query_live_neo4j(tid)
            except Exception as exc:
                errors.append(f"Neo4j live query failed for {tid}: {type(exc).__name__}: {exc}")
                continue
            for tech in techs:
                detail_added = False
                for tactic in tech.get("tactics", []):
                    ev_id = f"ev-tech-{tech['id']}-{_slug(tactic)}"
                    if ev_id in seen_ids:
                        continue
                    seen_ids.add(ev_id)
                    detail = "" if detail_added else (_technique_detail(tech) or " Node không có mô tả.")
                    detail_added = True
                    title = tech.get("title") or tech["id"]
                    evidence_items.append(GraphEvidenceItem(
                        evidence_id=ev_id, source="neo4j_graph", entity_type="Technique", entity_value=tech["id"],
                        relationship="HAS_TACTIC", target_value=tactic,
                        description=(f"Neo4j SKG: kỹ thuật {tech['id']} ({title}) thuộc chiến thuật {tactic} (MITRE ATT&CK)."
                                     + detail),
                        confidence=0.9,
                    ))
                matched.append(tech)
                tools.extend(t for t in tech.get("tools", []) if t not in tools)
            for ev in self._scenario_evidence():
                if ev.evidence_id not in seen_ids:
                    seen_ids.add(ev.evidence_id)
                    evidence_items.append(ev)
        duration_ms = round((time.time() - start_time) * 1000, 2)
        tactics = sorted({t for tech in matched for t in tech.get("tactics", [])})
        status = "SUCCESS" if evidence_items else ("FAILED" if errors else "NOT_FOUND")
        return RetrievedKnowledge(
            status=status,
            source="neo4j_graph" if evidence_items else "none",
            matched_techniques=matched,
            tactics=tactics,
            tools=tools,
            evidence=evidence_items,
            is_live_graph=bool(evidence_items),
            query_duration_ms=duration_ms,
            summary=(f"Truy xuất Neo4j theo MITRE ID của alert {technique_ids}: {len(evidence_items)} bằng chứng."
                     if evidence_items else f"Neo4j không có tri thức cho {technique_ids}."),
            errors=errors,
        )


def _slug(text: Any) -> str:
    return re.sub(r"[^a-z0-9]+", "-", str(text or "").lower()).strip("-") or "na"


# Singleton Knowledge Retriever
knowledge_retriever = Neo4jKnowledgeRetriever()
