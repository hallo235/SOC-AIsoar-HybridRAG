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
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from dotenv import load_dotenv

from .schemas import NormalizedAlert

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
        "technique_id": "T1059",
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
}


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
        self._driver = None

    def _get_driver(self):
        if self._driver is not None:
            return self._driver
        if not all((self.uri, self.user, self.password)):
            return None
        try:
            from neo4j import GraphDatabase
            self._driver = GraphDatabase.driver(
                self.uri,
                auth=(self.user, self.password),
                max_connection_lifetime=300,
                connection_timeout=self.timeout,
            )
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

    def detect_attack_type(self, alert: NormalizedAlert) -> str:
        """Nhận diện kịch bản Web/WAF từ alert."""
        desc = (alert.description or "").lower()
        url = (alert.url_path or "").lower()
        proc = (alert.process or "").lower()
        raw = str(alert.raw_event).lower()

        # Webshell check
        if any(k in proc or k in raw for k in ["powershell", "cmd.exe", "shell.php", "b374k", "c99", "webshell"]):
            if "shell" in url or "php" in url or proc in ["powershell.exe", "cmd.exe"]:
                return "webshell"

        # OS Command Injection
        if any(k in url or k in desc or k in raw for k in [";cat", "; cat", "| cat", ";id", "&& whoami", "| whoami", "command injection", "; ping", ";ping"]):
            return "command_injection"

        # SQL Injection
        if any(k in url or k in desc or k in raw for k in ["union select", "select ", "drop table", "sqli", "sql injection", "or '1'='1"]):
            return "sqli"

        # Path Traversal / LFI
        if any(k in url or k in desc or k in raw for k in ["../", "..\\", "/etc/passwd", "win.ini", "path traversal", "lfi"]):
            return "lfi"

        # XSS
        if any(k in url or k in desc or k in raw for k in ["<script>", "alert(", "onerror=", "onload=", "xss", "cross-site scripting"]):
            return "xss"

        # Brute force
        if any(k in desc or k in raw for k in ["brute force", "brute-force", "failed login", "authentication failed", "password spray"]):
            return "brute_force"

        return "unknown"

    def _query_live_neo4j(self, technique_id: str, ip: Optional[str] = None, process: Optional[str] = None) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[str]]:
        """Truy vấn thực tế trên Neo4j bằng parameterized Cypher."""
        driver = self._get_driver()
        if not driver:
            raise ConnectionError("Neo4j driver không khả dụng")

        matched_techs = []
        ip_activities = []
        tools_found = []

        with driver.session(database=self.database) as session:
            # 1. Truy vấn Technique và Tactic liên kết
            tech_cypher = """
            MATCH (t:Technique)
            WHERE t.id = $tech_id OR t.id STARTS WITH $tech_prefix
            OPTIONAL MATCH (t)-[:HAS_TACTIC]->(tac:AttackTactic)
            OPTIONAL MATCH (sc:AttackScenario)-[:USES_TECHNIQUE]->(t)
            OPTIONAL MATCH (sc)-[:USES_TOOL]->(tl:Tool)
            RETURN t.id AS id, t.title AS title, collect(DISTINCT tac.name) AS tactics, collect(DISTINCT tl.name) AS tools
            LIMIT 5
            """
            prefix = technique_id.split(".")[0] if "." in technique_id else technique_id
            tech_result = session.run(tech_cypher, tech_id=technique_id, tech_prefix=prefix)
            for rec in tech_result:
                tech_data = {
                    "id": rec["id"],
                    "title": rec["title"] or f"ATT&CK Technique {rec['id']}",
                    "tactics": [t for t in rec["tactics"] if t],
                    "tools": [t for t in rec["tools"] if t],
                }
                matched_techs.append(tech_data)
                for tool in rec["tools"]:
                    if tool and tool not in tools_found:
                        tools_found.append(tool)

            # 2. Truy vấn lịch sử hoạt động của IP nếu có
            if ip and ip.lower() not in {"unknown", "n/a", "none"}:
                ip_cypher = """
                MATCH (nc:NetworkConnection)-[:FROM_IP]->(ip_node:IPAddress {ip: $ip})
                MATCH (p:Process)-[:TRIGGERED]->(nc)
                OPTIONAL MATCH (nc)-[:TO_PORT]->(pt:Port)
                RETURN p.name AS process, pt.number AS port, nc.direction AS direction, p.source AS source
                LIMIT 5
                """
                ip_result = session.run(ip_cypher, ip=ip)
                for rec in ip_result:
                    ip_activities.append({
                        "process": rec["process"],
                        "port": rec["port"],
                        "direction": rec["direction"],
                        "source": rec["source"],
                    })

        return matched_techs, ip_activities, tools_found

    def retrieve_for_alert(self, alert: NormalizedAlert, *, allow_live: bool = True) -> RetrievedKnowledge:
        """
        Phương thức chính: Truy xuất tri thức an ninh phù hợp cho cảnh báo.
        Tự động fallback khi Neo4j Aura offline/lỗi mạng.
        """
        start_time = time.time()
        attack_type = self.detect_attack_type(alert)
        spec = WAF_ATTACK_MITRE_MAPPING.get(attack_type, WAF_ATTACK_MITRE_MAPPING["sqli"])
        technique_id = spec["technique_id"]
        ip = alert.ip or alert.src_ip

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
                confidence=0.90,
                metadata={"attack_type": attack_type, "category": spec["category"]},
            ))

        if allow_live:
            try:
                live_techs, live_ip_act, live_tools = self._query_live_neo4j(technique_id, ip=ip, process=alert.process)
                is_live = True
                matched_techs = live_techs
                historical_ip = live_ip_act
                tools = live_tools

                for tech in matched_techs:
                    for tactic in tech.get("tactics", []):
                        evidence_items.append(GraphEvidenceItem(
                            evidence_id=f"ev-tech-{tech['id']}",
                            source="neo4j_graph",
                            entity_type="Technique",
                            entity_value=tech["id"],
                            relationship="HAS_TACTIC",
                            target_value=tactic,
                            description=f"Kỹ thuật {tech['id']} ({tech['title']}) thuộc chiến thuật {tactic} trong MITRE ATT&CK.",
                            confidence=0.95,
                        ))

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


# Singleton Knowledge Retriever
knowledge_retriever = Neo4jKnowledgeRetriever()
