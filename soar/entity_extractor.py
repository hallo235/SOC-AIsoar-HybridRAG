"""
soar/entity_extractor.py
Entity Extraction & Resolution Pipeline and Graph Domain Boundaries for SOC-AIsoar-HybridRAG.

Fulfills Addendum requirements:
1. Alert-to-Knowledge Pipeline:
   - Entity Extraction: Host, IPAddress, User, Process, FileHash, Domain, Port, MITRE Technique, CVE, Sigma.
   - Entity Resolution: Canonicalization, normalization, deduplication.
2. Two Distinct Graph Domains:
   - Security Knowledge Graph (SKG): Curated ATT&CK, Sigma, CVE, KEV. Strictly Read-Only / Authoritative.
   - Operational Security Graph (OSG): Dynamic alert telemetry, observed entities, incidents. Operational/Session.
   - Strict Boundary Invariant: Unverified alert observations are never promoted to curated knowledge.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

logger = logging.getLogger("soar.entity_extractor")

# Regular expressions for entity extraction
_IPV4_RE = re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b")
_IPV6_RE = re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b")
_MITRE_TECH_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
_SHA1_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
_DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b")


@dataclass
class ExtractedEntity:
    entity_type: str  # host, ip, user, process, file_hash, domain, port, mitre_technique, cve, sigma
    raw_value: str
    canonical_value: str
    confidence: float
    source_field: str
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "entity_type": self.entity_type,
            "raw_value": self.raw_value,
            "canonical_value": self.canonical_value,
            "confidence": self.confidence,
            "source_field": self.source_field,
            "metadata": self.metadata,
        }


class EntityCanonicalizer:
    """Canonicalization and resolution rules for observed telemetry entities."""

    @staticmethod
    def canonicalize_ip(value: str) -> Optional[str]:
        if not value:
            return None
        cleaned = value.strip().split(":")[0].strip("[]")
        try:
            parsed = ipaddress.ip_address(cleaned)
            return str(parsed)
        except ValueError:
            return None

    @staticmethod
    def canonicalize_host(value: str) -> Optional[str]:
        if not value:
            return None
        c = value.strip().lower()
        if c in {"unknown", "n/a", "none", "null", "localhost"}:
            return None
        return c

    @staticmethod
    def canonicalize_user(value: str) -> Optional[str]:
        if not value:
            return None
        c = value.strip()
        if c.lower() in {"unknown", "n/a", "none", "null", "-", ""}:
            return None
        # Handle DOMAIN\\user or user@domain
        if "\\" in c:
            domain, u = c.split("\\", 1)
            return u.strip().lower()
        if "@" in c:
            u, domain = c.split("@", 1)
            return u.strip().lower()
        return c.lower()

    @staticmethod
    def canonicalize_process(value: str) -> Optional[str]:
        if not value:
            return None
        c = value.strip()
        if c.lower() in {"unknown", "n/a", "none", "null", "-"}:
            return None
        # Extract executable basename
        norm = c.replace("/", "\\")
        base = norm.split("\\")[-1].strip().lower()
        return base or c.lower()

    @staticmethod
    def canonicalize_hash(value: str) -> Optional[Tuple[str, str]]:
        """Returns (hash_type, canonical_hex) or None."""
        if not value:
            return None
        c = value.strip().lower()
        if _SHA256_RE.fullmatch(c):
            return "sha256", c
        if _SHA1_RE.fullmatch(c):
            return "sha1", c
        if _MD5_RE.fullmatch(c):
            return "md5", c
        return None

    @staticmethod
    def canonicalize_mitre(value: str) -> Optional[str]:
        if not value:
            return None
        match = _MITRE_TECH_RE.search(value.strip())
        return match.group(0).upper() if match else None

    @staticmethod
    def canonicalize_cve(value: str) -> Optional[str]:
        if not value:
            return None
        match = _CVE_RE.search(value.strip())
        return match.group(0).upper() if match else None


def extract_and_resolve_entities(alert_or_dict: Any) -> Dict[str, List[ExtractedEntity]]:
    """
    Extracts, canonicalizes, resolves, and deduplicates security entities from an alert.
    Extracts across scalar fields, raw events, and description text.
    """
    entities: Dict[str, List[ExtractedEntity]] = {
        "host": [],
        "ip": [],
        "user": [],
        "process": [],
        "file_hash": [],
        "domain": [],
        "port": [],
        "mitre_technique": [],
        "cve": [],
        "sigma": [],
    }
    seen_canonical: Set[Tuple[str, str]] = set()

    def add_entity(etype: str, raw: str, canonical: Optional[str], confidence: float, source_field: str, meta: Optional[Dict[str, Any]] = None):
        if not canonical:
            return
        key = (etype, canonical)
        if key in seen_canonical:
            return
        seen_canonical.add(key)
        entities[etype].append(
            ExtractedEntity(
                entity_type=etype,
                raw_value=raw,
                canonical_value=canonical,
                confidence=confidence,
                source_field=source_field,
                metadata=meta or {},
            )
        )

    # Coerce to dictionary representation
    data: Dict[str, Any] = {}
    if hasattr(alert_or_dict, "to_dict"):
        data = alert_or_dict.to_dict()
    elif hasattr(alert_or_dict, "to_normalized_alert"):
        data = alert_or_dict.to_normalized_alert()
    elif hasattr(alert_or_dict, "__dict__"):
        data = vars(alert_or_dict)
    elif isinstance(alert_or_dict, dict):
        data = alert_or_dict

    # 1. IP extraction
    for f in ("ip", "src_ip", "source_ip", "dest_ip", "dst_ip", "destination_ip", "target_ip"):
        raw = str(data.get(f) or "").strip()
        if raw:
            add_entity("ip", raw, EntityCanonicalizer.canonicalize_ip(raw), 1.0, f)

    # 2. Host extraction
    for f in ("host", "agent", "hostname", "computer_name"):
        raw = str(data.get(f) or "").strip()
        if raw:
            add_entity("host", raw, EntityCanonicalizer.canonicalize_host(raw), 0.95, f)

    # 3. User extraction
    for f in ("user", "username", "target_user", "dstuser", "srcuser"):
        raw = str(data.get(f) or "").strip()
        if raw:
            add_entity("user", raw, EntityCanonicalizer.canonicalize_user(raw), 0.95, f)

    # 4. Process extraction
    for f in ("process", "parent_process", "image", "command_line"):
        raw = str(data.get(f) or "").strip()
        if raw:
            add_entity("process", raw, EntityCanonicalizer.canonicalize_process(raw), 0.9, f)

    # Check extensions for endpoint process metadata
    endpoint_ext = data.get("extensions", {}).get("endpoint", {}) if isinstance(data.get("extensions"), dict) else {}
    for f in ("process_name", "parent_process_name", "image_path", "command_line"):
        raw = str(endpoint_ext.get(f) or "").strip()
        if raw:
            add_entity("process", raw, EntityCanonicalizer.canonicalize_process(raw), 0.9, f"extensions.endpoint.{f}")

    # 5. MITRE Techniques
    for f in ("mitre_technique", "mitre_techniques", "technique_id", "mitre_id", "rule_id"):
        val = data.get(f)
        if isinstance(val, (list, tuple, set)):
            for item in val:
                raw = str(item or "").strip()
                mitre_canon = EntityCanonicalizer.canonicalize_mitre(raw)
                if mitre_canon:
                    add_entity("mitre_technique", raw, mitre_canon, 1.0, f)
        elif val:
            raw = str(val).strip()
            mitre_canon = EntityCanonicalizer.canonicalize_mitre(raw)
            if mitre_canon:
                add_entity("mitre_technique", raw, mitre_canon, 1.0, f)

    # Check raw_event / original_source for nested keys (hashes, domains, ports, CVEs)
    raw_ev = data.get("raw_event") or data.get("original_source") or {}
    if isinstance(raw_ev, dict):
        # Look for hashes
        for k, v in raw_ev.items():
            if any(term in k.lower() for term in ("hash", "md5", "sha1", "sha256")) and isinstance(v, str):
                hinfo = EntityCanonicalizer.canonicalize_hash(v)
                if hinfo:
                    htype, hcanon = hinfo
                    add_entity("file_hash", v, hcanon, 1.0, f"raw_event.{k}", {"hash_type": htype})

        # Look for ports
        for k in ("src_port", "dst_port", "srcport", "dstport", "port"):
            val = raw_ev.get(k)
            if val is not None:
                try:
                    p_int = int(val)
                    if 1 <= p_int <= 65535:
                        add_entity("port", str(val), str(p_int), 1.0, f"raw_event.{k}")
                except (ValueError, TypeError):
                    pass

    # 6. Description / text scanning for CVEs and MITRE
    desc = str(data.get("rule_description") or data.get("description") or "")
    if desc:
        for tech in _MITRE_TECH_RE.findall(desc):
            add_entity("mitre_technique", tech, tech.upper(), 0.85, "description")
        for cve in _CVE_RE.findall(desc):
            add_entity("cve", cve, cve.upper(), 0.95, "description")

    return entities


class KnowledgeGraphImmutabilityError(PermissionError):
    """Raised when an attempt is made to mutate the curated Security Knowledge Graph."""
    pass


class SecurityKnowledgeGraph:
    """
    Curated, authoritative Security Knowledge Graph (ATT&CK, Sigma, CVE, KEV).
    Strictly READ-ONLY. No write, create, or update operations are permitted.
    """

    def __init__(self, is_read_only: bool = True):
        self._is_read_only = is_read_only

    @property
    def is_read_only(self) -> bool:
        return self._is_read_only

    def query_mitre_technique(self, technique_id: str) -> Dict[str, Any]:
        """Read-only query for ATT&CK technique details."""
        tech = EntityCanonicalizer.canonicalize_mitre(technique_id)
        if not tech:
            return {}
        # Returns curated knowledge structure
        return {
            "technique_id": tech,
            "domain": "security_knowledge_graph",
            "curated": True,
            "mutable": False,
        }

    def write_alert_observation(self, *args, **kwargs):
        """Forbidden: Security Knowledge Graph cannot accept unverified alert observations."""
        raise KnowledgeGraphImmutabilityError(
            "Security Knowledge Graph is immutable. Unverified alert observations "
            "must be written to the Operational Security Graph, never to curated knowledge."
        )

    def write_node(self, *args, **kwargs):
        """Forbidden: Curated knowledge graph cannot be mutated."""
        raise KnowledgeGraphImmutabilityError("Security Knowledge Graph is strictly immutable.")

    def delete_node(self, *args, **kwargs):
        """Forbidden: Curated knowledge graph cannot be deleted."""
        raise KnowledgeGraphImmutabilityError("Security Knowledge Graph is strictly immutable.")


class OperationalSecurityGraph:
    """
    Operational Security Graph (OSG) Adapter for SOC-AIsoar-HybridRAG.
    Manages dynamic operational telemetry in Neo4j Aura (with automatic in-memory fallback).
    Enforces:
    - Canonical entity identifiers.
    - Idempotent MERGE/upsert operations.
    - Parameterized Cypher with strict timeout (5.0s).
    - Full provenance tracking (alert_id, trace_id, observed_at, source).
    - Strict relationship validation: Alert OBSERVED_ON Host, INVOLVES IP, CONTAINS Process,
      TARGETS_USER User, HAS_HASH FileHash, and INDICATES Technique (only if evidence-supported).
    - Curated Security Knowledge Graph immutability: Technique nodes are only MATCHed, never modified.
    """

    def __init__(
        self,
        uri: Optional[str] = None,
        user: Optional[str] = None,
        password: Optional[str] = None,
        database: Optional[str] = None,
        timeout_s: float = 5.0,
    ):
        self.uri = uri or os.getenv("NEO4J_URI")
        self.user = user or os.getenv("NEO4J_USER") or os.getenv("NEO4J_USERNAME")
        self.password = password or os.getenv("NEO4J_PASSWORD")
        self.database = database or os.getenv("NEO4J_DATABASE")
        self.timeout_s = timeout_s
        self._driver = None

        # In-memory session fallback cache
        self._alerts: Dict[str, Dict[str, Any]] = {}
        self._entities: Dict[str, ExtractedEntity] = {}

    def _get_driver(self):
        if self._driver is not None:
            return self._driver
        if not all((self.uri, self.user, self.password)):
            return None
        try:
            from neo4j import GraphDatabase
            if getattr(GraphDatabase.driver, "__name__", "") == "_blocked_driver":
                return None
            driver = GraphDatabase.driver(
                self.uri,
                auth=(self.user, self.password),
                max_connection_lifetime=300,
                connection_timeout=self.timeout_s,
            )
            if str(self.uri).startswith("neo4j+s://"):
                try:
                    driver.verify_connectivity()
                except Exception as conn_err:
                    if any(k in repr(conn_err).lower() for k in ("routing", "ssl", "certificate", "serviceunavailable", "security")):
                        try:
                            driver.close()
                        except Exception:
                            pass
                        ssc_uri = str(self.uri).replace("neo4j+s://", "neo4j+ssc://")
                        logger.info("Retrying Neo4j connection with SSC encryption: %s", ssc_uri)
                        driver = GraphDatabase.driver(
                            ssc_uri,
                            auth=(self.user, self.password),
                            max_connection_lifetime=300,
                            connection_timeout=self.timeout_s,
                        )
            self._driver = driver
            return self._driver
        except Exception as exc:
            logger.warning("Could not initialize Neo4j driver: %s", exc)
            return None

    def close(self):
        if self._driver is not None:
            try:
                self._driver.close()
            except Exception:
                pass
            self._driver = None

    def record_alert_entities(self, alert_id: str, entities: Dict[str, List[ExtractedEntity]]) -> None:
        """In-memory recording for local session tracking and unit tests."""
        self._alerts[alert_id] = {
            "alert_id": alert_id,
            "recorded_at": datetime.now(timezone.utc).isoformat(),
            "entity_count": sum(len(v) for v in entities.values()),
        }
        for etype, items in entities.items():
            for item in items:
                k = f"{etype}:{item.canonical_value}"
                self._entities[k] = item

    def get_observed_entities(self) -> List[Dict[str, Any]]:
        return [e.to_dict() for e in self._entities.values()]

    def upsert_alert_graph(
        self,
        alert: Any,
        entities: Dict[str, List[ExtractedEntity]],
        allow_live: bool = True,
    ) -> Dict[str, Any]:
        """
        Idempotently creates/updates Alert node and links canonical entity nodes in Neo4j.
        Falls back seamlessly to in-memory tracking if allow_live is False or Neo4j is offline.
        """
        # Always record in memory for local session continuity
        alert_id = str(getattr(alert, "alert_id", None) or getattr(alert, "id", None) or "unknown")
        self.record_alert_entities(alert_id, entities)

        if not allow_live:
            return {
                "status": "RECORDED_IN_MEMORY",
                "alert_id": alert_id,
                "entity_count": sum(len(v) for v in entities.values()),
                "backend": "memory",
            }

        driver = self._get_driver()
        if not driver:
            return {
                "status": "DEGRADED",
                "alert_id": alert_id,
                "reason": "Neo4j driver not configured or unavailable",
                "backend": "memory",
            }

        event_id = str(getattr(alert, "event_id", None) or alert_id)
        trace_id = str(getattr(alert, "trace_id", None) or "unknown")
        correlation_id = str(getattr(alert, "correlation_id", None) or trace_id)
        rule_id = str(getattr(alert, "rule_id", "unknown"))
        rule_level = str(getattr(alert, "rule_level", "unknown"))
        severity = str(getattr(alert, "severity", "UNKNOWN"))
        source = str(getattr(alert, "source", "wazuh"))
        source_mode = str(getattr(alert, "source_mode", "live"))
        timestamp = str(getattr(alert, "timestamp", "") or datetime.now(timezone.utc).isoformat())
        description = str(getattr(alert, "description", "") or "")
        observed_at = datetime.now(timezone.utc).isoformat()

        stats = {
            "alert_id": alert_id,
            "hosts": 0,
            "ips": 0,
            "processes": 0,
            "users": 0,
            "hashes": 0,
            "ports": 0,
            "techniques_linked": 0,
        }

        try:
            with driver.session(database=self.database, default_access_mode="WRITE") as session:
                # 1. Upsert Alert Node (Idempotent MERGE)
                alert_cypher = (
                    "MERGE (a:Alert {id: $alert_id}) "
                    "ON CREATE SET "
                    "    a.event_id = $event_id, "
                    "    a.trace_id = $trace_id, "
                    "    a.correlation_id = $correlation_id, "
                    "    a.rule_id = $rule_id, "
                    "    a.rule_level = $rule_level, "
                    "    a.severity = $severity, "
                    "    a.source = $source, "
                    "    a.source_mode = $source_mode, "
                    "    a.timestamp = $timestamp, "
                    "    a.description = $description, "
                    "    a.created_at = $observed_at, "
                    "    a.observed_at = $observed_at, "
                    "    a.ingest_count = 1 "
                    "ON MATCH SET "
                    "    a.last_seen = $observed_at, "
                    "    a.ingest_count = coalesce(a.ingest_count, 1) + 1 "
                    "RETURN a.id AS id, a.ingest_count AS ingest_count"
                )
                session.run(
                    alert_cypher,
                    alert_id=alert_id,
                    event_id=event_id,
                    trace_id=trace_id,
                    correlation_id=correlation_id,
                    rule_id=rule_id,
                    rule_level=rule_level,
                    severity=severity,
                    source=source,
                    source_mode=source_mode,
                    timestamp=timestamp,
                    description=description,
                    observed_at=observed_at,
                    timeout=self.timeout_s,
                )

                # 2. Upsert Hosts: (Alert)-[:OBSERVED_ON]->(Host)
                for h in entities.get("host", []):
                    host_cypher = (
                        "MERGE (h:Host {name: $host_name}) "
                        "ON CREATE SET h.created_at = $observed_at "
                        "ON MATCH SET h.last_seen = $observed_at "
                        "WITH h "
                        "MATCH (a:Alert {id: $alert_id}) "
                        "MERGE (a)-[r:OBSERVED_ON]->(h) "
                        "ON CREATE SET r.observed_at = $observed_at"
                    )
                    session.run(host_cypher, host_name=h.canonical_value, alert_id=alert_id, observed_at=observed_at, timeout=self.timeout_s)
                    stats["hosts"] += 1

                # 3. Upsert IP Addresses: (Alert)-[:INVOLVES]->(IPAddress)
                for ip in entities.get("ip", []):
                    ip_cypher = (
                        "MERGE (ip:IPAddress {ip: $ip_val}) "
                        "ON CREATE SET ip.created_at = $observed_at "
                        "ON MATCH SET ip.last_seen = $observed_at "
                        "WITH ip "
                        "MATCH (a:Alert {id: $alert_id}) "
                        "MERGE (a)-[r:INVOLVES]->(ip) "
                        "ON CREATE SET r.observed_at = $observed_at"
                    )
                    session.run(ip_cypher, ip_val=ip.canonical_value, alert_id=alert_id, observed_at=observed_at, timeout=self.timeout_s)
                    stats["ips"] += 1

                # 4. Upsert Processes: (Alert)-[:CONTAINS]->(Process)
                for p in entities.get("process", []):
                    proc_cypher = (
                        "MERGE (p:Process {name: $proc_name}) "
                        "ON CREATE SET p.created_at = $observed_at "
                        "ON MATCH SET p.last_seen = $observed_at "
                        "WITH p "
                        "MATCH (a:Alert {id: $alert_id}) "
                        "MERGE (a)-[r:CONTAINS]->(p) "
                        "ON CREATE SET r.observed_at = $observed_at"
                    )
                    session.run(proc_cypher, proc_name=p.canonical_value, alert_id=alert_id, observed_at=observed_at, timeout=self.timeout_s)
                    stats["processes"] += 1

                # 5. Upsert Users: (Alert)-[:TARGETS_USER]->(User)
                for u in entities.get("user", []):
                    user_cypher = (
                        "MERGE (u:User {name: $user_name}) "
                        "ON CREATE SET u.created_at = $observed_at "
                        "ON MATCH SET u.last_seen = $observed_at "
                        "WITH u "
                        "MATCH (a:Alert {id: $alert_id}) "
                        "MERGE (a)-[r:TARGETS_USER]->(u) "
                        "ON CREATE SET r.observed_at = $observed_at"
                    )
                    session.run(user_cypher, user_name=u.canonical_value, alert_id=alert_id, observed_at=observed_at, timeout=self.timeout_s)
                    stats["users"] += 1

                # 6. Upsert FileHashes: (Alert)-[:HAS_HASH]->(FileHash)
                for fh in entities.get("file_hash", []):
                    hash_type = fh.metadata.get("hash_type", "sha256")
                    hash_cypher = (
                        "MERGE (fh:FileHash {hash: $hash_val}) "
                        "ON CREATE SET fh.created_at = $observed_at, fh.hash_type = $hash_type "
                        "ON MATCH SET fh.last_seen = $observed_at "
                        "WITH fh "
                        "MATCH (a:Alert {id: $alert_id}) "
                        "MERGE (a)-[r:HAS_HASH]->(fh) "
                        "ON CREATE SET r.observed_at = $observed_at"
                    )
                    session.run(hash_cypher, hash_val=fh.canonical_value, hash_type=hash_type, alert_id=alert_id, observed_at=observed_at, timeout=self.timeout_s)
                    stats["hashes"] += 1

                # 7. Evidence-grounded Technique Linkage: (Alert)-[:INDICATES]->(Technique)
                # Invariant: ONLY match existing curated Knowledge Graph technique nodes!
                for t in entities.get("mitre_technique", []):
                    tech_cypher = (
                        "MATCH (a:Alert {id: $alert_id}) "
                        "MATCH (t:Technique {id: $tech_id}) "
                        "MERGE (a)-[r:INDICATES]->(t) "
                        "ON CREATE SET r.evidence = $evidence, r.observed_at = $observed_at"
                    )
                    session.run(tech_cypher, alert_id=alert_id, tech_id=t.canonical_value, evidence=t.source_field, observed_at=observed_at, timeout=self.timeout_s)
                    stats["techniques_linked"] += 1

            return {
                "status": "UPSERTED_NEO4J",
                "backend": "neo4j",
                "details": stats,
            }
        except Exception as exc:
            logger.warning("Neo4j Operational Security Graph upsert failed: %s", exc)
            return {
                "status": "DEGRADED",
                "backend": "memory",
                "error": str(exc),
                "details": stats,
            }

    def get_alert_subgraph(self, alert_id: str) -> Dict[str, Any]:
        """Queries Neo4j for the Alert node and all its outgoing operational relationships."""
        driver = self._get_driver()
        if not driver:
            return {"status": "UNAVAILABLE", "nodes": [], "relationships": []}
        try:
            with driver.session(database=self.database, default_access_mode="READ") as session:
                cypher = (
                    "MATCH (a:Alert {id: $alert_id}) "
                    "OPTIONAL MATCH (a)-[r]->(target) "
                    "RETURN a, type(r) AS rel_type, labels(target) AS target_labels, properties(target) AS target_props"
                )
                res = session.run(cypher, alert_id=alert_id, timeout=self.timeout_s)
                records = list(res)
                if not records:
                    return {"status": "NOT_FOUND", "alert_id": alert_id, "nodes": [], "relationships": []}

                alert_node = records[0]["a"]
                relationships = []
                for rec in records:
                    if rec["rel_type"] is not None:
                        relationships.append({
                            "type": rec["rel_type"],
                            "target_labels": rec["target_labels"],
                            "target_properties": rec["target_props"],
                        })

                return {
                    "status": "FOUND",
                    "alert_id": alert_id,
                    "alert_properties": dict(alert_node.items()) if hasattr(alert_node, "items") else {},
                    "relationships": relationships,
                }
        except Exception as exc:
            logger.warning("Failed to query alert subgraph for %s: %s", alert_id, exc)
            return {"status": "ERROR", "error": str(exc), "nodes": [], "relationships": []}

    def get_multi_alert_subgraphs(self, alert_ids: List[str]) -> Dict[str, Dict[str, Any]]:
        """Batch queries Neo4j for multiple Alert nodes and their outgoing relationships in a single Cypher round-trip."""
        driver = self._get_driver()
        if not driver or not alert_ids:
            return {}
        try:
            with driver.session(database=self.database, default_access_mode="READ") as session:
                cypher = (
                    "MATCH (a:Alert) WHERE a.id IN $alert_ids "
                    "OPTIONAL MATCH (a)-[r]->(target) "
                    "RETURN a.id AS aid, a, type(r) AS rel_type, labels(target) AS target_labels, properties(target) AS target_props"
                )
                res = session.run(cypher, alert_ids=alert_ids, timeout=self.timeout_s)
                results: Dict[str, Dict[str, Any]] = {}
                for rec in res:
                    aid = rec["aid"]
                    if aid not in results:
                        a_node = rec["a"]
                        results[aid] = {
                            "status": "FOUND",
                            "alert_id": aid,
                            "alert_properties": dict(a_node.items()) if hasattr(a_node, "items") else {},
                            "relationships": [],
                        }
                    if rec["rel_type"] is not None:
                        results[aid]["relationships"].append({
                            "type": rec["rel_type"],
                            "target_labels": rec["target_labels"],
                            "target_properties": rec["target_props"],
                        })
                return results
        except Exception as exc:
            logger.warning("Failed to batch query alert subgraphs: %s", exc)
            return {}

    def delete_alert_subgraph(self, alert_id: str) -> int:
        """Safely deletes only the Alert node and its incident edges, preserving entity nodes."""
        driver = self._get_driver()
        if not driver:
            return 0
        try:
            with driver.session(database=self.database, default_access_mode="WRITE") as session:
                cypher = "MATCH (a:Alert {id: $alert_id}) DETACH DELETE a RETURN count(a) AS deleted_count"
                res = session.run(cypher, alert_id=alert_id, timeout=self.timeout_s)
                record = res.single()
                return record["deleted_count"] if record else 0
        except Exception as exc:
            logger.warning("Failed to delete alert %s: %s", alert_id, exc)
            return 0


# Graph Singletons
operational_security_graph = OperationalSecurityGraph()
security_knowledge_graph = SecurityKnowledgeGraph()


