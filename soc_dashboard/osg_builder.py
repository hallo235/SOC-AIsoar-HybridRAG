"""
soc_dashboard/osg_builder.py — Operational Security Graph built from persisted evidence (OSG-01, 2026-11-29).

The OSG view used to call `export_graph()` (a method that never existed) and read `nodes`/`edges` from a Neo4j result
that returns `relationships`, so it was empty in every deployment. The graph is now derived from the entities the
pipeline already extracted and persisted with each recommendation (`extracted_entities`): the same data written to
Neo4j, but durable, shared by every API/worker process and available without Neo4j.

Only observed values are drawn: an edge exists because the entity was extracted from that alert (`source_field`,
`confidence` kept as evidence). Alerts are linked to each other only through an entity they actually share.
Synthetic/replay alerts keep their `source_mode`, so the console can label them.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Tuple

# extracted entity type -> (node type used by the console, relationship from the alert)
ENTITY_TYPES: Dict[str, Tuple[str, str]] = {
    "ip": ("IPAddress", "OBSERVED_IP"),
    "host": ("Host", "ON_HOST"),
    "user": ("User", "INVOLVES_USER"),
    "process": ("Process", "RAN_PROCESS"),
    "file_hash": ("Hash", "HAS_HASH"),
    "domain": ("Domain", "CONTACTED_DOMAIN"),
    "port": ("Port", "USED_PORT"),
    "mitre_technique": ("Technique", "MAPPED_TO"),
    "cve": ("CVE", "REFERENCES_CVE"),
    "sigma": ("SigmaRule", "MATCHED_RULE"),
}
MAX_NODES = 400


def _alert_node(rec: Dict[str, Any]) -> Dict[str, Any]:
    aid = str(rec.get("alert_id") or rec.get("recommendation_id"))
    return {
        "id": f"alert:{aid}",
        "type": "Alert",
        "label": aid,
        "severity": rec.get("severity"),
        "category": "OSG_TELEMETRY",
        "properties": {
            "alert_id": aid,
            "recommendation_id": rec.get("recommendation_id"),
            "severity": rec.get("severity"),
            "risk_score": rec.get("risk_score"),
            "status": rec.get("status"),
            "attack_type": rec.get("attack_type"),
            "source": rec.get("source"),
            "source_mode": rec.get("source_mode"),
            "created_at": rec.get("created_at"),
        },
    }


def build_osg(recs: Iterable[Dict[str, Any]], *, max_nodes: int = MAX_NODES) -> Dict[str, Any]:
    nodes: Dict[str, Dict[str, Any]] = {}
    edges: List[Dict[str, Any]] = []
    alerts_without_entities = 0
    truncated = False
    alerts = 0
    for rec in recs:
        ents = rec.get("extracted_entities")
        if not isinstance(ents, dict) or not any(ents.get(k) for k in ENTITY_TYPES):
            alerts_without_entities += 1
            continue
        new_ids = []
        alert = _alert_node(rec)
        if alert["id"] not in nodes:
            new_ids.append(alert["id"])
        for etype, (ntype, _rel) in ENTITY_TYPES.items():
            for e in ents.get(etype) or []:
                value = (e or {}).get("canonical_value") or (e or {}).get("raw_value")
                if value and f"{etype}:{value}" not in nodes:
                    new_ids.append(f"{etype}:{value}")
        if len(nodes) + len(new_ids) > max_nodes:
            truncated = True
            break
        alerts += 1
        nodes[alert["id"]] = alert
        for etype, (ntype, rel) in ENTITY_TYPES.items():
            for e in ents.get(etype) or []:
                e = e or {}
                value = e.get("canonical_value") or e.get("raw_value")
                if not value:
                    continue
                nid = f"{etype}:{value}"
                node = nodes.setdefault(nid, {"id": nid, "type": ntype, "label": str(value), "category": "OSG_TELEMETRY",
                                              "properties": {"value": value, "entity_type": etype, "alert_count": 0}})
                node["properties"]["alert_count"] += 1
                edges.append({"source": alert["id"], "target": nid, "type": rel,
                              "properties": {"source_field": e.get("source_field"), "confidence": e.get("confidence")}})
    shared = sum(1 for n in nodes.values() if n["type"] != "Alert" and n["properties"]["alert_count"] > 1)
    return {
        "nodes": list(nodes.values()),
        "edges": edges,
        "total_nodes": len(nodes),
        "total_edges": len(edges),
        "alerts_in_graph": alerts,
        "alerts_without_entities": alerts_without_entities,
        "shared_entities": shared,
        "truncated": truncated,
        "backend": "recommendation_store",
        "note": "Built from entities extracted from each alert and persisted with its recommendation; "
                "alerts are connected only through entities they actually share.",
    }


def find_recommendation(store: Any, alert_id: str) -> Optional[Dict[str, Any]]:
    return store.get_by_alert_id(alert_id) or store.get_recommendation(alert_id) or \
        store.get_recommendation(f"rec-{alert_id}")
