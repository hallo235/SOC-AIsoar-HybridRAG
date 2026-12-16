"""
scripts/verify_mission4d_live_intelligence.py
Mission 4D: Live SOC Intelligence Validation & Operational Graph Verification Script.

Executes standalone against live Neo4j Aura:
- Tests database constraints
- Tests Alert node and entity node creation (Host, IP, Process, User, MITRE)
- Verifies evidence-grounded relationships: OBSERVED_ON, INVOLVES, CONTAINS, TARGETS_USER, INDICATES
- Tests Idempotency (re-ingesting duplicate alert creates 0 duplicate nodes, increments ingest_count)
- Tests Curated Security Knowledge Graph immutability
- Cleans up ephemeral test alert node safely
"""

from __future__ import annotations

import json
import os
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from dotenv import load_dotenv

# Load workspace .env
root_dir = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(root_dir))
load_dotenv(root_dir / ".env")

from neo4j import GraphDatabase
from soar.schemas import NormalizedAlert
from soar.entity_extractor import (
    operational_security_graph,
    extract_and_resolve_entities,
    SecurityKnowledgeGraph,
    KnowledgeGraphImmutabilityError,
)

def run_live_verification():
    print("=" * 80)
    print("MISSION 4D: LIVE NEO4J AURA OPERATIONAL SECURITY GRAPH VERIFICATION")
    print("=" * 80)

    uri = os.getenv("NEO4J_URI")
    user = os.getenv("NEO4J_USER") or os.getenv("NEO4J_USERNAME")
    password = os.getenv("NEO4J_PASSWORD")
    database = os.getenv("NEO4J_DATABASE", "neo4j")  # instance-specific name comes from the environment only

    print(f"[*] Target Aura URI : {uri}")
    print(f"[*] Target Username : {user}")
    print(f"[*] Target Database : {database}")

    if not (uri and user and password):
        print("[!] ERROR: Missing NEO4J credentials in environment.")
        sys.exit(1)

    driver = GraphDatabase.driver(uri, auth=(user, password))
    driver.verify_connectivity()
    print("[+] Neo4j Aura connectivity confirmed.")

    # 1. Check Constraints
    print("\n--- 1. ACTIVE DATABASE CONSTRAINTS ---")
    with driver.session(database=database) as session:
        constraints = session.run("SHOW CONSTRAINTS").data()
        for c in constraints:
            print(f"    - Constraint: {c.get('name')} | Type: {c.get('type')} | Entity: {c.get('entityType')} | Labels: {c.get('labelsOrTypes')} | Properties: {c.get('properties')}")

    # 2. Check SKG Baseline
    print("\n--- 2. CURATED SECURITY KNOWLEDGE GRAPH BASELINE ---")
    with driver.session(database=database) as session:
        skg_counts = session.run(
            "MATCH (t:Technique) RETURN count(t) AS technique_count"
        ).single(strict=True)["technique_count"]
        tactic_counts = session.run(
            "MATCH (tac:AttackTactic) RETURN count(tac) AS tactic_count"
        ).single(strict=True)["tactic_count"]
        print(f"[+] Baseline Curated MITRE Techniques : {skg_counts}")
        print(f"[+] Baseline Curated Attack Tactics    : {tactic_counts}")

    # 3. Test SKG Immutability Guard
    print("\n--- 3. VERIFY SKG IMMUTABILITY GUARD ---")
    skg = SecurityKnowledgeGraph(is_read_only=True)
    try:
        skg.write_alert_observation(alert_id="illegal_mutation", technique="T1059")
        print("[!] FAILURE: SKG allowed mutation!")
        sys.exit(1)
    except KnowledgeGraphImmutabilityError as exc:
        print(f"[+] PASS: SKG Immutability correctly rejected mutation: {exc}")

    # 4. Ingest Live Alert into Operational Security Graph
    test_id = uuid.uuid4().hex[:8]
    test_alert_id = f"m4d-live-alert-{test_id}"
    test_event_id = f"ev-m4d-{test_id}"
    now_iso = datetime.now(timezone.utc).isoformat()

    print(f"\n--- 4. INGEST LIVE ALERT: {test_alert_id} ---")
    alert = NormalizedAlert(
        alert_id=test_alert_id,
        event_id=test_event_id,
        trace_id=f"tr-{test_alert_id}",
        correlation_id=f"tr-{test_alert_id}",
        timestamp=now_iso,
        source="wazuh",
        source_type="wazuh",
        source_alert_id=f"wazuh-{test_alert_id}",
        original_source={},
        rule_id="T1059.001",
        rule_level="8",
        severity="HIGH",
        description="PowerShell encoded download cradle executed by svc_backend",
        agent="prod-app-node-01",
        host="srv-prod-api.corp.internal",
        user="svc_backend",
        ip="198.51.100.88",
        process="powershell.exe",
        raw_event={"sha256": "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a"},
    )

    entities = extract_and_resolve_entities(alert)
    print(f"[*] Extracted entity categories: {list(entities.keys())}")
    for k, v in entities.items():
        if v:
            print(f"    - {k}: {[e.canonical_value for e in v]}")

    upsert_res = operational_security_graph.upsert_alert_graph(alert, entities, allow_live=True)
    print(f"[+] First Ingest Result: {json.dumps(upsert_res, indent=2)}")

    # 5. Query Subgraph & Validate Nodes and Relationships
    print(f"\n--- 5. QUERY OPERATIONAL SUBGRAPH FOR {test_alert_id} ---")
    subgraph = operational_security_graph.get_alert_subgraph(test_alert_id)
    print(f"[*] Alert node properties: {json.dumps(subgraph['alert_properties'], indent=2)}")
    print(f"[*] Relationships created ({len(subgraph['relationships'])}):")
    for r in subgraph["relationships"]:
        print(f"    - (Alert:{test_alert_id}) -[:{r['type']}]-> ({r['target_labels']}: {r['target_properties']})")

    assert subgraph["alert_properties"]["id"] == test_alert_id
    assert subgraph["alert_properties"]["ingest_count"] == 1
    rel_types = set(r["type"] for r in subgraph["relationships"])
    assert "OBSERVED_ON" in rel_types
    assert "INVOLVES" in rel_types
    assert "CONTAINS" in rel_types
    assert "TARGETS_USER" in rel_types
    assert "INDICATES" in rel_types
    print("[+] All 5 evidence-grounded relationships confirmed in live graph.")

    # 6. Test Idempotency (Duplicate Ingest)
    print(f"\n--- 6. IDEMPOTENCY TEST (DUPLICATE INGEST OF {test_alert_id}) ---")
    upsert_res_2 = operational_security_graph.upsert_alert_graph(alert, entities, allow_live=True)
    subgraph_2 = operational_security_graph.get_alert_subgraph(test_alert_id)
    print(f"[+] Second Ingest Result: {json.dumps(upsert_res_2, indent=2)}")
    print(f"[*] Updated ingest_count: {subgraph_2['alert_properties']['ingest_count']}")
    print(f"[*] Relationship count after second ingest: {len(subgraph_2['relationships'])}")

    assert subgraph_2["alert_properties"]["ingest_count"] == 2
    assert len(subgraph_2["relationships"]) == len(subgraph["relationships"])
    print("[+] PASS: Idempotency verified (ingest_count=2, zero duplicate edges created).")

    # 7. Safe Cleanup of Ephemeral Test Alert Subgraph
    print("\n--- 7. SAFE CLEANUP OF TEST ALERT ---")
    clean_res = operational_security_graph.delete_alert_subgraph(test_alert_id)
    print(f"[+] Cleanup Result: {clean_res}")

    # Verify Alert node is gone
    subgraph_3 = operational_security_graph.get_alert_subgraph(test_alert_id)
    assert subgraph_3["status"] == "NOT_FOUND"
    print(f"[+] Subgraph query after cleanup: {subgraph_3['status']} (clean).")

    # Verify SKG Techniques are still identical
    with driver.session(database=database) as session:
        skg_counts_after = session.run(
            "MATCH (t:Technique) RETURN count(t) AS technique_count"
        ).single(strict=True)["technique_count"]
        assert skg_counts_after == skg_counts
        print(f"[+] PASS: Curated SKG node count is completely untouched ({skg_counts_after} Techniques).")

    driver.close()
    print("\n" + "=" * 80)
    print("MISSION 4D LIVE NEO4J AURA OPERATIONAL GRAPH: VERIFIED AND CLEAN")
    print("=" * 80)

if __name__ == "__main__":
    run_live_verification()
