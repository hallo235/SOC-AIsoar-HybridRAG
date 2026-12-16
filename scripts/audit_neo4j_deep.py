import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from soar.entity_extractor import operational_security_graph
import json
from typing import LiteralString, cast

def audit_neo4j():
    driver = operational_security_graph._get_driver()
    if not driver:
        print("Neo4j Driver: NOT CONNECTED")
        return

    with driver.session(database=operational_security_graph.database, default_access_mode="READ") as session:
        print("=== NEO4J AURA GRAPH AUDIT ===")
        # 1. Total nodes and labels
        labels = [r["label"] for r in session.run("CALL db.labels() YIELD label RETURN label")]
        print(f"Total Labels: {len(labels)}")
        total_nodes = 0
        for l in labels:
            c = session.run(cast(LiteralString, f"MATCH (n:`{l}`) RETURN count(n) AS c")).single(strict=True)["c"]
            total_nodes += c
            print(f"  Node Label `{l}`: {c} nodes")
        print(f"Total Nodes (sum): {total_nodes}")

        # Actual distinct nodes
        distinct_nodes = session.run("MATCH (n) RETURN count(n) AS c").single(strict=True)["c"]
        print(f"Total Distinct Nodes: {distinct_nodes}")

        # 2. Total relationships and types
        rel_types = [r["relationshipType"] for r in session.run("CALL db.relationshipTypes() YIELD relationshipType RETURN relationshipType")]
        print(f"\nTotal Relationship Types: {len(rel_types)}")
        total_rels = session.run("MATCH ()-[r]->() RETURN count(r) AS c").single(strict=True)["c"]
        print(f"Total Distinct Relationships: {total_rels}")
        for rt in rel_types:
            c = session.run(cast(LiteralString, f"MATCH ()-[r:`{rt}`]->() RETURN count(r) AS c")).single(strict=True)["c"]
            print(f"  Rel Type `{rt}`: {c} instances")

        # 3. Provenance and properties inspection
        sample_scenarios = list(session.run("MATCH (n:AttackScenario) RETURN properties(n) AS p LIMIT 2"))
        print("\nSample AttackScenario properties:")
        for s in sample_scenarios:
            print(" ", json.dumps(s["p"], default=str))

        sample_techniques = list(session.run("MATCH (n:Technique) RETURN properties(n) AS p LIMIT 2"))
        print("\nSample Technique properties:")
        for t in sample_techniques:
            print(" ", json.dumps(t["p"], default=str))

        # 4. Orphan nodes check
        orphans = list(session.run("MATCH (n) WHERE NOT (n)--() RETURN labels(n) AS lbl, count(n) AS c"))
        print(f"\nOrphan Nodes count: {len(orphans)}")
        for o in orphans:
            print(f"  Orphan label {o['lbl']}: {o['c']} nodes")

        # 5. Check SKG vs OSG separation
        # Curated labels: Technique, AttackTactic, Tool, AttackScenario
        # Operational labels: Alert, Host, IPAddress, Process, User, FileHash
        osg_nodes = session.run("MATCH (n) WHERE any(l IN labels(n) WHERE l IN ['Alert', 'Host', 'IPAddress', 'Process', 'User', 'FileHash', 'Port', 'NetworkConnection', 'PortBind']) RETURN count(n) AS c").single(strict=True)["c"]
        skg_nodes = session.run("MATCH (n) WHERE any(l IN labels(n) WHERE l IN ['Technique', 'AttackTactic', 'Tool', 'AttackScenario']) RETURN count(n) AS c").single(strict=True)["c"]
        print("\nGraph Separation:")
        print(f"  Curated SKG Nodes: {skg_nodes}")
        print(f"  Operational OSG Nodes: {osg_nodes}")

if __name__ == "__main__":
    audit_neo4j()
