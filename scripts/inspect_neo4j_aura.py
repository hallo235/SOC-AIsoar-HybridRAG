import sys
from typing import LiteralString, cast
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from soar.entity_extractor import operational_security_graph

driver = operational_security_graph._get_driver()
if not driver:
    print("Neo4j Driver: NOT CONNECTED")
    sys.exit(1)

try:
    driver.verify_connectivity()
    print("Neo4j Connectivity: VERIFIED CONNECTED")
    with driver.session(database=operational_security_graph.database, default_access_mode="READ") as session:
        # 1. Inspect constraints
        c_res = session.run("SHOW CONSTRAINTS")
        constraints = [dict(r) for r in c_res]
        print(f"Total Active Constraints: {len(constraints)}")
        for c in constraints:
            print(f"  Constraint: {c.get('name')} | Type: {c.get('type')} | Entity: {c.get('labelsOrTypes')} {c.get('properties')}")

        # 2. Count nodes by label
        l_res = session.run("CALL db.labels() YIELD label RETURN label")
        labels = [r["label"] for r in l_res]
        print(f"Labels found: {labels}")
        for l in labels:
            cnt = session.run(cast(LiteralString, f"MATCH (n:`{l}`) RETURN count(n) AS c")).single(strict=True)["c"]
            print(f"  Label '{l}': {cnt} nodes")

        # 3. Test batch query get_multi_alert_subgraphs with empty and sample
        batch_res = operational_security_graph.get_multi_alert_subgraphs(["SAMPLE_NON_EXISTENT"])
        print(f"Batch query test result keys: {list(batch_res.keys())}")
finally:
    pass
