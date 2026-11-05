# scripts/check_nodes.py
import os
from pathlib import Path
from dotenv import load_dotenv
from neo4j import GraphDatabase

base_proj = Path(__file__).resolve().parent.parent
load_dotenv(base_proj / ".env")

driver = GraphDatabase.driver(
    os.getenv("NEO4J_URI"), 
    auth=(os.getenv("NEO4J_USER"), os.getenv("NEO4J_PASSWORD"))
)

with driver.session() as session:
    print("=== THỐNG KÊ CÁC NODE TRONG NEO4J DATABASE ===")
    
    # Đếm số lượng Node theo từng nhãn (Label)
    result = session.run("MATCH (n) RETURN labels(n)[0] AS Label, count(n) AS Count")
    for record in result:
        print(f"- Node [{record['Label']}]: {record['Count']:,} nút")
        
    # Đếm tổng số mối quan hệ
    rel_result = session.run("MATCH ()-[r]->() RETURN count(r) AS TotalRels")
    print(f"\n-> Tổng số Mối quan hệ (Relationships): {rel_result.single()['TotalRels']:,}")

driver.close()
