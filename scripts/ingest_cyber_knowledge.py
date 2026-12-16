"""
ingest_cyber_knowledge.py
Script bóc tách và nạp Cơ sở Tri thức An toàn thông tin (Cybersecurity Knowledge Base)
lên Neo4j phục vụ AI Agent / GraphRAG.

Hỗ trợ:
1. Bóc tách 104 kịch bản tấn công Atomic Red Team & ATT&CK mappings từ data/Security-Datasets/datasets/atomic/_metadata/*.yaml
2. Chuẩn hóa MITRE ATT&CK Tactics, Techniques, Tools, Scenarios
3. Tạo Constraints Unique trên Neo4j để đảm bảo Idempotency (không trùng lặp dữ liệu)
4. Hỗ trợ chế độ Dry-Run để preview trước khi ghi lên DB
"""

import os
import glob
import yaml
import argparse
from dotenv import load_dotenv
from neo4j import GraphDatabase

load_dotenv()

NEO4J_URI = os.getenv("NEO4J_URI") or ""
NEO4J_USER = os.getenv("NEO4J_USER") or ""
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD") or ""

# Bảng tra cứu chuẩn MITRE ATT&CK Tactics
ATTACK_TACTICS_LOOKUP = {
    "TA0001": {"name": "Initial Access", "name_vi": "Truy cập ban đầu"},
    "TA0002": {"name": "Execution", "name_vi": "Thực thi"},
    "TA0003": {"name": "Persistence", "name_vi": "Duy trì truy cập"},
    "TA0004": {"name": "Privilege Escalation", "name_vi": "Leo thang đặc quyền"},
    "TA0005": {"name": "Defense Evasion", "name_vi": "Né tránh phòng thủ"},
    "TA0006": {"name": "Credential Access", "name_vi": "Đánh cắp định danh"},
    "TA0007": {"name": "Discovery", "name_vi": "Thám sát hệ thống"},
    "TA0008": {"name": "Lateral Movement", "name_vi": "Di chuyển ngang"},
    "TA0009": {"name": "Collection", "name_vi": "Thu thập dữ liệu"},
    "TA0010": {"name": "Exfiltration", "name_vi": "Rò rỉ dữ liệu"},
    "TA0011": {"name": "Command and Control", "name_vi": "Điều khiển & Ra lệnh C2"},
    "TA0040": {"name": "Impact", "name_vi": "Phá hoại & Tác động"},
}


def parse_metadata_yamls(metadata_dir: str):
    """Bóc tách tri thức từ các file YAML Attack Metadata."""
    yaml_files = glob.glob(os.path.join(metadata_dir, "*.yaml"))
    print(f"[*] Tìm thấy {len(yaml_files)} tệp YAML metadata trong {metadata_dir}...")

    scenarios = []
    techniques = {}
    tactics = {}
    tools = {}
    relations = []

    for fpath in yaml_files:
        try:
            with open(fpath, "r", encoding="utf-8") as fp:
                data = yaml.safe_load(fp)
            if not isinstance(data, dict):
                continue

            scenario_id = data.get("id") or os.path.basename(fpath).replace(".yaml", "")
            title = data.get("title", "Unknown Scenario")
            description = (data.get("description") or "").strip()
            platform = ", ".join(data.get("platform", [])) if isinstance(data.get("platform"), list) else str(data.get("platform", "Windows"))
            tags = data.get("tags") or []

            scenarios.append({
                "id": scenario_id,
                "title": title,
                "description": description[:1000],  # giới hạn độ dài
                "platform": platform,
                "tags": tags,
                "source": "Security-Datasets-Atomic"
            })

            # Trích xuất Tools sử dụng
            sim_tools = (data.get("simulation") or {}).get("tools") or []
            for t in sim_tools:
                if isinstance(t, dict) and t.get("name"):
                    tool_name = t["name"].strip()
                    tool_type = t.get("type", "Adversary Tool")
                    tools[tool_name] = {"name": tool_name, "type": tool_type}
                    relations.append({
                        "type": "USES_TOOL",
                        "source_label": "AttackScenario",
                        "source_id": scenario_id,
                        "target_label": "Tool",
                        "target_id": tool_name
                    })

            # Trích xuất ATT&CK Mappings
            mappings = data.get("attack_mappings") or []
            for m in mappings:
                if not isinstance(m, dict):
                    continue
                tech_id_raw = m.get("technique")
                if not tech_id_raw:
                    continue
                sub_tech = m.get("sub-technique")
                tech_id = f"{tech_id_raw}.{sub_tech}" if sub_tech else str(tech_id_raw)

                if tech_id not in techniques:
                    techniques[tech_id] = {
                        "id": tech_id,
                        "title": f"ATT&CK Technique {tech_id}",
                        "source": "MITRE ATT&CK"
                    }

                relations.append({
                    "type": "USES_TECHNIQUE",
                    "source_label": "AttackScenario",
                    "source_id": scenario_id,
                    "target_label": "Technique",
                    "target_id": tech_id
                })

                # Mối quan hệ giữa Technique và Tactic
                for tac_id in m.get("tactics") or []:
                    tac_id_clean = str(tac_id).strip()
                    tac_info = ATTACK_TACTICS_LOOKUP.get(tac_id_clean, {"name": tac_id_clean, "name_vi": tac_id_clean})
                    tactics[tac_id_clean] = {
                        "id": tac_id_clean,
                        "name": tac_info["name"],
                        "name_vi": tac_info["name_vi"]
                    }
                    relations.append({
                        "type": "HAS_TACTIC",
                        "source_label": "Technique",
                        "source_id": tech_id,
                        "target_label": "AttackTactic",
                        "target_id": tac_id_clean
                    })

        except Exception as err:
            print(f"[!] Lỗi khi đọc file {fpath}: {err}")

    return scenarios, list(techniques.values()), list(tactics.values()), list(tools.values()), relations


def ensure_neo4j_constraints(driver):
    """Tạo constraints bảo đảm tính duy nhất và tăng tốc truy vấn."""
    constraints = [
        "CREATE CONSTRAINT c_technique_id IF NOT EXISTS FOR (t:Technique) REQUIRE t.id IS UNIQUE",
        "CREATE CONSTRAINT c_tactic_id IF NOT EXISTS FOR (tac:AttackTactic) REQUIRE tac.id IS UNIQUE",
        "CREATE CONSTRAINT c_scenario_id IF NOT EXISTS FOR (s:AttackScenario) REQUIRE s.id IS UNIQUE",
        "CREATE CONSTRAINT c_tool_name IF NOT EXISTS FOR (tool:Tool) REQUIRE tool.name IS UNIQUE",
    ]
    with driver.session() as session:
        for c in constraints:
            try:
                session.run(c)
            except Exception as e:
                print(f"[*] Ghi chú Constraint: {e}")


def ingest_knowledge_to_neo4j(scenarios, techniques, tactics, tools, relations, batch_size=200):
    """Nạp toàn bộ thực thể và quan hệ tri thức vào Neo4j bằng MERGE."""
    print(f"[*] Đang kết nối Neo4j tại: {NEO4J_URI}...")
    driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))

    ensure_neo4j_constraints(driver)

    with driver.session() as session:
        # 1. Nạp Tactics
        print(f"-> Đang nạp {len(tactics)} AttackTactic nodes...")
        session.run("""
            UNWIND $batch AS row
            MERGE (tac:AttackTactic {id: row.id})
            ON CREATE SET tac.name = row.name, tac.name_vi = row.name_vi
            ON MATCH SET tac.name = row.name, tac.name_vi = row.name_vi
        """, batch=tactics)

        # 2. Nạp Techniques
        print(f"-> Đang nạp {len(techniques)} Technique nodes...")
        session.run("""
            UNWIND $batch AS row
            MERGE (t:Technique {id: row.id})
            ON CREATE SET t.title = row.title, t.source = row.source
        """, batch=techniques)

        # 3. Nạp Tools
        print(f"-> Đang nạp {len(tools)} Tool nodes...")
        session.run("""
            UNWIND $batch AS row
            MERGE (tool:Tool {name: row.name})
            ON CREATE SET tool.type = row.type
        """, batch=tools)

        # 4. Nạp Scenarios
        print(f"-> Đang nạp {len(scenarios)} AttackScenario nodes...")
        for i in range(0, len(scenarios), batch_size):
            chunk = scenarios[i:i + batch_size]
            session.run("""
                UNWIND $batch AS row
                MERGE (s:AttackScenario {id: row.id})
                ON CREATE SET s.title = row.title,
                              s.description = row.description,
                              s.platform = row.platform,
                              s.tags = row.tags,
                              s.source = row.source
            """, batch=chunk)

        # 5. Nạp Relationships
        print(f"-> Đang nạp {len(relations)} Tri thức Mối quan hệ...")
        # Lọc theo loại quan hệ để chạy Cypher tối ưu
        has_tactic_rels = [r for r in relations if r["type"] == "HAS_TACTIC"]
        uses_tech_rels = [r for r in relations if r["type"] == "USES_TECHNIQUE"]
        uses_tool_rels = [r for r in relations if r["type"] == "USES_TOOL"]

        if has_tactic_rels:
            session.run("""
                UNWIND $batch AS row
                MATCH (t:Technique {id: row.source_id})
                MATCH (tac:AttackTactic {id: row.target_id})
                MERGE (t)-[:HAS_TACTIC]->(tac)
            """, batch=has_tactic_rels)

        if uses_tech_rels:
            session.run("""
                UNWIND $batch AS row
                MATCH (s:AttackScenario {id: row.source_id})
                MATCH (t:Technique {id: row.target_id})
                MERGE (s)-[:USES_TECHNIQUE]->(t)
            """, batch=uses_tech_rels)

        if uses_tool_rels:
            session.run("""
                UNWIND $batch AS row
                MATCH (s:AttackScenario {id: row.source_id})
                MATCH (tool:Tool {name: row.target_id})
                MERGE (s)-[:USES_TOOL]->(tool)
            """, batch=uses_tool_rels)

    driver.close()
    print("[✓] Hoàn tất nạp cơ sở tri thức lên Neo4j thành công!")


def main():
    parser = argparse.ArgumentParser(description="Bóc tách và nạp tri thức ATTT lên Neo4j")
    base_proj = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    default_dir = os.path.join(base_proj, "data", "Security-Datasets", "datasets", "atomic", "_metadata")
    parser.add_argument("--metadata-dir", default=default_dir,
                        help="Thư mục chứa các tệp metadata yaml")
    parser.add_argument("--dry-run", action="store_true",
                        help="Chỉ thống kê bóc tách, không ghi lên Neo4j")
    args = parser.parse_args()

    scenarios, techniques, tactics, tools, relations = parse_metadata_yamls(args.metadata_dir)

    print("\n=== THỐNG KÊ TRI THỨC ĐÃ BÓC TÁCH ===")
    print(f"- Kịch bản tấn công (AttackScenario): {len(scenarios)}")
    print(f"- Kỹ thuật ATT&CK (Technique):         {len(techniques)}")
    print(f"- Chiến thuật ATT&CK (AttackTactic):   {len(tactics)}")
    print(f"- Công cụ tấn công (Tool):             {len(tools)}")
    print(f"- Mối quan hệ liên kết (Relations):     {len(relations)}")

    if args.dry_run:
        print("\n[!] Đang ở chế độ DRY-RUN: Không ghi vào Neo4j. Chạy bỏ cờ --dry-run để nạp chính thức.")
        return

    ingest_knowledge_to_neo4j(scenarios, techniques, tactics, tools, relations)


if __name__ == "__main__":
    main()
