# ingest_all_datasets_and_yaml.py
import os
import json
import zipfile
import yaml
import time
from dotenv import load_dotenv
from neo4j import GraphDatabase

print("=== CHƯƠNG TRÌNH NẠP TOÀN BỘ DATASET & YAML LÊN NEO4J ===")

load_dotenv()

NEO4J_URI = os.getenv("NEO4J_URI")
NEO4J_USER = os.getenv("NEO4J_USER")
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATASETS_ROOT = os.path.join(BASE_DIR, "data", "Security-Datasets")

BATCH_SIZE = 2000
MAX_LOGS_PER_RUN = 150000

CYPHER_5156_WITH_YAML = """
UNWIND $batch AS row
MERGE (h:Host {name: row.hostname, source: row.source})
MERGE (p:Process {pid: row.pid, path: row.path, source: row.source})
  ON CREATE SET p.name = row.proc_name
MERGE (h)-[:RUNS]->(p)

MERGE (src_ip:IPAddress {ip: row.src_ip, source: row.source})
MERGE (dst_ip:IPAddress {ip: row.dst_ip, source: row.source})
MERGE (dst_port:Port {number: row.dst_port, protocol: row.protocol, source: row.source})

CREATE (e:NetworkConnection {
    timestamp: row.timestamp,
    event_id: row.event_id,
    direction: row.direction,
    source: row.source
})
CREATE (p)-[:TRIGGERED]->(e)
CREATE (e)-[:FROM_IP]->(src_ip)
CREATE (e)-[:TO_IP]->(dst_ip)
CREATE (e)-[:TO_PORT]->(dst_port)

FOREACH (_ IN CASE WHEN row.technique_id IS NOT NULL THEN [1] ELSE [] END |
    MERGE (tech:Technique {id: row.technique_id, source: row.source})
      ON CREATE SET tech.title = row.technique_title
    MERGE (p)-[:ASSOCIATED_WITH_ATTACK]->(tech)
)
"""

CYPHER_5158_WITH_YAML = """
UNWIND $batch AS row
MERGE (h:Host {name: row.hostname, source: row.source})
MERGE (p:Process {pid: row.pid, path: row.path, source: row.source})
  ON CREATE SET p.name = row.proc_name
MERGE (h)-[:RUNS]->(p)

MERGE (src_ip:IPAddress {ip: row.src_ip, source: row.source})
MERGE (src_port:Port {number: row.src_port, protocol: row.protocol, source: row.source})

CREATE (e:PortBind {
    timestamp: row.timestamp,
    event_id: row.event_id,
    source: row.source
})
CREATE (p)-[:TRIGGERED]->(e)
CREATE (e)-[:ON_IP]->(src_ip)
CREATE (e)-[:ON_PORT]->(src_port)

FOREACH (_ IN CASE WHEN row.technique_id IS NOT NULL THEN [1] ELSE [] END |
    MERGE (tech:Technique {id: row.technique_id, source: row.source})
      ON CREATE SET tech.title = row.technique_title
    MERGE (p)-[:ASSOCIATED_WITH_ATTACK]->(tech)
)
"""

def get_process_name(path):
    if not path:
        return "Unknown"
    return path.split("\\")[-1]

def send_batch(driver, query, batch):
    with driver.session() as session:
        session.run(query, batch=batch)

def parse_yaml_metadata(yaml_path):
    try:
        with open(yaml_path, 'r', encoding='utf-8') as f:
            data = yaml.safe_load(f)
            technique_id = data.get("attack_technique") or data.get("technique") or "Unknown"
            technique_title = data.get("title") or data.get("display_name") or "Unknown Attack"
            return technique_id, technique_title
    except Exception:
        return None, None

def scan_and_ingest_all():
    if not os.path.exists(DATASETS_ROOT):
        print(f"[LỖI] Thư mục {DATASETS_ROOT} không tồn tại!")
        return

    print(f"[*] Đang kết nối tới Neo4j tại: {NEO4J_URI}...")
    driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))

    batch_5156 = []
    batch_5158 = []
    total_logs_processed = 0
    total_zip_files = 0
    start_time = time.time()

    for root, dirs, files in os.walk(DATASETS_ROOT):
        yaml_info = {"id": None, "title": None}
        
        yaml_files = [f for f in files if f.endswith('.yaml') or f.endswith('.yml')]
        if yaml_files:
            yaml_path = os.path.join(root, yaml_files[0])
            tech_id, tech_title = parse_yaml_metadata(yaml_path)
            yaml_info["id"] = tech_id
            yaml_info["title"] = tech_title

        zip_files = [f for f in files if f.endswith('.zip')]
        for z_file in zip_files:
            if total_logs_processed >= MAX_LOGS_PER_RUN:
                break

            zip_path = os.path.join(root, z_file)
            total_zip_files += 1

            try:
                with zipfile.ZipFile(zip_path, 'r') as z:
                    for filename in z.namelist():
                        if filename.endswith('.json'):
                            with z.open(filename) as f:
                                for line in f:
                                    if total_logs_processed >= MAX_LOGS_PER_RUN:
                                        break
                                    line_str = line.decode('utf-8', errors='ignore').strip()
                                    if not line_str:
                                        continue
                                    try:
                                        log_data = json.loads(line_str)
                                        event_id = int(log_data.get("EventID", 0))

                                        if event_id not in [5156, 5158]:
                                            continue

                                        pid = log_data.get("ProcessID") or log_data.get("ProcessId") or "Unknown"
                                        app_path = log_data.get("Application", "Unknown")

                                        common_data = {
                                            "event_id": event_id,
                                            "timestamp": log_data.get("TimeCreated"),
                                            "hostname": log_data.get("Hostname", "Unknown"),
                                            "pid": pid,
                                            "path": app_path,
                                            "proc_name": get_process_name(app_path),
                                            "protocol": log_data.get("Protocol", "Unknown"),
                                            "src_ip": log_data.get("SourceAddress", "0.0.0.0"),
                                            "technique_id": yaml_info["id"],
                                            "technique_title": yaml_info["title"],
                                            "source": "historical_dataset"
                                        }

                                        if event_id == 5156:
                                            common_data.update({
                                                "dst_ip": log_data.get("DestAddress", "0.0.0.0"),
                                                "dst_port": log_data.get("DestPort", "0"),
                                                "direction": "Outbound" if log_data.get("Direction") == "%%14593" else "Inbound"
                                            })
                                            batch_5156.append(common_data)
                                        elif event_id == 5158:
                                            common_data.update({
                                                "src_port": log_data.get("SourcePort", "0")
                                            })
                                            batch_5158.append(common_data)

                                        total_logs_processed += 1

                                        if len(batch_5156) >= BATCH_SIZE:
                                            send_batch(driver, CYPHER_5156_WITH_YAML, batch_5156)
                                            batch_5156.clear()

                                        if len(batch_5158) >= BATCH_SIZE:
                                            send_batch(driver, CYPHER_5158_WITH_YAML, batch_5158)
                                            batch_5158.clear()

                                    except json.JSONDecodeError:
                                        continue
            except Exception as e:
                continue

    if batch_5156:
        send_batch(driver, CYPHER_5156_WITH_YAML, batch_5156)
    if batch_5158:
        send_batch(driver, CYPHER_5158_WITH_YAML, batch_5158)

    driver.close()
    print(f"\n[THÀNH CÔNG] Đã nạp xong {total_logs_processed:,} bản ghi dataset gắn nhãn 'historical_dataset'.")

if __name__ == "__main__":
    scan_and_ingest_all()