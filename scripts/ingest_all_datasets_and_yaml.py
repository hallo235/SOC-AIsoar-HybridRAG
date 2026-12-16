# ingest_all_datasets_and_yaml.py
import os
import json
import zipfile
import yaml
import time
from typing import Any, Dict
from dotenv import load_dotenv
from neo4j import GraphDatabase

print("=== CHƯƠNG TRÌNH NẠP TOÀN BỘ DATASET & YAML LÊN NEO4J (GENERIC INGEST) ===")

load_dotenv()

NEO4J_URI = os.getenv("NEO4J_URI") or ""
NEO4J_USER = os.getenv("NEO4J_USER") or ""
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD") or ""

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATASETS_ROOT = os.path.join(BASE_DIR, "data", "Security-Datasets")

BATCH_SIZE = 2000
MAX_LOGS_PER_RUN = 150000

# Cypher Query tổng quát cho mọi Event ID
CYPHER_GENERIC_INGEST = """
UNWIND $batch AS row

// 1. Tạo node Host (Luôn có)
MERGE (h:Host {name: row.hostname, source: row.source})

// 2. Tạo node Event tổng quát
CREATE (e:Event {
    event_id: row.event_id,
    timestamp: row.timestamp,
    protocol: row.protocol,
    source: row.source
})
MERGE (h)-[:LOGGED]->(e)

// 3. Liên kết Process nếu có thông tin PID hoặc Path
FOREACH (_ IN CASE WHEN row.pid <> 'Unknown' OR row.path <> 'Unknown' THEN [1] ELSE [] END |
    MERGE (p:Process {pid: row.pid, path: row.path, source: row.source})
      ON CREATE SET p.name = row.proc_name
    MERGE (h)-[:RUNS]->(p)
    MERGE (p)-[:TRIGGERED]->(e)
)

// 4. Liên kết IP Nguồn nếu có
FOREACH (_ IN CASE WHEN row.src_ip <> '0.0.0.0' AND row.src_ip <> 'Unknown' THEN [1] ELSE [] END |
    MERGE (src_ip:IPAddress {ip: row.src_ip, source: row.source})
    MERGE (e)-[:FROM_IP]->(src_ip)
)

// 5. Liên kết IP Đích nếu có
FOREACH (_ IN CASE WHEN row.dst_ip <> '0.0.0.0' AND row.dst_ip <> 'Unknown' THEN [1] ELSE [] END |
    MERGE (dst_ip:IPAddress {ip: row.dst_ip, source: row.source})
    MERGE (e)-[:TO_IP]->(dst_ip)
)

// 6. Liên kết Cổng Đích nếu có
FOREACH (_ IN CASE WHEN row.dst_port <> '0' AND row.dst_port <> 'Unknown' THEN [1] ELSE [] END |
    MERGE (dst_port:Port {number: row.dst_port, protocol: row.protocol, source: row.source})
    MERGE (e)-[:TO_PORT]->(dst_port)
)

// 7. Liên kết MITRE ATT&CK Technique từ file YAML nếu có
FOREACH (_ IN CASE WHEN row.technique_id IS NOT NULL AND row.technique_id <> 'Unknown' THEN [1] ELSE [] END |
    MERGE (tech:Technique {id: row.technique_id, source: row.source})
      ON CREATE SET tech.title = row.technique_title
    MERGE (e)-[:ASSOCIATED_WITH_ATTACK]->(tech)
)
"""

def get_process_name(path):
    if not path or path == "Unknown":
        return "Unknown"
    return path.split("\\")[-1].split("/")[-1]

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

    batch = []
    total_logs_processed = 0
    total_zip_files = 0
    start_time = time.time()

    for root, dirs, files in os.walk(DATASETS_ROOT):
        yaml_info: Dict[str, Any] = {"id": None, "title": None}
        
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

                                        # Trích xuất linh hoạt các trường cho mọi loại log (Windows Events, Sysmon, v.v.)
                                        event_id = log_data.get("EventID") or log_data.get("event_id") or 0
                                        pid = log_data.get("ProcessID") or log_data.get("ProcessId") or log_data.get("pid") or "Unknown"
                                        app_path = log_data.get("Application") or log_data.get("Image") or log_data.get("path") or "Unknown"
                                        
                                        log_entry = {
                                            "event_id": int(event_id) if str(event_id).isdigit() else str(event_id),
                                            "timestamp": log_data.get("TimeCreated") or log_data.get("UtcTime") or log_data.get("@timestamp") or "Unknown",
                                            "hostname": log_data.get("Hostname") or log_data.get("Computer") or log_data.get("host") or "Unknown",
                                            "pid": str(pid),
                                            "path": str(app_path),
                                            "proc_name": get_process_name(str(app_path)),
                                            "protocol": log_data.get("Protocol") or "Unknown",
                                            "src_ip": log_data.get("SourceAddress") or log_data.get("SourceIp") or "0.0.0.0",
                                            "dst_ip": log_data.get("DestAddress") or log_data.get("DestinationIp") or "0.0.0.0",
                                            "dst_port": str(log_data.get("DestPort") or log_data.get("DestinationPort") or "0"),
                                            "technique_id": yaml_info["id"],
                                            "technique_title": yaml_info["title"],
                                            "source": "historical_dataset"
                                        }

                                        batch.append(log_entry)
                                        total_logs_processed += 1

                                        if len(batch) >= BATCH_SIZE:
                                            send_batch(driver, CYPHER_GENERIC_INGEST, batch)
                                            batch.clear()

                                    except json.JSONDecodeError:
                                        continue
            except Exception:
                continue

    # Nạp nốt số lượng record còn dư trong batch cuối
    if batch:
        send_batch(driver, CYPHER_GENERIC_INGEST, batch)

    driver.close()
    elapsed_time = round(time.time() - start_time, 2)
    print(f"\n[THÀNH CÔNG] Đã nạp xong {total_logs_processed:,} bản ghi trong {elapsed_time}s.")

if __name__ == "__main__":
    scan_and_ingest_all()