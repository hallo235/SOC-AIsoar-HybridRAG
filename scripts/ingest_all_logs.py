# ingest_all_logs.py
import os
import json
import zipfile
import time
from dotenv import load_dotenv
from neo4j import GraphDatabase

# Tải cấu hình từ .env
load_dotenv()

NEO4J_URI = os.getenv("NEO4J_URI") or ""
NEO4J_USER = os.getenv("NEO4J_USER") or ""
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD") or ""

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Đường dẫn file ZIP log
ZIP_PATH = os.path.join(
    BASE_DIR, "data", "Security-Datasets", "datasets", "atomic",
    "windows", "credential_access", "host",
    "cmd_lsass_memory_dumpert_syscalls.zip"
)
EXTRACT_DIR = os.path.join(BASE_DIR, "data", "extracted_logs")

BATCH_SIZE = 2000  # Kích thước lô nạp tối ưu tốc độ

# Cypher Query nạp Event 5156 (Kết nối mạng)
CYPHER_5156 = """
UNWIND $batch AS row
MERGE (h:Host {name: row.hostname})
MERGE (p:Process {pid: row.pid, path: row.path})
  ON CREATE SET p.name = row.proc_name
MERGE (h)-[:RUNS]->(p)

MERGE (src_ip:IPAddress {ip: row.src_ip})
MERGE (dst_ip:IPAddress {ip: row.dst_ip})
MERGE (dst_port:Port {number: row.dst_port, protocol: row.protocol})

CREATE (e:NetworkConnection {
    timestamp: row.timestamp,
    event_id: row.event_id,
    direction: row.direction
})
CREATE (p)-[:TRIGGERED]->(e)
CREATE (e)-[:FROM_IP]->(src_ip)
CREATE (e)-[:TO_IP]->(dst_ip)
CREATE (e)-[:TO_PORT]->(dst_port)
"""

# Cypher Query nạp Event 5158 (Port Bind)
CYPHER_5158 = """
UNWIND $batch AS row
MERGE (h:Host {name: row.hostname})
MERGE (p:Process {pid: row.pid, path: row.path})
  ON CREATE SET p.name = row.proc_name
MERGE (h)-[:RUNS]->(p)

MERGE (src_ip:IPAddress {ip: row.src_ip})
MERGE (src_port:Port {number: row.src_port, protocol: row.protocol})

CREATE (e:PortBind {
    timestamp: row.timestamp,
    event_id: row.event_id
})
CREATE (p)-[:TRIGGERED]->(e)
CREATE (e)-[:ON_IP]->(src_ip)
CREATE (e)-[:ON_PORT]->(src_port)
"""

def get_process_name(path):
    if not path:
        return "Unknown"
    return path.split("\\")[-1]

def send_batch(driver, query, batch):
    with driver.session() as session:
        session.run(query, batch=batch)

def extract_zip():
    """Tách toàn bộ file ZIP ra thư mục giải nén"""
    if not os.path.exists(ZIP_PATH):
        print(f"[LỖI] Không tìm thấy file ZIP tại: {ZIP_PATH}")
        return None

    os.makedirs(EXTRACT_DIR, exist_ok=True)
    print(f"[*] Đang giải nén toàn bộ tệp ZIP: {os.path.basename(ZIP_PATH)}...")
    with zipfile.ZipFile(ZIP_PATH, 'r') as zip_ref:
        zip_ref.extractall(EXTRACT_DIR)

    json_files = [f for f in os.listdir(EXTRACT_DIR) if f.endswith('.json')]
    if not json_files:
        print("[LỖI] Không tìm thấy file JSON nào sau khi giải nén!")
        return None

    return os.path.join(EXTRACT_DIR, json_files[0])

def main():
    start_time = time.time()
    
    # 1. Tách giải nén toàn bộ file ZIP
    json_path = extract_zip()
    if not json_path:
        return

    print(f"[*] Đang kết nối tới Neo4j tại: {NEO4J_URI}...")
    driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))

    batch_5156 = []
    batch_5158 = []
    total_lines = 0
    total_imported = 0

    print("[*] BẮT ĐẦU ĐỌC VÀ NẠP TOÀN BỘ DỮ LIỆU VÀO DATABASE...")

    try:
        with open(json_path, 'r', encoding='utf-8') as f:
            for line in f:
                total_lines += 1
                line = line.strip()
                if not line:
                    continue

                try:
                    log_data = json.loads(line)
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
                        "src_ip": log_data.get("SourceAddress", "0.0.0.0")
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

                    total_imported += 1

                    # Bắn dữ liệu theo Batch
                    if len(batch_5156) >= BATCH_SIZE:
                        send_batch(driver, CYPHER_5156, batch_5156)
                        batch_5156.clear()
                        print(f"   -> Đã nạp thành công {total_imported} dòng log...")

                    if len(batch_5158) >= BATCH_SIZE:
                        send_batch(driver, CYPHER_5158, batch_5158)
                        batch_5158.clear()
                        print(f"   -> Đã nạp thành công {total_imported} dòng log...")

                except json.JSONDecodeError:
                    continue

            # Nạp nốt phần dư còn lại
            if batch_5156:
                send_batch(driver, CYPHER_5156, batch_5156)
            if batch_5158:
                send_batch(driver, CYPHER_5158, batch_5158)

        elapsed_time = round(time.time() - start_time, 2)
        print("\n=====================================================================")
        print("[ THÀNH CÔNG RỰC RỠ ]")
        print(f"- Tổng số dòng log đã quét trong file: {total_lines:,} dòng.")
        print(f"- Tổng số sự kiện phù hợp đã nạp vào Database: {total_imported:,} sự kiện.")
        print(f"- Thời gian hoàn tất: {elapsed_time} giây.")
        print("=====================================================================")

    except Exception as e:
        print(f"\n[LỖI]: {e}")
    finally:
        driver.close()

if __name__ == "__main__":
    main()