import os
import json
from dotenv import load_dotenv
from neo4j import GraphDatabase

# Tải cấu hình bảo mật từ file .env
load_dotenv()

NEO4J_URI = os.getenv("NEO4J_URI")
NEO4J_USER = os.getenv("NEO4J_USER")
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD")

EXTRACT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "extracted_logs")
MAX_LOGS_TO_IMPORT = 15000  # Giới hạn an toàn cho tài khoản Neo4j Free
BATCH_SIZE = 1000

# ==========================================
# CÁC CÂU LỆNH CYPHER BATCHING TỐI ƯU
# ==========================================

# Cypher cho Event 5156 (Connection Allowed)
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

# Cypher cho Event 5158 (Port Bind Allowed)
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
    """Trích xuất tên file thực thi từ đường dẫn Windows Azure Device"""
    if not path:
        return "Unknown"
    return path.split("\\")[-1]


def send_batch(driver, event_id, batch):
    query = CYPHER_5156 if event_id == 5156 else CYPHER_5158
    with driver.session() as session:
        session.run(query, batch=batch)


def main():
    # Kiểm tra thư mục chứa log giải nén
    if not os.path.exists(EXTRACT_DIR) or not os.listdir(EXTRACT_DIR):
        print(f"[LỖI] Thư mục {EXTRACT_DIR} trống. Hãy chạy unzip_and_inspect.py trước!")
        return

    json_file = [f for f in os.listdir(EXTRACT_DIR) if f.endswith('.json')][0]
    log_file_path = os.path.join(EXTRACT_DIR, json_file)

    print(f"[*] Đang kết nối tới Neo4j AuraDB tại: {NEO4J_URI}...")
    driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))

    batch_5156 = []
    batch_5158 = []
    total_processed = 0

    print("[*] Bắt đầu quét tệp log và nạp dữ liệu lên Cloud...")
    try:
        with open(log_file_path, 'r', encoding='utf-8') as f:
            for line in f:
                if total_processed >= MAX_LOGS_TO_IMPORT:
                    print(f"-> Đã đạt giới hạn an toàn {MAX_LOGS_TO_IMPORT} dòng log. Dừng nạp.")
                    break

                line = line.strip()
                if not line:
                    continue

                try:
                    log_data = json.loads(line)
                    event_id = int(log_data.get("EventID", 0))

                    # Bỏ qua các sự kiện không phải kết nối/mở cổng mạng để tối ưu dung lượng DB
                    if event_id not in [5156, 5158]:
                        continue

                    # Xử lý lỗi lệch phím hoa/thường ProcessID vs ProcessId
                    pid = log_data.get("ProcessID") or log_data.get("ProcessId") or "Unknown"
                    app_path = log_data.get("Application", "Unknown")

                    # Chuẩn hóa dữ liệu chung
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

                    total_processed += 1

                    # Gửi theo lô khi đạt kích thước BATCH_SIZE
                    if len(batch_5156) >= BATCH_SIZE:
                        send_batch(driver, 5156, batch_5156)
                        print(f"-> Đã nạp {total_processed} dòng log (Đang xử lý lô Event 5156)...")
                        batch_5156.clear()

                    if len(batch_5158) >= BATCH_SIZE:
                        send_batch(driver, 5158, batch_5158)
                        print(f"-> Đã nạp {total_processed} dòng log (Đang xử lý lô Event 5158)...")
                        batch_5158.clear()

                except json.JSONDecodeError:
                    continue

            # Gửi nốt các phần dư còn lại trong batch
            if batch_5156:
                send_batch(driver, 5156, batch_5156)
            if batch_5158:
                send_batch(driver, 5158, batch_5158)

            print(f"\n[ THÀNH CÔNG ] Quá trình hoàn tất! Tổng cộng đã nạp {total_processed} dòng log.")

    except Exception as e:
        print(f"[LỖI HỆ THỐNG]: {e}")
    finally:
        driver.close()


if __name__ == "__main__":
    main()