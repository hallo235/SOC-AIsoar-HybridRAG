# BÁO CÁO KỸ THUẬT: HƯỚNG DẪN DÀNH CHO NHÀ PHÁT TRIỂN VÀ VẬN HÀNH (DEVELOPER & OPERATOR GUIDE)
## QUY TRÌNH THIẾT LẬP MÔI TRƯỜNG, TRIỂN KHAI DỊCH VỤ, MÔ PHỎNG SỰ CỐ VÀ KHẮC PHỤC LỖI HỆ THỐNG AI-SOAR

---

## 1. YÊU CẦU MÔI TRƯỜNG VÀ ĐIỀU KIỆN TIÊN QUYẾT (PREREQUISITES)

### 1.1. Yêu cầu phần cứng tối thiểu
* **CPU**: 4 Cores trở lên (Intel Core i5 thế hệ 8+ hoặc AMD Ryzen 5).
* **RAM**: 8 GB RAM (Khuyến nghị 16 GB nếu chạy đồng thời Neo4j Desktop và Docker).
* **Ổ đĩa trống**: Tối thiểu 10 GB SSD để lưu trữ embeddings ChromaDB, tệp database SQLite và log.
* **Hệ điều hành**: Windows 10/11 (64-bit), Ubuntu Linux 20.04/22.04 LTS, hoặc macOS 12+.

### 1.2. Yêu cầu phần mềm
* **Python**: Phiên bản `3.10` trở lên (Khuyến nghị `3.11` hoặc `3.12` / `3.13`).
* **Git**: Quản lý phiên bản mã nguồn.
* **Neo4j** (Tùy chọn cho chế độ live): Neo4j Community / Enterprise Server 5.x hoặc Docker container.
* **Curl** hoặc **Postman**: Kiểm thử endpoint Webhook.

---

## 2. QUY TRÌNH THIẾT LẬP MÔI TRƯỜNG PHÁT TRIỂN

### Bước 1: Clone Repository và Di chuyển vào thư mục dự án
```powershell
git clone <repository_url> SOC-AIsoar-HybridRAG
cd SOC-AIsoar-HybridRAG
```

### Bước 2: Khởi tạo và Kích hoạt Môi trường Ảo (Virtual Environment)
* **Trên Windows (PowerShell)**:
  ```powershell
  python -m venv venv
  .\venv\Scripts\Activate.ps1
  ```
* **Trên Linux / macOS (Bash/Zsh)**:
  ```bash
  python3 -m venv venv
  source venv/bin/activate
  ```

### Bước 3: Cài đặt Thư viện Phụ thuộc (Dependencies)
```powershell
pip install --upgrade pip
pip install -r requirements.txt
```

---

## 3. CẤU HÌNH BIẾN MÔI TRƯỜNG (.ENV)

Hệ thống cung cấp tệp mẫu `.env.example`. Hãy sao chép thành `.env` và chỉnh sửa các tham số tương ứng:

```powershell
Copy-Item .env.example .env
```

### Chi tiết các biến cấu hình trong `.env`:
```ini
# ==============================================================================
# Google Gemini API Configuration
# ==============================================================================
GOOGLE_API_KEY=AIzaSyYourSecretGeminiAPIKeyHere
GEMINI_MODEL=gemini-3.5-flash
EMBEDDING_MODEL=models/gemini-embedding-001

# ==============================================================================
# SOAR Orchestration & Enrichment Controls
# ==============================================================================
# Đặt true nếu muốn gọi Gemini & Neo4j trực tiếp trên cảnh báo live
# Đặt false để chạy ở chế độ offline mock an toàn không tiêu tốn token
SOAR_ENABLE_LIVE_ENRICHMENT=false

# ==============================================================================
# Neo4j Knowledge Graph Configuration
# ==============================================================================
NEO4J_URI=bolt://localhost:7687
NEO4J_USER=neo4j
NEO4J_PASSWORD=YourSecurePassword123
NEO4J_DATABASE=neo4j

# ==============================================================================
# ChromaDB Vector Knowledge Store
# ==============================================================================
CHROMA_DB_DIR=./chroma_db
CHROMA_COLLECTION=soc_knowledge

# ==============================================================================
# RAG Retrieval Parameters
# ==============================================================================
TOP_K=5
CHUNK_SIZE=800
CHUNK_OVERLAP=100

# ==============================================================================
# SOC Dashboard & Server Settings
# ==============================================================================
DASHBOARD_HOST=127.0.0.1
DASHBOARD_PORT=8765
```

---

## 4. HƯỚNG DẪN KHỞI CHẠY HỆ THỐNG DỊCH VỤ

Hệ thống hoạt động tối ưu nhất khi chạy song song 2 dịch vụ nền: **Starlette Ingestion Server** và **Streamlit SOC UI**.

### 4.1. Khởi chạy Cổng Tiếp nhận Webhook & WebSocket (Starlette Server)
Mở cửa sổ dòng lệnh thứ nhất (Terminal 1) và thực thi:
```powershell
python -m soc_dashboard.server
```
* **Endpoint lắng nghe**: `http://127.0.0.1:8765`
* **Cơ chế**: Uvicorn ASGI Server chạy ngầm, quản lý Webhook Ingestion, kết nối SQLite và WebSocket broadcast.

### 4.2. Khởi chạy Giao diện Giám sát SOC Level 1 (Streamlit Console)
Mở cửa sổ dòng lệnh thứ hai (Terminal 2) và thực thi:
```powershell
streamlit run soc_ui.py --server.port 8501
```
* **Giao diện Web**: Truy cập trình duyệt tại `http://localhost:8501`
* **Tính năng**: Xem danh sách cảnh báo, biểu đồ radar kỹ thuật MITRE, chi tiết 17 trường phân tích của AI Analyst, và bảng điều khiển phê duyệt đề xuất (Approval Actions).

### 4.3. (Tùy chọn) Khởi chạy Neo4j bằng Docker
Nếu bạn muốn kết nối đồ thị thực tế:
```bash
docker run -d --name neo4j-soc \
  -p 7474:7474 -p 7687:7687 \
  -e NEO4J_AUTH=neo4j/YourSecurePassword123 \
  neo4j:5.12.0
```

---

## 5. KIỂM TRA TRẠNG THÁI HOẠT ĐỘNG (HEALTHCHECK VERIFICATION)

### 5.1. Kiểm tra REST API Healthcheck
Sử dụng lệnh `curl` hoặc PowerShell:
```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:8765/api/health" -Method Get
```
* **Kết quả kỳ vọng (HTTP 200)**:
  ```json
  {
    "status": "healthy",
    "version": "2.0.0",
    "services": {
      "sqlite": "connected",
      "ingestion_gate": "ready",
      "websocket_clients": 0
    }
  }
  ```

### 5.2. Kiểm tra Danh sách Khuyến nghị Hiện tại
```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:8765/api/recommendations" -Method Get
```

---

## 6. QUY TRÌNH MÔ PHỎNG VÀ BẮN CẢNH BÁO THỰC THỬ (ALERT SIMULATION)

Để kiểm chứng toàn bộ luồng SOAR phản ứng theo thời gian thực mà không cần cài đặt Wazuh Agent thật, bạn có thể gửi trực tiếp một payload HTTP POST giả lập cảnh báo WAF SQL Injection vào cổng Webhook:

### Lệnh PowerShell bắn Alert mô phỏng:
```powershell
$payload = @{
    id = "SIM-ALERT-SQLI-001"
    timestamp = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    rule = @{
        id = "100201"
        level = 12
        description = "OWASP CRS SQL Injection probe in parameter id"
        groups = @("web", "waf", "sqli")
    }
    agent = @{
        id = "002"
        name = "dmz-waf"
        ip = "10.0.1.5"
    }
    data = @{
        srcip = "198.51.100.99"
        dstip = "10.0.1.10"
        dstport = "443"
        http_method = "POST"
        url = "/login.php?id=1' UNION SELECT 1,username,password FROM users--"
        status_code = "403"
    }
} | ConvertTo-Json -Depth 5

Invoke-RestMethod -Uri "http://127.0.0.1:8765/api/webhook/wazuh" -Method Post -Body $payload -ContentType "application/json"
```

### Kết quả quan sát:
1. Terminal Server sẽ in log: `[INGEST] Alert SIM-ALERT-SQLI-001 accepted -> Orchestrator dispatched`.
2. Trình duyệt Streamlit (`http://localhost:8501`) sẽ lập tức xuất hiện thẻ cảnh báo mới với nhãn **CRITICAL / PENDING_APPROVAL**, khuyến nghị chặn IP `198.51.100.99`.
3. Bấm nút **"Approve Block IP"** để kiểm tra tính năng ghi log kiểm toán (Audit Trail).

---

## 7. HƯỚNG DẪN THỰC THI KIỂM THỬ TỰ ĐỘNG (TEST SUITE)

Hệ thống đi kèm bộ kiểm thử tự động toàn diện gồm 106 bài test:

### 7.1. Chạy Toàn bộ Bộ Test
```powershell
pytest -v
```
*Kỳ vọng: 105 passed, 1 skipped.*

### 7.2. Chạy Riêng 12 Kịch bản Tấn công Thực tế
```powershell
pytest tests/test_real_wazuh_scenarios.py -v
```

### 7.3. Chạy Kiểm định 10 Playbooks WAF
```powershell
pytest tests/test_waf_playbooks.py -v
```

### 7.4. Đo lường Độ phủ Mã nguồn (Code Coverage)
```powershell
pytest --cov=soar --cov=soc_dashboard tests/
```

---

## 8. SỔ TAY XỬ LÝ SỰ CỐ THƯỜNG GẶP (TROUBLESHOOTING FAQ)

### Lỗi 1: Cổng mạng 8765 hoặc 8501 báo "Address already in use"
* **Nguyên nhân**: Tiến trình máy chủ cũ vẫn đang chạy ngầm chưa được tắt.
* **Cách khắc phục trên Windows**:
  ```powershell
  # Tìm PID đang chiếm cổng 8765
  Get-NetTCPConnection -LocalPort 8765 | Select-Object OwningProcess
  # Dừng tiến trình
  Stop-Process -Id <PID> -Force
  ```
* **Cách khắc phục trên Linux**:
  ```bash
  lsof -ti:8765 | xargs kill -9
  ```

### Lỗi 2: "database is locked" khi ghi dữ liệu vào SQLite
* **Nguyên nhân**: Nhiều tiến trình đồng thời cố gắng ghi vào file `data/recommendations.db` mà chưa kích hoạt WAL mode.
* **Cách khắc phục**:
  Chạy lệnh Python nhanh để bật chế độ WAL cho tệp cơ sở dữ liệu:
  ```powershell
  python -c "import sqlite3; conn = sqlite3.connect('data/recommendations.db'); conn.execute('PRAGMA journal_mode=WAL;'); conn.close(); print('WAL Mode Enabled')"
  ```

### Lỗi 3: AI Analyst báo lỗi "Gemini API connection error" hoặc "Timeout"
* **Giải thích**: Không cần hoang mang! Hệ thống được thiết kế với cơ chế **Fault-Tolerant Fallback**.
* Khi kết nối API đám mây bị ngắt hoặc không có API key, hàm `_build_offline_result` trong `soar/ai_analyst.py` sẽ tự động kích hoạt. Hệ thống vẫn đưa ra kết quả phân loại chuẩn xác theo mẫu luật định sẵn và đề xuất Playbook tương ứng mà không làm sập pipeline.

### Lỗi 4: Streamlit Dashboard bị lỗi phông chữ hoặc biểu đồ không hiển thị
* **Cách khắc phục**:
  Đảm bảo trình duyệt hỗ trợ WebSocket đầy đủ (Chrome, Firefox, Edge phiên bản mới nhất). Xóa cache trình duyệt bằng tổ hợp phím `Ctrl + F5`.

---

## 9. QUY CHUẨN ĐÓNG GÓP MÃ NGUỒN (CONTRIBUTING GUIDELINES)

1. **Tuân thủ Chế độ Advisory (Advisory-First Policy)**: Khi xây dựng thêm Playbook mới, mọi hành động tác động hệ thống mạng hoặc máy chủ bắt buộc phải khai báo `requires_approval: true` và `executed: false`. Nghiêm cấm viết mã tự động block IP hoặc kill process mà không có chữ ký xác nhận của SOC Analyst.
2. **Tuân thủ Schema 17 Trường**: Bất kỳ sửa đổi nào đối với AI Analyst đều phải đảm bảo đối tượng trả về tương thích 100% với dataclass `AnalystResult` trong `soar/analyst_schemas.py`.
3. **Chạy Kiểm thử Toàn bộ trước khi Commit**: Chạy `pytest` và đảm bảo toàn bộ bài test đều pass trước khi gửi Pull Request.
