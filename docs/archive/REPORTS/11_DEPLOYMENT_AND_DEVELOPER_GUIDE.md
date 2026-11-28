# SỔ TAY CÀI ĐẶT, TRIỂN KHAI VÀ PHÁT TRIỂN (DEPLOYMENT & DEVELOPER GUIDE)
## DỰ ÁN: SOC-AIsoar-HybridRAG
### Hướng dẫn Toàn diện Thiết lập Môi trường, Cấu hình Dịch vụ, Vận hành Hệ thống & Xử lý Sự cố

---

## 1. YÊU CẦU MÔI TRƯỜNG HỆ THỐNG

| Thành phần | Yêu cầu Tối thiểu | Yêu cầu Khuyến nghị | Môi trường Thực tế Đã Kiểm chứng |
| :--- | :--- | :--- | :--- |
| **Hệ điều hành** | Windows 10/11, Ubuntu 22.04 LTS, macOS | Windows 11 / Linux Server | **Windows 11 (64-bit)** |
| **Python** | Python 3.10+ | Python 3.11 - 3.13 | **Python 3.13.2** |
| **CPU** | 2 Cores | 4 Cores trở lên | 8 Cores (Intel/AMD) |
| **Bộ nhớ RAM** | 4 GB | 8 GB trở lên | 16 GB |
| **Ổ cứng trống** | 2 GB (chứa ChromaDB & local cache) | 10 GB SSD | NVMe SSD |
| **Kết nối mạng** | Không bắt buộc (có Offline mode) | Băng thông ổn định ra Internet | Kết nối Internet (gọi Gemini & Neo4j Aura) |

---

## 2. QUẢN LÝ GÓI PHỤ THUỘC (DEPENDENCY MANAGEMENT)

Dự án quản lý thư viện thông qua `requirements.txt`. Dưới đây là các gói phụ thuộc cốt lõi đã được kiểm chứng hoạt động ổn định:

```text
streamlit>=1.42.0
starlette>=0.45.3
uvicorn>=0.34.0
neo4j>=5.28.1
langchain>=0.3.18
langchain-core>=0.3.36
langchain-chroma>=0.2.1
langchain-google-genai>=2.0.9
google-generativeai>=0.8.4
chromadb>=0.6.3
pydantic>=2.10.6
python-dotenv>=1.0.1
pyyaml>=6.0.2
pandas>=2.2.3
pytest>=9.1.1
anyio>=4.14.2
httpx>=0.28.1
```

### Lệnh Cài đặt Môi trường Ảo:
```powershell
# 1. Tạo môi trường ảo Python
python -m venv .venv

# 2. Kích hoạt môi trường ảo (Windows PowerShell)
.venv\Scripts\Activate.ps1

# 3. Nâng cấp pip và cài đặt dependencies
python -m pip install --upgrade pip
pip install -r requirements.txt
```

---

## 3. CẤU HÌNH BIẾN MÔI TRƯỜNG (.ENV CONFIGURATION)

Sao chép tệp `.env.example` thành `.env` tại thư mục gốc của dự án:
```powershell
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
```

### Chi tiết các Biến Môi trường:
```ini
# ==============================================================================
# CẤU HÌNH GOOGLE GEMINI LLM & EMBEDDINGS
# ==============================================================================
# Khóa API của Google AI Studio (lấy tại https://aistudio.google.com/)
GEMINI_API_KEY=<set-locally-or-in-secret-manager>
GOOGLE_API_KEY=<set-locally-or-in-secret-manager>

# Định danh mô hình sử dụng
GEMINI_MODEL=models/gemini-3.5-flash
GEMINI_FALLBACK_MODEL=models/gemini-3.1-flash-lite
GEMINI_EMBEDDING_MODEL=models/gemini-embedding-2

# PostgreSQL operational database
POSTGRES_HOST=localhost
POSTGRES_PORT=5432
POSTGRES_DB=soc_aisoar
POSTGRES_USER=<database-role>
POSTGRES_PASSWORD=<local-secret>

# ==============================================================================
# CẤU HÌNH CƠ SỞ DỮ LIỆU ĐỒ THỊ NEO4J AURADB
# ==============================================================================
# Đường dẫn kết nối Bolt / Neo4j+s
NEO4J_URI=neo4j+s://xxxxxxxx.databases.neo4j.io
NEO4J_USER=neo4j
NEO4J_PASSWORD=<set-locally-or-in-secret-manager>
NEO4J_DATABASE=neo4j

# ==============================================================================
# CẤU HÌNH NỀN TẢNG SOAR & AN TOÀN HỆ THỐNG
# ==============================================================================
# Tắt live enrichment mặc định; chỉ bật sau khi cấu hình và xác nhận rõ ràng
SOAR_ENABLE_LIVE_ENRICHMENT=false

# Cổng lắng nghe của API Gateway
SOAR_SERVER_PORT=8765
SOAR_SERVER_HOST=127.0.0.1
```

Khởi tạo database trước khi chạy ứng dụng:
```powershell
python -m soar.iam.cli check-db
python -m soar.iam.cli init-db
python -m soar.iam.cli bootstrap
python -m soar.iam.cli import-recommendations
python -m soar.iam.cli create-admin --username <admin-name> --email <admin-email>
```
Admin password được nhập tương tác. PostgreSQL password trong local `.env` chỉ dành cho development; thay bằng secret mạnh trước khi triển khai VPS. Xem [PostgreSQL Architecture and Operations](../POSTGRESQL_ARCHITECTURE.md).

---

## 4. CẤU HÌNH TÍCH HỢP WAZUH SIEM (WAZUH INTEGRATION)

Để Wazuh tự động đẩy cảnh báo sang nền tảng SOAR, cấu hình trên máy chủ Wazuh Manager (`/var/ossec/etc/ossec.conf`):

```xml
<!-- Tích hợp Webhook đẩy alert sang SOAR API Gateway -->
<ossec_config>
  <integration>
    <name>custom-soar</name>
    <hook_url>http://<IP_SOAR_SERVER>:8765/api/webhook/wazuh</hook_url>
    <level>7</level>
    <group>web,waf,attack,sysmon,authentication_failed</group>
    <alert_format>json</alert_format>
  </integration>
</ossec_config>
```
*Lưu ý: Ngưỡng `level >= 7` và nhóm rule `web, waf` lọc bỏ các sự kiện thông tin mức thấp để giảm tải đường truyền mạng.*

---

## 5. HƯỚNG DẪN KHỞI ĐỘNG CÁC DỊCH VỤ (SERVICE STARTUP)

### A. Khởi động API Gateway & Ingestion Server (Starlette)
Dịch vụ này tiếp nhận Webhook từ Wazuh, phục vụ REST API và kênh WebSocket thời gian thực:
```powershell
python -m soc_dashboard.server
```
- Endpoint Kiểm tra Sức khỏe: `http://127.0.0.1:8765/api/health`
- Web UI Tĩnh: `http://127.0.0.1:8765/soc1.html`
- Kênh WebSocket: `ws://127.0.0.1:8765/ws/events`

### B. Khởi động Bảng Điều khiển SOC Level 1 (Streamlit Console)
Giao diện điều khiển chuyên nghiệp 5 Tab cho Analyst:
```powershell
streamlit run soc_ui.py --server.port 8501
```
- Truy cập trình duyệt: `http://localhost:8501`

### C. Khởi động Giao diện Chatbot Điều tra Graph RAG (Tùy chọn)
Giao diện tương tác hỏi đáp log mạng trực quan:
```powershell
streamlit run app.py --server.port 8502
```
- Truy cập trình duyệt: `http://localhost:8502`

---

## 6. QUY TRÌNH NẠP DỮ LIỆU BAN ĐẦU (INITIAL DATA INGESTION)

### Bước 1: Nạp Tri thức An ninh vào ChromaDB (Vectorstore)
```powershell
python scripts/ingest_knowledge.py
```
*Tạo chỉ mục vector tại `./chroma_db/` chứa tài liệu WFP 5156/5158 và kỹ thuật MITRE.*

### Bước 2: Nạp Bộ Tri thức Atomic Red Team lên Neo4j Đồ thị (Tùy chọn)
```powershell
python scripts/ingest_cyber_knowledge.py
```
*Bóc tách 104 tệp YAML Atomic Red Team và tạo liên kết `AttackScenario -> Technique -> AttackTactic` trên Neo4j.*

---

## 7. HƯỚNG DẪN THỰC THI BỘ KIỂM THỬ (TESTING RUNBOOK)

### A. Chạy Toàn bộ 106 Tests:
```powershell
pytest
```
*Kỳ vọng: 105 passed, 1 skipped trong khoảng 18-20 giây.*

### B. Chạy Từng Suite Chuyên biệt:
```powershell
# Kiểm thử luồng SOAR Orchestrator
pytest tests/test_soar_orchestrator_pipeline.py -v

# Kiểm thử 10 kịch bản WAF Playbook
pytest tests/test_waf_playbooks.py -v

# Kiểm thử phát lại bộ dữ liệu thực tế datatest.zip
pytest tests/test_wazuh_dataset_replay.py -v

# Kiểm thử API Gateway & WebSocket
pytest tests/test_two_dashboard_api.py -v
```

---

## 8. HƯỚNG DẪN GỠ LỖI THƯỜNG GẶP (TROUBLESHOOTING FAQ)

| Hiện tượng lỗi | Nguyên nhân kỹ thuật | Biện pháp xử lý đã kiểm chứng |
| :--- | :--- | :--- |
| **Không kết nối PostgreSQL hoặc thiếu bảng SOAR** | Cấu hình database chưa đúng hoặc Alembic chưa được áp dụng. | Kiểm tra `python -m soar.iam.cli check-db`, sau đó áp dụng `python -m soar.iam.cli init-db`. SQLite chỉ được dùng làm fallback/legacy source. |
| **`neo4j.exceptions.ServiceUnavailable`** | Neo4j AuraDB bị tạm dừng (Paused) do không hoạt động hoặc sai mật khẩu. | Kiểm tra console Neo4j Aura bấm Resume, hoặc kiểm tra biến `NEO4J_PASSWORD` trong `.env`. Hệ thống sẽ tự động dùng `local_kb_fallback`. |
| **`google.api_core.exceptions.ResourceExhausted`** | Vượt hạn mức gọi miễn phí của Gemini API (RPM limit). | Hệ thống tự động chuyển sang `gemini-3.1-flash-lite` hoặc kích hoạt `_build_offline_result` của Rule Engine. |
| **`StarletteDeprecationWarning: Using httpx`** | Cảnh báo thư viện cũ trong `starlette.testclient`. | Cảnh báo vô hại, không ảnh hưởng đến logic thực thi của bộ test. |

---

## 9. QUY TRÌNH SAO LƯU VÀ PHỤC HỒI (BACKUP & RECOVERY)

### A. Dữ liệu IAM & SOAR (PostgreSQL):
- Sao lưu/phục hồi bằng `pg_dump` và `pg_restore`; hướng dẫn cụ thể ở [PostgreSQL Architecture and Operations](../POSTGRESQL_ARCHITECTURE.md).
- Giữ bản sao nguồn `data/recommendations.db` nguyên trạng sau khi import; đây không còn là operational database mặc định.

### B. Dữ liệu Vectorstore (ChromaDB):
- Sao lưu toàn bộ thư mục `./chroma_db/`.

### C. Dữ liệu Đồ thị (Neo4j):
- Trên Neo4j AuraDB: Sử dụng tính năng Snapshot tự động hàng ngày trên Cloud Console.
