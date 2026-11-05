# BÁO CÁO KIỂM TOÁN TRƯỚC TINH GỌN (PRE-CLEANUP AUDIT REPORT)
## DỰ ÁN: SOC-AIsoar-HybridRAG (TÊN CŨ: SOC-aichat-graphRAG)

---

> **Mã tài liệu**: `01_PRE_CLEANUP_AUDIT.md`  
> **Giai đoạn**: Phase 1 — Audit toàn bộ repository  
> **Thời gian thực hiện**: 2026-11-05T07:15:00+07:00  
> **Mục tiêu**: Rà soát 100% tệp tin, thư mục, mã nguồn Python, phụ thuộc, API, cơ sở dữ liệu, scripts, tests và phân loại rành mạch theo 4 trạng thái: `KEEP`, `REMOVE`, `REVIEW_REQUIRED`, `OPTIONAL`.

---

## 1. NGUYÊN TẮC VÀ TIÊU CHÍ PHÂN LOẠI

1. **`KEEP` (Bắt buộc giữ)**:
   - Các thành phần cốt lõi của **SOAR Core**: Ingestion, Normalization, Deduplication, Rule Engine, Workflow, Case Management, Audit, Recommendation Store.
   - Các thành phần **Hybrid RAG**: `graph_rag.py`, `base_rag.py`, Neo4j integration, ChromaDB integration, Embedding pipeline, Knowledge sources.
   - Các thành phần **AI Analyst**: `soar/ai_analyst.py`, `soar/analyst_schemas.py`, Gemini API integration, Deterministic Fallback.
   - Các thành phần **Wazuh Integration**: `soar/ingestion.py`, Webhook receiver tại `:8765/api/webhook/wazuh`, Wazuh simulator.
   - **10 WAF Playbooks**: `playbooks/waf/` (`WAF-001` đến `WAF-010`) và `manifest.yaml`.
   - **SOC Level 1 Dashboard**: `soc_ui.py`, `app.py`, `soc_dashboard/` (Starlette server, WebSocket, web assets).
   - **Toàn bộ Test Suite**: `tests/` (15 suites, 106 tests, `datatest.zip`).
   - Cấu hình môi trường và database: `.env`, `.env.example`, `soar_config.json`, `data/recommendations.db`.

2. **`REMOVE` (Đủ bằng chứng để xóa)**:
   - Tệp sao lưu (backup) không cần thiết: `data/recommendations.db.bak`, `data/recommendations.db.pending_bak`.
   - Script thử nghiệm cục bộ từ giai đoạn đầu, không được import bởi bất kỳ module hay test nào: `unzip_and_inspect.py`, `ingest_logs.py` (bản sao trùng lặp cũ của `ingest_all_logs.py`).
   - Thư mục rỗng: `blobs/`.

3. **`REVIEW_REQUIRED` (Cần đánh giá và cấu trúc lại)**:
   - Các script tiện ích độc lập ở root: `check_nodes.py`, `evaluate.py`, `ingest_all_logs.py`, `ingest_all_datasets_and_yaml.py`, `ingest_cyber_knowledge.py`, `ingest_knowledge.py` -> Đánh giá di chuyển vào thư mục `scripts/` để tổ chức codebase chuẩn mực, không để rải rác ở thư mục gốc.

4. **`OPTIONAL` (Có thể tối ưu sau)**:
   - `.streamlit_uploads/`: Thư mục lưu trữ các file json log mẫu phục vụ tính năng upload thử nghiệm trên giao diện Streamlit.
   - Các tài liệu markdown ghi chép quá trình phát triển trước đây trong `docs/`.

---

## 2. BẢNG KIỂM TOÁN VÀ PHÂN LOẠI CHI TIẾT TỪNG THÀNH PHẦN

### 2.1. Tệp tin tại Thư mục Gốc (Root Files)

| Đường dẫn tệp | Kích thước | Mô tả chức năng | Quan hệ phụ thuộc (Imports / Usages) | Phân loại | Hành động dự kiến |
| :--- | :---: | :--- | :--- | :---: | :--- |
| `app.py` | 22.4 KB | Giao diện Chat điều tra sự cố & Graph RAG | Streamlit UI, `base_rag.query_base_rag`, `graph_rag.hybrid_graph_rag_chatbot` | **`KEEP`** | Cập nhật tiêu đề sang `SOC-AIsoar-HybridRAG` |
| `soc_ui.py` | 35.4 KB | Bảng điều khiển SOC Level 1 Incident Console | Streamlit UI, `soar.orchestrator`, `base_rag`, `ingest_log_chroma`, `soar.recommendation.store` | **`KEEP`** | Cập nhật tiêu đề sang `SOC-AIsoar-HybridRAG` |
| `graph_rag.py` | 12.2 KB | Lõi Hybrid Graph RAG Engine | `neo4j`, `langchain_google_genai`, `base_rag`, `soar.context_engine` | **`KEEP`** | Giữ nguyên lõi chức năng |
| `base_rag.py` | 10.8 KB | Lõi Vector RAG trên ChromaDB | `chromadb`, `langchain_google_genai`, gọi bởi `app.py`, `soc_ui.py`, `evaluate.py` | **`KEEP`** | Giữ nguyên lõi chức năng |
| `ingest_log_chroma.py`| 5.4 KB | Nạp log JSON/JSONL vào ChromaDB | Được import trực tiếp bởi `soc_ui.py:from ingest_log_chroma import ingest_json_to_chroma` | **`KEEP`** | Giữ nguyên do UI phụ thuộc trực tiếp |
| `ingest_cyber_knowledge.py` | 11.3 KB | Nạp 104 kịch bản Atomic Red Team vào Neo4j | `neo4j`, `yaml`, tri thức MITRE ATT&CK | **`REVIEW_REQUIRED`**| Giữ hoặc chuyển vào `scripts/` |
| `ingest_knowledge.py` | 21.9 KB | Nạp tài liệu tri thức WFP & ATT&CK vào ChromaDB | `chromadb`, `langchain_google_genai` | **`REVIEW_REQUIRED`**| Giữ hoặc chuyển vào `scripts/` |
| `ingest_all_logs.py` | 6.9 KB | Tự động giải nén & nạp Event 5156/5158 vào Neo4j | `neo4j`, `zipfile`, `dotenv` | **`REVIEW_REQUIRED`**| Giữ hoặc chuyển vào `scripts/` |
| `ingest_all_datasets_and_yaml.py`| 7.9 KB| Nạp tổng quát log Security-Datasets lên Neo4j | `neo4j`, `yaml`, `zipfile` | **`REVIEW_REQUIRED`**| Giữ hoặc chuyển vào `scripts/` |
| `evaluate.py` | 6.7 KB | Trọng tài LLM-as-a-judge đánh giá RAG vs GraphRAG| `langchain_google_genai`, `base_rag`, `graph_rag` | **`REVIEW_REQUIRED`**| Chuyển vào `scripts/evaluate.py` |
| `check_nodes.py` | 0.8 KB | Script kiểm tra thống kê Node/Quan hệ Neo4j | Tiện ích dòng lệnh độc lập, không ai import | **`REVIEW_REQUIRED`**| Chuyển vào `scripts/check_nodes.py` |
| `unzip_and_inspect.py`| 2.9 KB | Script giải nén xem 2 dòng log từ giai đoạn đầu | Script một lần, không ai import, không test nào gọi | **`REMOVE`** | **XÓA BỎ** |
| `ingest_logs.py` | 6.5 KB | Script nạp log cũ yêu cầu giải nén thủ công | Bị thay thế hoàn toàn bởi `ingest_all_logs.py`, không ai import | **`REMOVE`** | **XÓA BỎ** |
| `datatest.zip` | 10.6 KB | File zip chứa tập log Wazuh kiểm thử thực tế | Sử dụng bởi `tests/test_wazuh_dataset_replay.py` | **`KEEP`** | Giữ nguyên để phục vụ E2E test |
| `.env` | 0.4 KB | Cấu hình bí mật môi trường thực tế | Tất cả module nạp qua `python-dotenv` | **`KEEP`** | Bảo vệ tuyệt đối, không xóa |
| `.env.example` | 1.8 KB | Mẫu biến môi trường dự án | Hướng dẫn triển khai | **`KEEP`** | Cập nhật định danh dự án |
| `.gitignore` | 0.2 KB | Quy tắc bỏ qua tệp của Git | Quản lý mã nguồn | **`KEEP`** | Giữ nguyên |
| `pytest.ini` | 0.04 KB | Cấu hình pytest runner | Kiểm thử tự động | **`KEEP`** | Giữ nguyên |
| `requirements.txt` | 0.2 KB | Danh sách thư viện phụ thuộc | `pip install` | **`KEEP`** | Rà soát dọn dẹp tại Phase 5 |
| `README.md` | 4.1 KB | Tài liệu giới thiệu dự án | Giới thiệu dự án | **`KEEP`** | Cập nhật toàn diện tại Phase 7 |

---

### 2.2. Thư mục Hệ thống SOAR Lõi (`soar/`)

| Đường dẫn tệp | Kích thước | Mô tả chức năng | Trạng thái |
| :--- | :---: | :--- | :---: |
| `soar/orchestrator.py` | 18.2 KB | Bộ điều phối toàn diện vòng đời cảnh báo | **`KEEP`** |
| `soar/ingestion.py` | 6.2 KB | Cổng Ingestion, lọc level >= 7, SHA-256 deduplication cache 300s | **`KEEP`** |
| `soar/normalizer.py` | 7.1 KB | Chuẩn hóa alert fields thành đối tượng `NormalizedAlert` | **`KEEP`** |
| `soar/schemas.py` | 8.2 KB | Định nghĩa cấu trúc dữ liệu miền (`NormalizedAlert`, `AuditRecord`) | **`KEEP`** |
| `soar/rule_engine.py` | 8.8 KB | Bộ luật tất định đánh giá verdict ban đầu (`BLOCK`, `INVESTIGATE`) | **`KEEP`** |
| `soar/context_engine.py` | 11.2 KB | Đầu mối làm giàu ngữ cảnh và giao tiếp Graph RAG | **`KEEP`** |
| `soar/ai_analyst.py` | 15.6 KB | Phân tích AI, System Prompt, Deterministic Fallback 17 trường | **`KEEP`** |
| `soar/analyst_schemas.py` | 2.8 KB | Lược đồ chuẩn 17 trường `AnalystResult` | **`KEEP`** |
| `soar/playbook_engine.py` | 13.8 KB | Động cơ nạp và thực thi DAG Playbooks | **`KEEP`** |
| `soar/case_management.py` | 7.9 KB | Native Case Manager sinh `CASE-<ID>` và 6 Tasks L1 | **`KEEP`** |
| `soar/approval_store.py` | 7.2 KB | Quản trị vòng đời phê duyệt hành động (Human-in-the-Loop) | **`KEEP`** |
| `soar/config_store.py` | 4.1 KB | Quản lý cấu hình động SOAR | **`KEEP`** |
| `soar/audit.py` | 4.8 KB | Nhật ký kiểm toán SHA-256 bất biến | **`KEEP`** |
| `soar/dataset_loader.py` | 6.5 KB | Trình nạp dataset thực nghiệm | **`KEEP`** |
| `soar/knowledge_retriever.py` | 8.2 KB | Truy xuất tri thức cục bộ khi Graph offline | **`KEEP`** |
| `soar/workflow.py` | 5.2 KB | Máy trạng thái quy trình SOAR | **`KEEP`** |
| `soar/recommendation/store.py` | 12.4 KB | Quản trị SQLite DB `recommendations.db` ở chế độ WAL | **`KEEP`** |
| `soar/simulator/wazuh_simulator.py` | 11.5 KB | Mô phỏng 12 kịch bản cảnh báo Wazuh | **`KEEP`** |

---

### 2.3. Thư mục Playbooks WAF (`playbooks/waf/`)

Toàn bộ 10 Playbooks YAML và `manifest.yaml` là tài sản an ninh mạng cốt lõi của dự án, tuân thủ tiêu chuẩn quốc tế và đã được kiểm chứng qua 4 unit tests trong `test_waf_playbooks.py`:
- `manifest.yaml`: **`KEEP`**
- `README.md`: **`KEEP`**
- `waf_001_sql_injection.yaml`: **`KEEP`**
- `waf_002_xss.yaml`: **`KEEP`**
- `waf_003_rce.yaml`: **`KEEP`**
- `waf_004_lfi.yaml`: **`KEEP`**
- `waf_005_http_flood.yaml`: **`KEEP`**
- `waf_006_directory_traversal.yaml`: **`KEEP`**
- `waf_007_file_upload.yaml`: **`KEEP`**
- `waf_008_scanner_recon.yaml`: **`KEEP`**
- `waf_009_authentication_attack.yaml`: **`KEEP`**
- `waf_010_waf_evasion.yaml`: **`KEEP`**

---

### 2.4. Thư mục Dịch vụ Dashboard (`soc_dashboard/`)

- `soc_dashboard/server.py`: Starlette ASGI server tại Port 8765 tiếp nhận Webhook Wazuh và quản lý WebSocket -> **`KEEP`**
- `soc_dashboard/core.py`: Lõi xử lý logic dashboard, mapping fixtures, catalog discovery -> **`KEEP`**
- `soc_dashboard/web/*` (`index.html`, `soc1.html`, `soc_config.html`, `app.js`, `styles.css`): Giao diện web UI -> **`KEEP`**

---

### 2.5. Thư mục Tri thức An ninh (`soc_knowledge/`)

Module phục vụ kiểm thử và tra cứu tri thức STIX, Sigma, NVD/KEV, được import và kiểm chứng qua các test suite:
- `catalog.py`, `cli.py`, `dry_run.py`, `evaluation.py`, `mock_import.py`: **`KEEP`** (Cần cho `test_knowledge_base_*.py`).

---

### 2.6. Thư mục Dữ liệu (`data/`)

- `data/recommendations.db`: Cơ sở dữ liệu SQLite chính đang hoạt động -> **`KEEP`**
- `data/recommendations.db.bak`: File backup tàn dư -> **`REMOVE`**
- `data/recommendations.db.pending_bak`: File backup tàn dư -> **`REMOVE`**
- `data/soar_config.json`: File cấu hình ngưỡng rule và LLM -> **`KEEP`**
- `data/Security-Datasets/`: Bộ dữ liệu Mordor mẫu phục vụ nghiên cứu -> **`KEEP`**
- `data/extracted_logs/`: Dữ liệu log đã giải nén phục vụ test -> **`KEEP`**
- `data/knowledge_sources/`: Nguồn tri thức bổ sung -> **`KEEP`**

---

### 2.7. Thư mục Phụ Trợ Khác

- `blobs/`: Thư mục trống rỗng, không chứa dữ liệu hay mã nguồn -> **`REMOVE`**
- `.streamlit_uploads/`: Chứa 3 file test json cho upload demo -> **`OPTIONAL`** (Giữ nguyên)
- `chroma_db/`: Cơ sở dữ liệu vector nhúng đang hoạt động -> **`KEEP`**
- `tests/`: 15 file test suite với 106 bài test -> **`KEEP`** (Bảo toàn 100%)

---

## 3. TỔNG HỢP DANH MỤC THỰC THI (ACTION ITEMS SUMMARY)

| Danh mục | Số lượng | Danh sách chi tiết |
| :--- | :---: | :--- |
| **BẮT BUỘC GIỮ (`KEEP`)** | 56+ files | Toàn bộ `soar/`, `playbooks/waf/`, `soc_dashboard/`, `soc_knowledge/`, `tests/`, `app.py`, `soc_ui.py`, `graph_rag.py`, `base_rag.py`, `ingest_log_chroma.py`, `datatest.zip`, `.env`, `.env.example`, `soar_config.json`, `recommendations.db`. |
| **XÓA BỎ (`REMOVE`)** | 5 items | 1. `unzip_and_inspect.py`<br>2. `ingest_logs.py`<br>3. `data/recommendations.db.bak`<br>4. `data/recommendations.db.pending_bak`<br>5. `blobs/` (thư mục rỗng) |
| **TỔ CHỨC LẠI (`REVIEW_REQUIRED`)** | 6 files | Chuyển các script tiện ích độc lập vào `scripts/`:<br>- `check_nodes.py` -> `scripts/check_nodes.py`<br>- `evaluate.py` -> `scripts/evaluate.py`<br>- `ingest_all_logs.py` -> `scripts/ingest_all_logs.py`<br>- `ingest_all_datasets_and_yaml.py` -> `scripts/ingest_all_datasets_and_yaml.py`<br>- `ingest_cyber_knowledge.py` -> `scripts/ingest_cyber_knowledge.py`<br>- `ingest_knowledge.py` -> `scripts/ingest_knowledge.py` |
| **TỐI ƯU SAU (`OPTIONAL`)** | 1 folder | `.streamlit_uploads/` (giữ nguyên phục vụ test). |

---

## 4. KẾT LUẬN GIAI ĐOẠN AUDIT

Kế hoạch tinh gọn đã được vạch ra rõ ràng với tiêu chí **bảo toàn 100% chức năng SOAR Core, Hybrid RAG, AI Analyst, WAF Playbooks và SOC L1 Dashboard**. Việc loại bỏ các tệp rác và di chuyển các script vào `scripts/` sẽ giúp cây thư mục gọn gàng, chuyên nghiệp, phản ánh chính xác cấu trúc của nền tảng **SOC-AIsoar-HybridRAG**.
