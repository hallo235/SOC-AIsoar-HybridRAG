# 🛡️ SOC-AIsoar-HybridRAG
## Nền Tảng Tự Động Hóa Giám Sát, Phân Tích & Phản Ứng Sự Cố An Ninh Mạng Mức Độ Level 1 Tích Hợp Hybrid Graph RAG & WAF Playbooks

---

> **Tên dự án chính thức**: `SOC-AIsoar-HybridRAG` (Tên cũ: `SOC-aichat-graphRAG`)  
> **Phiên bản**: `2.1.0-clean`  
> **Kiến trúc cốt lõi**: AI-SOAR Native Architecture + Hybrid Graph RAG + Digital Advisory Playbooks  
> **Môi trường vận hành**: Python 3.10+, Neo4j 5.x, ChromaDB, Starlette, Streamlit, Google Gemini Flash  

---

## 📖 1. GIỚI THIỆU & MỤC TIÊU DỰ ÁN

**SOC-AIsoar-HybridRAG** là nền tảng điều phối, tự động hóa và phản ứng sự cố an ninh thông tin (SOAR) thế hệ mới được thiết kế đặc thù cho các trung tâm vận hành an ninh mạng (SOC Level 1). Hệ thống giải quyết triệt để 3 bài toán nhức nhối nhất trong ngành an toàn thông tin:

1. **Quá tải Cảnh báo (Alert Fatigue)**: Tự động gom nhóm, khử trùng lặp bằng thuật toán băm SHA-256 canonical trong khung thời gian trượt 300 giây, lọc bỏ hơn 70% cảnh báo rác từ biên mạng.
2. **Ảo giác của AI trong An ninh mạng (LLM Hallucination)**: Ứng dụng công nghệ **Hybrid Graph RAG** kết hợp Đồ thị Tri thức mạng (Neo4j) và Tìm kiếm Ngữ nghĩa (ChromaDB) để neo giữ bằng chứng (Grounding), khóa cứng phạm vi suy luận của mô hình ngôn ngữ lớn trong lược đồ 17 trường bắt buộc (`AnalystResult`).
3. **Phản ứng Sai lầm & Gián đoạn Hệ thống (Runaway Automation)**: Áp dụng triết lý **An toàn Vận hành (Advisory-First Policy)**; toàn bộ hành động ngăn chặn (Block IP, Cách ly máy chủ) đều ở chế độ dự thảo (`executed: false`, `status: RECOMMENDED_ONLY`), trao quyền quyết định cuối cùng cho con người (**Human-in-the-Loop**).

---

## 🏛️ 2. KIẾN TRÚC TỔNG THỂ HỆ THỐNG

Hệ thống được thiết kế phân tầng 6 lớp khép kín, phân tách rành mạch giữa thu thập, phân tích, suy luận, thực thi và giao diện người dùng:

```mermaid
flowchart TD
    subgraph L1["1. Lớp Thu thập & Phát hiện"]
        WAZUH["Wazuh Manager / ModSecurity WAF"]
    end

    subgraph L2["2. Cổng Tiếp nhận & Lọc rác (:8765)"]
        WEBHOOK["Starlette Webhook Ingestion Gate"]
        FILTER["Ingestion Filter (Level >= 7)"]
        DEDUP["Deduplication Engine (SHA-256 / 300s Cache)"]
        WAZUH -->|HTTP POST JSON| WEBHOOK
        WEBHOOK --> FILTER --> DEDUP
    end

    subgraph L3["3. SOAR Core Orchestration Engine"]
        ORCH["SOAR Orchestrator (orchestrator.py)"]
        RULE_ENG["Deterministic Rule Engine"]
        CTX_ENG["Context Engine"]
        CASE_MGR["Native Case Manager (CASE-<ID> + 6 Tasks)"]
        AUDIT["Immutable Audit Trail (SHA-256)"]
        DEDUP -->|Accepted Alert| ORCH
        ORCH --> RULE_ENG
        ORCH --> CTX_ENG
        ORCH --> CASE_MGR
        ORCH --> AUDIT
    end

    subgraph L4["4. Đồ thị Tri thức & Hybrid Graph RAG"]
        GRAPH_RAG["Graph RAG Core (graph_rag.py)"]
        NEO4J[("Neo4j Knowledge Graph\n(:7687 Bolt - Network Topology)")]
        CHROMA[("ChromaDB Vector Store\n(Semantic MITRE Docs)")]
        FALLBACK_KB["Local Knowledge Base Fallback"]
        CTX_ENG <--> GRAPH_RAG
        GRAPH_RAG <--> NEO4J
        GRAPH_RAG <--> CHROMA
        GRAPH_RAG -.->|Khi Offline| FALLBACK_KB
    end

    subgraph L5["5. Tầng AI Analyst & Playbooks"]
        AI_ANALYST["AI Analyst (17-Field Schema)"]
        GEMINI["Google Gemini 3.5 Flash"]
        DET_FALLBACK["Deterministic Rule-Grounded Fallback"]
        PB_ENGINE["Playbook Engine (playbook_engine.py)"]
        YAML_WAF["10 WAF Playbooks (WAF-001 -> WAF-010)"]
        ORCH --> AI_ANALYST
        AI_ANALYST <--> GEMINI
        AI_ANALYST -.->|Khi API lỗi| DET_FALLBACK
        ORCH --> PB_ENGINE
        PB_ENGINE --> YAML_WAF
    end

    subgraph L6["6. Tầng Lưu trữ & SOC Level 1 Console"]
        SQLITE[("SQLite Database (WAL Mode)\ndata/recommendations.db")]
        WS_STREAM["WebSocket Realtime Stream (:8765/ws/events)"]
        STREAMLIT["Streamlit SOC L1 Console (:8501)\n(Biểu đồ Radar MITRE, AI Panel, Duyệt Action)"]
        ORCH --> SQLITE
        ORCH --> WS_STREAM
        WS_STREAM -.->|Push| STREAMLIT
        SQLITE -.->|Query| STREAMLIT
    end
```

---

## 💻 3. STACK CÔNG NGHỆ NỀN TẢNG

* **Ngôn ngữ cốt lõi**: Python 3.10+ (Type Hinting, Async I/O, Dataclasses).
* **Giao diện SOC Analyst**: Streamlit (Dashboard trực quan hoá tương tác thời gian thực tại Port 8501).
* **Cổng Ingestion & WebSocket**: Starlette & Uvicorn (Máy chủ ASGI bất đồng bộ tại Port 8765).
* **Cơ sở dữ liệu Đồ thị**: Neo4j Community / AuraDB (Giao thức Bolt Port 7687, truy vấn bằng Cypher).
* **Cơ sở dữ liệu Vector**: ChromaDB (Nhúng cục bộ, tìm kiếm ngữ nghĩa cosine similarity).
* **Mô hình Ngôn ngữ Lớn**: Google Gemini 3.5 Flash / 3.1 Flash-Lite (Inference qua LangChain Google GenAI).
* **Quản trị Cơ sở dữ liệu Nội sinh**: SQLite 3 kích hoạt chế độ **WAL (Write-Ahead Logging)** chống lock tệp.
* **Định dạng Playbook & Quy tắc**: YAML 1.2 (PyYAML parser) tuân thủ 16 mục tiêu chuẩn quốc tế.

---

## 📁 4. CẤU TRÚC THƯ MỤC DỰ ÁN SAU TINH GỌN

```text
SOC-AIsoar-HybridRAG/
├── .env                                # Cấu hình biến môi trường thực tế (Bảo mật)
├── .env.example                        # Mẫu hướng dẫn cấu hình biến môi trường
├── .gitignore                          # Quy tắc loại trừ tệp của Git
├── app.py                              # Giao diện Chat điều tra sự cố & Graph RAG
├── base_rag.py                         # Lõi Vector RAG trên ChromaDB
├── datatest.zip                        # Tập dữ liệu mẫu Wazuh phục vụ kiểm thử E2E
├── graph_rag.py                        # Lõi Hybrid Graph RAG Engine (Gemini + Neo4j + Chroma)
├── ingest_log_chroma.py                # Module nạp log vào ChromaDB phục vụ giao diện UI
├── pytest.ini                          # Cấu hình runner cho bộ kiểm thử tự động
├── README.md                           # Tài liệu tổng quan dự án (Tệp này)
├── requirements.txt                    # Danh sách 14 thư viện phụ thuộc tinh gọn
├── soc_ui.py                           # Bảng điều khiển SOC Level 1 Incident Console (Streamlit)
│
├── chroma_db/                          # Cơ sở dữ liệu vector lưu trữ embeddings
│   └── chroma.sqlite3
│
├── data/                               # Kho lưu trữ dữ liệu bền vững
│   ├── recommendations.db              # SQLite Database lưu trữ case, audit log, recommendations (WAL)
│   ├── soar_config.json                # Cấu hình ngưỡng rule, model AI, và chính sách an toàn
│   ├── extracted_logs/                 # Dữ liệu log đã giải nén phục vụ test
│   ├── knowledge_sources/              # Tài liệu tri thức bảo mật bổ trợ
│   └── Security-Datasets/              # Bộ dữ liệu an ninh Mordor phục vụ nghiên cứu
│
├── docs/                               # Toàn bộ tài liệu kỹ thuật
│   └── REPORTS/                        # 12 Báo cáo chuyên sâu và nhật ký tinh gọn
│       ├── 00_MASTER_SOAR_TECHNICAL_REPORT.md      # Chuyên khảo kỹ thuật toàn diện 23 chương
│       ├── 01_PRE_CLEANUP_AUDIT.md                 # Kiểm toán phân loại trước tinh gọn
│       ├── 02_DEPENDENCY_AUDIT.md                  # Kiểm toán 14 thư viện phụ thuộc
│       ├── 03_POST_CLEANUP_TEST_REPORT.md          # Báo cáo kiểm thử 106 tests sau tinh gọn
│       ├── 04_CLEANUP_CHANGELOG.md                 # Nhật ký thay đổi chi tiết
│       ├── 05_WAF_PLAYBOOK_ANALYSIS.md             # Phân tích chi tiết 10 Playbooks WAF
│       ├── 06_ARCHITECTURE_DIAGRAMS.md             # 7 Sơ đồ kiến trúc Mermaid chuẩn hóa
│       ├── 07_TECHNOLOGY_EXPLANATION.md            # Giải trình 12 công nghệ nền tảng
│       ├── 08_TESTING_AND_EVALUATION.md            # Ma trận rủi ro và đánh giá kiểm thử
│       ├── 09_DEVELOPER_GUIDE.md                   # Hướng dẫn chi tiết cho nhà phát triển
│       ├── 10_PROJECT_DEFENSE_QA.md                # 45 câu hỏi - đáp án bảo vệ đồ án
│       └── CLEANUP_EXECUTION_CHECKPOINT.md         # Checkpoint theo dõi tiến độ
│
├── playbooks/
│   └── waf/                            # Bộ 10 Playbooks phản ứng sự cố WAF số hóa
│       ├── manifest.yaml               # Danh mục điều phối và chính sách an toàn Advisory
│       ├── waf_001_sql_injection.yaml  # Playbook WAF-001: SQL Injection Defense
│       ├── waf_002_xss.yaml            # Playbook WAF-002: Cross-Site Scripting
│       ├── waf_003_rce.yaml            # Playbook WAF-003: Remote Code Execution
│       ├── waf_004_lfi.yaml            # Playbook WAF-004: Local File Inclusion
│       ├── waf_005_http_flood.yaml     # Playbook WAF-005: HTTP Flood / DoS
│       ├── waf_006_directory_traversal.yaml # Playbook WAF-006: Path Traversal
│       ├── waf_007_file_upload.yaml    # Playbook WAF-007: Web Shell & File Upload
│       ├── waf_008_scanner_recon.yaml  # Playbook WAF-008: Vulnerability Scanner Recon
│       ├── waf_009_authentication_attack.yaml # Playbook WAF-009: Brute-Force Auth
│       └── waf_010_waf_evasion.yaml    # Playbook WAF-010: WAF Evasion Defense
│
├── scripts/                            # Thư mục chứa các tiện ích dòng lệnh độc lập
│   ├── check_nodes.py                  # Kiểm tra số lượng Node & Relationship trên Neo4j
│   ├── evaluate.py                     # Đánh giá benchmark LLM-as-a-judge (RAG vs GraphRAG)
│   ├── ingest_all_datasets_and_yaml.py # Nạp tổng quát log Security-Datasets lên Neo4j
│   ├── ingest_all_logs.py              # Tự động giải nén và nạp Event 5156/5158 lên Neo4j
│   ├── ingest_cyber_knowledge.py       # Nạp 104 kịch bản Atomic Red Team vào Neo4j
│   └── ingest_knowledge.py             # Nhúng tri thức WFP & ATT&CK vào ChromaDB
│
├── soar/                               # Hệ thống lõi điều phối SOAR (SOAR Core)
│   ├── ai_analyst.py                   # AI Analyst, System Prompt, Fallback 17 trường
│   ├── analyst_schemas.py              # Lược đồ chuẩn hóa AnalystResult
│   ├── approval_store.py               # Quản lý phê duyệt hành động Human-in-the-Loop
│   ├── audit.py                        # Nhật ký kiểm toán SHA-256 bất biến
│   ├── case_management.py              # Native Case Manager (CASE-<ID> + 6 Tasks L1)
│   ├── config_store.py                 # Quản trị cấu hình động SOAR
│   ├── context_engine.py               # Đầu mối làm giàu ngữ cảnh và giao tiếp Graph RAG
│   ├── dataset_loader.py               # Nạp dataset thực nghiệm
│   ├── ingestion.py                    # Cổng Ingestion, lọc level >= 7, SHA-256 Dedup
│   ├── knowledge_retriever.py          # Tra cứu tri thức dự phòng khi Graph offline
│   ├── normalizer.py                   # Chuẩn hóa trường dữ liệu sang NormalizedAlert
│   ├── orchestrator.py                 # Nhạc trưởng điều phối pipeline tuần tự
│   ├── playbook_engine.py              # Động cơ phân tích DAG và nạp 10 Playbooks YAML
│   ├── rule_engine.py                  # Bộ luật tất định phân loại verdict ban đầu
│   ├── schemas.py                      # Định nghĩa cấu trúc dữ liệu miền
│   ├── workflow.py                     # Máy trạng thái quy trình 9 bước
│   ├── recommendation/
│   │   └── store.py                    # SQLite Repository (WAL mode)
│   └── simulator/
│       └── wazuh_simulator.py          # Bộ giả lập cảnh báo Wazuh thực tế
│
├── soc_dashboard/                      # Tầng dịch vụ Webhook và WebSocket API
│   ├── core.py                         # Lõi xử lý logic dashboard, mapping fixtures
│   ├── server.py                       # Starlette ASGI Server (Port 8765)
│   └── web/                            # Giao diện web UI thuần Vanilla JS/CSS
│       ├── app.js
│       ├── index.html
│       ├── soc1.html                   # Kanban Board thời gian thực
│       ├── soc_config.html             # Giao diện cấu hình tham số SOAR
│       └── styles.css
│
├── soc_knowledge/                      # Module kiểm thử và tra cứu tri thức STIX/Sigma
│   ├── catalog.py
│   ├── cli.py
│   ├── dry_run.py
│   ├── evaluation.py
│   └── mock_import.py
│
└── tests/                              # Bộ kiểm thử tự động toàn diện (106 tests)
    ├── test_real_wazuh_scenarios.py    # 12 kịch bản tấn công thực tế
    ├── test_waf_playbooks.py           # Kiểm định cấu trúc 10 WAF Playbooks
    └── ... (13 suites khác)
```

---

## ⚡ 5. HƯỚNG DẪN CÀI ĐẶT & KHỞI CHẠY (QUICK START)

### Bước 1: Khởi tạo Môi trường Ảo Python
```powershell
# Clone hoặc mở thư mục dự án
cd SOC-AIsoar-HybridRAG

# Tạo virtual environment
python -m venv venv

# Kích hoạt trên Windows PowerShell:
.\venv\Scripts\Activate.ps1
# (Hoặc trên Linux/macOS: source venv/bin/activate)

# Cài đặt 14 thư viện phụ thuộc
pip install --upgrade pip
pip install -r requirements.txt
```

### Bước 2: Thiết lập Biến Môi trường (`.env`)
Sao chép tệp mẫu cấu hình và điền API Key:
```powershell
Copy-Item .env.example .env
```
Nội dung tối thiểu trong `.env`:
```ini
GOOGLE_API_KEY=AIzaSyYourSecretGeminiAPIKeyHere
GEMINI_MODEL=gemini-3.5-flash
NEO4J_URI=bolt://localhost:7687
NEO4J_USER=neo4j
NEO4J_PASSWORD=YourPassword123
DASHBOARD_HOST=127.0.0.1
DASHBOARD_PORT=8765
SOAR_ENABLE_LIVE_ENRICHMENT=false
```

### Bước 3: Khởi chạy Dịch vụ Ingestion Server (Starlette - Port 8765)
Mở Terminal 1:
```powershell
python -m soc_dashboard.server
```
*Điểm tiếp nhận Webhook sẵn sàng tại:* `http://127.0.0.1:8765/api/webhook/wazuh`

### Bước 4: Khởi chạy Giao diện Giám sát SOC L1 (Streamlit - Port 8501)
Mở Terminal 2:
```powershell
streamlit run soc_ui.py --server.port 8501
```
*Truy cập bảng điều khiển trực quan tại:* `http://localhost:8501`

---

## 🧪 6. THỰC THI BỘ KIỂM THỬ TỰ ĐỘNG (TESTING)

Hệ thống đi kèm **15 test suites** với **106 bài kiểm thử** tự động:

```powershell
# Chạy toàn bộ test suite
pytest -v

# Chạy riêng 12 kịch bản tấn công Wazuh thực tế
pytest tests/test_real_wazuh_scenarios.py -v

# Chạy kiểm định 10 WAF Playbooks
pytest tests/test_waf_playbooks.py -v
```

*Kết quả kiểm thử chuẩn mực*: **105 Passed, 1 Skipped, 0 Failed** trong ~19.8 giây.

---

## 🔄 7. LUỒNG XỬ LÝ CẢNH BÁO 16 BƯỚC (ALERT LIFECYCLE)

```mermaid
sequenceDiagram
    autonumber
    participant WZ as Wazuh / ModSecurity
    participant IG as Ingestion & Dedup Gate (:8765)
    participant OR as SOAR Orchestrator
    participant RAG as Hybrid Graph RAG (Neo4j/Chroma)
    participant AI as AI Analyst (Gemini)
    participant PE as Playbook Engine (WAF-001..010)
    participant CM as Native Case Manager
    participant UI as Streamlit SOC L1 Console

    WZ->>IG: 1-2. POST /api/webhook/wazuh (Raw Alert JSON)
    IG->>IG: 3-5. Filter Level >= 7, Flatten Schema & SHA-256 Dedup Check
    IG->>OR: 6. Dispatch Normalized Alert (status: ACCEPTED)
    OR->>RAG: 7-8. Formulate & Query Graph RAG (Cypher + Vector)
    RAG-->>OR: 9. Enrich with Network Topology & MITRE TTPs
    OR->>AI: 10. Invoke AI Prompt (17-field schema)
    AI->>AI: 11-12. Analyze Payload, Status Code (403 vs 200) & Output JSON
    AI-->>OR: Return AnalystResult (Validated Schema)
    OR->>PE: 13-14. Select & Execute WAF Playbook DAG (Advisory: executed=False)
    PE-->>OR: Return Recommendation & Proposed Actions
    OR->>CM: 15. Create CASE-<ID> and 6 Standard L1 Tasks
    OR->>UI: 16. Persist SQLite WAL, Log SHA-256 Audit & Push WebSocket UI
```

---

## 🧠 8. CÔNG NGHỆ HYBRID GRAPH RAG & AI ANALYST

### 8.1. Tại sao cần Hybrid Graph RAG?
- **Vector RAG truyền thống** chỉ tìm kiếm tương đồng văn bản, bất lực trước các câu hỏi quan hệ đa tầng (ví dụ: *"Máy chủ web bị tấn công SQLi đang kết nối trực tiếp đến Database nào phía sau?"*).
- **Neo4j Knowledge Graph** lưu trữ quan hệ thực tế giữa các thực thể: `(Server)-[:CONNECTS_TO]->(Database)` và `(Rule)-[:DETECTS]->(Technique)`.
- **ChromaDB** bổ trợ tìm kiếm ngữ nghĩa văn bản mô tả kỹ thuật MITRE ATT&CK và hướng dẫn xử lý của OWASP CRS.
- **Local KB Fallback**: Tự động kích hoạt khi Neo4j offline, bảo đảm pipeline không bao giờ gián đoạn.

### 8.2. AI Analyst 17 Trường An Toàn (`AnalystResult`)
Được định nghĩa tại `soar/analyst_schemas.py`, mọi kết quả phân tích bắt buộc phải có đủ 17 trường:
`alert_id`, `timestamp`, `classification`, `severity`, `confidence`, `attack_type`, `mitre_technique`, `mitre_tactic`, `root_cause`, `impact_assessment`, `risk_score`, `false_positive`, `fp_reason`, `recommended_action`, `playbook_id`, `evidence`, và `status`.

Khi Gemini API bị lỗi hoặc mất mạng, cơ chế **Deterministic Rule-Grounded Fallback (`_build_offline_result`)** tự động kích hoạt, sinh kết quả hợp lệ 100% dựa trên luật ánh xạ tĩnh.

---

## 🛡️ 9. BỘ 10 PLAYBOOKS WAF SỐ HÓA (WAF-001 -> WAF-010)

Được định dạng YAML 16 mục chuẩn tại `playbooks/waf/`:
1. **`WAF-001`**: SQL Injection Incident Triage & Advisory Defense (`CRITICAL`, `T1190`, target: `BLOCK_IP`).
2. **`WAF-002`**: Cross-Site Scripting (XSS) Investigation & Remediation (`HIGH`, `T1189`, target: `BLOCK_IP`).
3. **`WAF-003`**: Remote Code Execution (RCE) Triage & Containment (`CRITICAL`, `T1190`, target: `ISOLATE_HOST`).
4. **`WAF-004`**: Local File Inclusion (LFI) & Sensitive File Access (`HIGH`, `T1055`, target: `BLOCK_IP`).
5. **`WAF-005`**: HTTP Flood & Application Layer DoS Defense (`HIGH`, `T1498`, target: `RATE_LIMIT`).
6. **`WAF-006`**: Directory Traversal & Path Manipulation Defense (`HIGH`, `T1083`, target: `BLOCK_IP`).
7. **`WAF-007`**: Malicious File Upload & Web Shell Defense (`CRITICAL`, `T1505.003`, target: `ISOLATE_FILE`).
8. **`WAF-008`**: Web Vulnerability Scanner & Reconnaissance (`MEDIUM`, `T1595`, target: `MONITOR`).
9. **`WAF-009`**: Web Authentication Brute-Force & Credential Abuse (`HIGH`, `T1110`, target: `BLOCK_IP`).
10. **`WAF-010`**: WAF Evasion & Obfuscated Rule Bypass Defense (`HIGH`, `T1562.001`, target: `INVESTIGATE`).

---

## 📊 10. BẢNG THEO DÕI TÌNH TRẠNG CHỨC NĂNG (IMPLEMENTATION STATUS)

### 10.1. Các Hạng mục Đã Hoàn Thành (Completed & Tested)
- [x] Ingestion Gate tiếp nhận Webhook Wazuh bất đồng bộ (Level >= 7).
- [x] Động cơ Khử trùng lặp SHA-256 canonical sliding cache 300s.
- [x] Chuẩn hóa dữ liệu sang lược đồ phẳng `NormalizedAlert`.
- [x] Bộ luật tất định `RuleEngine` đánh giá verdict ban đầu (`BLOCK`, `INVESTIGATE`).
- [x] Hybrid Graph RAG kết nối Neo4j Bolt và ChromaDB.
- [x] AI Analyst Agent với System Prompt đóng khung, kiểm định 17 trường.
- [x] Cơ chế Deterministic Rule-Grounded Fallback khi API LLM gián đoạn.
- [x] Động cơ Playbook Engine nạp và thực thi DAG cho 10 Playbooks WAF.
- [x] Hệ thống Native Case Management sinh mã `CASE-<ID>` và 6 Tasks L1.
- [x] Kho lưu trữ SQLite `recommendations.db` hoạt động ở chế độ WAL.
- [x] Nhật ký kiểm toán bất biến `AuditTrail` với mã băm SHA-256.
- [x] Bảng điều khiển Streamlit Console và Kanban WebSocket Board.
- [x] 106 bài kiểm thử tự động với 100% tỷ lệ pass trên các bài khả dụng.
- [x] 12 Báo cáo kỹ thuật chuyên sâu tại `docs/REPORTS/`.

### 10.2. Các Hạng mục Định hướng Mở rộng (Planned Roadmap)
- [ ] Tích hợp API thực tế xuống tường lửa biên (Cloudflare WAF, Palo Alto Networks, Fortinet FortiGate) thay thế tầng mô phỏng an toàn.
- [ ] Hỗ trợ mô hình ngôn ngữ lớn mã nguồn mở chạy On-Premises (Ollama / vLLM với DeepSeek-R1 hoặc Llama-3-Security) bảo vệ tuyệt đối bí mật dữ liệu nội bộ.
- [ ] Mở rộng bộ Playbook ứng phó sự cố cho tầng Windows Endpoints (Ransomware, Pass-the-Hash, LSASS Dumpert).

---

## 📄 11. BẢN QUYỀN & THAM KHẢO

* **Tài liệu tham khảo chuyên sâu**: Toàn bộ báo cáo kiến trúc, phân tích ca thực tế và bộ câu hỏi vấn đáp bảo vệ đồ án được lưu trữ tại thư mục [`docs/REPORTS/`](docs/REPORTS/).
* **Khung tiêu chuẩn an toàn**: Tuân thủ tiêu chuẩn ứng cứu sự cố **NIST SP 800-61 Rev. 2**, ma trận **MITRE ATT&CK v14**, và danh mục rủi ro **OWASP Top 10**.
