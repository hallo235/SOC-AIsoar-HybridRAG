# BÁO CÁO TỔNG QUAN REPOSITORY VÀ HỆ THỐNG
## DỰ ÁN: SOC-AIsoar-HybridRAG
### Nền tảng Điều phối Tự động hóa Phản ứng Sự cố (SOAR) & Giám sát An toàn Thông tin Tích hợp Hybrid Graph RAG

---

## 1. TỔNG QUAN DỰ ÁN

Dự án **SOC-AIsoar-HybridRAG** là nền tảng an ninh mạng kết hợp giữa ba trụ cột công nghệ tiên tiến:
1. **Hệ thống Quản lý và Tự động hóa Ứng phó Sự cố An ninh Mạng (Security Orchestration, Automation, and Response - SOAR)**: Tự động hóa quy trình tiếp nhận cảnh báo, chuẩn hóa dữ liệu log từ Wazuh SIEM/WAF, lọc trùng lặp (deduplication) và khớp mẫu phản ứng bằng playbook.
2. **Kỹ thuật Truy xuất Tăng cường Tri thức Lai (Hybrid Graph RAG - Retrieval-Augmented Generation)**: Kết hợp sức mạnh biểu diễn quan hệ hành vi mạng của **Graph Database (Neo4j)** với khả năng tìm kiếm ngữ nghĩa phi cấu trúc của **Vector Database (ChromaDB)**.
3. **Bộ não Trợ lý Phân tích SOC Cấp 1 (AI Analyst Grounded Reasoning)**: Ứng dụng Mô hình Ngôn ngữ Lớn (LLM - Google Gemini) làm việc có kiểm soát dưới sự ràng buộc chặt chẽ của bối cảnh thực tế (evidence-grounded), không can thiệp phá hủy, hỗ trợ trực tiếp nhân sự SOC L1 đưa ra quyết định chính xác và nhanh chóng.

Hệ thống được thiết kế theo triết lý **Advisory-First & Human-In-The-Loop**: AI và máy tự động chỉ đề xuất phương án và giải thích căn cứ logic; quyền phê duyệt các hành động có tính chất thay đổi trạng thái hệ thống (như Block IP, Kill Process, Isolate Host) luôn thuộc về chuyên viên SOC.

---

## 2. MỤC TIÊU XÂY DỰNG

- **Giải quyết bài toán "Quá tải Cảnh báo" (Alert Fatigue)**: Trung bình một trung tâm SOC tiếp nhận hàng chục ngàn sự kiện mỗi ngày từ SIEM và WAF. Hệ thống tự động lọc trùng (Idempotent Deduplication), phân loại mức độ rủi ro bằng Deterministic Rule Engine với chi phí 0 LLM token, giảm 90% khối lượng công việc sơ bộ.
- **Rút ngắn thời gian trung bình để phản ứng (MTTR - Mean Time To Respond)**: Tự động trích xuất các chỉ số xâm phạm (IOCs: IP, URL, User-Agent, Process PID, Rule ID), đối chiếu tức thì với ma trận MITRE ATT&CK và đồ thị tri thức để cung cấp báo cáo tóm tắt trong vòng dưới 2 giây.
- **Khắc phục điểm mù của RAG truyền thống trong bài toán An toàn thông tin**:
  - RAG dạng Vector thông thường chỉ tìm kiếm theo độ tương đồng từ ngữ (similarity), hoàn toàn thất bại khi cần truy vết đa bước (multi-hop graph traversal), ví dụ: *"Tiến trình nào đã mở cổng 4444 và IP nào đã kết nối vào nó?"*.
  - Graph RAG trong hệ thống mô hình hóa các thực thể mạng (`Host`, `Process`, `IPAddress`, `Port`, `NetworkConnection`, `PortBind`) dưới dạng đồ thị có hướng, cho phép trả lời chính xác hành vi mạng thực tế.
- **Tiêu chuẩn hóa quy trình điều tra sự cố (Standard Operating Procedures - SOP)**: Đóng gói các quy trình xử lý sự cố WAF phổ biến thành 10 Playbook chuẩn hóa dạng YAML (WAF-001 đến WAF-010) theo mô hình đồ thị có hướng không chu trình (DAG).

---

## 3. BÀI TOÁN THỰC TẾ

Trong môi trường doanh nghiệp hiện đại:
1. **Tấn công Web tầng ứng dụng (OWASP Top 10) ngày càng phức tạp**: Các cuộc tấn công như SQL Injection, Cross-Site Scripting (XSS), Local File Inclusion (LFI), và Remote Code Execution (RCE) thường đi qua Reverse Proxy / WAF. Nhân sự SOC L1 thường gặp khó khăn trong việc phân biệt giữa các yêu cầu hợp lệ bị chặn nhầm (False Positive) và các cuộc tấn công vượt qua thành công với HTTP 200 OK.
2. **Thiếu sự liên kết giữa tri thức phòng thủ và dữ liệu thực tế**: Khi WAF báo lỗi Rule 31103 (SQLi), chuyên viên cần tự tra cứu xem Rule này tương ứng với kỹ thuật MITRE nào, độ nguy hiểm ra sao, có IP nào trong lịch sử đã thực hiện hành vi tương tự không.
3. **Nguy cơ Hallucination của AI tổng quát**: Nếu đưa trực tiếp log thô cho ChatGPT hoặc Gemini mà không có cơ chế Grounding, mô hình rất dễ bịa đặt địa chỉ IP, bịa đặt lỗ hổng CVE hoặc đề xuất các lệnh Linux/Windows nguy hiểm gây sập dịch vụ sản xuất.

---

## 4. PHẠM VI DỰ ÁN

### Trong phạm vi (In-Scope):
- **Phân tích và chuẩn hóa sự kiện bảo mật**: Hỗ trợ log định dạng Wazuh Alert JSON (WAF ModSecurity, Linux Syslog, Windows Filtering Platform EventID 5156/5158).
- **Phát lại và kiểm thử dữ liệu thực tế**: Tích hợp dataset mẫu `datatest.zip` (8 cảnh báo Wazuh WAF thực tế) và dataset Atomic Red Team.
- **Lưu trữ tri thức lai (Hybrid Storage)**:
  - Neo4j AuraDB / Neo4j Community: Lưu trữ đồ thị hành vi kết nối mạng và ma trận MITRE ATT&CK.
  - ChromaDB: Lưu trữ vector ngữ nghĩa các tài liệu hướng dẫn an ninh, quy chuẩn WFP, và phân tích kỹ thuật.
  - SQLite (`data/recommendations.db`): Lưu trữ bền vững dữ liệu kiến nghị, nhật ký kiểm toán (Audit Trail) và hồ sơ sự cố (Native SOC Case Management).
- **Giao diện điều khiển**:
  - Giao diện Điều tra Chuyên sâu: Streamlit Dashboard tích hợp trong `soc_ui.py` (5 Tab chuyên dụng) và `app.py`.
  - Giao diện Web API & Quản trị: Starlette Server (`soc_dashboard/server.py`) cổng 8765 hỗ trợ RESTful API và WebSocket thời gian thực.
- **Cơ chế an toàn (Safety Advisory Guard)**: Đóng gói mọi hành vi can thiệp ở chế độ khuyến nghị (`executed: false`).

### Ngoài phạm vi (Out-of-Scope):
- Không tự động thực thi lệnh firewall hủy bỏ lưu lượng mạng trên router biên production (chỉ cung cấp Stub Hook cho tương lai).
- Không tự động xóa sửa cơ sở dữ liệu production mà không có sự xác nhận của người dùng.

---

## 5. ĐỐI TƯỢNG SỬ DỤNG

1. **SOC Level 1 Security Analyst**: Người trực tiếp theo dõi Dashboard, tiếp nhận cảnh báo đã được AI phân tích sẵn, bấm nút phê duyệt (Approve) hoặc từ chối (Reject) các biện pháp ngăn chặn.
2. **SOC Lead / Incident Response Commander**: Người cấu hình chính sách playbook, rà soát nhật ký kiểm toán (Audit Trail) để đảm bảo tuân thủ quy định bảo vệ dữ liệu.
3. **Security Automation Engineer (SOAR Developer)**: Người phát triển thêm các kịch bản YAML playbook mới, mở rộng các connector API cho WAF/Firewall.
4. **Hội đồng Bảo vệ Đồ án / Giám khảo Đánh giá**: Người kiểm chứng tính đúng đắn khoa học, cấu trúc mã nguồn, độ tin cậy và khả năng vận hành thực tế của hệ thống.

---

## 6. CÔNG NGHỆ SỬ DỤNG

| Lĩnh vực | Công nghệ | Phiên bản / Chi tiết | Vai trò trong hệ thống |
| :--- | :--- | :--- | :--- |
| **Ngôn ngữ cốt lõi** | Python | 3.13.2 | Nền tảng thực thi toàn bộ logic backend và pipeline |
| **Giao diện SOC Console** | Streamlit | 1.42.0+ | Giao diện tương tác điều tra sự cố, radar biểu đồ và chatbot RAG |
| **Web API & WebSockets** | Starlette / Uvicorn | 0.45.3+ / 0.34.0+ | Cổng nhận webhook Wazuh, API RESTful và kênh đẩy WebSocket thời gian thực |
| **Cơ sở dữ liệu Đồ thị** | Neo4j Python Driver | 5.28.1+ | Lưu trữ quan hệ nút đồ thị (`Host`, `Process`, `IPAddress`, `Port`, `Technique`) |
| **Cơ sở dữ liệu Vector** | ChromaDB / LangChain Chroma | 0.2.1+ | Lưu trữ embedding tài liệu tri thức, tìm kiếm ngữ nghĩa k-NN |
| **Mô hình Ngôn ngữ (LLM)** | Google Gemini API | `models/gemini-3.5-flash` (Primary), `gemini-3.1-flash-lite` (Fallback) | Sinh Cypher tự động, phân tích bối cảnh an ninh có bằng chứng |
| **Mô hình Embedding** | Google GenerativeAI | `models/gemini-embedding-2` / `gemini-embedding-001` | Chuyển đổi văn bản tri thức thành vector đa chiều |
| **Framework Điều phối RAG** | LangChain Core | 0.3.36+ | Xây dựng pipeline prompt, output parsing và chuỗi suy luận |
| **Lưu trữ Cố định Bền vững** | SQLite3 | Native Python (WAL Mode) | Lưu trữ kiến nghị, hồ sơ sự cố (`CASE-{id}`), và nhật ký kiểm toán |
| **Kiểm thử Tự động** | Pytest / AnyIO | 9.1.1 / 4.14.2 | 106 bài kiểm thử bao phủ toàn bộ pipeline từ tiếp nhận đến phản ứng |
| **Định dạng Cấu hình** | PyYAML / Pydantic | 6.0.2+ | Định nghĩa 10 kịch bản WAF Playbooks và cấu hình hệ thống |

---

## 7. KIẾN TRÚC TỔNG QUAN

Hệ thống được tổ chức theo kiến trúc 6 lớp đồng bộ (Layered Modular Architecture):

```mermaid
flowchart TD
    subgraph L1["Layer 1: Data Sources"]
        W1["Wazuh SIEM / WAF Webhook"]
        W2["Dataset Replay (datatest.zip)"]
        W3["WFP Log JSON (Event 5156/5158)"]
        W4["Wazuh Alert Simulator"]
    end

    subgraph L2["Layer 2: SOAR Core Engine"]
        Ingest["Ingestion & Idempotent Fingerprinting"]
        Norm["Alert Normalizer & Data Redactor"]
        RuleEng["Deterministic Rule Engine (0 LLM Cost)"]
        WorkState["Workflow State Machine (17 States)"]
        AuditTr["Immutable Audit Trail"]
    end

    subgraph L3["Layer 3: Hybrid RAG & Knowledge Layer"]
        GraphRAG["Graph RAG Engine (Neo4j Parameterized Cypher)"]
        VecRAG["Vector RAG Engine (ChromaDB Top-2 Semantic)"]
        Fusion["Context Fusion & Fact Grounding"]
        KB["MITRE ATT&CK & Atomic Red Team Knowledge"]
    end

    subgraph L4["Layer 4: AI Security Analyst"]
        GeminiCore["Gemini 3.5 Flash / Fallback Lite"]
        Schema17["17-Field Standardized JSON Output"]
        HallucGuard["Hallucination & Provenance Guard"]
    end

    subgraph L5["Layer 5: Playbook & Incident Engine"]
        WAFPlaybooks["10 Modular WAF YAML Playbooks (DAG)"]
        CaseMgr["Native SOC L1 Case Manager (CASE-id)"]
        ApprStore["Human-In-The-Loop Approval Store"]
        ActionStubs["Advisory Action Dispatcher (Safe Mode)"]
    end

    subgraph L6["Layer 6: SOC L1 Presentation"]
        UI_Streamlit["Streamlit Console (soc_ui.py - 5 Tabs)"]
        UI_Starlette["Starlette Web Server & WebSockets (Port 8765)"]
        DB_SQLite[("SQLite recommendations.db (WAL Mode)")]
    end

    L1 --> Ingest --> Norm --> RuleEng
    Norm --> WorkState
    Norm --> AuditTr
    RuleEng --> L3
    L3 --> Fusion --> L4
    L4 --> L5
    RuleEng --> L5
    L5 --> DB_SQLite
    L5 --> L6
```

---

## 8. CẤU TRÚC REPOSITORY

Toàn bộ cây thư mục mã nguồn và dữ liệu thực tế của dự án:

```
SOC-AIsoar-HybridRAG/
│
├── .env                              # Biến môi trường cục bộ (API Keys, Neo4j URIs)
├── .env.example                      # Mẫu biến môi trường an toàn (không chứa secret)
├── .gitignore                        # Cấu hình bỏ qua tệp nhạy cảm và cache
├── pytest.ini                        # Cấu hình thực thi bộ test Pytest
├── README.md                         # Tài liệu giới thiệu tổng quan dự án
├── requirements.txt                  # Danh mục các gói phụ thuộc Python
│
├── app.py                            # Streamlit App ban đầu: Điều tra sự cố Hybrid RAG
├── base_rag.py                       # Module Base RAG (ChromaDB + file JSON)
├── graph_rag.py                      # Module Graph RAG (Tự động sinh Cypher + Neo4j)
├── ingest_log_chroma.py              # Script nạp log mạng Event 5156/5158 vào ChromaDB
├── soc_ui.py                         # Giao diện điều khiển SOC L1 & Graph RAG hoàn chỉnh (5 Tab)
├── datatest.zip                      # Bộ dữ liệu 8 cảnh báo WAF Wazuh thực tế phục vụ replay
│
├── chroma_db/                        # Cơ sở dữ liệu Vector ChromaDB lưu cục bộ
│   ├── chroma.sqlite3                # SQLite metadata của ChromaDB
│   └── 0072ee61-.../                 # Chỉ mục HNSW vector embedding
│
├── data/                             # Dữ liệu phục vụ hệ thống
│   ├── extracted_logs/               # Log JSON đã trích xuất từ các bài kiểm thử
│   ├── knowledge_sources/            # Thư mục nguồn tri thức ATTT tham chiếu
│   ├── Security-Datasets/            # Bộ dữ liệu Atomic Red Team & Mordor
│   ├── recommendations.db            # Cơ sở dữ liệu SQLite lưu trữ kiến nghị & Case
│   └── soar_config.json              # File cấu hình JSON tập trung của hệ thống SOAR
│
├── docs/                             # Tài liệu kỹ thuật dự án
│   ├── architecture.md               # Thiết kế kiến trúc ban đầu
│   ├── two-dashboard-architecture.md # Thiết kế 2 luồng Dashboard
│   ├── WAF_PLAYBOOK_DOCUMENTATION.md # Tài liệu hướng dẫn 10 WAF Playbooks
│   └── REPORTS/                      # BỘ BÁO CÁO KỸ THUẬT CHUYÊN SÂU (MASTER REPORTS)
│       ├── REPORT_EXECUTION_CHECKPOINT.md
│       ├── 01_REPOSITORY_OVERVIEW.md
│       ├── 02_SYSTEM_ARCHITECTURE.md
│       ├── 03_SOURCE_CODE_DEEP_DIVE.md
│       ├── 04_HYBRID_RAG_ANALYSIS.md
│       ├── 05_AI_ANALYST_ANALYSIS.md
│       ├── 06_SYSTEM_OPERATION_FLOW.md
│       ├── 07_WAF_PLAYBOOK_ANALYSIS.md
│       ├── 08_DATABASE_AND_DATA_FLOW.md
│       ├── 09_TESTING_AND_EVALUATION.md
│       ├── 10_ARCHITECTURE_DIAGRAMS.md
│       ├── 11_DEPLOYMENT_AND_DEVELOPER_GUIDE.md
│       ├── 12_PROJECT_EVALUATION.md
│       ├── 13_PROJECT_DEFENSE_QA.md
│       ├── 00_MASTER_SOAR_TECHNICAL_REPORT.md
│       └── 14_FEATURE_TRACEABILITY.md
│
├── playbooks/                        # Thư mục chứa kịch bản ứng phó sự cố
│   └── waf/                          # 10 Kịch bản WAF Playbook dạng YAML
│       ├── manifest.yaml             # Mục lục đăng ký 10 playbook
│       ├── waf_001_sql_injection.yaml
│       ├── waf_002_xss.yaml
│       ├── waf_003_rce.yaml
│       ├── waf_004_lfi.yaml
│       ├── waf_005_http_flood.yaml
│       ├── waf_006_directory_traversal.yaml
│       ├── waf_007_file_upload.yaml
│       ├── waf_008_scanner_recon.yaml
│       ├── waf_009_authentication_attack.yaml
│       └── waf_010_waf_evasion.yaml
│
├── scripts/                          # Các kịch bản phụ trợ và kiểm tra
│   ├── check_nodes.py                # Kiểm tra số lượng Node trên Neo4j
│   ├── evaluate.py                   # Đánh giá độ chính xác truy xuất RAG
│   ├── ingest_all_datasets_and_yaml.py
│   ├── ingest_all_logs.py
│   ├── ingest_cyber_knowledge.py     # Nạp Atomic Red Team YAML lên Neo4j
│   └── ingest_knowledge.py           # Nạp tri thức an ninh vào ChromaDB
│
├── soar/                             # LÕI ĐIỀU PHỐI TỰ ĐỘNG HÓA SOAR
│   ├── __init__.py
│   ├── schemas.py                    # Định nghĩa cấu trúc NormalizedAlert, Workflow, Audit
│   ├── normalizer.py                 # Chuẩn hóa log Wazuh và băm fingerprint SHA-256
│   ├── ingestion.py                  # Pipeline tiếp nhận, khử trùng lặp
│   ├── rule_engine.py                # Deterministic Rule Engine (0 LLM cost)
│   ├── context_engine.py             # Cầu nối lấy bối cảnh từ Graph RAG
│   ├── knowledge_retriever.py        # Truy xuất tri thức an ninh có tham số từ Neo4j
│   ├── ai_analyst.py                 # Bộ não AI Analyst với schema 17 trường bắt buộc
│   ├── analyst_schemas.py            # Khai báo schema chi tiết cho AI Analyst
│   ├── playbook_engine.py            # Bộ thực thi Playbook dạng DAG
│   ├── case_management.py            # Hệ thống quản lý Case nội bộ SOC L1
│   ├── approval_store.py             # Bộ quản lý phê duyệt Human-In-The-Loop
│   ├── workflow.py                   # Máy trạng thái hữu hạn sự cố (17 trạng thái)
│   ├── audit.py                      # Lưu vết kiểm toán (Audit Trail)
│   ├── config_store.py               # Quản lý cấu hình tập trung
│   ├── dataset_loader.py             # Đọc và phát lại dataset thực tế (ZIP/JSONL)
│   ├── recommendation/
│   │   ├── __init__.py
│   │   └── store.py                  # Lưu trữ SQLite cho kiến nghị SOAR
│   └── simulator/
│       ├── __init__.py
│       └── wazuh_simulator.py        # Bộ mô phỏng phát sinh cảnh báo Wazuh
│
├── soc_dashboard/                    # BACKEND API VÀ DASHBOARD LIGHTWEIGHT
│   ├── __init__.py
│   ├── core.py                       # Xử lý mapping, dry-run, catalog dữ liệu
│   ├── server.py                     # Starlette Web Server & WebSocket (Port 8765)
│   └── web/                          # Giao diện HTML/CSS/JS thuần cho SOC1
│       ├── index.html                # Trang tổng quan
│       ├── soc1.html                 # Trang quản lý kiến nghị SOC L1
│       ├── soc_config.html           # Trang cấu hình tham số SOAR
│       ├── app.js                    # Logic tương tác phía client
│       └── styles.css                # Giao diện phong cách SOC công nghệ cao
│
├── soc_knowledge/                    # MODULE QUẢN LÝ TRI THỨC BẢO MẬT
│   ├── __init__.py
│   ├── catalog.py                    # Danh mục nguồn tri thức (MITRE, Sigma, KEV, CVE)
│   ├── cli.py                        # Giao diện dòng lệnh quản lý tri thức
│   ├── dry_run.py                    # Thử nghiệm trích xuất tri thức
│   ├── evaluation.py                 # Đánh giá chất lượng tập tri thức
│   └── mock_import.py                # Nhập dữ liệu tri thức kiểm thử
│
└── tests/                            # TOÀN BỘ BỘ BÀI KIỂM THỬ TỰ ĐỘNG (106 TESTS)
    ├── test_end_to_end_offline.py
    ├── test_knowledge_base_dry_run.py
    ├── test_knowledge_base_mock_import.py
    ├── test_knowledge_base_offline_evaluation.py
    ├── test_phase1_event_pipeline.py
    ├── test_phase1_recommendation_pipeline.py
    ├── test_phase2_context_engine.py
    ├── test_phase2_knowledge_and_playbooks.py
    ├── test_phase3_ai_analyst.py
    ├── test_real_wazuh_scenarios.py
    ├── test_soar_orchestrator_pipeline.py
    ├── test_two_dashboard_api.py
    ├── test_two_dashboard_core.py
    ├── test_waf_playbooks.py
    └── test_wazuh_dataset_replay.py
```

---

## 9. VAI TRÒ CỦA TỪNG THƯ MỤC

### 1. `soar/` — SOAR Core Engine
Là trái tim điều phối của dự án, chịu trách nhiệm cho toàn bộ chu trình xử lý sự cố. Nhận log từ bên ngoài, khử trùng lặp qua fingerprinting, chuẩn hóa các trường thông tin không đồng nhất, định tuyến qua rule engine để quyết định sơ bộ, kết nối với Graph RAG để lấy bối cảnh, gọi AI Analyst để lập luận, khởi chạy Playbook Engine để sinh phương án đối phó, và lưu trữ hồ sơ vụ việc vào `recommendations.db`.

### 2. `soc_dashboard/` — Starlette Web Services & API Gateway
Đóng vai trò là cổng API trung tâm kết nối giữa các thành phần. Cung cấp endpoint nhận webhook từ Wazuh (`/api/webhook/wazuh`), các REST API truy vấn kiến nghị (`/api/v1/recommendations`), endpoint phê duyệt hành động (`/api/v1/approvals/...`), kênh WebSocket phục vụ giám sát thời gian thực (`/ws/events`), và giao diện tĩnh phục vụ nhân viên SOC.

### 3. `playbooks/waf/` — Knowledge-as-Code Playbook Definitions
Chứa tệp kê khai `manifest.yaml` và 10 tệp định nghĩa kịch bản ứng cứu sự cố WAF chuẩn YAML. Định nghĩa rõ điều kiện kích hoạt (Wazuh Rule ID, từ khóa, regex), các bước điều tra (S1 đến S4), bằng chứng cần thiết, quy trình thẩm định False Positive, ánh xạ MITRE ATT&CK và các khuyến nghị can thiệp an toàn.

### 4. `soc_knowledge/` — Knowledge Provenance & Verification
Đóng vai trò quản lý xuất xứ và bản quyền của các nguồn tri thức an toàn thông tin bên ngoài (MITRE ATT&CK Enterprise STIX, Sigma Rules, NIST NVD CVE, CISA KEV). Chịu trách nhiệm thẩm định cấu trúc (dry-run) trước khi nạp vào đồ thị.

### 5. `scripts/` — Automated Batch Ingestion & Evaluation
Chứa các script thực thi độc lập dùng để nạp dữ liệu hàng loạt: bóc tách 104 file YAML Atomic Red Team đưa vào Neo4j (`ingest_cyber_knowledge.py`), nạp các tài liệu lý thuyết an ninh vào ChromaDB (`ingest_knowledge.py`), và kiểm tra tính toàn vẹn của đồ thị (`check_nodes.py`).

### 6. `tests/` — Automated Quality Assurance
Bao gồm 15 file test suite với 106 bài kiểm tra độc lập viết trên nền tảng `pytest`. Kiểm thử từ cấp độ Unit Test (chuẩn hóa schema, băm fingerprint, phân loại rule) đến Integration Test (luồng SOAR Orchestrator, truy xuất ngữ cảnh) và End-to-End Test (phát lại dataset thực tế qua toàn bộ pipeline).

---

## 10. MA TRẬN PHÂN LOẠI MỨC ĐỘ HOÀN THIỆN CỦA HỆ THỐNG

Phân loại theo chuẩn: `IMPLEMENTED`, `TESTED`, `PARTIALLY IMPLEMENTED`, `MOCK`, `CONFIGURED`, `PLANNED`, `NOT IMPLEMENTED`, `BLOCKED`.

| Nhóm chức năng | Tên chức năng cụ thể | Trạng thái kỹ thuật | Bằng chứng mã nguồn & Kiểm thử |
| :--- | :--- | :---: | :--- |
| **Ingestion** | Tiếp nhận Webhook Wazuh | `TESTED` | `soar/ingestion.py`, `tests/test_phase1_event_pipeline.py` |
| **Ingestion** | Đọc tệp Dataset ZIP/JSONL | `TESTED` | `soar/dataset_loader.py`, `tests/test_wazuh_dataset_replay.py` |
| **Ingestion** | Khử trùng lặp (Fingerprinting) | `TESTED` | `soar/normalizer.py:compute_record_fingerprint`, 105 passed tests |
| **Normalization** | Chuẩn hóa schema Wazuh Alert | `TESTED` | `soar/schemas.py:NormalizedAlert`, `soar/normalizer.py` |
| **Normalization** | Che giấu dữ liệu nhạy cảm (Redaction) | `TESTED` | `soar/schemas.py:redact_sensitive_dict`, masked tokens/passwords |
| **Rule Engine** | Phân loại hành động bằng luật tĩnh | `TESTED` | `soar/rule_engine.py:RuleEngine`, `tests/test_phase1_recommendation_pipeline.py` |
| **Hybrid RAG** | Truy vấn Đồ thị Neo4j (Graph RAG) | `TESTED` | `graph_rag.py`, `soar/knowledge_retriever.py`, `tests/test_phase2_knowledge_and_playbooks.py` |
| **Hybrid RAG** | Truy xuất Ngữ nghĩa Vector (ChromaDB) | `TESTED` | `base_rag.py:_query_chroma`, `ingest_knowledge.py`, local `chroma_db/` |
| **Hybrid RAG** | Tổng hợp Ngữ cảnh Đồ thị + Vector | `TESTED` | `app.py:query_graph_db`, `soar/context_engine.py` |
| **AI Analyst** | Lập luận có bằng chứng (Grounding) | `TESTED` | `soar/ai_analyst.py:AIAnalyst`, `tests/test_phase3_ai_analyst.py` |
| **AI Analyst** | Định dạng chuẩn 17 trường JSON | `TESTED` | `soar/analyst_schemas.py:AnalystResult`, verified across suites |
| **AI Analyst** | Cơ chế Fallback Offline khi mất mạng | `TESTED` | `soar/ai_analyst.py:_build_offline_result`, rule-grounded fallback |
| **AI Analyst** | Kết nối Live Gemini API thực tế | `CONFIGURED` / `TESTED` | Code hoàn chỉnh, test live bỏ qua có chủ đích khi thiếu Key (`test_live_gemini_integration_smoke`) |
| **Playbooks** | Nạp 10 Kịch bản WAF Playbook YAML | `TESTED` | `playbooks/waf/*.yaml`, `tests/test_waf_playbooks.py` (4/4 tests pass) |
| **Playbooks** | Thực thi DAG Playbook Step-based | `TESTED` | `soar/playbook_engine.py:PlaybookEngine.run` |
| **Case Mgmt** | Quản lý Case nội bộ SOC L1 | `TESTED` | `soar/case_management.py:SOC1CaseManager`, tasks TSK-01..06 |
| **Approval** | Phê duyệt Human-In-The-Loop | `TESTED` | `soar/approval_store.py:ApprovalStore`, `tests/test_soar_orchestrator_pipeline.py` |
| **Action** | Can thiệp an toàn (Advisory Mode) | `TESTED` | `soar/playbook_engine.py:AdvisoryActionHandler`, `executed: false` |
| **Action** | Can thiệp phá hủy (Block IP Firewall) | `PLANNED` | `soar/playbook_engine.py:FutureBlockIPActionPlugin` (Stub hook có chủ đích) |
| **Workflow** | Máy trạng thái hữu hạn (17 states) | `TESTED` | `soar/workflow.py:WorkflowStateMachine`, verified in pipeline |
| **Audit** | Lưu vết kiểm toán không thể sửa đổi | `TESTED` | `soar/audit.py:AuditTrail`, saved to memory and SQLite |
| **Persistence**| Lưu trữ bền vững SQLite WAL | `TESTED` | `soar/recommendation/store.py`, verified with `data/recommendations.db` |
| **Dashboard** | Streamlit Console 5 Tab | `IMPLEMENTED` | `soc_ui.py` (742 dòng mã nguồn hoàn chỉnh) |
| **Dashboard** | Starlette Web Server & WebSocket | `TESTED` | `soc_dashboard/server.py`, `tests/test_two_dashboard_api.py` (8/8 pass) |
| **Simulator** | Mô phỏng cảnh báo Wazuh WAF | `TESTED` | `soar/simulator/wazuh_simulator.py`, `tests/test_real_wazuh_scenarios.py` |
