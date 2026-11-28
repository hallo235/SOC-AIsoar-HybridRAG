# PHÂN TÍCH KIẾN TRÚC HỆ THỐNG ĐA TẦNG (SYSTEM ARCHITECTURE)
## DỰ ÁN: SOC-AIsoar-HybridRAG
### Phân tích Kiến trúc 6 Lớp: Data Sources, SOAR Core, Hybrid RAG, AI Analyst, Playbook Engine, SOC L1 Dashboard

---

## 1. TỔNG QUAN KIẾN TRÚC ĐA TẦNG

Hệ thống **SOC-AIsoar-HybridRAG** được xây dựng dựa trên nguyên tắc phân tách trách nhiệm (Separation of Concerns - SoC) và kiến trúc hướng luồng dữ liệu (Data-Flow Driven Architecture). Toàn bộ hệ sinh thái được chia thành **6 lớp chức năng đồng bộ** (Layers):

```mermaid
graph TD
    classDef l1 fill:#1e293b,stroke:#475569,stroke-width:2px,color:#fff;
    classDef l2 fill:#0f766e,stroke:#14b8a6,stroke-width:2px,color:#fff;
    classDef l3 fill:#1e3a8a,stroke:#3b82f6,stroke-width:2px,color:#fff;
    classDef l4 fill:#4c1d95,stroke:#8b5cf6,stroke-width:2px,color:#fff;
    classDef l5 fill:#831843,stroke:#ec4899,stroke-width:2px,color:#fff;
    classDef l6 fill:#14532d,stroke:#22c55e,stroke-width:2px,color:#fff;

    subgraph Layer1["LAYER 1: DATA SOURCES"]
        L1_Wazuh["Wazuh SIEM Active-Responses"]:::l1
        L1_WAF["ModSecurity WAF Alert JSON"]:::l1
        L1_WFP["WFP Network Events (5156/5158)"]:::l1
        L1_Zip["Dataset Replay (datatest.zip)"]:::l1
        L1_Sim["Wazuh Alert Simulator"]:::l1
    end

    subgraph Layer2["LAYER 2: SOAR CORE ENGINE"]
        L2_Ingest["soar.ingestion (Receiver & Dedup)"]:::l2
        L2_Norm["soar.normalizer (Redaction & Fingerprint)"]:::l2
        L2_Rule["soar.rule_engine (0-Cost Deterministic Engine)"]:::l2
        L2_Work["soar.workflow (17-State Machine)"]:::l2
        L2_Audit["soar.audit (Append-Only Audit Trail)"]:::l2
    end

    subgraph Layer3["LAYER 3: HYBRID RAG & KNOWLEDGE LAYER"]
        L3_Neo4j["Neo4j Graph (Network Behavior & MITRE ATT&CK)"]:::l3
        L3_Chroma["ChromaDB Vector (WFP Guide & Security Docs)"]:::l3
        L3_Retriever["soar.knowledge_retriever (Parameterized Cypher)"]:::l3
        L3_Fusion["Context Fusion & Evidence Grounding"]:::l3
    end

    subgraph Layer4["LAYER 4: AI SECURITY ANALYST"]
        L4_Gemini["Gemini 3.5 Flash / Fallback Lite"]:::l4
        L4_Prompt["SOC L1 Grounded Prompt Template"]:::l4
        L4_Schema["17-Field Standardized JSON Schema"]:::l4
        L4_Guard["Hallucination & Provenance Guard"]:::l4
    end

    subgraph Layer5["LAYER 5: PLAYBOOK & CASE ENGINE"]
        L5_Playbooks["10 Modular WAF YAML Playbooks (DAG)"]:::l5
        L5_Engine["soar.playbook_engine (Step-Based Execution)"]:::l5
        L5_Case["soar.case_management (Native CASE-{id})"]:::l5
        L5_Appr["soar.approval_store (Human-In-The-Loop)"]:::l5
        L5_Safe["Advisory Action Dispatcher (Safe Mode)"]:::l5
    end

    subgraph Layer6["LAYER 6: SOC L1 PRESENTATION & PERSISTENCE"]
        L6_Streamlit["Streamlit Console (soc_ui.py - 5 Tabs)"]:::l6
        L6_Starlette["Starlette Web Server & WebSockets (Port 8765)"]:::l6
        L6_SQLite[("SQLite recommendations.db (WAL Mode)")]:::l6
    end

    Layer1 --> Layer2
    Layer2 --> Layer3
    Layer3 --> Layer4
    Layer2 --> Layer5
    Layer4 --> Layer5
    Layer5 --> Layer6
```

---

## 2. PHÂN TÍCH CHI TIẾT TỪNG LAYER

### LAYER 1 — DATA SOURCES (TẦNG NGUỒN DỮ LIỆU)

#### 1. Vai trò
Thu thập, đóng gói và cung cấp các luồng log bảo mật thô từ môi trường sản xuất, tập tin kiểm thử lịch sử hoặc các kịch bản mô phỏng để đưa vào đường ống xử lý.

#### 2. Vì sao cần layer này?
Trong thực tế giám sát mạng, các nguồn log đến từ nhiều thiết bị khác nhau với cấu trúc dữ liệu không đồng nhất:
- Wazuh SIEM tạo log dạng JSON bao gồm trường `rule`, `agent`, `data`.
- ModSecurity WAF tạo log chứa thông tin giao thức HTTP như `method`, `url`, `status_code`, `modsec_msg`.
- Windows Filtering Platform (WFP) tạo Event ID 5156 (Connection Allowed) và Event ID 5158 (Port Bind Allowed) với các mã trường số nguyên đặc thù của Windows.
Cần một tầng trừu tượng hóa các nguồn này trước khi đưa vào bộ chuẩn hóa.

#### 3. Các thành phần cụ thể trong mã nguồn:
- **Wazuh SIEM / WAF Logs**: Cấu trúc log thời gian thực đẩy qua webhook HTTP POST tới endpoint `/api/webhook/wazuh` hoặc `/api/alerts`.
- **Dataset Replay (`datatest.zip`)**: Tệp ZIP chứa 8 sự kiện WAF ModSecurity thực tế (SQLi, XSS, RCE, Path Traversal,...) được bóc tách và phân tích bởi `soar/dataset_loader.py`.
- **WFP Network Events**: Dữ liệu mạng thô định dạng JSON/JSONL (`data/extracted_logs/`) chứa thông tin kết nối tiến trình được xử lý bởi `ingest_log_chroma.py` và `app.py`.
- **Wazuh Simulator (`soar/simulator/wazuh_simulator.py`)**: Bộ mô phỏng 6 kịch bản tấn công điển hình: `sqli` (Rule 31103), `lfi` (Rule 31101), `xss` (Rule 31102), `command_injection` (Rule 31104), `brute_force` (Rule 30101), `webshell` (Rule 31105).

---

### LAYER 2 — SOAR CORE (TẦNG ĐIỀU PHỐI CỐT LÕI)

#### 1. Vai trò
Chịu trách nhiệm thực hiện các nghiệp vụ then chốt của một hệ thống SOAR: tiếp nhận an toàn, làm sạch dữ liệu, khử trùng lặp (deduplication), chuẩn hóa schema, đánh giá luật tất định (deterministic rule) và duy trì máy trạng thái vòng đời sự cố.

#### 2. Vì sao cần layer này?
- **Tiết kiệm chi phí và tài nguyên tính toán**: Không thể đẩy mọi log thô lên LLM vì chi phí API rất cao và thời gian phản hồi chậm (hàng giây). Deterministic Rule Engine trong SOAR Core cho phép lọc và xử lý 80-90% các sự kiện chỉ trong vài micro-giây.
- **Bảo mật dữ liệu (Data Privacy / Redaction)**: Log thô có thể chứa token xác thực, session cookies, mật khẩu văn bản rõ hoặc API keys. Tầng này loại bỏ hoặc che giấu (`[REDACTED]`) các chuỗi nhạy cảm trước khi lưu trữ hoặc chuyển tiếp sang AI.
- **Tính toán tính toàn vẹn và không trùng lặp (Idempotency)**: Đảm bảo cùng một sự kiện nếu gửi lại nhiều lần sẽ không kích hoạt nhiều quy trình điều tra chồng chéo.

#### 3. Các thành phần và luồng xử lý:
- **`soar/ingestion.py`**:
  - Tiếp nhận alert thô dưới dạng dict hoặc tệp (`ingest_wazuh_alert`, `ingest_wazuh_file`).
  - Kiểm tra bộ nhớ đệm `seen_alerts` dựa trên SHA-256 fingerprint. Nếu trùng, trả về trạng thái `DUPLICATE` mà không tốn tài nguyên chạy tiếp.
- **`soar/normalizer.py`**:
  - Hàm `compute_record_fingerprint()`: Sinh chuỗi SHA-256 từ `{id, timestamp, rule_id, srcip, url, location}`.
  - Hàm `normalize_wazuh_dataset_record()`: Ép kiểu và bảo vệ an toàn các trường thiếu.
- **`soar/schemas.py`**:
  - Class `NormalizedAlert`: Cấu trúc dữ liệu chuẩn gồm 22 trường bắt buộc (`alert_id`, `event_id`, `trace_id`, `correlation_id`, `timestamp`, `rule_id`, `severity`, `ip`, `host`, `process`, `http_method`, `url_path`, `http_status`,...).
  - Hàm `redact_sensitive_dict()`: Đệ quy duyệt qua JSON và che giấu các key/value chứa mật khẩu, token, cookie.
- **`soar/rule_engine.py`**:
  - Động cơ luật tĩnh 0-LLM cost. Sử dụng biểu thức chính quy (Regex) và kiểm tra dải mạng nội bộ (RFC 1918 Private Networks).
  - Phân loại nhanh hành vi: `KILL` (tiến trình shell độc hại), `BLOCK` (tấn công từ IP công cộng), `INVESTIGATE` (hành vi nghi vấn), `MONITOR` (cảnh báo mức thấp hoặc IP nội bộ).
- **`soar/workflow.py`**:
  - `WorkflowStateMachine`: Máy trạng thái quản lý 17 bước chuyển đổi từ `RECEIVED` $\rightarrow$ `NORMALIZED` $\rightarrow$ `ENRICHED` $\rightarrow$ `ANALYZING` $\rightarrow$ `ANALYZED` $\rightarrow$ `RECOMMENDED` $\rightarrow$ `RESOLVED`.
- **`soar/audit.py`**:
  - `AuditTrail`: Ghi vết nhật ký bất biến (Append-Only) cho từng bước xử lý: ai thực hiện, hành động gì, kết quả ra sao, mã hash nào.

---

### LAYER 3 — HYBRID RAG (TẦNG TRUY XUẤT TRI THỨC LAI)

#### 1. Vai trò
Cung cấp bối cảnh an ninh đầy đủ cho cuộc điều tra bằng cách hợp nhất hai nguồn dữ liệu tri thức bổ trợ nhau:
1. **Tri thức Quan hệ Cấu trúc (Graph RAG)**: Ai đã kết nối đến đâu, tiến trình nào mở cổng, kỹ thuật MITRE ATT&CK nào liên quan đến hành vi này.
2. **Tri thức Văn bản Phi cấu trúc (Vector RAG)**: Ý nghĩa bảo mật của luật WFP, cơ chế tấn công, khuyến nghị cấu hình CRS ModSecurity từ tài liệu chuyên gia.

#### 2. Vì sao cần Hybrid RAG thay vì Single RAG?
| Tiêu chí | Vector RAG thuần túy | Graph RAG thuần túy | **Hybrid RAG (Dự án này)** |
| :--- | :--- | :--- | :--- |
| **Bản chất dữ liệu** | Chunks văn bản phi cấu trúc | Đồ thị nút & cạnh có quan hệ | Kết hợp cả văn bản và quan hệ đồ thị |
| **Truy vấn quan hệ nhiều bước** | Rất kém (dễ đứt gãy ngữ cảnh) | Xuất sắc (duyệt cạnh trực tiếp) | Xuất sắc qua Parameterized Cypher |
| **Tìm kiếm ngữ nghĩa tương đồng** | Rất tốt (dựa trên Cosine similarity) | Kém (đòi hỏi khớp từ khóa thực thể) | Tối ưu nhờ ChromaDB Top-2 retrieval |
| **Độ tin cậy trong SOC** | Dễ bị hallucination do nhầm thực thể | Chính xác 100% với dữ liệu đồ thị | **Bảo đảm tính xác thực (Fact-grounded)** |

#### 3. Các thành phần mã nguồn:
- **`soar/knowledge_retriever.py`**:
  - Lớp truy xuất chuyên nghiệp kết nối Neo4j AuraDB với các truy vấn Cypher có tham số (Parameterized Cypher).
  - Có cơ chế bảo vệ: `DEFAULT_QUERY_TIMEOUT = 3.5s`, giới hạn `LIMIT 10`, bắt lỗi mất mạng và tự động chuyển sang `local_kb_fallback` (từ điển `WAF_ATTACK_MITRE_MAPPING`).
- **`soar/context_engine.py`**:
  - Trích xuất các thực thể định danh (Indicators: IP, Rule ID, Process) từ `NormalizedAlert`.
  - Gọi `graph_rag.query_graph_rag()` để lấy dữ liệu nút và quan hệ, chuẩn hóa thành danh sách `ContextEvidence`.
- **`base_rag.py` & `ingest_knowledge.py`**:
  - Quản lý Vector DB Chroma (`chroma_db/`).
  - Nạp tài liệu hướng dẫn an ninh WFP Event 5156/5158, giải nghĩa MITRE ATT&CK (T1071, T1190,...).
  - Tìm kiếm k-NN (Top 2 tài liệu tương quan nhất) bằng mô hình embedding `models/gemini-embedding-2`.
- **`soc_knowledge/catalog.py`**:
  - Danh mục quản lý bản quyền và xuất xứ dữ liệu tri thức: MITRE ATT&CK STIX 2.1, SigmaHQ Rules, NIST NVD CVE API, CISA KEV Catalog.

---

### LAYER 4 — AI ANALYST (TẦNG BỘ NÃO PHÂN TÍCH THÔNG MINH)

#### 1. Vai trò
Đóng vai trò là "Trợ lý ảo Phân tích SOC Cấp 1", tiếp nhận toàn bộ thông tin đã được chuẩn hóa từ SOAR Core và bối cảnh từ Hybrid RAG, tiến hành suy luận logic, đánh giá mức độ rủi ro, kiểm tra khả năng báo động giả (False Positive) và trả về cấu trúc phân tích 17 trường JSON chặt chẽ.

#### 2. Vì sao cần layer này?
- Tự động hóa công việc viết báo cáo tóm tắt sự cố (Incident Summary) mà nhân sự L1 phải làm thủ công mất 15-30 phút cho mỗi case.
- Kết nối các mảnh ghép rời rạc (Wazuh alert + ModSecurity code + MITRE Technique) thành một bức tranh tấn công hoàn chỉnh.
- **Ràng buộc kiểm soát (Guardrails)**: AI Analyst chỉ đưa ra khuyến nghị (Advisory), không có thẩm quyền tự kích hoạt script xóa dữ liệu hay chặn IP trên gateway.

#### 3. Các thành phần mã nguồn:
- **`soar/ai_analyst.py`**:
  - Class `AIAnalyst`: Khởi tạo mô hình Google Gemini `models/gemini-3.5-flash` (Primary) và `gemini-3.1-flash-lite` (Fallback) với `temperature=0.2`.
  - Hàm `_build_prompt()`: Thiết lập System Instruction nghiêm ngặt: yêu cầu chỉ lập luận dựa trên bằng chứng cung cấp (`ContextEvidence`), nghiêm cấm bịa đặt IOC, nghiêm cấm thực thi lệnh hệ thống.
  - Hàm `_filter_evidence_refs()`: Kiểm tra chéo (Grounding Validation) — chỉ chấp nhận các trích dẫn bằng chứng thực sự tồn tại trong danh sách `evidence_ids`.
  - Hàm `_build_offline_result()`: Bộ suy luận dự phòng Offline khi không có kết nối Internet hoặc không có API Key, sử dụng luật cứng để điền đủ 17 trường JSON mà không làm gián đoạn hệ thống.
- **`soar/analyst_schemas.py`**:
  - Định nghĩa cấu trúc `AnalystResult` với **17 trường chuẩn hóa**:
    1. `alert_id`
    2. `classification`
    3. `severity`
    4. `confidence`
    5. `summary`
    6. `attack_type`
    7. `source_ip`
    8. `destination_ip`
    9. `affected_asset`
    10. `mitre_techniques`
    11. `evidence`
    12. `reasoning`
    13. `false_positive_assessment`
    14. `recommended_actions`
    15. `playbook_id`
    16. `analyst_notes`
    17. `requires_human_review`

---

### LAYER 5 — PLAYBOOK ENGINE (TẦNG KỊCH BẢN VÀ XỬ LÝ SỰ CỐ)

#### 1. Vai trò
Chuyển hóa kết quả phân tích của AI và Rule Engine thành quy trình ứng phó có cấu trúc (Playbook Execution), tự động khởi tạo hồ sơ sự cố (Incident Case) và tạo yêu cầu phê duyệt hành động cho con người (Human-in-the-loop).

#### 2. Vì sao cần layer này?
- Trong an toàn thông tin doanh nghiệp, phản ứng với sự cố không được diễn ra tùy tiện mà phải tuân thủ quy trình chuẩn (SOP).
- Một kịch bản ứng phó gồm nhiều bước kế tiếp nhau theo mô hình DAG: Xác thực chữ ký $\rightarrow$ Đối chiếu HTTP Status $\rightarrow$ Truy vấn Graph RAG $\rightarrow$ Đánh giá mức độ thành công $\rightarrow$ Đề xuất hành động.
- Cung cấp cơ chế cắm ghép mở rộng (Plugin Architecture) cho phép tương lai kết nối với Firewall Fortinet, Cisco ASA, Cloudflare API hoặc EDR mà không phải sửa mã nguồn lõi.

#### 3. Các thành phần mã nguồn:
- **`soar/playbook_engine.py`**:
  - `PlaybookEngine`: Quản lý việc nạp và chọn lựa playbook dựa trên Rule ID, từ khóa hoặc kết quả phân tích AI.
  - Triển khai mô hình `ActionHandler`:
    - `AdvisoryActionHandler` (Mặc định hiện tại): Thực thi ở chế độ kiến nghị an toàn (`executed: false`, `status: RECOMMENDED_ONLY`).
    - `FutureBlockIPActionPlugin` & `FutureKillProcessActionPlugin`: Các hook mở rộng sẵn sàng cho tích hợp tương lai.
- **Thư mục `playbooks/waf/`**:
  - `manifest.yaml` cùng 10 kịch bản YAML:
    - `WAF-001`: SQL Injection Incident Triage
    - `WAF-002`: Cross-Site Scripting (XSS) Investigation
    - `WAF-003`: Remote Code Execution (RCE) Triage
    - `WAF-004`: Local File Inclusion (LFI)
    - `WAF-005`: HTTP Flood / Layer 7 DoS
    - `WAF-006`: Directory Traversal
    - `WAF-007`: Malicious File Upload & Web Shell
    - `WAF-008`: Web Vulnerability Scanner & Recon
    - `WAF-009`: Authentication Brute-Force
    - `WAF-010`: WAF Evasion & Rule Bypass
- **`soar/case_management.py`**:
  - `SOC1CaseManager`: Quản lý hồ sơ sự cố nội bộ độc lập (thay thế TheHive bên ngoài).
  - Tự động sinh `CASE-{event_id}` với danh sách IOCs và 6 nhiệm vụ điều tra chuẩn SOC L1 (`TSK-01` đến `TSK-06`).
- **`soar/approval_store.py`**:
  - `ApprovalStore`: Lưu trữ các yêu cầu phê duyệt can thiệp (`ApprovalRecord`), thiết lập thời gian hết hạn (`expires_at = +30 phút`), hỗ trợ ghi nhận quyết định `APPROVED` hoặc `REJECTED` từ chuyên viên.

---

### LAYER 6 — SOC L1 DASHBOARD & PRESENTATION (TẦNG GIAO DIỆN & LƯU TRỮ)

#### 1. Vai trò
Cung cấp giao diện trực quan hóa, bảng điều khiển KPI, danh sách cảnh báo, chi tiết hồ sơ sự cố và các nút tương tác duyệt hành động cho Chuyên viên SOC L1.

#### 2. Vì sao cần layer này?
- Nhân viên SOC cần một giao diện duy nhất (Single Pane of Glass) để xem toàn bộ thông tin từ mã lỗi WAF, phân tích của AI, sơ đồ MITRE, các IOCs và thực hiện thao tác đóng mở vụ việc.
- Hỗ trợ cả 2 phương thức giao tiếp: Web UI thời gian thực (WebSockets) và Console phân tích tương tác (Streamlit).

#### 3. Các thành phần mã nguồn:
- **`soc_ui.py` (Streamlit SOC Console)**:
  - Cung cấp **5 Tab chuyên dụng**:
    1. *Alert Overview*: Thống kê KPI, biểu đồ phân bố Severity, Attack Type.
    2. *Alert Management*: Bảng tìm kiếm, lọc theo mức độ, xuất dữ liệu.
    3. *Alert Deep-Dive & AI Analyst*: Xem chi tiết 17 trường phân tích AI, cây nhiệm vụ Case L1, radar MITRE ATT&CK, nút bấm Phê duyệt (Approve/Reject) và thêm ghi chú điều tra.
    4. *WAF Playbook Center*: Trình kiểm tra mã nguồn YAML của 10 playbooks.
    5. *Hybrid Graph RAG Investigation*: Chatbot hỏi đáp trực tiếp và công cụ nạp file log JSON vào đồ thị.
- **`soc_dashboard/server.py` (Starlette REST & WebSocket Server)**:
  - Phục vụ API backend tại cổng `8765`.
  - Cung cấp WebSocket `/ws/events` đẩy dữ liệu cảnh báo tức thì ra frontend.
  - Giao diện HTML5/JS độc lập tại `soc_dashboard/web/` (`index.html`, `soc1.html`, `soc_config.html`).
- **`data/recommendations.db` (SQLite Persistence Store)**:
  - Quản lý bởi `soar/recommendation/store.py`.
  - Sử dụng chế độ **SQLite WAL (Write-Ahead Logging)** đảm bảo khả năng ghi nhận đồng thời an toàn, lưu trữ toàn bộ lịch sử khuyến nghị và trạng thái Case.

---

## 3. LUỒNG DỮ LIỆU ĐI QUA CÁC LAYER (DATA LIFECYCLE)

Bảng đối chiếu quá trình biến đổi của một sự kiện an ninh khi đi qua 6 tầng:

| Bước | Tên Layer | Trạng thái dữ liệu | Cấu trúc dữ liệu đại diện | Thao tác chính |
| :---: | :--- | :--- | :--- | :--- |
| **1** | Layer 1: Data Sources | Raw Event | Raw JSON / Syslog / WFP log | Webhook POST hoặc đọc từ file `datatest.zip` |
| **2** | Layer 2: SOAR Core | Ingestion & Dedup | SHA-256 Fingerprint | So khớp `seen_alerts` hoặc fingerprint trong SQLite |
| **3** | Layer 2: SOAR Core | Normalized Alert | `NormalizedAlert` object | Che giấu token nhạy cảm, ép kiểu URL, IP, rule ID |
| **4** | Layer 2: SOAR Core | Rule Evaluation | `RuleDecision` object | Đánh giá luật tĩnh: gán verdict, severity, risk score |
| **5** | Layer 3: Hybrid RAG | Graph Enrichment | `List[ContextEvidence]` | Truy vấn Cypher trên Neo4j Aura + ChromaDB Top-2 |
| **6** | Layer 4: AI Analyst | Evidence Reasoning | `AnalystResult` (17 trường) | Gemini LLM phân tích bối cảnh, đánh giá False Positive |
| **7** | Layer 5: Playbook | Playbook Execution | `PlaybookExecutionResult` | Khớp kịch bản YAML WAF, chạy DAG 4 bước S1-S4 |
| **8** | Layer 5: Playbook | Case & Approval | `SOC1CaseResult`, `ApprovalRecord` | Sinh mã `CASE-{id}`, khởi tạo 6 tasks và yêu cầu duyệt |
| **9** | Layer 6: Persistence | Database Storage | SQLite Row in `recommendations.db` | Ghi xuống bảng `recommendations` kèm Audit Trail |
| **10**| Layer 6: Dashboard | Human Action | JSON Response via WebSocket | SOC1 bấm nút Approve/Reject $\rightarrow$ Cập nhật Status |

---

## 4. QUAN HỆ VÀ DEPENDENCY GIỮA CÁC MODULE

Mermaid Class Diagram thể hiện mối quan hệ phụ thuộc giữa các lớp lõi trong hệ thống:

```mermaid
classDiagram
    class SOAROrchestrator {
        +RuleEngine rule_engine
        +AIAnalyst ai_analyst
        +ContextEngine context_engine
        +PlaybookEngine playbook_engine
        +SOC1CaseManager case_manager
        +ApprovalStore approval_store
        +RecommendationStore recommendation_store
        +process_raw_alert(raw_alert, source, is_mock) OrchestrationResult
    }

    class NormalizedAlert {
        +str alert_id
        +str event_id
        +str trace_id
        +str rule_id
        +str ip
        +str host
        +validate()
        +to_dict()
    }

    class RuleEngine {
        +evaluate(alert, evidence) RuleDecision
        +is_private_or_allowlisted(ip) bool
    }

    class ContextEngine {
        +enrich(alert) ContextResult
        +extract_indicators(alert) List
    }

    class AIAnalyst {
        +analyze(alert, context) AnalystResult
        +_build_prompt(alert, context) str
        +_build_offline_result(alert, context) AnalystResult
    }

    class PlaybookEngine {
        +run(alert, context) PlaybookExecutionResult
        +select_playbook(alert)
    }

    class SOC1CaseManager {
        +create_case(alert, template) SOC1CaseResult
        +extract_observables(alert) List
    }

    class RecommendationStore {
        +save_recommendation(payload)
        +get_by_alert_id(alert_id)
        +update_status(recommendation_id, status)
    }

    SOAROrchestrator --> NormalizedAlert : Khởi tạo & Sử dụng
    SOAROrchestrator --> RuleEngine : Đánh giá luật tĩnh
    SOAROrchestrator --> ContextEngine : Bổ sung ngữ cảnh
    SOAROrchestrator --> AIAnalyst : Lập luận thông minh
    SOAROrchestrator --> PlaybookEngine : Thực thi kịch bản
    SOAROrchestrator --> SOC1CaseManager : Quản lý hồ sơ sự cố
    SOAROrchestrator --> RecommendationStore : Lưu trữ lâu dài
    ContextEngine ..> NormalizedAlert : Đọc indicators
    RuleEngine ..> NormalizedAlert : Phân loại
    AIAnalyst ..> NormalizedAlert : Phân tích
    PlaybookEngine ..> NormalizedAlert : Điều kiện kích hoạt
```

---

## 5. CÁC ĐIỂM GIAO TIẾP API VÀ DATABASE (INTERFACES)

1. **Giao diện Tiếp nhận Webhook Wazuh**:
   - `POST http://127.0.0.1:8765/api/webhook/wazuh`
   - Nhận payload JSON trực tiếp từ Wazuh Manager `ossec.conf` `<integration>`.
2. **Giao diện Truy vấn Kiến nghị SOC L1**:
   - `GET http://127.0.0.1:8765/api/v1/recommendations?status=NEW&severity=HIGH`
   - Đọc dữ liệu từ SQLite `recommendations.db`.
3. **Giao diện Phê duyệt Hành động (Human-In-The-Loop)**:
   - `POST http://127.0.0.1:8765/api/v1/approvals/{approval_id}/decision`
   - Body: `{"decision": "APPROVED", "approver": "soc_analyst_01", "note": "Xác nhận IP tấn công SQLi"}`.
4. **Giao diện Kết nối Neo4j AuraDB**:
   - Giao thức: `bolt://` hoặc `neo4j+s://`
   - Cơ chế truy vấn: Parameterized Cypher thông qua driver chính thức của Neo4j.
5. **Giao diện Vector Database ChromaDB**:
   - Giao thức: Local SQLite + DuckDB / HNSW Index tại `./chroma_db`.
   - Tìm kiếm qua LangChain Chroma Vectorstore (`similarity_search` với $k=2$).

---

## 6. CÁC ĐIỂM CÒN THIẾU HOẶC ĐANG DÙNG CHẾ ĐỘ MOCK / SAFE MODE

Nhằm đảm bảo tính khách quan và trung thực kỹ thuật, các điểm sau được xác định rõ:
1. **Firewall / Active Response Thực thi thật (Live Active Response)**:
   - Hiện tại đang dùng `AdvisoryActionHandler` (`executed: false`).
   - Các class `FutureBlockIPActionPlugin` và `FutureKillProcessActionPlugin` là các **Stub Hooks** đã được thiết kế sẵn interface nhưng chưa nối dây vào API router thật để tránh rủi ro tự ý chặn nhầm dải IP mạng sản xuất.
2. **Live Gemini Smoke Test**:
   - Khi chạy môi trường CI/CD không có `GEMINI_API_KEY`, bài test `test_live_gemini_integration_smoke` tự động chuyển sang trạng thái `SKIPPED`. Hệ thống tự động kích hoạt `_build_offline_result` chạy bằng tập luật nội bộ.
3. **TheHive External Integration**:
   - Dự án đã chuyển dịch từ việc phụ thuộc TheHive bên ngoài sang sử dụng **Native SOC1 Case Manager** nội bộ (`soar/case_management.py`). Các trường `thehive` trong schema được duy trì dưới dạng alias tương thích ngược.
