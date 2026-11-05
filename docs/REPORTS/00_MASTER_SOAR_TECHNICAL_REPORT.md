# BÁO CÁO KỸ THUẬT TỔNG THỂ HỆ THỐNG SOAR & HYBRID RAG
# (MASTER SOAR TECHNICAL REPORT)
## DỰ ÁN: SOC-AIsoar-HybridRAG
### Nền tảng Tự động hóa Phản ứng Sự cố An ninh Mạng (SOAR) & Trợ lý Giám sát SOC Cấp 1 Tích hợp Kỹ thuật Truy xuất Tri thức Lai (Hybrid Graph RAG)

---

## LỜI MỞ ĐẦU

Tài liệu này là Báo cáo Kỹ thuật Tổng thể (Master Technical Report) của dự án **SOC-AIsoar-HybridRAG**. Tài liệu được biên soạn theo chuẩn mực học thuật và thực tiễn kỹ thuật công nghiệp, cung cấp cái nhìn sâu sắc, toàn diện từ cơ sở lý thuyết, kiến trúc hệ thống, phân tích mã nguồn chi tiết, cơ chế bảo vệ an toàn thông tin đến kết quả thực nghiệm và hướng dẫn bảo vệ trước Hội đồng Chuyên môn.

---

## 1. GIỚI THIỆU DỰ ÁN

Trong bối cảnh chuyển đổi số mạnh mẽ, các ứng dụng web và hạ tầng công nghệ thông tin của tổ chức trở thành mục tiêu hàng đầu của các cuộc tấn công mạng có chủ đích (APT, Web Exploitation, DDoS, Ransomware). Trung tâm Giám sát Điều hành An toàn Thông tin (SOC - Security Operations Center) đóng vai trò là "tuyến phòng thủ tiền tiêu" bảo vệ tài sản số.

Tuy nhiên, sự bùng nổ của dữ liệu log từ các hệ thống giám sát an ninh (SIEM, WAF, EDR, Firewall) đã tạo ra một cuộc khủng hoảng nghiêm trọng: **Hiện tượng quá tải cảnh báo (Alert Fatigue)** đối với chuyên viên phân tích SOC Cấp 1 (SOC Level 1 Analyst).

Dự án **SOC-AIsoar-HybridRAG** ra đời nhằm thiết lập một nền tảng **SOAR (Security Orchestration, Automation, and Response) thế hệ mới**, tiên phong kết hợp giữa:
- **Kỹ thuật Truy xuất Tăng cường Tri thức Lai (Hybrid Graph RAG)**: Tận dụng ưu thế biểu diễn liên kết đa bước của Cơ sở dữ liệu Đồ thị (**Neo4j**) kết hợp với khả năng tìm kiếm ngữ nghĩa phi cấu trúc của Cơ sở dữ liệu Vector (**ChromaDB**).
- **Bộ não Trợ lý AI Phân tích có Bằng chứng (Evidence-Grounded AI Security Analyst)**: Ứng dụng Mô hình Ngôn ngữ Lớn (LLM - Google Gemini) làm việc dưới sự kiểm soát chặt chẽ của bối cảnh thực tế, tuyệt đối không bịa đặt (Anti-Hallucination).
- **Triết lý Cố vấn An toàn & Có sự Phê duyệt của Con người (Advisory-First & Human-In-The-Loop)**: Mọi đề xuất can thiệp đều ở chế độ khuyến nghị (`executed: false`), chuyên viên SOC luôn là người nắm quyền quyết định tối cao trước khi thi hành bất kỳ hành động nào lên hạ tầng sản xuất.

---

## 2. BÀI TOÁN THỰC TẾ VÀ MỤC TIÊU XÂY DỰNG

### 2.1. Bài toán Thực tế
1. **Khủng hoảng Cảnh báo Rác và Cảnh báo Trùng lặp**: Hàng ngàn cảnh báo ModSecurity WAF và sự kiện mạng đổ về mỗi giờ. Nhân sự SOC L1 mất phần lớn thời gian chỉ để phân loại thủ công các cảnh báo trùng lặp phát sinh do mạng chập chờn.
2. **Kéo dài Thời gian Trung bình để Phản ứng (High MTTR - Mean Time To Respond)**: Quy trình điều tra thủ công gồm nhiều bước rời rạc: sao chép IP, tra cứu Whois, đối chiếu ma trận MITRE ATT&CK, kiểm tra xem WAF đã chặn mã 403 hay lọt mã 200, và soạn thảo báo cáo vụ việc. Quy trình này thường tiêu tốn từ 15-30 phút cho mỗi sự cố.
3. **Điểm mù của Công nghệ RAG Truyền thống**: Nếu chỉ sử dụng Vector RAG thông thường, hệ thống hoàn toàn thất bại khi cần truy vết quan hệ mạng: *"Tiến trình nào đã mở cổng lắng nghe và những IP nào đã gửi dữ liệu vào tiến trình đó?"*.
4. **Rủi ro Phá hủy của AI Tự do**: Nếu cho phép AI tự động thực thi các lệnh chặn IP hoặc hủy tiến trình mà không có cơ chế Grounding và phê duyệt của con người, nguy cơ chặn nhầm Gateway thanh toán hoặc dịch vụ nghiệp vụ cốt lõi là rất lớn.

### 2.2. Mục tiêu Xây dựng Hệ thống
- **Tự động hóa 100% Khâu Tiền Xử lý**: Khử trùng lặp qua mã băm SHA-256 Fingerprint và chuẩn hóa log Wazuh về schema thống nhất.
- **Tiết kiệm Chi phí Vận hành với 0-Cost Rule Engine**: Phân loại sơ bộ 80-90% sự kiện bằng tập luật tĩnh không tiêu tốn token LLM trong vài micro-giây.
- **Rút ngắn Thời gian Phân tích Sự cố**: Tự động trích xuất IOCs, đối chiếu tri thức MITRE ATT&CK và xuất báo cáo 17 trường JSON trong vòng dưới 2 giây.
- **Chuẩn hóa Quy trình Ứng cứu Sự cố**: Đóng gói 10 kịch bản phản ứng WAF phổ biến (SQLi, XSS, RCE, LFI,...) thành các tệp YAML chuẩn mực theo mô hình đồ thị có hướng không chu trình (DAG).

---

## 3. PHẠM VI DỰ ÁN

### 3.1. Trong Phạm vi (In-Scope)
- Tiếp nhận và chuẩn hóa các luồng cảnh báo từ **Wazuh SIEM / ModSecurity WAF** và log mạng Windows Filtering Platform (EventID 5156/5158).
- Phát lại và kiểm thử dữ liệu thực tế từ tập dữ liệu mẫu `datatest.zip` (8 cảnh báo WAF thực tế) và bộ kịch bản Atomic Red Team.
- Triển khai cơ chế lưu trữ phân tầng: Neo4j AuraDB (Đồ thị), ChromaDB (Vectorstore) và SQLite WAL Mode (Lưu trữ quan hệ bền vững `data/recommendations.db`).
- Cung cấp hai giao diện điều khiển chuyên dụng:
  - Bảng điều khiển Chuyên viên SOC L1 (`soc_ui.py`) trên nền tảng Streamlit với 5 tabs nghiệp vụ.
  - Cổng API Gateway và máy chủ WebSocket thời gian thực (`soc_dashboard/server.py`) trên nền tảng Starlette chạy cổng 8765.
- Thực thi toàn diện 10 kịch bản WAF Playbook ở chế độ cố vấn an toàn (`AdvisoryActionHandler`).

### 3.2. Ngoài Phạm vi (Out-of-Scope)
- Không gửi lệnh can thiệp phá hủy trực tiếp lên các thiết bị phần cứng tường lửa biên (Firewall) hoặc router nhà mạng trong môi trường sản xuất (chỉ cung cấp các Safe Stub Hooks sẵn sàng cho tích hợp tương lai).

---

## 4. CÔNG NGHỆ SỬ DỤNG VÀ HẠ TẦNG KỸ THUẬT

| Lớp Công nghệ | Tên Công nghệ | Phiên bản | Vai trò Kiến trúc |
| :--- | :--- | :---: | :--- |
| **Nền tảng Ngôn ngữ** | Python | 3.13.2 | Ngôn ngữ cốt lõi xây dựng toàn bộ pipeline và backend |
| **Giao diện SOC Console**| Streamlit | 1.42.0+ | Giao diện tương tác điều tra, radar biểu đồ và chatbot RAG |
| **Máy chủ Web & API** | Starlette / Uvicorn | 0.45.3+ / 0.34.0+ | API Gateway tiếp nhận webhook và kênh WebSocket |
| **Cơ sở dữ liệu Đồ thị**| Neo4j Python Driver | 5.28.1+ | Lưu trữ quan hệ nút mạng và ma trận MITRE ATT&CK |
| **Cơ sở dữ liệu Vector** | ChromaDB / LangChain Chroma | 0.2.1+ | Lưu trữ chỉ mục HNSW embedding tài liệu tri thức an ninh |
| **Mô hình Ngôn ngữ** | Google Gemini API | 3.5-Flash / 3.1-Flash-Lite | Phân tích bối cảnh an ninh có bằng chứng (Grounding) |
| **Mô hình Embedding** | Google GenerativeAI | gemini-embedding-2 | Chuyển đổi văn bản thành vector embedding đa chiều |
| **Lưu trữ Bền vững** | SQLite3 (WAL Mode) | Native Python | Lưu trữ kiến nghị, hồ sơ vụ việc và Audit Trail |
| **Khung Kiểm thử** | Pytest / AnyIO | 9.1.1 / 4.14.2 | 106 bài kiểm thử tự động bao phủ toàn diện hệ thống |

---

## 5. TỔNG QUAN KIẾN TRÚC HỆ THỐNG 6 LỚP

Hệ thống được thiết kế theo mô hình 6 lớp chức năng đồng bộ:

```mermaid
flowchart TD
    subgraph L1["Layer 1: Data Sources"]
        W1["Wazuh SIEM / WAF Webhook"]
        W2["Dataset Replay (datatest.zip)"]
        W3["WFP Log JSON (5156/5158)"]
        W4["Wazuh Alert Simulator"]
    end

    subgraph L2["Layer 2: SOAR Core Engine"]
        Ingest["soar.ingestion (Receiver & Dedup)"]
        Norm["soar.normalizer (Redaction & SHA-256)"]
        RuleEng["soar.rule_engine (Deterministic 0-Cost)"]
        Workflow["soar.workflow (17-State FSM)"]
        Audit["soar.audit (Immutable Audit Trail)"]
    end

    subgraph L3["Layer 3: Hybrid RAG Layer"]
        Neo4j[("Neo4j AuraDB (Graph Traversal)")]
        Chroma[("ChromaDB Vector (k=2 Semantic)")]
        Retriever["soar.knowledge_retriever (Parameterized Cypher)"]
        ContextEng["soar.context_engine (Indicator Extraction)"]
    end

    subgraph L4["Layer 4: AI Security Analyst"]
        GeminiCore["Google Gemini 3.5 Flash / Fallback"]
        PromptEng["Anti-Hallucination System Instruction"]
        Schema17["17-Field Standardized JSON Output"]
    end

    subgraph L5["Layer 5: Playbook & Case Engine"]
        Playbooks["10 Modular WAF YAML Playbooks (DAG)"]
        CaseMgr["Native SOC1 Case Manager (CASE-id & Tasks)"]
        ApprStore["Human-In-The-Loop Approval Store"]
        ActionStubs["Advisory Action Dispatcher (Safe Mode)"]
    end

    subgraph L6["Layer 6: SOC L1 Presentation & Storage"]
        StreamlitUI["Streamlit Console (soc_ui.py - 5 Tabs)"]
        StarletteAPI["Starlette Server & WebSocket (Port 8765)"]
        SQLiteStore[("SQLite recommendations.db (WAL Mode)")]
    end

    L1 --> Ingest --> Norm --> RuleEng
    Norm --> Workflow
    Norm --> Audit
    RuleEng --> ContextEng
    ContextEng --> Retriever --> Neo4j
    ContextEng --> Chroma
    ContextEng --> GeminiCore --> Schema17
    Schema17 --> Playbooks --> CaseMgr
    Playbooks --> ApprStore --> ActionStubs
    ActionStubs --> SQLiteStore
    CaseMgr --> SQLiteStore
    SQLiteStore --> StreamlitUI
    StarletteAPI <--> StreamlitUI
```

---

## 6. PHÂN TÍCH CHUYÊN SÂU LÕI ĐIỀU PHỐI SOAR (SOAR CORE)

### 6.1. Module Tiếp nhận & Khử Trùng lặp (`soar/ingestion.py` & `soar/normalizer.py`)
- **Khử trùng lặp Idempotent**: Hàm `compute_record_fingerprint()` bóc tách 6 trường cốt lõi `{id, timestamp, rule_id, srcip, url, location}` và tính hàm băm **SHA-256**. Nếu mã băm này đã tồn tại trong bộ nhớ đệm hoặc trong cột `fingerprint UNIQUE` của SQLite database, sự kiện ngay lập tức được xác định là trùng lặp (`status: "DUPLICATE"`), dừng pipeline mà không tốn tài nguyên.
- **Làm sạch Dữ liệu Nhạy cảm (`redact_sensitive_dict`)**: Duyệt đệ quy toàn bộ payload, tự động che giấu các khóa chứa `password`, `token`, `secret`, `cookie`, `authorization` thành `[REDACTED]`.

### 6.2. Động cơ Luật Tất định 0-LLM Cost (`soar/rule_engine.py`)
- Sử dụng biểu thức chính quy (Regex) khớp mẫu các chữ ký tấn công:
  - `PATTERNS_KILL`: Phát hiện webshell (`c99`, `r57`, `wso`), lệnh shell (`cmd.exe`, `powershell.exe`, `/bin/sh`).
  - `PATTERNS_SQLI`: Phát hiện `union select`, `' or 1=1`, `sleep()`.
  - `PATTERNS_LFI_RFI`: Phát hiện `../`, `/etc/passwd`, `win.ini`.
  - `RFC1918_NETWORKS`: Kiểm tra địa chỉ IP nguồn. Nếu là IP nội bộ, không bao giờ tự ý đưa ra quyết định chặn để tránh gây nghẽn dịch vụ nội bộ.

### 6.3. Máy Trạng thái Hữu hạn Vòng đời Sự cố (`soar/workflow.py`)
- Định nghĩa **17 trạng thái tuần tự bất biến**: `RECEIVED` $\rightarrow$ `NORMALIZED` $\rightarrow$ `ENRICHED` $\rightarrow$ `ANALYZING` $\rightarrow$ `ANALYZED` $\rightarrow$ `RECOMMENDED` $\rightarrow$ `IN_PROGRESS` $\rightarrow$ `PENDING_APPROVAL` $\rightarrow$ `APPROVED`/`REJECTED` $\rightarrow$ `RESOLVED`/`DISMISSED`.

---

## 7. PHÂN TÍCH CHUYÊN SÂU CƠ CHẾ HYBRID RAG

### 7.1. Nhánh Graph RAG (Neo4j)
- **Mô hình Dữ liệu Đồ thị**: Mô hình hóa thế giới mạng gồm 10 loại Node (`Host`, `Process`, `IPAddress`, `Port`, `NetworkConnection`, `PortBind`, `Technique`, `AttackTactic`, `Tool`, `AttackScenario`) và 11 loại Relationship (`RUNS`, `TRIGGERED`, `TO_IP`, `TO_PORT`, `ASSOCIATED_WITH_ATTACK`,...).
- **Parameterized Cypher An toàn**: Toàn bộ câu lệnh truy vấn trong `soar/knowledge_retriever.py` đều truyền tham số qua dictionary `$params` với cơ chế timeout 3.5 giây, triệt tiêu hoàn toàn lỗ hổng Cypher Injection.
- **Cơ chế Fallback Ngoại tuyến**: Khi mất mạng, tự động sử dụng từ điển `WAF_ATTACK_MITRE_MAPPING` ánh xạ cục bộ.

### 7.2. Nhánh Vector RAG (ChromaDB)
- Lưu trữ các chunk văn bản (1000 ký tự) tài liệu kỹ thuật về Windows Filtering Platform Event 5156/5158 và kỹ thuật MITRE C2 T1071.
- Truy xuất tương đồng ngữ nghĩa Cosine Similarity với **$k = 2$** để tránh làm loãng ngữ cảnh.

### 7.3. Quy tắc Hợp nhất Bối cảnh (Context Fusion)
- **Graph Context là Đáp án Tuyệt đối (Ground Truth)**: Cung cấp danh sách các thực thể mạng thực tế đang có mặt trong hệ thống.
- **Vector Context là Tài liệu Giải nghĩa (Domain Explanation)**: Cung cấp cơ sở lý thuyết để giải thích tại sao hành vi đó nguy hiểm.
- **Ràng buộc Chống Ảo giác**: LLM bị nghiêm cấm lấy IP mẫu trong tài liệu lý thuyết để gán ghép cho dữ liệu thực tế.

---

## 8. PHÂN TÍCH CHUYÊN SÂU BỘ NÃO AI ANALYST

### 8.1. Thiết kế System Prompt & Ràng buộc Bằng chứng
- Yêu cầu Gemini 3.5 Flash (`temperature = 0.2`) chỉ phân tích dựa trên alert và danh sách `evidence_ids` được cấp.
- Hàm `_filter_evidence_refs` kiểm tra chéo: Mọi trích dẫn `evidence_refs` trong nhận định của AI nếu không nằm trong danh sách bằng chứng thực tế của Neo4j sẽ bị tự động xóa bỏ hoàn toàn.

### 8.2. Cấu trúc Chuẩn hóa 17 Trường JSON (`AnalystResult`)
Đầu ra của AI Analyst được chuẩn hóa thành 17 trường nghiệp vụ phục vụ trực tiếp cho chuyên viên SOC L1:
`alert_id`, `classification`, `severity`, `confidence` (float 0.0-1.0), `summary`, `attack_type`, `source_ip`, `destination_ip`, `affected_asset`, `mitre_techniques`, `evidence`, `reasoning`, `false_positive_assessment`, `recommended_actions`, `playbook_id`, `analyst_notes`, `requires_human_review`.

### 8.3. Cơ chế Fallback Offline
Khi mất mạng hoặc thiếu API Key, hàm `_build_offline_result` tự động kích hoạt, sử dụng luật cứng điền đầy đủ 17 trường JSON chỉ trong dưới 5 micro-giây, bảo đảm hệ thống vận hành liên tục không gián đoạn.

---

## 9. TÍCH HỢP WAZUH SIEM / WAF

- **Cơ chế Webhook**: Nhận trực tiếp bản tin JSON từ Wazuh Manager thông qua cổng `/api/webhook/wazuh` của Starlette Server.
- **Đối chiếu HTTP Status (403 vs 200)**:
  - Nếu mã là **403 Forbidden**: WAF đã chặn đứng yêu cầu độc hại tại gateway. Hệ thống phân loại ở mức phòng ngừa và đề xuất đưa IP vào danh sách kiểm soát.
  - Nếu mã là **200 OK**: Yêu cầu đã vượt qua WAF đi vào ứng dụng web đích. Hệ thống tự động nâng mức cảnh báo lên `CRITICAL`, kích hoạt điều tra nguy cơ rò rỉ cơ sở dữ liệu hoặc thực thi lệnh thành công.

---

## 10. HỆ THỐNG 10 KỊCH BẢN WAF PLAYBOOKS

Toàn bộ kịch bản ứng phó sự cố được đóng gói thành các tệp YAML chuẩn mực tại `playbooks/waf/`:
- `WAF-001`: SQL Injection Incident Triage & Advisory Defense (CRITICAL - T1190)
- `WAF-002`: Cross-Site Scripting (XSS) Investigation (HIGH - T1189)
- `WAF-003`: Remote Code Execution (RCE) Containment (CRITICAL - T1190/T1059)
- `WAF-004`: Local File Inclusion (LFI) (HIGH - T1083)
- `WAF-005`: HTTP Flood / Layer 7 DoS Defense (HIGH - T1498)
- `WAF-006`: Directory Traversal Defense (HIGH - T1083)
- `WAF-007`: Malicious File Upload & Web Shell Defense (CRITICAL - T1505.003)
- `WAF-008`: Web Vulnerability Scanner & Recon (MEDIUM - T1595)
- `WAF-009`: Web Authentication Brute-Force (HIGH - T1110)
- `WAF-010`: WAF Evasion & Rule Bypass Defense (HIGH - T1562.001)

Mỗi playbook thực thi tuần tự theo mô hình **DAG 4 bước**: `S1 (Verify)` $\rightarrow$ `S2 (Correlate)` $\rightarrow$ `S3 (Graph Check)` $\rightarrow$ `S4 (Determine Action)`.

---

## 11. BẢNG ĐIỀU KHIỂN SOC LEVEL 1 DASHBOARD & CASE MANAGEMENT

### 11.1. Streamlit SOC Console (`soc_ui.py`)
Cung cấp không gian làm việc chuyên nghiệp với **5 Tabs**:
1. **Alert Overview**: Thống kê 6 chỉ số KPI, biểu đồ phân bố Severity và Attack Type.
2. **Alert Management**: Bảng lọc và tìm kiếm theo trạng thái, xuất dữ liệu CSV.
3. **Alert Deep-Dive & AI Analyst**: Xem chi tiết 17 trường phân tích AI, bảng Observables/IOCs, cây 6 nhiệm vụ điều tra, radar MITRE, nút bấm Duyệt (Approve/Reject).
4. **WAF Playbook Center**: Trình hiển thị và kiểm tra mã nguồn YAML của 10 playbooks.
5. **Hybrid Graph RAG Investigation**: Chatbot hỏi đáp an ninh đa năng và giao diện nạp log WFP trực tiếp vào Neo4j.

### 11.2. Native SOC1 Case Management (`soar/case_management.py`)
Thay thế hoàn toàn phần mềm TheHive bên ngoài. Tự động khởi tạo `CASE-{event_id}` với 6 nhiệm vụ điều tra chuẩn SOC L1:
- `TSK-01`: Tiếp nhận & Trích xuất IOCs — *Tự động bởi SOAR*.
- `TSK-02`: Đối chiếu GraphRAG & MITRE ATT&CK — *Tự động bởi SOAR AI*.
- `TSK-03`: Thẩm định tính hợp lệ (True Positive vs False Positive) — *Chờ Analyst*.
- `TSK-04`: Đánh giá mức độ ảnh hưởng hệ thống (Impact Analysis) — *Chờ Analyst*.
- `TSK-05`: Thực thi biện pháp ngăn chặn (Block IP / Isolate) — *Chờ phê duyệt*.
- `TSK-06`: Kết luận & Đóng hồ sơ sự cố (Final Closure) — *Chờ đóng case*.

---

## 12. CƠ SỞ DỮ LIỆU VÀ LUỒNG DỮ LIỆU TOÀN CỤC

- **SQLite WAL Mode (`data/recommendations.db`)**:
  Bảng `recommendations` chứa 22 cột lưu trữ toàn diện thông tin sự cố. Kích hoạt cơ chế **Write-Ahead Logging (WAL Mode)** đảm bảo các tiến trình đọc (UI) và ghi (Server Webhook) diễn ra đồng thời mà không bị khóa database.
- **Audit Trail Bất biến (`soar/audit.py`)**:
  Nhật ký kiểm toán dạng Append-Only ghi nhận chi tiết: ai thực hiện, hành động gì, kết quả ra sao, vào thời điểm nào.

---

## 13. QUY TRÌNH VẬN HÀNH ĐẦU - CUỐI (END-TO-END)

Chu trình xử lý một cảnh báo bảo mật gồm 14 bước khép kín:
1. Phát sinh cảnh báo Wazuh WAF.
2. Tiếp nhận qua Webhook Starlette (`/api/webhook/wazuh`).
3. Chuẩn hóa schema và che giấu dữ liệu nhạy cảm `[REDACTED]`.
4. Tính mã băm SHA-256 Fingerprint và khử trùng lặp Idempotent.
5. Phân loại hành động bằng Deterministic Rule Engine 0-cost.
6. Trích xuất chỉ số bối cảnh (Indicators: IP, Rule, Process).
7. Truy xuất tri thức lai: Neo4j (Graph Facts) + ChromaDB (Vector Docs).
8. Trợ lý AI lập luận có bằng chứng, sinh JSON 17 trường.
9. Đánh giá rủi ro và thẩm định khả năng báo động giả (False Positive).
10. Khớp kịch bản WAF Playbook DAG và khởi tạo hồ sơ `CASE-{id}`.
11. Đẩy thông báo tức thì lên Dashboard qua kênh WebSocket `/ws/events`.
12. Chuyên viên SOC L1 thẩm định và bấm nút Phê duyệt (`APPROVE` / `REJECT`).
13. Máy trạng thái cập nhật vòng đời sự cố sang `RESOLVED`.
14. Ghi vết kiểm toán vĩnh viễn xuống SQLite database.

---

## 14. KẾT QUẢ KIỂM THỬ VÀ ĐÁNH GIÁ THỰC NGHIỆM

Bộ kiểm thử tự động gồm **106 bài kiểm tra (tests)** phân bổ trên **15 test suites**:
- **Số bài ĐẠT (PASSED)**: **105 bài** (99.06%)
- **Số bài BỎ QUA CÓ CHỦ ĐÍCH (SKIPPED)**: **1 bài** (`test_live_gemini_integration_smoke` — bỏ qua an toàn khi chạy offline không có API Key)
- **Số bài THẤT BẠI (FAILED)**: **0 bài** (0.00%)
- **Tổng thời gian thực thi**: **19.40 giây**

Bộ test bao phủ từ cấp độ Unit test (chuẩn hóa schema, tính hash, regex rule) đến Integration test (luồng Orchestrator, truy xuất Graph RAG) và End-to-End test (phát lại tệp ZIP dataset thực tế).

---

## 15. HẠN CHẾ KỸ THUẬT HIỆN TẠI

1. **Độ trễ API Đám mây**: Phụ thuộc vào tốc độ mạng Internet khi gọi Google Gemini API (dao động từ 1.2s đến 3.5s).
2. **Thiết bị Biên Chưa Nối Dây Vật lý**: Các action plugin can thiệp (`FutureBlockIPActionPlugin`, `FutureKillProcessActionPlugin`) mới dừng lại ở mức Stub Interface an toàn, chưa kết nối trực tiếp với thiết bị phần cứng Firewall thật.
3. **Giới hạn Nút trên Neo4j AuraDB Miễn phí**: Bản Free giới hạn 200,000 nodes, đòi hỏi phải có chính sách dọn dẹp log định kỳ.

---

## 16. HƯỚNG PHÁT TRIỂN TIẾP THEO

1. **Triển khai Mô hình LLM Cục bộ (On-Premise Local LLM)**: Tích hợp framework vLLM chạy mô hình mã nguồn mở (`Llama-3.1-8B-Instruct` hoặc `Qwen-2.5-Coder`) cho phép hệ thống vận hành hoàn toàn độc lập trong mạng cô lập (Air-gapped).
2. **Tích hợp Semantic Cache với Redis**: Lưu trữ bộ nhớ đệm các câu truy vấn và kết quả phân tích tương đồng, giảm thời gian phản hồi cho các cuộc tấn công lặp lại xuống dưới 50 mili-giây.
3. **Mở rộng Action Plugins Kết nối Cloudflare & Fortinet**: Hoàn thiện các module gửi lệnh trực tiếp qua REST API tới Cloudflare WAF và Firewall FortiGate khi có sự phê duyệt của Analyst.

---

## 17. KẾT LUẬN

Dự án **SOC-AIsoar-HybridRAG** đã chứng minh tính khả thi, độ tin cậy và hiệu quả vượt bậc của việc kết hợp giữa **Nền tảng Tự động hóa SOAR**, **Kỹ thuật Truy xuất Tri thức Lai Hybrid Graph RAG (Neo4j + ChromaDB)** và **Bộ não Phân tích AI có Ràng buộc Bằng chứng**.

Hệ thống không chỉ giải quyết triệt để bài toán quá tải cảnh báo (Alert Fatigue) và rút ngắn thời gian phản ứng (MTTR) cho trung tâm SOC Cấp 1, mà còn thiết lập một chuẩn mực mới về an toàn AI trong an ninh mạng: **Ứng dụng AI thông minh nhưng luôn đặt dưới sự kiểm soát và phê duyệt tối cao của con người**.

Bộ tài liệu này cùng mã nguồn thực tế và kết quả kiểm thử 105/106 tests passed là minh chứng vững chắc cho năng lực nghiên cứu, thiết kế kiến trúc và hiện thực hóa phần mềm chuyên nghiệp của tác giả, hoàn toàn sẵn sàng cho việc bảo vệ đồ án tốt nghiệp hoặc nghiệm thu dự án cấp cao.
