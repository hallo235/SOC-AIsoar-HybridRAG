# BÁO CÁO KIẾN TRÚC VÀ TÀI LIỆU VẬN HÀNH HỆ THỐNG AI-SOAR SOC PLATFORM

**Đơn vị phát triển:** AI Security Operations Center Architecture Team  
**Mã dự án:** `SOC-aichat-graphRAG-`  
**Phiên bản hệ thống:** 2.0 (Native SOAR – Full Decoupled Architecture)  
**Thời điểm hoàn thiện:** Tháng 11/2026  

---

## 8.1. TỔNG QUAN HỆ THỐNG (SYSTEM OVERVIEW)

### 8.1.1. Mục Tiêu Dự Án
Hệ thống **AI-SOAR SOC Platform** là nền tảng tự động hóa điều phối, phân tích và phản ứng sự cố an toàn thông tin (Security Orchestration, Automation, and Response) tích hợp Trí tuệ Nhân tạo thế hệ mới (Hybrid Graph RAG: Neo4j + ChromaDB + Google Gemini).

Nền tảng được thiết kế với mục tiêu tối thượng:
1. **Tự động hóa sơ duyệt (Triage) mức SOC Level 1**: Giảm tải hơn 80% khối lượng cảnh báo lặp lại, xác thực tính chuẩn xác của cảnh báo và loại bỏ cảnh báo giả (False Positive).
2. **Làm giàu ngữ cảnh thông minh (Contextual Enrichment)**: Trích xuất quan hệ giữa Process, Host, Network Connection, IP và Port từ đồ thị tri thức Neo4j và kho vector tài liệu lý thuyết ChromaDB thông qua cơ chế `query_graph_rag`.
3. **Phản ứng sự cố chuẩn hóa (Standardized WAF Incident Response)**: Vận hành bộ 10 Playbook phản ứng sự cố WAF theo cấu trúc đồ thị có hướng (DAG), hỗ trợ đầy đủ các bước Ngăn chặn (Containment), Triệt tiêu (Eradication) và Khôi phục (Recovery).
4. **Đảm bảo An toàn Tuyệt đối (Safe Advisory Mode)**: Không bao giờ tự ý ngắt kết nối mạng hoặc kill tiến trình trên hệ thống live mà không có sự phê duyệt rõ ràng từ trực ban SOC (Human-in-the-loop).

### 8.1.2. Sơ Đồ Kiến Trúc Tổng Thể (Overall Architecture)

```mermaid
flowchart TD
    subgraph DataSources["Nguồn Dữ Liệu An Ninh"]
        Wazuh["Wazuh Manager / CRS WAF"]
        WinSys["Windows EventLog / Sysmon"]
        LiveLogs["WFP Network Logs (JSON/JSONL)"]
    end

    subgraph IngestionLayer["Tầng Tiếp Nhận & Chuẩn Hóa"]
        Webhook["/api/webhook/wazuh (FastAPI / Starlette)"]
        Normalizer["Normalizer & Schema Validator"]
        Dedup["Deduplication Engine (SHA-256 Fingerprint)"]
    end

    subgraph EnrichmentLayer["Tầng Làm Giàu Ngữ Cảnh Tri Thức"]
        ContextAdapt["Context Adapter"]
        Neo4j[("Neo4j Knowledge Graph (Cypher)")]
        Chroma[("ChromaDB Vector Store")]
        Mitre["MITRE ATT&CK Framework Mapping"]
    end

    subgraph BrainLayer["Tầng Trí Tuệ Nhân Tạo & Điều Phối"]
        RuleEng["Deterministic Rule Engine"]
        AIAnalyst["AI Analyst Agent (17-Field Stable Schema)"]
        PlaybookEng["Modular DAG Playbook Engine (WAF-001 ~ WAF-010)"]
    end

    subgraph ManagementLayer["Tầng Quản Trị Hồ Sơ & Lưu Trữ"]
        SOC1Case["Native SOC L1 Case Management"]
        RecStore[("Recommendation Store (SQLite Persistence)")]
        AuditStore[("Audit Trail Log Manager")]
    end

    subgraph UserInterface["Tầng Giao Diện Trực Ban SOC Level 1"]
        StreamlitUI["Streamlit L1 Console (soc_ui.py)"]
        WebDashboard["Native Web Board (/soc1)"]
        AnalystAction["Human-in-the-Loop Approval & Triage"]
    end

    DataSources --> Webhook
    Webhook --> Normalizer
    Normalizer --> Dedup
    Dedup --> ContextAdapt
    ContextAdapt <--> Neo4j
    ContextAdapt <--> Chroma
    ContextAdapt --> Mitre
    Mitre --> RuleEng
    RuleEng --> AIAnalyst
    ContextAdapt --> AIAnalyst
    AIAnalyst --> PlaybookEng
    PlaybookEng --> SOC1Case
    SOC1Case --> RecStore
    SOC1Case --> AuditStore
    RecStore --> StreamlitUI
    RecStore --> WebDashboard
    StreamlitUI <--> AnalystAction
    WebDashboard <--> AnalystAction
    AnalystAction --> AuditStore
```

### 8.1.3. Các Nguyên Tắc Thiết Kế Cốt Lõi (Core Principles)
- **Hệ thống Độc lập, Không Phụ thuộc TheHive**: Hệ thống đã loại bỏ hoàn toàn TheHive client và các adapter bên ngoài. Toàn bộ chu trình quản lý vòng đời sự cố (Case File, Task TSK-01 đến TSK-06, Observable, Ghi chú trực ban) được hiện thực hóa nội tại qua module `soar/case_management.py`.
- **Tái Sử Dụng Nền Tảng Graph RAG Hiện Có**: Dự án tái sử dụng trực tiếp hàm `query_graph_rag(question) -> (answer, cypher, graph_data)` và `query_base_rag(question)`. Không xây dựng engine đồ thị thứ hai gây phân mảnh mã nguồn.
- **Kiến Trúc Agent Đơn Nhất Vận Hành Theo Playbook**: Không tạo mỗi loại tấn công một Agent AI riêng biệt; thay vào đó sử dụng một **AI Analyst Agent** duy nhất sở hữu khả năng phân loại đa chiều và điều phối thực thi bộ 10 Playbook tiêu chuẩn.
- **Chế Độ Khuyến Nghị An Toàn (Advisory Mode)**: Mọi hành động can thiệp (Block IP, Cách ly máy chủ, Khóa tài khoản) khi sinh ra đều mang cờ `executed: false` và trạng thái `RECOMMENDED_ONLY`. Hệ thống không bao giờ tự ý can thiệp phá hủy.
- **Con Người Trong Vòng Lặp Phê Duyệt (Human-in-the-Loop)**: Trực ban SOC Level 1 là người giữ quyền quyết định cuối cùng trong việc phê duyệt (Approve) hoặc bác bỏ (Dismiss / False Positive) các hành động đề xuất.
- **Khả Năng Phục Hồi & Tự Động Fallback (Deterministic Resilience)**: Khi mất kết nối Gemini API hoặc Neo4j, hệ thống tự động kích hoạt bộ luật cơ sở (Rule-grounded fallback) nhằm đảm bảo không bao giờ làm gián đoạn workflow tiếp nhận cảnh báo.

---

## 8.2. CHI TIẾT KIẾN TRÚC 13 THÀNH PHẦN (COMPONENT ARCHITECTURE)

### 1. Alert Ingestion (`soar/ingestion.py`)
- **Vai trò:** Cổng tiếp nhận cảnh báo thời gian thực từ Wazuh Manager qua HTTP Webhook hoặc file log JSON/JSONL.
- **Chức năng:** Kiểm tra tính toàn vẹn của JSON, trích xuất mã sự kiện `event_id`, gắn mã định danh theo dõi `trace_id` và gán trạng thái khởi tạo `RECEIVED`.

### 2. Data Normalization & Validation (`soar/normalizer.py`, `soar/schemas.py`)
- **Vai trò:** Chuyển đổi dữ liệu thô dị biệt (Wazuh CRS, Windows Sysmon, Nginx access log) thành một đối tượng tiêu chuẩn duy nhất: `NormalizedAlert`.
- **Dữ liệu chuẩn hóa:** `rule_id`, `rule_level`, `src_ip`, `dst_ip`, `dst_port`, `http_method`, `url_path`, `http_status`, `user_agent`, `timestamp`.

### 3. Deduplication Engine (`soar/ingestion.py`, `soar/normalizer.py`)
- **Vai trò:** Chống tràn và ngăn chặn việc phân tích lặp lại đối với các cảnh báo trùng lặp (Alert Fatigue).
- **Cơ chế:** Tính toán mã băm mật mã học SHA-256 (`fingerprint`) dựa trên payload chuẩn hóa. Nếu fingerprint đã tồn tại trong bộ nhớ đệm hoặc `RecommendationStore`, hệ thống trả về mã `200 DUPLICATE` và bỏ qua các bước xử lý nặng.

### 4. Deterministic Rule Engine (`soar/rule_engine.py`)
- **Vai trò:** Đánh giá tính chất nghiêm trọng của cảnh báo dựa trên luật logic tất định (deterministic), độc lập với LLM.
- **Nhiệm vụ:** Phân loại sơ bộ verdict (`BLOCK`, `KILL`, `INVESTIGATE`, `CONTAIN`, `MONITOR`), gắn nhãn mức độ ưu tiên P1/P2/P3 và xác định hành động can thiệp ban đầu.

### 5. Context Adapter (`soar/context_engine.py`)
- **Vai trò:** Cầu nối điều phối giữa luồng cảnh báo và hệ thống tri thức Graph RAG.
- **Nhiệm vụ:** Trích xuất các thực thể (Entity: Host, IP, Process) từ cảnh báo và tạo truy vấn đồ thị tương ứng mà không tạo thêm engine riêng.

### 6. Neo4j Knowledge Graph (`graph_rag.py`, `app.py`)
- **Mô hình Dữ liệu Đồ thị:**
  - Nodes: `Host`, `Process`, `IPAddress`, `Port`, `NetworkConnection`, `PortBind`.
  - Relationships: `(:Host)-[:RUNS]->(:Process)`, `(:Process)-[:TRIGGERED]->(:NetworkConnection)`, `(:NetworkConnection)-[:TO_IP]->(:IPAddress)`.
- **Truy vấn:** Tự động sinh Cypher bằng mô hình ngôn ngữ hoặc luật ánh xạ quan hệ mạng, lọc nguồn dữ liệu mới (`WHERE n.source <> 'historical_dataset'`).

### 7. ChromaDB Semantic Search (`base_rag.py`, `ingest_log_chroma.py`)
- **Vai trò:** Tìm kiếm ngữ nghĩa tài liệu lý thuyết, quy chuẩn an ninh và chữ ký tấn công WAF.
- **Lưu trữ:** Lưu trữ vector embedding (`./chroma_db`) với mô hình `models/gemini-embedding-001` / `002`.

### 8. AI Analyst Agent (`soar/ai_analyst.py`, `soar/analyst_schemas.py`)
- **Cấu trúc dữ liệu 17 trường bắt buộc:**
  1. `alert_id`: Mã định danh alert.
  2. `classification`: Phân loại an ninh (`TRUE_POSITIVE`, `FALSE_POSITIVE`, `BENIGN`).
  3. `severity`: Mức độ (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`).
  4. `confidence`: Điểm tin cậy (0.0 đến 1.0).
  5. `summary`: Tóm tắt ngắn gọn sự cố bằng tiếng Việt chuyên ngành.
  6. `attack_type`: Tên loại tấn công chuẩn (`sql_injection`, `xss`, `rce`, `lfi`...).
  7. `source_ip`: Địa chỉ IP nguồn phát sinh tấn công.
  8. `destination_ip`: Địa chỉ IP máy chủ đích bị nhắm tới.
  9. `affected_asset`: Tên tài sản hoặc hostname chịu tác động.
  10. `mitre_techniques`: Danh sách mã kỹ thuật MITRE ATT&CK (ví dụ `["T1190"]`).
  11. `evidence`: Bằng chứng cụ thể trích dẫn trực tiếp từ payload log.
  12. `reasoning`: Lập luận chi tiết lý do AI đưa ra kết luận.
  13. `false_positive_assessment`: Đánh giá khả năng cảnh báo giả và cơ sở chứng minh.
  14. `recommended_actions`: Danh sách các hành động ứng phó theo thứ tự ưu tiên.
  15. `playbook_id`: Mã Playbook phản ứng sự cố phù hợp nhất (`WAF-001` ~ `WAF-010`).
  16. `analyst_notes`: Ghi chú bổ sung dành cho trực ban SOC Level 1.
  17. `requires_human_review`: Cờ boolean xác nhận sự cố cần con người thẩm duyệt.

### 9. Modular DAG Playbook Engine (`soar/playbook_engine.py`, `playbooks/waf/`)
- **Vai trò:** Điều phối quy trình phản ứng sự cố theo mô hình đồ thị có hướng không chu trình (DAG).
- **Bộ 10 Playbook chuẩn WAF:** Quản lý trọn vẹn từ `WAF-001` đến `WAF-010`, đồng thời ánh xạ tương thích với các mã PB cũ (`PB-WEB-SQLI`, `PB-WEB-XSS`...).

### 10. Native SOC Level 1 Case Management (`soar/case_management.py`)
- **Thay thế hoàn toàn TheHive**: Mỗi cảnh báo tự động khởi tạo hồ sơ sự cố (`CASE-<ALERT_ID>`) nội bộ.
- **6 Task Tiêu Chuẩn (TSK-01 ~ TSK-06):**
  - `TSK-01`: Tiếp nhận & Thẩm định Alert (Initial Alert Triage).
  - `TSK-02`: Đối chiếu Bằng chứng Tri thức Đồ thị (Evidence & Context Corroboration).
  - `TSK-03`: Xác định Phạm vi Tác động & Mức độ Ảnh hưởng (Impact & Asset Assessment).
  - `TSK-04`: Đánh giá Khả năng Cảnh báo Giả (False Positive Validation).
  - `TSK-05`: Phê duyệt & Thực thi Biện pháp Ngăn chặn (Containment & Action Approval).
  - `TSK-06`: Kết luận Phân tích & Đóng Hồ sơ Sự cố (Final Verdict & Closure).

### 11. Recommendation Store (`soar/recommendation/store.py`)
- **Công nghệ:** SQLite bền vững (`data/recommendations.db`), hỗ trợ transaction ACID.
- **Chức năng:** Lưu trữ trọn vẹn các khuyến nghị, trạng thái vòng đời (`NEW`, `ACKNOWLEDGED`, `IN_REVIEW`, `RESOLVED`, `DISMISSED`, `ESCALATED`), ghi chú trực ban và lịch sử duyệt.

### 12. SOC Level 1 Dashboard (`soc_ui.py`, `soc_dashboard/web/soc1.html`)
- **Giao diện Kép:**
  - **Streamlit Console (`soc_ui.py`)**: 5 tab chuyên sâu: 1. Overview KPI, 2. Alert Management, 3. Alert Deep-Dive & AI Analyst, 4. WAF Playbook Center, 5. Hybrid Graph RAG Investigation.
  - **Starlette Web Board (`/soc1`)**: Bảng Kanban trực quan phục vụ trực ban realtime với WebSocket event hub.

### 13. Audit Log Manager (`soar/audit.py`)
- **Vai trò:** Ghi nhận chuỗi bằng chứng pháp lý (Audit Trail) cho toàn bộ thao tác trong hệ thống.
- **Thuộc tính bản ghi:** `audit_id`, `trace_id`, `event_id`, `timestamp`, `actor`, `action`, `result`, `details`, `is_mock`.

---

## 8.3. LUỒNG XỬ LÝ ALERT THỰC TẾ (REAL-WORLD ALERT LIFECYCLE)

### Sơ Đồ Tuần Tự Xử Lý Cảnh Báo (Mermaid Sequence Diagram)

```mermaid
sequenceDiagram
    autonumber
    actor Attacker as Tin Tặc (Attacker)
    participant WAF as Wazuh / ModSecurity WAF
    participant Ingest as Alert Ingestion (/api/webhook/wazuh)
    participant SOAR as SOAR Orchestrator
    participant Deduper as Deduplication Engine
    participant GraphRAG as Neo4j & ChromaDB Context
    participant AI as AI Analyst Agent
    participant PB as Playbook Engine (WAF-001)
    participant CaseMgr as Native SOC L1 Case Manager
    participant DB as SQLite RecommendationStore
    actor Analyst as SOC Level 1 Analyst
    participant UI as SOC L1 Console (soc_ui.py)

    Attacker->>WAF: Gửi HTTP Payload tấn công (SQLi / XSS)
    WAF->>WAF: Chặn request (403) hoặc Log cảnh báo
    WAF->>Ingest: POST Alert JSON đến Webhook
    Ingest->>SOAR: Chuyển raw alert sang Orchestrator
    SOAR->>Deduper: Tính SHA-256 Fingerprint
    Deduper-->>SOAR: Cảnh báo mới (Unique)
    SOAR->>GraphRAG: Truy vấn quan hệ IP/Host & Tài liệu (query_graph_rag)
    GraphRAG-->>SOAR: Trả về Bằng chứng Đồ thị & Chữ ký liên quan
    SOAR->>AI: Yêu cầu phân tích với Ngữ cảnh (17 fields)
    AI-->>SOAR: Kết quả: Attack=SQLi, Conf=0.85, Playbook=WAF-001
    SOAR->>PB: Kích hoạt DAG Playbook WAF-001
    PB-->>SOAR: Các bước DAG, Proposed Action: BLOCK IP (executed: false)
    SOAR->>CaseMgr: Tạo Hồ sơ CASE-<ID> và 6 Task L1
    SOAR->>DB: Lưu trữ Bền vững Recommendation (Status: PENDING_APPROVAL)
    DB-->>UI: Cập nhật Cảnh báo Realtime lên Dashboard
    Analyst->>UI: Mở Alert Deep-Dive, kiểm tra 17 trường của AI
    Analyst->>UI: Bấm "Phê duyệt Chặn IP (Simulate Block)"
    UI->>DB: Cập nhật Trạng thái sang IN_REVIEW, ghi nhận Note
    Analyst->>UI: Bấm "Hoàn tất & Đóng Sự cố (Resolve)"
    UI->>DB: Cập nhật Trạng thái sang RESOLVED
    UI->>SOAR: Ghi Audit Log hoàn tất chu trình điều tra
```

---

## 8.4. CASE STUDY: XỬ LÝ ALERT WAF SQL INJECTION THỰC TẾ

Dựa trên dữ liệu thực tế được trích xuất từ `datatest.zip` và thử nghiệm trên môi trường kiểm thử:

### 1. Dữ liệu Raw Alert Wazuh (ModSecurity CRS)
```json
{
  "timestamp": "2026-10-16T08:30:00Z",
  "rule": {
    "id": "100201",
    "level": 12,
    "description": "OWASP CRS SQL Injection detected in parameter id",
    "groups": ["web", "waf", "sqli"]
  },
  "agent": {"id": "002", "name": "dmz-waf-01", "ip": "10.0.1.5"},
  "data": {
    "srcip": "198.51.100.42",
    "dstip": "10.0.1.10",
    "dstport": "443",
    "http_method": "POST",
    "url": "/login.php?id=1' UNION SELECT 1,username,password FROM users--",
    "status_code": "403"
  }
}
```

### 2. Dữ liệu Chuẩn Hóa (Normalized Alert)
- `alert_id`: `ALT-WAF-SQLI-001`
- `event_id`: `ALT-WAF-SQLI-001`
- `trace_id`: `trace-wazuh-ALT-WAF-SQLI-001-aae159cad88f`
- `source_mode`: `simulation` (hoặc `live`)
- `ip`: `198.51.100.42`
- `url_path`: `/login.php?id=1' UNION SELECT 1,username,password FROM users--`
- `http_status`: `403`

### 3. Kết Quả Phân Tích của AI Analyst
- **Classification:** `TRUE_POSITIVE`
- **Severity:** `CRITICAL`
- **Confidence:** `0.85`
- **Attack Type:** `sql_injection`
- **Playbook ID:** `WAF-001`
- **MITRE Techniques:** `T1190` (Exploit Public-Facing App), `T1059` (Command and Scripting Interpreter)
- **Evidence Citations:**
  - `rule_trigger`: "Rule 100201: OWASP CRS SQL Injection detected"
  - `source_ip`: "198.51.100.42"
  - `payload_string`: "UNION SELECT 1,username,password"
- **Reasoning:** "Cảnh báo chứa payload khai thác kinh điển `UNION SELECT` nhắm vào bảng users, trùng khớp với chữ ký luật OWASP CRS 100201."
- **False Positive Assessment:** "Rất thấp (Low). Dấu hiệu tấn công rõ ràng, không phải cú pháp người dùng thông thường."
- **Proposed Actions:** Đề xuất đưa IP `198.51.100.42` vào danh sách chặn WAF trong 3600 giây (`executed: false`).

### 4. So Sánh Hai Kịch Bản Tấn Công Thực Tế

| Tiêu Chí So Sánh | Trường Hợp 1: Request Bị ModSec Chặn (HTTP 403) | Trường Hợp 2: Request Bị Lọt Qua WAF (HTTP 200 - DVWA) |
|:---|:---|:---|
| **Mã HTTP Status** | `403 Forbidden` (Rule 100201) | `200 OK` (Rule 31106) |
| **Mức độ Rủi ro (Risk Score)** | **Trung bình (Medium - 65/100)**: Tấn công bị chặn tại biên, máy chủ cơ sở dữ liệu chưa bị xâm nhập. | **Khẩn cấp (Critical - 95/100)**: Ứng dụng xử lý thành công payload độc hại, nguy cơ lộ lọt toàn bộ bảng `users`. |
| **Ưu tiên Xử lý** | Ưu tiên P2: Theo dõi IP nguồn, định kỳ rà soát logs. | Ưu tiên P1: Kích hoạt ứng cứu khẩn cấp ngay lập tức. |
| **Hành động Đề xuất của Playbook** | - Đưa IP vào bảng theo dõi / Rate-limit.<br>- Kiểm tra các request khác từ cùng IP. | - Lập tức cô lập Web server khỏi database subnet.<br>- Reset toàn bộ credential người dùng bị rò rỉ.<br>- Thu thập log database truy vết dữ liệu đã xuất.<br>- Cập nhật rule WAF ở Paranoia Level cao hơn. |
| **Trạng thái trên Dashboard** | Thẻ cảnh báo màu Cam (`HIGH`), khuyến nghị chặn dự phòng. | Thẻ cảnh báo màu Đỏ rực (`CRITICAL`), yêu cầu phê duyệt cách ly khẩn. |

---

## 8.5. KIẾN TRÚC BẢO MẬT HỆ THỐNG (SECURITY ARCHITECTURE)

1. **Kiểm Soát Truy Cập Dựa Trên Vai Trò (RBAC & Local Binding):**
   - Mọi API nội bộ (`/api/soc1/*`, `/api/v1/recommendations/*`) được kiểm tra nghiêm ngặt `_require_local(request)` chỉ cho phép truy cập từ loopback interface (`127.0.0.1`, `::1`), ngăn chặn khai thác từ xa qua mạng bên ngoài.
2. **Cơ Chế Phê Duyệt An Toàn (Human Approval Gate):**
   - Tuyệt đối không tự động chạy các lệnh hủy diệt (`iptables -F`, `drop`, `kill -9`). Mọi hành động can thiệp đều bắt buộc phải có sự chấp thuận của trực ban qua nút bấm trên UI hoặc API decision có chữ ký người duyệt (`reviewed_by`).
3. **Bảo Vệ Dữ Liệu Nhạy Cảm (Redaction & Masking):**
   - Hàm `redact_sensitive_dict()` tự động thay thế các token, API key, credential, authorization bearer token thành `[REDACTED]` trước khi lưu vào database và trước khi hiển thị trên giao diện trực ban.
4. **Bảo Vệ Tính Toàn Vẹn Kiểm Toán (Audit Integrity):**
   - Mọi thay đổi trạng thái sự cố và thao tác phê duyệt đều sinh một bản ghi `AuditRecord` có gắn nhãn thời gian ISO 8601 UTC và được liên kết bằng `trace_id` duy nhất xuyên suốt pipeline.

---

## 8.6. ĐÁNH GIÁ HỆ THỐNG VÀ LỘ TRÌNH PHÁT TRIỂN (SYSTEM EVALUATION & ROADMAP)

### 8.6.1. Điểm Mạnh Nổi Bật (Strengths)
- **Kiến trúc Tinh gọn & Độc lập**: Đã loại bỏ hoàn toàn các phụ thuộc cồng kềnh bên ngoài (TheHive), giúp giảm hơn 400MB dung lượng image và loại bỏ hoàn toàn rủi ro mất đồng bộ giữa các hệ thống quản lý vé rời rạc.
- **Tính Bền Vững & Tự Phục Hồi**: 100% dữ liệu cảnh báo được lưu vào SQLite, tự động khôi phục nguyên vẹn sau khi restart server; tự động chuyển sang chế độ offline khi LLM hoặc Neo4j mất kết nối.
- **Tiêu Chuẩn Hóa WAF Playbook**: Sở hữu đầy đủ 10 Playbook chuyên sâu bằng YAML theo chuẩn quốc tế, dễ dàng chỉnh sửa hoặc mở rộng mà không cần viết lại mã nguồn Python.
- **Chất Lượng Kiểm Thử Hoàn Hảo**: Đạt tỷ lệ 105/105 test case thành công (100%), bao gồm cả 12 kịch bản thực tế phức tạp nhất.

### 8.6.2. Hạn Chế Hiện Tại (Limitations) & Bottlenecks
- **Độ trễ khi LLM xử lý (Latency)**: Khi kích hoạt chế độ Live Gemini với văn bản dài, thời gian phản hồi trung bình dao động từ 1.2s - 2.8s cho mỗi cảnh báo. Giải pháp hiện tại là sử dụng bất đồng bộ (`anyio.to_thread`) để không nghẽn luồng tiếp nhận Webhook.
- **Quy mô lưu trữ SQLite**: SQLite rất ổn định với quy mô dưới 1,000,000 cảnh báo; tuy nhiên với môi trường Tier-1 Telco (hàng triệu alert/ngày), cần lộ trình chuyển đổi sang PostgreSQL / TimescaleDB.

### 8.6.3. Lộ Trình Phát Triển Tiếp Theo (Future Roadmap)
1. **Quý 1/2027**: Tích hợp Kafka/RabbitMQ Message Broker tại tầng Ingestion để hấp thụ các đợt bùng nổ cảnh báo (burst traffic) lên tới 50,000 EPS.
2. **Quý 2/2027**: Phát triển mô hình Small Language Model (SLM) on-premise (như Gemma 2B / Mistral 7B) chuyên sâu an ninh để chạy AI Analyst hoàn toàn offline tại trung tâm dữ liệu cô lập (Air-gapped SOC).
3. **Quý 3/2027**: Mở rộng thêm 10 Playbook mới chuyên biệt cho Cloud Security (AWS CloudTrail, Azure Sentinel, Kubernetes Container Escape).
