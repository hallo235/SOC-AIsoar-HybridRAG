# BÁO CÁO KỸ THUẬT: PHÂN TÍCH CA THỰC TẾ (REAL ALERT CASE STUDY)
## HÀNH TRÌNH 16 BƯỚC CỦA MỘT CẢNH BÁO WAF SQL INJECTION QUA NỀN TẢNG AI-SOAR

---

## 1. TỔNG QUAN KỊCH BẢN VÀ DỮ LIỆU ĐẦU VÀO

Tài liệu này ghi lại chi tiết quá trình một cảnh báo an ninh mạng thực tế (WAF SQL Injection Alert) xuất phát từ bộ dữ liệu thực nghiệm chuẩn Wazuh / ModSecurity OWASP CRS đi qua toàn bộ 16 giai đoạn của kiến trúc **SOC-AIsoar-HybridRAG** (Tên cũ: `SOC-aichat-graphRAG`). 

### 1.1. Bối cảnh tấn công giả lập
* **Mục tiêu tấn công**: Máy chủ web DMZ chạy ứng dụng nội bộ (`10.0.1.10:443`).
* **Tác nhân đe dọa (Attacker IP)**: `198.51.100.42` (External untrusted IP).
* **Công cụ tấn công**: Automated SQL injection scanner / thủ công khai thác lỗi SQLi.
* **Payload độc hại**:
  ```sql
  /login.php?id=1' UNION SELECT 1,username,password FROM users--
  ```
* **Chữ ký ModSecurity / Wazuh Rule ID**: Rule ID `100201` (OWASP CRS SQL Injection detected) và Rule ID `31103` (Wazuh Web Application Attack).
* **Cơ chế ghi nhận**: Wazuh Agent (ID: `002`, hostname: `dmz-waf`) thu thập log từ `/var/log/modsec_audit.log`, gửi về Wazuh Manager, và Wazuh Manager đẩy webhook sang SOAR.

---

## 2. HÀNH TRÌNH CHI TIẾT 16 BƯỚC CỦA CẢNH BÁO (THE 16 LIFECYCLE STEPS)

```mermaid
sequenceDiagram
    autonumber
    participant WZ as Wazuh / WAF Engine
    participant WH as Webhook Receiver (:8765)
    participant IG as Ingestion & Dedup Gate
    participant OR as SOAR Orchestrator
    participant CE as Context Engine
    participant GR as Graph RAG (Neo4j/Chroma)
    participant AI as AI Analyst (Gemini)
    participant PE as Playbook Engine (WAF-001)
    participant CM as Case Manager
    participant DB as SQLite Store & Audit Log
    participant UI as Streamlit SOC L1 Console

    WZ->>WH: 1-2. POST /api/webhook/wazuh (Raw Alert JSON)
    WH->>IG: 3. Filter Level >= 7, Groups ['web', 'waf', 'sqli']
    IG->>IG: 4-5. Normalize Schema & SHA-256 Dedup Check
    IG->>OR: 6. Dispatch Normalized Alert (status: ACCEPTED)
    OR->>CE: 7. Request Threat Context Formulation
    CE->>GR: 8. query_graph_rag (Cypher + Vector search)
    GR-->>CE: Return Node Relations & MITRE T1190
    CE-->>OR: 9. Enrich Alert with Graph Context
    OR->>AI: 10. Invoke AI Analyst Prompt (17 fields schema)
    AI->>AI: 11-12. Analyze Payload, Status Code & Validate Output
    AI-->>OR: Return AnalystResult (CRITICAL / High Conf)
    OR->>PE: 13. Route to WAF-001 Playbook DAG
    PE->>PE: 14. Execute S1-S4 Steps (Advisory: executed=False)
    PE-->>OR: Return Recommendation & Proposed Actions
    OR->>CM: 15. Create Native Case (CASE-ALT-WAF-SQLI-001) + 6 Tasks
    OR->>DB: 16a. Save Recommendation & Audit Trail
    OR->>UI: 16b. WebSocket Broadcast & UI Display
```

### Bước 1: Phát sinh Alert tại Wazuh Agent & WAF Engine
* **Thành phần**: Wazuh Agent (`dmz-waf`) + ModSecurity v3 (CRS v3.3.2).
* **Cơ chế**: Khi request `POST /login.php?id=1' UNION SELECT 1,username,password FROM users--` chạm tới Reverse Proxy Nginx/ModSecurity, bộ luật CRS kích hoạt rule `942100` (SQL Injection Attack: Detects classic SQL injection probes) với điểm anomaly threshold vượt ngưỡng.
* **Đầu ra**: Event được ghi vào audit log với Rule ID `100201`, level `12` (Critical).

```json
{
  "id": "ALT-WAF-SQLI-001",
  "timestamp": "2026-10-16T08:30:00Z",
  "rule": {
    "id": "100201",
    "level": 12,
    "description": "OWASP CRS SQL Injection detected in parameter id",
    "groups": ["web", "waf", "sqli"]
  },
  "agent": {
    "id": "002",
    "name": "dmz-waf",
    "ip": "10.0.1.5"
  },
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

### Bước 2: Truyền tin từ Wazuh Manager qua Webhook
* **Thành phần**: Wazuh Integrator daemon (`ossec-integratord`).
* **Cơ chế**: Wazuh cấu hình block `<integration>` trỏ tới endpoint SOAR `http://127.0.0.1:8765/api/webhook/wazuh` sử dụng phương thức HTTP POST với header `Content-Type: application/json`.
* **Mã nguồn tiếp nhận**: `soc_dashboard/server.py:webhook_wazuh()` tiếp nhận payload qua Starlette Request.

### Bước 3: Lọc Ingestion tại Cổng Ingestion Gate
* **Thành phần**: `soar/ingestion.py:filter_wazuh_alert()`.
* **Cơ chế**:
  - Đối chiếu cấu hình `data/soar_config.json`:
    - `min_rule_level = 7`: Alert có level `12` >= 7 -> **PASS**.
    - `enabled_groups = ["web", "attack", "sysmon", "authentication_failed"]`: Alert chứa nhóm `web` và `waf` -> **PASS**.
* **Kết quả**: Alert được chấp thuận, không bị discard.

### Bước 4: Chuẩn hóa Schema sang `WazuhAlert`
* **Thành phần**: `soar/ingestion.py:normalize_wazuh_alert()`.
* **Cơ chế**: Chuyển đổi payload Wazuh phân tầng phức tạp sang định dạng phẳng chuẩn:
  ```python
  normalized = {
      "alert_id": "ALT-WAF-SQLI-001",
      "timestamp": "2026-10-16T08:30:00Z",
      "rule_id": "100201",
      "rule_level": 12,
      "description": "OWASP CRS SQL Injection detected in parameter id",
      "src_ip": "198.51.100.42",
      "dst_ip": "10.0.1.10",
      "dst_port": "443",
      "url_path": "/login.php?id=1' UNION SELECT 1,username,password FROM users--",
      "http_method": "POST",
      "http_status": "403",
      "attack_type": "sql_injection",
      "source": "wazuh"
  }
  ```

### Bước 5: Deduplication & Idempotency Check
* **Thành phần**: `soar/ingestion.py:DeduplicationEngine`.
* **Cơ chế**:
  - Trích xuất bộ khóa định danh: `rule_id`, `src_ip`, `dst_ip`, `url_path`.
  - Sinh mã băm SHA-256 fingerprint:
    $$\text{Fingerprint} = \text{SHA256}(\text{JSON}(\text{sorted\_keys}))$$
  - Tra cứu trong sliding cache TTL 300 giây.
  - Lần đầu gửi: Khóa chưa tồn tại -> Đưa vào cache -> Trả về `status: "ACCEPTED"`.
  - Nếu gửi lại payload tương đương trong vòng 300s: Cache hit -> Trả về ngay `{"status": "DUPLICATE", "alert_id": "ALT-WAF-SQLI-001"}` với HTTP 200/202, ngắt luồng xử lý thừa để bảo vệ tài nguyên LLM.

### Bước 6: Chuyển tiếp tới Orchestrator Pipeline
* **Thành phần**: `soar/orchestrator.py:SOAROrchestrator.orchestrate()`.
* **Cơ chế**: Nhận dictionary cảnh báo đã chuẩn hóa, khởi tạo đối tượng trạng thái phiên làm việc (`WorkflowContext`), thiết lập chế độ thực thi an toàn (`source_mode="simulation"` hoặc `"live"`).

### Bước 7: Formulate Query ngữ cảnh cho Context Engine
* **Thành phần**: `soar/context_engine.py:build_context_query()`.
* **Cơ chế**: Trích xuất các thực thể trọng tâm (IP nguồn `198.51.100.42`, IP đích `10.0.1.10`, Rule `100201`, payload SQLi) để xây dựng câu truy vấn tự nhiên cho Graph RAG:
  > *"Analyze threat context for SQL Injection from source IP 198.51.100.42 against web server 10.0.1.10 targeting /login.php with UNION SELECT pattern. Find related MITRE techniques, historical host compromises, and database connection anomalies."*

### Bước 8: Truy vấn Graph RAG Hybrid Retrieval
* **Thành phần**: `graph_rag.py:query_graph_rag()` phối hợp Neo4j và ChromaDB.
* **Cơ chế**:
  1. **Gemini Cypher Generation**: Gemini chuyển đổi câu hỏi tự nhiên thành Cypher query:
     ```cypher
     MATCH (t:Technique {id: 'T1190'})<-[:USES]-(a:ThreatActor)
     OPTIONAL MATCH (s:Server {ip: '10.0.1.10'})-[:CONNECTS_TO]->(d:Database)
     RETURN t.name, t.description, a.name, d.port LIMIT 10
     ```
  2. **Neo4j Traversal**: Thực thi Cypher để tìm các quan hệ 2-hop giữa Server Web và Database phía backend.
  3. **ChromaDB Vector Retrieval**: Tìm kiếm độ tương đồng ngữ nghĩa trong knowledge base về tài liệu kỹ thuật OWASP CRS Rule 942100 và biện pháp khắc phục SQL Injection.
  4. **Fallback Mechanism**: Nếu Neo4j không kết nối được, `local_kb_fallback()` tự động kích hoạt trả về tri thức cục bộ đã lập chỉ mục sẵn, không làm gián đoạn luồng SOAR.

### Bước 9: Tổng hợp Context Đồ thị & MITRE ATT&CK
* **Thành phần**: `soar/context_engine.py:enrich_alert()`.
* **Cơ chế**: Tổng hợp kết quả truy vấn thành cấu trúc context cô đọng:
  ```json
  {
    "mitre_technique": "T1190 - Exploit Public-Facing Application",
    "tactic": "TA0001 - Initial Access",
    "graph_nodes_found": 3,
    "target_asset_criticality": "HIGH (DMZ Web Server hosting Auth Service)",
    "database_backend": "MySQL 8.0 on 10.0.2.15:3306",
    "prior_incidents_from_src_ip": 0
  }
  ```

### Bước 10: Xây dựng Prompt cho AI Analyst
* **Thành phần**: `soar/ai_analyst.py:AIAnalyst._build_prompt()`.
* **Cơ chế**: Đóng gói:
  - Role definition: Senior L2 SOC Analyst & Web Security Specialist.
  - Cảnh báo chuẩn hóa (IP, URL, status code, payload).
  - Context từ Graph RAG (T1190, kiến trúc máy chủ đích).
  - Yêu cầu cấu trúc đầu ra: Bắt buộc tuân thủ 17 trường JSON của `AnalystResult` (không markdown dư thừa, không bịa đặt thông tin).

### Bước 11: Suy luận AI Analyst & Đánh giá rủi ro
* **Thành phần**: `soar/ai_analyst.py:AIAnalyst.analyze()`.
* **Cơ chế**:
  - Gửi request đến Gemini API (`models/gemini-3.5-flash` hoặc fallback deterministic logic).
  - **Phân tích kỹ thuật của AI**:
    1. *Payload Analysis*: Chuỗi `UNION SELECT 1,username,password FROM users--` là truy vấn UNION-based SQLi kinh điển nhằm trích xuất dữ liệu đăng nhập nhạy cảm từ bảng `users`.
    2. *Status Code Analysis*: WAF đã phản hồi HTTP `403 Forbidden`, chứng minh request đã bị chặn ở biên mạng, chưa đến được tầng PHP application.
    3. *Classification*: `TRUE_POSITIVE_BLOCKED` (Cảnh báo đúng, nhưng tấn công đã bị ngăn chặn kịp thời).
    4. *Severity*: `HIGH` (Bản chất nguy hiểm, nhưng do đã bị block nên không nâng lên `CRITICAL`).
    5. *Confidence*: `0.95` (Dấu hiệu syntax SQLi rõ ràng 100%).

### Bước 12: Kiểm định Schema và Chuẩn hóa Đầu ra
* **Thành phần**: `soar/ai_analyst.py` + `soar/analyst_schemas.py`.
* **Cơ chế**: Validate JSON trả về, khởi tạo thực thể `AnalystResult` (17 trường):
  ```python
  AnalystResult(
      alert_id="ALT-WAF-SQLI-001",
      timestamp="2026-10-16T08:30:00Z",
      classification="TRUE_POSITIVE",
      severity="HIGH",
      confidence=0.95,
      attack_type="sql_injection",
      mitre_technique="T1190",
      root_cause="Public-facing authentication endpoint targeted by UNION-based SQLi probe",
      impact_assessment="Exploitation blocked by WAF at perimeter; no backend database impact observed",
      recommended_action="Block attacking IP 198.51.100.42 on perimeter firewall for 24h and review WAF CRS rule sensitivity",
      playbook_id="WAF-001",
      evidence=["Rule 100201 match", "Payload: UNION SELECT", "HTTP 403 Response"],
      status="SUCCESS"
  )
  ```

### Bước 13: Định tuyến Playbook Engine
* **Thành phần**: `soar/playbook_engine.py:PlaybookEngine.select_playbook()`.
* **Cơ chế**:
  - Tra cứu `playbooks/waf/manifest.yaml`.
  - Khớp trigger conditions của `waf_001_sql_injection.yaml`:
    - Rule ID `100201` nằm trong `trigger_conditions.rule_ids`.
    - Keyword `union select` xuất hiện trong URL.
  - Chọn playbook mục tiêu: **`WAF-001` (SQL Injection Incident Triage & Advisory Defense)**.

### Bước 14: Thực thi Playbook DAG ở chế độ Advisory
* **Thành phần**: `soar/playbook_engine.py:PlaybookEngine.run()`.
* **Cơ chế**:
  - Nạp các bước phân tích: `S1` (Xác thực rule match), `S2` (Đối chiếu mã phản hồi 403 vs 200), `S3` (Truy vấn Graph RAG liên đới), `S4` (Đánh giá mức độ trích xuất dữ liệu).
  - Khởi tạo danh sách hành động đề xuất (Proposed Actions):
    1. `BLOCK_IP` (`198.51.100.42`, thời hạn 24h, `requires_approval: true`, `executed: false`).
    2. `HARDEN_WAF_RULE` (`100201`, Paranoia Level 2, `requires_approval: true`, `executed: false`).
    3. `NOTIFY_DEV_TEAM` (`/login.php`, Review parameterized queries, `requires_approval: false`, `executed: false`).
  - Toàn bộ action được gắn cờ `status: "RECOMMENDED_ONLY"` đảm bảo nguyên tắc an toàn vận hành (Advisory Mode).

### Bước 15: Khởi tạo Native SOC Case & Tasks
* **Thành phần**: `soar/case_management.py:SOC1CaseManager.create_case_from_orchestration()`.
* **Cơ chế**:
  - Sinh Case ID: `CASE-ALT-WAF-SQLI-001`.
  - Tự động sinh 6 Task chuẩn hóa cho SOC Level 1:
    - `TSK-01`: Xác nhận thông tin Alert & đối chiếu log nguồn.
    - `TSK-02`: Đánh giá phản hồi WAF (HTTP 403 vs 200).
    - `TSK-03`: Kiểm tra IoC IP nguồn trên Threat Intelligence.
    - `TSK-04`: Phê duyệt đề xuất chặn IP (`BLOCK_IP`).
    - `TSK-05`: Gửi thông báo đến Web Development Team.
    - `TSK-06`: Cập nhật kết luận sự cố và đóng hồ sơ Case.
  - Trích xuất IoC: IPv4 `198.51.100.42`, URI `/login.php`.

### Bước 16: Lưu trữ SQLite, Audit Trail & Trực quan hóa Dashboard
* **Thành phần**:
  - `soar/recommendation/store.py`: Lưu khuyến nghị vào SQLite `data/recommendations.db`.
  - `soar/audit.py`: Ghi nhật ký kiểm toán không thể xóa sửa với mã hash SHA-256 của toàn bộ chu trình xử lý.
  - `soc_dashboard/server.py`: Broadcast sự kiện qua WebSocket tới các client kết nối.
  - `soc_ui.py`: Streamlit Dashboard tự động cập nhật thẻ cảnh báo mới, hiển thị radar biểu đồ MITRE T1190, bảng phân tích 17 trường và nút bấm chờ SOC Analyst phê duyệt ("Approve Block IP").

---

## 3. BẢNG PHÂN TÍCH THÀNH PHẦN XỬ LÝ (COMPONENT PROCESSING TABLE)

| Bước | Thành phần phụ trách | Dữ liệu đầu vào (Input) | Logic xử lý chính (Processing) | Dữ liệu đầu ra (Output) | Trạng thái xác thực |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **01** | Wazuh Agent / ModSecurity | HTTP Request thô | Khớp chữ ký CRS SQLi Rule `942100` | Log event Rule ID `100201`, Level 12 | `TESTED` |
| **02** | `ossec-integratord` | ModSecurity Log line | Serialize JSON và POST qua HTTP | HTTP POST `/api/webhook/wazuh` | `IMPLEMENTED` |
| **03** | `soar/ingestion.py` | Raw Wazuh JSON | Kiểm tra Rule level >= 7 và nhóm 'web' | Alert vượt qua bộ lọc | `TESTED` |
| **04** | `soar/ingestion.py` | Raw Alert Dict | Flatten cấu trúc lồng, chuẩn hóa field names | Dict chuẩn hóa (`src_ip`, `url`, `status`) | `TESTED` |
| **05** | `soar/ingestion.py` | Dict chuẩn hóa | SHA-256 fingerprinting qua sliding window 300s | `status: ACCEPTED` (hoặc `DUPLICATE`) | `TESTED` |
| **06** | `soar/orchestrator.py` | Alert đã chấp thuận | Tạo `WorkflowContext`, điều phối pipeline tuần tự | Orchestration Session khởi tạo | `TESTED` |
| **07** | `soar/context_engine.py` | Alert fields | Tạo câu hỏi ngữ cảnh tự nhiên cho Graph RAG | Chuỗi truy vấn Context | `TESTED` |
| **08** | `graph_rag.py` | Chuỗi truy vấn | Gemini sinh Cypher -> Neo4j traversal + ChromaDB | Subgraph thực thể và kỹ thuật liên quan | `TESTED` |
| **09** | `soar/context_engine.py` | Subgraph raw | Tổng hợp context, gán nhãn MITRE T1190 | Dict ngữ cảnh giàu thông tin | `TESTED` |
| **10** | `soar/ai_analyst.py` | Alert + Context | Ghép System Prompt và ràng buộc 17 trường | Prompt LLM hoàn chỉnh | `TESTED` |
| **11** | `soar/ai_analyst.py` | Prompt LLM | Gọi Gemini 3.5 Flash hoặc deterministic fallback | Raw JSON phân tích | `TESTED` |
| **12** | `soar/analyst_schemas.py` | Raw JSON phân tích | Pydantic / Dataclass parsing và validation | `AnalystResult` hợp lệ 100% | `TESTED` |
| **13** | `soar/playbook_engine.py` | `AnalystResult` | Manifest lookup theo rule_id và attack_type | Chọn file `waf_001_sql_injection.yaml` | `TESTED` |
| **14** | `soar/playbook_engine.py` | Playbook YAML | Nạp các bước S1-S4, đề xuất `BLOCK_IP` (chưa chạy) | Recommendation object (`executed: false`) | `TESTED` |
| **15** | `soar/case_management.py` | Recommendation | Khởi tạo Case `CASE-ALT-WAF-SQLI-001` và 6 tasks L1 | Case Record hoàn chỉnh | `TESTED` |
| **16** | Store / Dashboard Server | Recommendation & Case | SQLite insert, Audit log SHA-256, WebSocket emit | Lưu trữ DB và hiển thị trên UI L1 | `TESTED` |

---

## 4. SO SÁNH CHUYÊN SÂU: HTTP 403 (BLOCKED) VS HTTP 200 (BYPASSED / EXPLOITED)

Trong thực tế vận hành SOC, việc phát hiện chuỗi payload SQL Injection trong log chỉ là điều kiện cần. Yếu tố cốt lõi quyết định mức độ nghiêm trọng và hành động ứng phó khẩn cấp chính là **Mã phản hồi HTTP (HTTP Status Code)** từ máy chủ mục tiêu. Hệ thống AI-SOAR phân tách rành mạch hai kịch bản sau:

```mermaid
graph TD
    Alert[WAF SQL Injection Alert] --> StatusCheck{Kiểm tra HTTP Status Code}
    
    StatusCheck -->|HTTP 403 Forbidden| Flow403[KỊCH BẢN A: WAF Blocked]
    Flow403 --> Sev403[Severity: MEDIUM / HIGH]
    Flow403 --> Class403[Classification: TRUE_POSITIVE_BLOCKED]
    Flow403 --> Action403[Action: Chặn IP phòng ngừa 24h & Theo dõi WAF Rule]
    Flow403 --> Esc403[Không cần kích hoạt Incident Response Team cấp cao]

    StatusCheck -->|HTTP 200 OK| Flow200[KỊCH BẢN B: WAF Bypassed / Exploited]
    Flow200 --> Sev200[Severity: CRITICAL]
    Flow200 --> Class200[Classification: TRUE_POSITIVE_EXPLOITED]
    Flow200 --> Action200[Action: Cô lập máy chủ tức thì, Khóa endpoint, Forensic DB Log]
    Flow200 --> Esc200[Kích hoạt khẩn cấp L2/L3 Incident Response & Quản trị DB]
```

### Bảng so sánh chi tiết giữa 2 kịch bản

| Tiêu chí phân tích | Kịch bản A: HTTP 403 Forbidden (Blocked) | Kịch bản B: HTTP 200 OK (Bypassed / Exploited) |
| :--- | :--- | :--- |
| **Ý nghĩa kỹ thuật** | ModSecurity WAF đã phát hiện payload và chủ động ngắt kết nối trước khi request tới ứng dụng web. | Request chứa payload vượt qua WAF hoặc WAF đang ở chế độ Monitor (DetectionOnly), ứng dụng đã xử lý request thành công. |
| **Mức độ nghiêm trọng (Severity)** | **MEDIUM** (hoặc HIGH nếu tần suất tấn công quét dồn dập). | **CRITICAL** (Nguy cơ rò rỉ dữ liệu hoặc xâm phạm toàn bộ database). |
| **Phân loại AI Analyst** | `TRUE_POSITIVE_BLOCKED` | `TRUE_POSITIVE_EXPLOITED` (hoặc `TRUE_POSITIVE_SUSPECTED`) |
| **Điểm tin cậy (Confidence)** | 0.90 - 0.98 (Dấu hiệu chặn rõ ràng). | 0.95 - 1.00 (Nguy cơ cao, cần kiểm chứng ngay lập tức). |
| **Khả năng rò rỉ cơ sở dữ liệu** | **Không có nguy cơ** (Ứng dụng backend không bao giờ nhận được payload). | **Cực kỳ cao** (Payload `UNION SELECT` có thể đã trả về dữ liệu tài khoản người dùng trong response body). |
| **Hành động đề xuất của SOAR** | 1. Kiến nghị chặn IP nguồn (`BLOCK_IP`) 24h.<br>2. Theo dõi log xem có IP khác phối hợp.<br>3. Ghi nhận audit trail và đóng case sau 2h nếu im lặng. | 1. **Khẩn cấp** kiến nghị cô lập Web Server ở mức mạng.<br>2. Khóa ngay endpoint bị khai thác (`/login.php`).<br>3. Trích xuất Audit Log của Database (`MySQL general_log`).<br>4. Reset toàn bộ session và credentials người dùng nghi vấn. |
| **Điều kiện Leo thang (Escalation)** | Không leo thang L3 trừ khi có dấu hiệu DDoS hoặc IP nội bộ bị nhiễm malware. | **Kích hoạt khẩn cấp P1/Sev-1 Incident Response**: Triệu tập Web Dev, DBA, SecOps L3. |
| **Quy trình xác minh (Verification)** | Kiểm tra WAF log xác nhận các request tiếp theo từ IP này đều nhận mã 403. | Kiểm tra kích thước response body (Content-Length lớn bất thường), kiểm tra truy vấn thực tế trong Database Engine. |

---

## 5. DỮ LIỆU JSON MINH HỌA THỰC TẾ Ở CÁC CHẶNG CHUYỂN HÓA

### 5.1. Dữ liệu chuẩn hóa (Normalized Alert Output tại Bước 4)
```json
{
  "alert_id": "ALT-WAF-SQLI-001",
  "timestamp": "2026-10-16T08:30:00Z",
  "rule_id": "100201",
  "rule_level": 12,
  "rule_description": "OWASP CRS SQL Injection detected in parameter id",
  "src_ip": "198.51.100.42",
  "dst_ip": "10.0.1.10",
  "dst_port": "443",
  "url_path": "/login.php?id=1' UNION SELECT 1,username,password FROM users--",
  "http_method": "POST",
  "http_status": "403",
  "attack_type": "sql_injection",
  "source": "wazuh"
}
```

### 5.2. Kết quả phân tích của AI Analyst (AnalystResult tại Bước 12)
```json
{
  "alert_id": "ALT-WAF-SQLI-001",
  "timestamp": "2026-10-16T08:30:00Z",
  "classification": "TRUE_POSITIVE",
  "severity": "HIGH",
  "confidence": 0.95,
  "attack_type": "sql_injection",
  "mitre_technique": "T1190",
  "mitre_tactic": "TA0001",
  "root_cause": "Attacker attempted classic UNION-based SQL injection against authentication parameters.",
  "impact_assessment": "Perimeter WAF blocked the request (HTTP 403). No application-level data compromise occurred.",
  "risk_score": 75,
  "false_positive": false,
  "fp_reason": "",
  "recommended_action": "Block attacking IP on firewall; inspect perimeter logs for coordinated reconnaissance.",
  "playbook_id": "WAF-001",
  "evidence": [
    "Wazuh Rule 100201 matched OWASP CRS SQLi signature",
    "Parameter payload contains 'UNION SELECT 1,username,password FROM users--'",
    "HTTP response status is 403 (Access Denied by WAF)"
  ],
  "status": "SUCCESS"
}
```

### 5.3. Khuyến nghị SOAR & Đề xuất hành động (Recommendation Output tại Bước 14)
```json
{
  "recommendation_id": "REC-ALT-WAF-SQLI-001",
  "alert_id": "ALT-WAF-SQLI-001",
  "playbook_id": "WAF-001",
  "severity": "HIGH",
  "status": "PENDING_APPROVAL",
  "proposed_actions": [
    {
      "action_type": "BLOCK_IP",
      "target": "198.51.100.42",
      "duration_seconds": 86400,
      "requires_approval": true,
      "executed": false,
      "status": "RECOMMENDED_ONLY"
    },
    {
      "action_type": "HARDEN_WAF_RULE",
      "target": "100201",
      "requires_approval": true,
      "executed": false,
      "status": "RECOMMENDED_ONLY"
    },
    {
      "action_type": "NOTIFY_DEV_TEAM",
      "target": "/login.php",
      "requires_approval": false,
      "executed": false,
      "status": "RECOMMENDED_ONLY"
    }
  ],
  "execution_mode": "ADVISORY"
}
```

---

## 6. KẾT LUẬN CA THỰC TẾ

1. **Tính trọn vẹn và liền mạch**: Cảnh báo WAF SQL Injection được tiếp nhận, chuẩn hóa, lọc trùng, làm giàu ngữ cảnh đồ thị, phân tích bằng AI, định tuyến playbook và khởi tạo case thành công 100% qua 16 bước.
2. **Tuân thủ tuyệt đối an toàn vận hành (Human-in-the-Loop)**: Mọi hành động ngăn chặn (như `BLOCK_IP`) được tính toán và cấu trúc hóa dưới dạng khuyến nghị (`executed: false`, `status: RECOMMENDED_ONLY`), trao quyền quyết định cuối cùng cho SOC Analyst thông qua giao diện Streamlit UI.
3. **Phòng chống ảo giác thông qua quy chuẩn mã phản hồi**: Khả năng phân biệt rạch ròi giữa mã `403` và `200` giúp AI Analyst đưa ra đánh giá chính xác về mức độ ảnh hưởng thực tế, ngăn ngừa các phản ứng thái quá (over-containment) hoặc bỏ lọt sự cố khai thác thành công (under-containment).
