# PHÂN TÍCH CÁC LUỒNG VẬN HÀNH TOÀN HỆ THỐNG (SYSTEM OPERATION FLOWS)

**Mã tài liệu:** `REPORTS-03`  
**Dự án:** `SOC-AIsoar-HybridRAG` (Tên cũ: `SOC-aichat-graphRAG`)  
**Mục tiêu:** Mô tả chi tiết trình tự vận hành thực tế của hệ thống từ giai đoạn khởi động dịch vụ, tiếp nhận sự cố, điều tra bằng Graph RAG, thực thi Playbook cho đến khi hoàn tất xử lý.

---

## 1. LUỒNG KHỞI ĐỘNG HỆ THỐNG (SYSTEM STARTUP FLOW)

Khi quản trị viên hoặc trực ban khởi động hệ thống, các dịch vụ được kích hoạt tuần tự theo sơ đồ sau:

```mermaid
flowchart TD
    Start["Khởi chạy Hệ thống"] --> EnvCheck["1. Đọc cấu hình biến môi trường (.env)"]
    EnvCheck --> DBInit["2. Khởi tạo Cơ sở Dữ liệu Bền vững (SQLite)"]
    DBInit --> EngineInit["3. Khởi tạo SOAR Core Engines (Rules, Playbooks, Cases)"]
    EngineInit --> GraphInit["4. Kiểm tra Kết nối Neo4j & ChromaDB"]
    GraphInit --> ServerUp["5. Khởi động Webhook & API Server (Port 8765)"]
    ServerUp --> UIUp["6. Khởi động Streamlit SOC1 Console (Port 8501)"]
    UIUp --> Ready["7. Sẵn sàng tiếp nhận cảnh báo (Status: READY)"]
```

### Chi Tiết Từng Bước Khởi Động:
1. **Đọc Biến Môi Trường (`load_dotenv`):**
   - Đọc các tham số cấu hình từ file `.env`: `GOOGLE_API_KEY`, `NEO4J_URI`, `NEO4J_USER`, `NEO4J_PASSWORD`, `CHROMA_DB_DIR`, `SOAR_ENABLE_LIVE_ENRICHMENT`.
   - Vị trí source: `app.py:15`, `soar/config_store.py:25`.
2. **Khởi Tạo CSDL Bền Vững (`RecommendationStore`):**
   - Mở hoặc tự động tạo file SQLite `data/recommendations.db`.
   - Thực thi lệnh `CREATE TABLE IF NOT EXISTS recommendations` và thiết lập các chỉ mục `idx_rec_correlation`, `idx_rec_alert`, `idx_rec_status`.
   - Vị trí source: `soar/recommendation/store.py:48-89`.
3. **Nạp Danh Mục 10 WAF Playbooks (`PlaybookEngine`):**
   - Đọc file `playbooks/waf/manifest.yaml`.
   - Nạp các instance Playbook: `SQLInjectionPlaybook`, `XSSPlaybook`, `CommandInjectionPlaybook`, `LFIPlaybook`, `HTTPFloodPlaybook`, `DirectoryTraversalPlaybook`, `FileUploadPlaybook`, `WebScannerPlaybook`, `AuthenticationAttackPlaybook`, `WAFEvasionPlaybook`.
   - Vị trí source: `soar/playbook_engine.py:1232-1249`.
4. **Kiểm Tra Kết Nối Tri Thức Đồ Thị (Health Probing):**
   - Driver Neo4j thực hiện `verify_connectivity()`. Nếu không kết nối được (ví dụ môi trường lab offline), ghi log và kích hoạt cờ fallback `local_kb_fallback = True`.
   - Vị trí source: `app.py:75-82`, `soar/context_engine.py:110`.
5. **Khởi Động Starlette API & Webhook Server:**
   - Lệnh: `python -m soc_dashboard.server`.
   - Uvicorn bind địa chỉ loopback `127.0.0.1:8765`.
   - Mở các endpoint `/api/webhook/wazuh`, `/soc1`, `/api/health`, `/ws/events`.
6. **Khởi Động Streamlit SOC1 Console:**
   - Lệnh: `streamlit run soc_ui.py --server.port 8501`.
   - Giao diện trực ban 5 Tab sẵn sàng trên `http://localhost:8501`.

---

## 2. LUỒNG TIẾP NHẬN CẢNH BÁO (ALERT INGESTION FLOW)

Mô tả hành trình từ khi Wazuh phát hiện sự kiện đến khi được lưu vào hàng đợi của SOAR:

```mermaid
sequenceDiagram
    autonumber
    participant Wazuh as Wazuh Manager / WAF
    participant Webhook as /api/webhook/wazuh
    participant Ingestion as Ingestion Engine
    participant Schemas as Schema Validator
    participant Store as SQLite RecommendationStore
    participant Hub as EventHub (WebSocket)

    Wazuh->>Webhook: HTTP POST Alert JSON
    Webhook->>Webhook: Kiểm tra Loopback Address (_require_local)
    Webhook->>Ingestion: Chuyển payload sang ingest_wazuh_alert()
    Ingestion->>Ingestion: Băm SHA-256 Fingerprint (sort_keys=True)
    
    alt Alert Đã Tồn Tại (Duplicate)
        Ingestion-->>Webhook: status: "duplicate"
        Webhook-->>Wazuh: HTTP 200 OK (DUPLICATE - Idempotent)
    else Alert Hợp Lệ Mới (Unique)
        Ingestion->>Schemas: Gọi NormalizedAlert.from_raw_alert()
        Schemas->>Schemas: Chuẩn hóa IP, URL, Rule ID, Redact Secret
        Schemas-->>Ingestion: NormalizedAlert Instance
        Ingestion-->>Webhook: status: "accepted"
        Webhook->>Hub: Publish "new-alert" qua /ws/events
        Webhook-->>Wazuh: HTTP 202 Accepted (Alert ID & Trace ID)
    end
```

### Dữ Liệu Đầu Vào và Đầu Ra Từng Bước:
- **Bước Ingestion:**
  - *Input:* Wazuh raw JSON (`{"id": "101", "rule": {"id": "100201", "level": 12}, "data": {"srcip": "198.51.100.42", "url": "/login.php?id=1'..."}}`).
  - *Processing:* Chuyển đổi Unicode, sắp xếp khóa alphabet, tính mã SHA-256: `aae159cad88f8d22f1837e2cf2d40536...`.
  - *Output:* Dictionary `{status: "accepted", fingerprint: "...", trace_id: "trace-wazuh-101-..."}`.
- **Bước Normalization:**
  - *Input:* Raw alert dictionary.
  - *Processing:* Map `data.srcip` thành `alert.ip`, map `data.url` thành `alert.url_path`, ép kiểu `http_status` sang số nguyên, che giấu mật khẩu `redact_sensitive_dict`.
  - *Output:* Đối tượng dataclass `NormalizedAlert`.

---

## 3. LUỒNG PHÂN TÍCH TRÍ TUỆ NHÂN TẠO (AI ANALYSIS & GRAPH RAG FLOW)

Mô tả cách thức AI Analyst Agent kết hợp với cơ sở tri thức đồ thị để đánh giá nguy cơ:

```mermaid
sequenceDiagram
    autonumber
    participant Orch as SOAR Orchestrator
    participant Context as Context Adapter
    participant Neo as Neo4j Graph (Cypher)
    participant Chroma as ChromaDB Vector
    participant AI as AI Analyst Agent
    participant LLM as Google Gemini Flash

    Orch->>Context: enrich(NormalizedAlert)
    Context->>Neo: query_graph_rag (Dịch câu hỏi sang Cypher)
    Neo-->>Context: Trả về quan hệ (Host, Process, Port, IP)
    Context->>Chroma: query_base_rag (Tìm tài liệu & chữ ký WAF)
    Chroma-->>Context: Trả về văn bản tri thức lý thuyết
    Context-->>Orch: ContextResult (Danh sách ContextEvidence)
    
    Orch->>AI: analyze(NormalizedAlert, ContextResult)
    AI->>AI: Xây dựng System Prompt với 17 trường yêu cầu
    
    alt Kết Nối Gemini Thành Công
        AI->>LLM: invoke(Prompt có ép kiểu JSON)
        LLM-->>AI: Phân tích JSON (Attack Type, Severity, Reasoning...)
        AI->>AI: _build_result (Lọc bằng chứng & ánh xạ MITRE)
    else Mất Kết Nối / Timeout / Không có Key
        AI->>AI: Kích hoạt _build_offline_result() (Rule-grounded Fallback)
    end
    
    AI-->>Orch: AnalystResult (Đủ 17 trường chuẩn SOC L1)
```

### Các Khía Cạnh Đánh Giá của AI Analyst:
1. **Attack Classification:** Phân loại chính xác hành vi (`sql_injection`, `xss`, `rce`, `path_traversal`, `http_flood`...).
2. **Evidence Grounding (Trích dẫn bằng chứng):** Mỗi kết luận buộc phải chỉ rõ ID của bằng chứng lấy từ log (ví dụ: `Rule 100201`, `Pattern match 'UNION SELECT'`, `HTTP 403`).
3. **False Positive Assessment:** Đánh giá xác suất cảnh báo giả dựa trên User-Agent, tần suất và tham số request.
4. **Confidence Score:** Tính toán điểm số từ 0.00 đến 1.00 (mặc định 0.85 cho các chữ ký ModSecurity rõ ràng).

---

## 4. LUỒNG ĐIỀU PHỐI VÀ THỰC THI PLAYBOOK (PLAYBOOK EXECUTION FLOW)

Mô tả cách thức Playbook Engine lựa chọn quy trình DAG và sinh đề xuất can thiệp an toàn:

```mermaid
flowchart TD
    InAlert["NormalizedAlert + AnalystResult"] --> SelectPB["1. Khớp Playbook (matches criteria)"]
    SelectPB --> FoundPB{"Tìm thấy Playbook?"}
    FoundPB -- Có --> WAFPB["Nạp Playbook tương ứng (ví dụ WAF-001)"]
    FoundPB -- Không --> GenericPB["Fallback: GenericPlaybook (PB-GEN-000)"]
    
    WAFPB --> DAGExec["2. Khởi tạo các bước DAG (Checklist)"]
    GenericPB --> DAGExec
    
    DAGExec --> Step1["Step 1: Chuẩn hóa & Thẩm định Alert"]
    Step1 --> Step2["Step 2: Đối chiếu Bằng chứng Graph"]
    Step2 --> Step3["Step 3: Đề xuất Biện pháp Ngăn chặn (Containment)"]
    Step3 --> Step4["Step 4: Khởi tạo Hồ sơ Sự cố L1 (Case File)"]
    
    Step4 --> AdvisoryGen["3. Sinh Hành Động Khuyến Nghị (executed: false)"]
    AdvisoryGen --> OutputResult["PlaybookExecutionResult (status: RECOMMENDED_ONLY)"]
```

### Quy Định Về Chế Độ Khuyến Nghị An Toàn (Advisory Mode):
- Thuộc tính `executed` **LUÔN LUÔN** bằng `False`.
- Thuộc tính `status` **LUÔN LUÔN** bằng `"RECOMMENDED_ONLY"` hoặc `"PENDING_APPROVAL"`.
- Thuộc tính `rollback_procedure` luôn được đính kèm để trực ban có thể hoàn tác cấu hình WAF/Firewall nếu xảy ra sự cố nghẽn mạng ngoài ý muốn.

---

## 5. LUỒNG SƠ DUYỆT VÀ ĐÓNG SỰ CỐ CỦA ANALYST (TRIAGE & CLOSURE FLOW)

Mô tả thao tác thực tế của Trực ban SOC Level 1 trên giao diện Console:

```mermaid
sequenceDiagram
    autonumber
    actor Analyst as SOC Level 1 Analyst
    participant UI as Streamlit Console (soc_ui.py)
    participant Store as SQLite RecommendationStore
    participant Audit as Audit Log Manager

    Analyst->>UI: Truy cập Tab 2 (Alert Management), lọc Severity CRITICAL
    Analyst->>UI: Chọn Alert ID cần điều tra
    UI->>UI: Chuyển sang Tab 3 (Deep-Dive), hiển thị 17 trường AI
    Analyst->>UI: Đọc Tóm tắt, Bằng chứng, Lập luận và Khuyến nghị Playbook
    
    alt Bác Bỏ Cảnh Báo Giả (False Positive)
        Analyst->>UI: Bấm "⚠️ Đánh dấu False Positive"
        UI->>Store: update_status(status="DISMISSED", verdict="FALSE_POSITIVE")
        UI->>Audit: Ghi nhận AuditRecord: "DISMISSED by analyst"
    else Xác Nhận Tấn Công Thật (True Positive)
        Analyst->>UI: Bấm "🟢 Tiếp nhận (Acknowledge)"
        UI->>Store: update_status(status="ACKNOWLEDGED")
        Analyst->>UI: Nhập ghi chú điều tra và bấm "📝 Lưu Ghi chú"
        UI->>Store: update_status(case_note="Xác nhận IP quét lỗ hổng...")
        Analyst->>UI: Bấm "🛡️ Phê duyệt Chặn IP (Simulate Block)"
        UI->>Store: update_status(status="IN_REVIEW", decision_note="Simulated Block IP...")
        UI->>Audit: Ghi nhận AuditRecord: "ACTION_APPROVED by analyst"
        Analyst->>UI: Bấm "✅ Hoàn tất & Đóng Sự cố (Resolve)"
        UI->>Store: update_status(status="RESOLVED", verdict="TRUE_POSITIVE_RESOLVED")
        UI->>Audit: Ghi nhận AuditRecord: "INCIDENT_RESOLVED"
    end
    UI-->>Analyst: Cập nhật giao diện với thông báo thành công
```

### Các Quyền Quyết Định Cốt Lõi của Trực Ban:
1. **Acknowledge:** Đánh dấu cảnh báo đã có người thụ lý, tránh tình trạng hai trực ban cùng xử lý một sự cố.
2. **Add Case Note:** Lưu trữ nhận định chuyên môn vào trường `analyst_review.case_file.notes`.
3. **Dismiss (False Positive):** Đóng sự cố với kết luận không gây nguy hại, cập nhật bộ lọc để hạn chế lặp lại.
4. **Escalate (Chuyển cấp L2):** Chuyển sự cố phức tạp (như APT hoặc mã độc nâng cao) lên đội ngũ Tier 2 / Incident Response Team.
5. **Simulate Containment Approval:** Phê duyệt hành động ngăn chặn mô phỏng, ghi nhận thời gian và người duyệt phục vụ kiểm toán tuân thủ.
6. **Resolve:** Đóng hồ sơ sự cố khi mối đe dọa đã được triệt tiêu và hệ thống an toàn.
