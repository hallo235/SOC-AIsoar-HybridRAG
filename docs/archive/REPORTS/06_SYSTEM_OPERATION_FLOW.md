# QUY TRÌNH VẬN HÀNH ĐẦU - CUỐI (END-TO-END OPERATION FLOW)
## DỰ ÁN: SOC-AIsoar-HybridRAG
### Phân tích Chi tiết 14 Bước Chu trình Xử lý Sự cố & Sổ tay Vận hành Nền tảng

---

## 1. TỔNG QUAN LUỒNG VẬN HÀNH 14 BƯỚC

Hệ thống **SOC-AIsoar-HybridRAG** vận hành theo một chu trình tuần tự khép kín, đảm bảo tính toàn vẹn, bảo mật, có căn cứ bằng chứng và luôn dưới sự kiểm soát của con người:

```mermaid
flowchart TD
    S01["1. Wazuh Alert Generated (SIEM/WAF)"] --> S02["2. Alert Receiver (Starlette Webhook)"]
    S02 --> S03["3. Normalization & Redaction (soar.normalizer)"]
    S03 --> S04["4. Deduplication & Idempotency (Fingerprint Check)"]
    S04 --> S05["5. Deterministic Classification (Rule Engine)"]
    S05 --> S06["6. Context Enrichment (Context Engine)"]
    S06 --> S07["7. Hybrid RAG Retrieval (Neo4j + ChromaDB)"]
    S07 --> S08["8. AI Analyst Grounded Reasoning (Gemini LLM)"]
    S08 --> S09["9. Risk & False Positive Assessment"]
    S09 --> S10["10. Playbook Recommendation & Case Creation"]
    S10 --> S11["11. SOC L1 Dashboard Broadcast (WebSocket / UI)"]
    S11 --> S12["12. Human Review & Decision (Analyst Action)"]
    S12 --> S13["13. Workflow State Transition (17 States)"]
    S13 --> S14["14. Immutable Audit Trail (SQLite WAL)"]
```

---

## 2. PHÂN TÍCH CHI TIẾT TỪNG BƯỚC TRONG QUY TRÌNH

### BƯỚC 1: WAZUH ALERT GENERATION (PHÁT SINH CẢNH BÁO)
- **Module xử lý**: Wazuh Agent / Wazuh Manager hoặc `soar/simulator/wazuh_simulator.py`.
- **Input**: Lưu lượng mạng truy cập vào ứng dụng web, kích hoạt luật ModSecurity CRS.
- **Logic**: Khi một request HTTP chứa chuỗi payload khớp với chữ ký (ví dụ: `' UNION SELECT 1,username,password FROM users--`), ModSecurity ghi log và Wazuh Analysis Engine kích hoạt rule ID 31103 (Level 12).
- **Output**: JSON payload chuẩn Wazuh gồm các trường `rule`, `agent`, `data`, `full_log`.
- **Database liên quan**: `/var/ossec/logs/alerts/alerts.json` (phía Wazuh server).
- **Trạng thái thực tế**: `TESTED` (được kiểm thử qua `soar/simulator/wazuh_simulator.py` và `datatest.zip`).

---

### BƯỚC 2: ALERT RECEIVER (TIẾP NHẬN CẢNH BÁO)
- **Module xử lý**: `soc_dashboard/server.py` (hàm `receive_alert`).
- **Input**: HTTP POST request tới endpoint `http://127.0.0.1:8765/api/webhook/wazuh` hoặc `/api/alerts`.
- **Logic**:
  1. Kiểm tra quyền truy cập cục bộ qua hàm `_require_local(request)` (chỉ chấp nhận loopback trong môi trường phát triển).
  2. Giới hạn kích thước payload `MAX_REQUEST_BYTES = 6 MiB` để chống tràn bộ nhớ.
  3. Bóc tách dữ liệu JSON không đồng bộ và đẩy vào luồng thực thi của `SOAROrchestrator.process_raw_alert()` thông qua `anyio.to_thread.run_sync`.
- **Output**: HTTP 202 Accepted với `trace_id` và `alert_id`.
- **Database liên quan**: Không ghi trực tiếp.
- **Trạng thái thực tế**: `TESTED` (kiểm chứng tại `tests/test_two_dashboard_api.py`).

---

### BƯỚC 3: NORMALIZATION & REDACTION (CHUẨN HÓA & LÀM SẠCH DỮ LIỆU)
- **Module xử lý**: `soar/schemas.py` và `soar/normalizer.py`.
- **Input**: Dictionary cảnh báo thô từ Bước 2.
- **Logic**:
  1. Gọi `redact_sensitive_dict()`: Quét và che giấu toàn bộ các khóa/giá trị nhạy cảm (passwords, tokens, cookies, authorization bearer) thành `[REDACTED]`.
  2. Bóc tách và gán giá trị mặc định an toàn cho các trường HTTP (`method`, `url_path`, `http_status`).
  3. Sinh mã `trace_id` định danh duy nhất cho toàn bộ chu trình truy vết.
  4. Đóng gói thành đối tượng `NormalizedAlert` và gọi phương thức `validate()`.
- **Output**: Đối tượng `NormalizedAlert` hợp lệ.
- **Database liên quan**: Không.
- **Trạng thái thực tế**: `TESTED` (kiểm chứng tại `tests/test_phase1_event_pipeline.py`).

---

### BƯỚC 4: DEDUPLICATION & IDEMPOTENCY (KHỬ TRÙNG LẶP DỮ LIỆU)
- **Module xử lý**: `soar/normalizer.py` (hàm `compute_record_fingerprint`) và `soar/orchestrator.py`.
- **Input**: `NormalizedAlert` hoặc raw alert dictionary.
- **Logic**:
  1. Tạo chuỗi JSON gồm 6 trường cốt lõi: `{id, timestamp, rule_id, srcip, url, location}`.
  2. Tính hàm băm **SHA-256** tạo ra mã `fingerprint`.
  3. So khớp `fingerprint` với bộ nhớ đệm `seen_alerts` trong phiên làm việc.
  4. So khớp `fingerprint` với cột `fingerprint UNIQUE` trong bảng `recommendations` của SQLite database.
  5. Nếu trùng lặp: Ngay lập tức dừng pipeline, trả về `OrchestrationResult(status="DUPLICATE")` kèm thông tin kiến nghị đã lưu trước đó.
- **Output**: Cờ kiểm tra tính duy nhất (`is_duplicate: False`).
- **Database liên quan**: SQLite `data/recommendations.db` (chỉ mục `fingerprint UNIQUE`).
- **Trạng thái thực tế**: `TESTED` (kiểm chứng tính Idempotent qua test suite).

---

### BƯỚC 5: DETERMINISTIC CLASSIFICATION (PHÂN LOẠI LUẬT TĨNH 0-COST)
- **Module xử lý**: `soar/rule_engine.py` (class `RuleEngine`).
- **Input**: `NormalizedAlert`.
- **Logic**:
  1. Kiểm tra địa chỉ IP nguồn qua `is_private_or_allowlisted(ip)`: Nếu là dải loopback hoặc private RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), hạ mức độ nguy hiểm để tránh chặn nhầm.
  2. Quét chữ ký Regex:
     - `PATTERNS_KILL` (webshell, reverse shell) $\rightarrow$ Verdict `KILL`, Severity `CRITICAL`, Risk 95.
     - `PATTERNS_SQLI` / `LFI` / `CMDI` $\rightarrow$ Verdict `BLOCK`, Severity `HIGH`, Risk 85.
     - Cảnh báo chung $\rightarrow$ Verdict `MONITOR`, Severity `LOW`, Risk 40.
  3. Toàn bộ quá trình diễn ra chỉ trong vài micro-giây, không tiêu tốn token của LLM.
- **Output**: Đối tượng `RuleDecision` chứa `verdict`, `severity`, `risk_score`, `requires_approval`.
- **Database liên quan**: Không.
- **Trạng thái thực tế**: `TESTED` (kiểm chứng tại `tests/test_phase1_recommendation_pipeline.py`).

---

### BƯỚC 6: CONTEXT ENRICHMENT (TRÍCH XUẤT CHỈ SỐ BỐI CẢNH)
- **Module xử lý**: `soar/context_engine.py` (class `ContextEngine`).
- **Input**: `NormalizedAlert`.
- **Logic**:
  1. Trích xuất các thực thể trọng tâm: `ip`, `process`, `rule_id`.
  2. Kiểm tra chế độ vận hành: Nếu cấu hình tắt `live_traversal_enabled` hoặc đang chạy mock, chuyển sang trạng thái an toàn `MOCK_ONLY`.
  3. Nếu cho phép truy vấn sống: Khởi tạo các câu hỏi bối cảnh để gửi sang tầng Hybrid RAG.
- **Output**: Cấu trúc truy vấn bối cảnh.
- **Database liên quan**: Không.
- **Trạng thái thực tế**: `TESTED` (kiểm chứng tại `tests/test_phase2_context_engine.py`).

---

### BƯỚC 7: HYBRID RAG RETRIEVAL (TRUY XUẤT TRI THỨC LAI)
- **Module xử lý**: `soar/knowledge_retriever.py`, `graph_rag.py`, `base_rag.py`.
- **Input**: Các chỉ số định danh (`ip`, `rule_id`, `process`).
- **Logic**:
  1. **Nhánh Graph RAG**: Chạy truy vấn Cypher có tham số trên Neo4j AuraDB để lấy danh sách các kết nối mạng, các cổng liên quan và kỹ thuật MITRE ATT&CK. Nếu Neo4j offline, tự động kích hoạt `local_kb_fallback` (`WAF_ATTACK_MITRE_MAPPING`).
  2. **Nhánh Vector RAG**: Truy vấn ChromaDB với $k=2$ để lấy các đoạn văn bản lý thuyết an ninh tương đồng nhất.
  3. Đóng gói kết quả thành danh sách các đối tượng `ContextEvidence`.
- **Output**: Đối tượng `ContextResult` chứa danh sách bằng chứng và mã `evidence_ids`.
- **Database liên quan**: Neo4j AuraDB (Bolt protocol) và ChromaDB (`./chroma_db`).
- **Trạng thái thực tế**: `TESTED` (kiểm chứng tại `tests/test_phase2_knowledge_and_playbooks.py`).

---

### BƯỚC 8: AI ANALYST GROUNDED REASONING (LẬP LUẬN BẰNG CHỨNG)
- **Module xử lý**: `soar/ai_analyst.py` (class `AIAnalyst`).
- **Input**: `NormalizedAlert` và `ContextResult`.
- **Logic**:
  1. Nạp alert và context vào System Prompt đã được cấu hình chặt chẽ chống hallucination.
  2. Gửi request tới Google Gemini API (`models/gemini-3.5-flash`).
  3. Bóc tách JSON đầu ra, kiểm tra chéo các trích dẫn bằng chứng qua hàm `_filter_evidence_refs()`.
  4. Nếu ở chế độ Offline/Mất mạng: Tự động kích hoạt hàm `_build_offline_result()`.
- **Output**: Đối tượng `AnalystResult` với đầy đủ 17 trường chuẩn hóa.
- **Database liên quan**: Google Gemini API.
- **Trạng thái thực tế**: `TESTED` (kiểm chứng tại `tests/test_phase3_ai_analyst.py`).

---

### BƯỚC 9: RISK & FALSE POSITIVE ASSESSMENT (THẨM ĐỊNH RỦI RO & BÁO ĐỘNG GIẢ)
- **Module xử lý**: Tích hợp trong `soar/ai_analyst.py` và `soar/rule_engine.py`.
- **Input**: Kết quả phân tích sơ bộ và HTTP status code.
- **Logic**:
  1. So sánh mã HTTP phản hồi:
     - HTTP 403 (ModSecurity đã chặn): Giảm mức độ khẩn cấp xuống chế độ giám sát và ngăn chặn tiếp diễn.
     - HTTP 200 OK (Yêu cầu đã lọt qua WAF vào ứng dụng): Tăng mức độ nguy hiểm lên `CRITICAL`, cảnh báo nguy cơ rò rỉ dữ liệu hoặc chèn lệnh thành công.
  2. Đánh giá tính báo động giả trong trường `false_positive_assessment`: Kiểm tra xem payload có trùng với từ khóa tìm kiếm hợp lệ hay không.
- **Output**: Cấu trúc đánh giá False Positive hoàn chỉnh.
- **Database liên quan**: Không.
- **Trạng thái thực tế**: `TESTED`.

---

### BƯỚC 10: PLAYBOOK RECOMMENDATION & CASE CREATION (KỊCH BẢN & TẠO HỒ SƠ)
- **Module xử lý**: `soar/playbook_engine.py` và `soar/case_management.py`.
- **Input**: `NormalizedAlert`, `RuleDecision`, `AnalystResult`.
- **Logic**:
  1. `PlaybookEngine` tự động chọn kịch bản WAF Playbook tương ứng (ví dụ `WAF-001` cho SQLi) và chạy DAG 4 bước S1-S4 ở chế độ kiến nghị an toàn `AdvisoryActionHandler` (`executed: false`).
  2. `SOC1CaseManager` tự động tạo hồ sơ sự cố nội bộ với mã `CASE-{event_id}`.
  3. Tự động trích xuất các chỉ số xâm phạm (Observables/IOCs: IP, URL, Rule ID).
  4. Khởi tạo danh mục 6 nhiệm vụ điều tra chuẩn cho SOC L1 (`TSK-01` đến `TSK-06`).
- **Output**: `PlaybookExecutionResult` và `SOC1CaseResult`.
- **Database liên quan**: Không.
- **Trạng thái thực tế**: `TESTED` (kiểm chứng tại `tests/test_waf_playbooks.py`).

---

### BƯỚC 11: DASHBOARD BROADCAST & NOTIFICATION (PHÁT TÍN HIỆU RA GIAO DIỆN)
- **Module xử lý**: `soc_dashboard/server.py` (class `EventHub`).
- **Input**: Dữ liệu sự cố hoàn chỉnh từ Bước 10.
- **Logic**:
  1. Tạo sự kiện `new-alert` và `analysis-completed`.
  2. Đẩy gói tin JSON qua kênh WebSocket `/ws/events` tới toàn bộ các trình duyệt đang mở Dashboard.
  3. Dữ liệu đồng thời sẵn sàng được tải trên Streamlit Console (`soc_ui.py`) khi chuyên viên bấm Refresh hoặc nhận cảnh báo.
- **Output**: Giao diện SOC cập nhật số liệu KPI và hiển thị thẻ cảnh báo mới.
- **Database liên quan**: Không.
- **Trạng thái thực tế**: `TESTED`.

---

### BƯỚC 12: HUMAN REVIEW & DECISION (CHUYÊN VIÊN PHÊ DUYỆT)
- **Module xử lý**: `soar/approval_store.py` và `soc_dashboard/server.py` (endpoint `/api/v1/approvals/{id}/decision`).
- **Input**: Thao tác bấm nút của Chuyên viên SOC L1 trên Dashboard (`APPROVE` hoặc `REJECT`).
- **Logic**:
  1. Chuyên viên xem xét tóm tắt AI, radar MITRE và các IOCs.
  2. Nếu bấm `APPROVE`: Hệ thống ghi nhận quyết định đồng thuận với kiến nghị (ví dụ: xác nhận True Positive, phê duyệt lệnh chặn IP).
  3. Nếu bấm `REJECT`: Hệ thống ghi nhận quyết định bác bỏ kiến nghị (ví dụ: xác định là False Positive).
  4. Cập nhật trạng thái nhiệm vụ `TSK-05` và `TSK-06` trong hồ sơ Case thành `COMPLETED`.
- **Output**: Hồ sơ sự cố được thẩm định xong.
- **Database liên quan**: `ApprovalStore` (bộ nhớ) và cập nhật SQLite.
- **Trạng thái thực tế**: `TESTED`.

---

### BƯỚC 13: WORKFLOW STATE TRANSITION (CẬP NHẬT TRẠNG THÁI VÒNG ĐỜI)
- **Module xử lý**: `soar/workflow.py` (class `WorkflowStateMachine`).
- **Input**: Sự kiện phê duyệt từ Bước 12.
- **Logic**:
  1. Chuyển trạng thái từ `PENDING_APPROVAL` sang `APPROVED` hoặc `REJECTED`.
  2. Chuyển trạng thái tổng thể của sự cố sang `RESOLVED` (nếu đã xử lý xong) hoặc `DISMISSED` (nếu là báo động giả).
- **Output**: Chuỗi lịch sử chuyển đổi trạng thái (State History).
- **Database liên quan**: Không.
- **Trạng thái thực tế**: `TESTED`.

---

### BƯỚC 14: PERSISTENCE & IMMUTABLE AUDIT TRAIL (LƯU TRỮ VÀ KIỂM TOÁN)
- **Module xử lý**: `soar/recommendation/store.py` và `soar/audit.py`.
- **Input**: Toàn bộ dữ liệu sự cố, quyết định của Analyst và nhật ký chuyển trạng thái.
- **Logic**:
  1. `AuditTrail` ghi nhận bản ghi kiểm toán cuối cùng: ai phê duyệt, vào thời điểm nào, mã băm sự cố là gì.
  2. Mở kết nối SQLite ở chế độ **WAL Mode**.
  3. Thực thi câu lệnh `UPDATE recommendations SET status = ?, analyst_review_json = ?, updated_at = ? WHERE recommendation_id = ?`.
  4. Hoàn tất chu trình đóng sự cố (Case Closure).
- **Output**: Dữ liệu được lưu vĩnh viễn trên đĩa cứng, sẵn sàng cho việc tra cứu lịch sử hoặc thanh tra kiểm toán.
- **Database liên quan**: SQLite `data/recommendations.db`.
- **Trạng thái thực tế**: `TESTED` (kiểm chứng tại `tests/test_phase1_recommendation_pipeline.py`).

---

## 3. SỔ TAY VẬN HÀNH HỆ THỐNG (OPERATIONAL RUNBOOK)

### A. Quy trình Khởi động Hệ thống
Để vận hành toàn bộ nền tảng, thực hiện theo 2 bước:
1. **Khởi động API Gateway & Ingestion Server (Starlette)**:
   ```powershell
   python -m soc_dashboard.server
   ```
   *Dịch vụ lắng nghe tại: `http://127.0.0.1:8765`.*
2. **Khởi động Giao diện Điều khiển SOC Level 1 (Streamlit)**:
   ```powershell
   streamlit run soc_ui.py --server.port 8501
   ```
   *Giao diện mở tại: `http://localhost:8501`.*

### B. Cách Tiếp nhận và Bắn Cảnh báo Kiểm thử
- Sử dụng công cụ mô phỏng tích hợp sẵn:
  ```powershell
  python -m soar.simulator.wazuh_simulator --scenario sqli --url http://127.0.0.1:8765/api/webhook/wazuh
  ```
- Hoặc phát lại toàn bộ dataset thực tế:
  ```powershell
  python -m soar.dataset_loader --zip datatest.zip --limit 10
  ```

### C. Quy trình Xử lý Lỗi (Troubleshooting Flow)
1. **Lỗi Mất kết nối Neo4j AuraDB**:
   - Hệ thống tự động chuyển sang chế độ `local_kb_fallback` sử dụng từ điển `WAF_ATTACK_MITRE_MAPPING`.
   - Pipeline SOAR tiếp tục hoạt động bình thường mà không bị gián đoạn.
2. **Lỗi Quá hạn Quota hoặc Mất kết nối Gemini API**:
   - Hệ thống tự động kích hoạt `_build_offline_result()` điền đủ 17 trường JSON dựa trên Deterministic Rule Engine.
   - Trạng thái phân tích được đánh dấu là `OFFLINE_RULE_GROUNDED`.
3. **Lỗi Khóa Cơ sở dữ liệu SQLite**:
   - Nhờ đã kích hoạt chế độ `WAL (Write-Ahead Logging)` trong `RecommendationStore`, hệ thống cho phép đọc và ghi song song, loại bỏ triệt để lỗi `sqlite3.OperationalError: database is locked`.

### D. Quy trình Kết thúc một Incident (Case Closure Criteria)
Một sự cố an ninh được coi là hoàn tất chu trình khi đáp ứng đủ 3 điều kiện:
1. Đã có quyết định phê duyệt của Chuyên viên SOC L1 (`APPROVED` hoặc `REJECTED`).
2. Toàn bộ 6 nhiệm vụ điều tra (`TSK-01` đến `TSK-06`) trong hồ sơ Case đều ở trạng thái `COMPLETED`.
3. Trạng thái trong cơ sở dữ liệu `recommendations.db` được cập nhật thành `RESOLVED` kèm ghi chú quyết định (`decision_note`).
