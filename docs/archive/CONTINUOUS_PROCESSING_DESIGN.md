# 🔄 THIẾT KẾ XỬ LÝ SỰ KIỆN LIÊN TỤC (CONTINUOUS PROCESSING DESIGN)
## Dự án: SOC – AI-SOAR-HybridRAG
**Kiến trúc**: Non-blocking Asynchronous Telemetry Ingestion Pipeline

---

## 1. MỤC TIÊU & YÊU CẦU VẬN HÀNH

Hệ thống được thiết kế để tiếp nhận và xử lý liên tục các luồng sự kiện an ninh từ nhiều nguồn telemetry mà **không phụ thuộc vào việc người dùng tải tệp (file upload) thủ công**:

1. **Continuous Telemetry Stream**: Tiếp nhận HTTP POST từ Wazuh Manager, Cloud/Edge WAF, Windows Sysmon/EDR theo thời gian thực tại Port `8765`.
2. **Correlation & Traceability**: Mỗi sự kiện được gán cặp khóa định danh duy nhất:
   * `alert_id` / `event_id`: Định danh sự kiện nguyên bản.
   * `trace_id` / `correlation_id`: Định danh chuỗi ngữ cảnh xuyên suốt từ Ingestion đến khi đóng Case.
3. **Idempotency & Deduplication**: Khử trùng lặp tự động bằng thuật toán băm SHA-256 canonical trong khung thời gian trượt (sliding window 300 giây). Nếu cùng một sự kiện gửi lặp lại trong 300s, hệ thống phát hiện và không tạo Case trùng lặp.
4. **Resilience & Fault Tolerance**:
   * Nếu Neo4j hoặc ChromaDB tạm thời ngoại tuyến $\rightarrow$ Tự động chuyển tiếp sang Local Knowledge Base Fallback mà không làm sập pipeline.
   * Nếu Gemini LLM gặp lỗi hoặc timeout $\rightarrow$ Tự động kích hoạt bộ suy luận tất định `Deterministic Rule-Grounded Fallback Engine`.
   * Nếu cơ sở dữ liệu bị bận $\rightarrow$ Chế độ SQLite WAL mode đảm bảo các tiến trình đọc/ghi song song không bị xung đột khóa tệp.

---

## 2. CHU TRÌNH VẬN HÀNH 14 BƯỚC CỦA SỰ KIỆN (EVENT RUNTIME FLOW)

```mermaid
sequenceDiagram
    autonumber
    participant SRC as Telemetry Source (Wazuh/WAF)
    participant GW as Starlette Ingestion Gateway (:8765)
    participant FLT as Ingestion Filter & Dedup
    participant ORCH as SOAR Orchestrator
    participant CTX as Context Engine & Fusion
    participant RAG as Hybrid RAG (Neo4j + Chroma)
    participant AI as AI Analyst (Gemini / Fallback)
    participant CM as Native Case Manager
    participant PB as Playbook Engine (WAF-001..010)
    participant HITL as Approval Store
    participant DB as Relational Store (SQLite/PostgreSQL)
    participant WS as WebSocket Stream (/ws/events)

    SRC->>GW: 1. HTTP POST /api/webhook/wazuh (Telemetry JSON + Key Auth)
    GW->>FLT: 2. Validate Schema & Extract Fields
    FLT->>FLT: 3. Filter Rule Level >= 7
    FLT->>FLT: 4. SHA-256 Canonical Fingerprint Dedup (300s Cache)
    FLT->>ORCH: 5. Handover NormalizedAlert
    ORCH->>CTX: 6. Request Context & Cross-Source Correlation
    CTX->>RAG: 7. Query Neo4j Topology & ChromaDB Vectors
    RAG-->>CTX: 8. Return Verified Context & Evidence
    ORCH->>AI: 9. Prompt AI Analyst with Evidence & Alert
    AI-->>ORCH: 10. Return 17-Field AnalystResult (Grounded)
    ORCH->>CM: 11. Create/Update CASE-<ID> & 6 Tasks
    ORCH->>PB: 12. Evaluate DAG Playbook & Advisory Actions (executed: false)
    ORCH->>HITL: 13. Create Approval Request (appr-<id>) if critical
    ORCH->>DB: 14. Persist Case, Rec & Audit Trail (WAL Mode)
    ORCH->>WS: 15. Broadcast Event to Realtime SOC Console
```

---

## 3. PHÂN ĐỊNH MÔI TRƯỜNG DỮ LIỆU

1. **Dữ liệu tĩnh (`datatest.zip`)**:
   * Chỉ phục vụ việc kiểm thử hồi quy có kiểm soát (Controlled Regression Testing) và chạy unit tests trong môi trường CI/CD khép kín.
   * Tuyệt đối không sử dụng làm bằng chứng tuyên bố hệ thống đã sẵn sàng cho live production.
2. **Dữ liệu phát sinh mô phỏng (`wazuh_simulator.py`)**:
   * Phục vụ kiểm thử tích hợp luồng đầu cuối (Streaming E2E Test) trên mạng nội bộ.
3. **Dữ liệu hạ tầng thực tế (Live Infrastructure)**:
   * Được kết nối thông qua Wazuh Webhook và cấu hình biến môi trường `.env`.
   * Cần có báo cáo kiểm tra độc lập (Live Infrastructure Validation Report) để xác nhận kết nối thành công.
