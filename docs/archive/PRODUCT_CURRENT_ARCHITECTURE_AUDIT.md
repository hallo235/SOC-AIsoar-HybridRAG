# 📋 BÁO CÁO KIỂM TOÁN KIẾN TRÚC HIỆN TẠI (PRODUCT CURRENT ARCHITECTURE AUDIT)
## Nền tảng: SOC – AI-SOAR-HybridRAG
**Phiên bản kiểm toán**: `2.1.0-clean` | **Thời điểm**: 2026-11-07  
**Phạm vi**: Toàn bộ Repository `SOC-AIsoar-HybridRAG`

---

## 1. TỔNG QUAN REPOSITORY VÀ ĐẶC TẢ SẢN PHẨM

* **Tên định danh sản phẩm**: `SOC-AIsoar-HybridRAG`
* **Định hướng sản phẩm**: Nền tảng Điều phối, Tự động hóa & Phản ứng Sự cố An ninh Mạng Thông minh (Intelligent Security Orchestration & Investigation Platform).
* **Vị thế kiến trúc**: Lớp AI-SOAR độc lập về logic nghiệp vụ, nằm trên tầng thu thập viễn thám an ninh (Wazuh, WAF, Windows EDR, Endpoint agents). Hệ thống tiếp nhận telemetry từ nhiều nguồn, chuẩn hóa, khử trùng lặp, làm giàu ngữ cảnh qua Hybrid RAG (Đồ thị tri thức Neo4j + Vector ChromaDB), đưa ra phân tích 17 trường bởi AI Analyst, khởi tạo Case L1 và kích hoạt Playbook WAF có kiểm soát Human-in-the-Loop.

```mermaid
flowchart LR
    subgraph SENSORS["Nguồn Dữ liệu (Infrastructure)"]
        WZ["Wazuh / ModSecurity"]
        WAF["Edge WAF"]
        EDR["Endpoint EDR"]
    end

    subgraph INGEST["Ingestion & Gateway (:8765)"]
        WH["Starlette Webhook Ingest"]
        FLT["Level >= 7 Filter"]
        DEDUP["SHA-256 Deduplication"]
    end

    subgraph SOAR_CORE["SOAR Engine & Hybrid RAG"]
        ORCH["SOAR Orchestrator"]
        KB_GRAPH[("Neo4j Knowledge Graph")]
        KB_VEC[("ChromaDB Vector Store")]
        AI["AI Analyst (Gemini / Fallback)"]
        PB["Playbook Engine (WAF-001..010)"]
        CM["Native Case Management"]
    end

    subgraph GOV["Governance & UI (:8501 / :8765)"]
        AUDIT[("Audit Trail (SHA-256)")]
        DB[("SQLite WAL: recommendations.db")]
        ST_UI["Streamlit SOC Console"]
        KANBAN["Starlette Kanban Web"]
    end

    SENSORS --> WH --> FLT --> DEDUP --> ORCH
    ORCH <--> KB_GRAPH
    ORCH <--> KB_VEC
    ORCH --> AI
    ORCH --> PB
    ORCH --> CM
    ORCH --> AUDIT
    ORCH --> DB
    DB --> ST_UI
    ORCH -.->|WebSocket| ST_UI
    ORCH -.->|WebSocket| KANBAN
```

---

## 2. KIỂM TOÁN TẦNG CƠ SỞ DỮ LIỆU HIỆN CÓ

| Loại lưu trữ | Công nghệ hiện tại | File / URI | Mục đích sử dụng | Đánh giá hiện trạng |
| :--- | :--- | :--- | :--- | :--- |
| **Relational DB** | SQLite 3 (WAL mode) | `data/recommendations.db` | Lưu trữ Alert recommendations, Approval requests, Case Notes, Case Tasks, Audit logs | Hoạt động tốt chống lock file, tuy nhiên chưa có bảng cho IAM Users, Roles, Permissions, Sessions. |
| **Knowledge Graph** | Neo4j Community / AuraDB | `neo4j+s://<neo4j-host-redacted>` | Network topology (Host, Process, IPAddress, Port, NetworkConnection, PortBind) | Kết nối qua driver Bolt (:7687). Chỉ lưu tri thức đồ thị mạng, không lưu thông tin IAM. |
| **Vector DB** | ChromaDB (Local SQLite) | `./chroma_db/chroma.sqlite3` | Lưu embeddings tri thức bảo mật ATT&CK, Sigma, WAF | Truy vấn cosine similarity semantic. Độc lập với dữ liệu nhạy cảm. |
| **Cấu hình động** | JSON Schema | `data/soar_config.json` | Cấu hình ngưỡng rule, model AI, an toàn vận hành | Đọc ghi dạng file config cục bộ. |

---

## 3. KIỂM TOÁN HIỆN TRẠNG XÁC THỰC & PHÂN QUYỀN (IAM GAP AUDIT)

> [!WARNING] **Phát hiện kiểm toán then chốt**:
> Dự án hiện tại **HOÀN TOÀN CHƯA CÓ HỆ THỐNG QUẢN LÝ DANH TÍNH VÀ PHÂN QUYỀN (IAM)**.

1. **Giao diện Streamlit (`soc_ui.py`)**:
   * Không có màn hình đăng nhập (Login/Logout).
   * Mọi người dùng mở port `:8501` đều lập tức truy cập được toàn bộ 5 tab với đầy đủ quyền hạn tối cao (xem alert nhạy cảm, bấm nút mô phỏng chặn IP, thay đổi trạng thái case, tải log lên ChromaDB).
   * Không có phân biệt vai trò giữa Analyst L1, Analyst L2, SOC Admin, Super Admin, hay Auditor.

2. **Cổng API Starlette (`soc_dashboard/server.py`)**:
   * Chỉ có kiểm tra cục bộ sơ sài `_require_local(request)`: kiểm tra xem IP gọi đến có phải `127.0.0.1`, `::1` hoặc `testclient` hay không.
   * Hoàn toàn không có cơ chế JWT, Token Header, hay Session Token để định danh người dùng gọi API.
   * Bất kỳ script hoặc tiến trình nào trong mạng nội bộ localhost đều có thể gọi các API quản trị `/api/v1/recommendations/{id}/status`, `/api/v1/approvals/{id}/decision`, v.v. mà không bị kiểm soát quyền (RBAC).

3. **Machine-to-Machine Webhook Ingestion (`/api/webhook/wazuh`)**:
   * Dùng chung cơ chế kiểm tra `_require_local(request)`, chưa có API Key hoặc Secret HMAC riêng cho sensor Wazuh/WAF.

---

## 4. KIỂM TOÁN CÁC ĐẦU MÚT VẬN HÀNH (ENTRYPOINTS & ROUTES)

### 4.1. Entrypoint Web & UI:
* `soc_ui.py`: Streamlit Dashboard chính (Port 8501) - 5 tabs:
  1. `📊 Alert Overview & KPI Metrics`
  2. `🚨 Alert Management`
  3. `🔍 Alert Deep-Dive & AI Analyst`
  4. `🛡️ WAF Playbook Center`
  5. `💬 Hybrid Graph RAG Investigation & Log Ingestion`
* `app.py`: Streamlit Chat điều tra đồ thị tri thức (Port 8501 phụ).
* `soc_dashboard/web/`: Giao diện Kanban tĩnh Vanilla JS/CSS (Port 8765 `/soc1`).

### 4.2. Entrypoint Backend & API (Starlette Port 8765):
* **Hệ thống & Tri thức**:
  * `GET /api/health` - Trạng thái hệ thống
  * `GET /api/catalog` - Danh mục nguồn tri thức
  * `POST /api/dry-runs` - Chạy thử nghiệm parsing log
  * `GET /api/graph/status`, `POST /api/graph/check-live` - Neo4j status
* **Ingestion Webhook**:
  * `POST /api/webhook/wazuh`, `POST /api/alerts` - Tiếp nhận alert từ Wazuh/WAF
  * `POST /api/v1/alerts/simulate` - Giả lập alert
* **SOAR Management**:
  * `GET /api/v1/recommendations`, `GET /api/v1/recommendations/{id}`
  * `POST/PATCH /api/v1/recommendations/{id}/status`
  * `POST /api/v1/recommendations/{id}/case-note`
  * `POST /api/v1/recommendations/{id}/case-task`
  * `POST /api/v1/approvals/{id}/decision`
  * `GET /api/v1/playbooks/waf`, `GET /api/v1/playbooks/waf/{id}`
  * `GET /api/soar/config`, `POST/PUT /api/soar/config`
  * `WebSocket /ws/events` - Kênh đẩy sự kiện thời gian thực

---

## 5. KIỂM TOÁN TẦNG SOAR CORE & INGESTION PIPELINE

1. **Chu trình 9 bước vòng đời**:
   `RECEIVED` $\rightarrow$ `NORMALIZED` $\rightarrow$ `ENRICHED` $\rightarrow$ `ANALYZING` $\rightarrow$ `ANALYZED` $\rightarrow$ `RECOMMENDED` $\rightarrow$ `IN_PROGRESS` $\rightarrow$ `RESOLVED` / `FAILED`.
2. **Khử trùng lặp**:
   Băm SHA-256 canonical alert fingerprint, lọc theo sliding window 300 giây và ngưỡng `level >= 7`. Hoàn toàn độc lập và không phụ thuộc file upload.
3. **AI Analyst**:
   Lược đồ 17 trường chuẩn (`AnalystResult`), hỗ trợ Gemini 3.5 Flash và cơ chế Deterministic Rule-Grounded Fallback khi offline.
4. **WAF Playbooks (10 kịch bản YAML)**:
   Chuẩn 16 mục tiêu chuẩn, chạy an toàn ở chế độ `ADVISORY_GUARD_ACTIVE` (`executed: false`), chỉ tạo kiến nghị chờ con người phê duyệt.
5. **Bộ kiểm thử tự động**:
   15 test suites với 106 bài kiểm thử, tỷ lệ đạt **100% Pass** (105 Passed, 1 Skipped có chủ đích).

---

## 6. KẾT LUẬN & ĐỀ XUẤT CHO CÁC MISSION TIẾP THEO

1. **Bảo toàn lõi SOAR & RAG**: Giữ nguyên toàn bộ 106 bài kiểm thử hiện có của SOAR, Rule Engine, Playbooks và Graph RAG, không làm đứt gãy luồng xử lý sự cố.
2. **Triển khai kiến trúc IAM đồng nhất (Unified IAM Subsystem)**:
   * **Cơ sở dữ liệu**: Dùng Relational DB (SQLAlchemy) làm Source of Truth cho IAM (Users, Roles, Permissions, UserRoles, RolePermissions, Sessions, IAM Audit Logs).
   * **Mã hóa mật khẩu**: Sử dụng chuẩn công nghiệp hiện đại **Argon2id**.
   * **Mô hình phân quyền**: **Hybrid RBAC** với 5 vai trò mặc định (`Super Admin`, `SOC Admin`, `SOC Analyst L2`, `SOC Analyst L1`, `Auditor / Viewer`) cùng Permission Catalog phân tách rành mạch.
   * **Backend Enforcement**: Tích hợp Auth Guard vào Starlette middleware / endpoints và Streamlit authentication gate.
   * **M2M Authentication**: Cung cấp API Key / Header secret riêng cho Webhook Wazuh, tách biệt hoàn toàn với tài khoản Analyst.
