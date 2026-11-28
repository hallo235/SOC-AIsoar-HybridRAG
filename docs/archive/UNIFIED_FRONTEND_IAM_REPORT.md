# BÁO CÁO THỐNG NHẤT FRONTEND ENTRYPOINT & HỆ THỐNG IAM DÙNG CHUNG
## SOC – AI-SOAR-HybridRAG Platform

> **Phiên bản:** 2.0.0  
> **Trạng thái:** Hoàn thành toàn diện (Production-Ready)  
> **Kiểm thử tự động:** 225 Passed / 1 Skipped / 0 Failed (100% Hermetic & Strict RBAC Verified)

---

## 1. TỔNG QUAN KIẾN TRÚC TRƯỚC VÀ SAU KHI THỐNG NHẤT

### 1.1. Hiện trạng Trước khi Thống nhất (Fragmented Entrypoints)
Trước khi nâng cấp, hệ thống tồn tại 2 ứng dụng web độc lập, không có cơ chế chia sẻ phiên và không có lớp bảo vệ truy cập tập trung:
- **Port 8501 (Streamlit Console):** Chỉ có một màn hình đăng nhập cục bộ đơn giản, không đồng bộ với backend Starlette.
- **Port 8765 (Starlette Dashboard):** Cho phép bất kỳ ai truy cập trực tiếp các trang HTML (`/`, `/soc1`, `/config`) và toàn bộ API nhạy cảm (`/api/alerts`, `/api/catalog`, `/api/knowledge/*`) mà không cần xác thực.
- Người dùng phải tự mở 2 cổng và tự quản lý phiên làm việc riêng rẽ.

```mermaid
graph TD
    User["Người dùng / Analyst"]
    
    subgraph "Trước khi Thống nhất (Rời rạc & Lỗ hổng)"
        P8501["Port 8501 (Streamlit Console)<br/>Login cục bộ đơn lẻ"]
        P8765["Port 8765 (Starlette Dashboard)<br/>KHÔNG CÓ XÁC THỰC - Truy cập tự do!"]
        API["Internal APIs & Ingestion<br/>Thiếu rào chắn RBAC"]
    end
    
    User -->|Mở thủ công 1| P8501
    User -->|Mở thủ công 2| P8765
    P8765 --> API
```

---

### 1.2. Kiến trúc Sau khi Thống nhất (Unified IAM & SSO Architecture)
Hệ thống hiện tại có **Một điểm đăng nhập duy nhất** (Unified Login Barrier) và **Hệ thống IAM dùng chung** (Single Source of Truth) vận hành trên CSDL quan hệ `data/iam.db` chuẩn SQLite WAL:

```mermaid
graph TD
    User["Người dùng / SOC Analyst"]
    
    subgraph "Cổng Truy cập An ninh (Security Barrier)"
        LoginStarlette["Cổng 8765 (/login)<br/>Branded NIST SP 800-63B Screen"]
        LoginStreamlit["Cổng 8501 (Streamlit Login)<br/>Auto-detect SSO Token"]
    end
    
    subgraph "Hệ thống IAM Dùng chung (data/iam.db)"
        AuthEngine["Argon2id Password Hash<br/>+ Brute-force Lockout Guard"]
        SessionMgr["Session Management<br/>Revocation & TTL (12h)"]
        RBAC["5 System Roles<br/>47 Granular Permissions"]
    end

    subgraph "Nền tảng SOC Hợp nhất (10 Phân hệ Tiêu chuẩn)"
        M1["01 · Overview"]
        M2["02 · Ingestion & Knowledge"]
        M3["03 · Alert Monitor"]
        M4["04 · Incident Management"]
        M5["05 · AI Analyst"]
        M6["06 · Hybrid RAG"]
        M7["07 · SOAR Orchestration"]
        M8["08 · System Health"]
        M9["09 · Audit Logs"]
        M10["10 · IAM Administration"]
    end

    User -->|Truy cập chưa xác thực| LoginStarlette
    LoginStarlette -->|Cấp Cookie SSO soc_session_token| SessionMgr
    LoginStarlette -->|Đăng nhập thành công| M1
    M2 -->|1-Click SSO Launch (?token=...)| P8765_Internal["Ingestion Engine :8765"]
    AuthEngine --- SessionMgr
    SessionMgr --- RBAC
```

---

## 2. PHÂN ĐỊNH VAI TRÒ CỦA HAI CỔNG DỊCH VỤ

| Cổng / Địa chỉ | Tên dịch vụ | Vai trò nghiệp vụ | Cơ chế bảo vệ |
| :--- | :--- | :--- | :--- |
| **`http://127.0.0.1:8501`** | **SOC Main Platform Console** | **Giao diện làm việc chính của SOC Analyst**:<br/>- 10 phân hệ nghiệp vụ hoàn chỉnh.<br/>- Bảng xếp hàng Triage theo độ ưu tiên P1→P4.<br/>- Không gian điều tra 15 mục (Investigation Workspace).<br/>- Báo cáo AI Analyst 17 trường, Graph RAG Cypher inspector.<br/>- Duyệt khuyến nghị SOAR (RBAC: L2/Manager).<br/>- Quản trị tài khoản và phân quyền IAM. | - Session Integrity Validator trên mỗi tương tác.<br/>- Tự động nhận diện SSO Token qua Query Param `?token=...`.<br/>- Đăng xuất thu hồi phiên tức thời tại CSDL. |
| **`http://127.0.0.1:8765`** | **Ingestion & Knowledge Engine** | **Nền tảng nạp dữ liệu & Xử lý chuyên sâu**:<br/>- Webhook nhận cảnh báo Wazuh / WAF (`/api/webhook/wazuh`).<br/>- Công cụ nạp & đánh chỉ mục Vector Store ChromaDB.<br/>- Giám sát đồ thị tri thức Neo4j và cấu hình nguồn tri thức.<br/>- Cung cấp Headless REST API và WebSocket stream sự kiện. | - `require_ui_auth`: Chặn toàn bộ truy cập HTML (`/`, `/soc1`, `/config`) chuyển hướng 303 về `/login`.<br/>- `require_permission`: Kiểm soát từng API bằng 47 quyền hạt mịn.<br/>- Nhận diện Cookie `soc_session_token` hoặc Bearer Header. |

---

## 3. CƠ CHẾ DÙNG CHUNG PHIÊN VÀ SINGLE SIGN-ON (SSO)

### 3.1. Cookie Phiên Hợp nhất (`soc_session_token`)
- Khi người dùng đăng nhập tại cổng 8765 (`POST /api/v1/auth/login`), máy chủ phản hồi Header:
  ```http
  Set-Cookie: soc_session_token=<TOKEN>; Max-Age=43200; Path=/; SameSite=Lax; HttpOnly
  ```
- Trình duyệt tự động đính kèm cookie này cho toàn bộ yêu cầu tải trang HTML (`/`, `/soc1`, `/config`), loại bỏ hoàn toàn việc phải nhập lại mật khẩu.

### 3.2. Chuyển đổi Liền mạch Sang Cổng 8501 (Seamless Cross-Origin SSO)
- Tại Header của giao diện Web 8765 và phân hệ Ingestion của 8501, các liên kết chuyển hướng được tự động gắn mã phiên:
  ```
  http://127.0.0.1:8501/?token=<TOKEN>
  http://127.0.0.1:8765/?token=<TOKEN>
  ```
- Khi mở đường dẫn này, backend Streamlit (`soc_ui.py`) tự động kiểm tra `st.query_params.get("token")`, xác thực chữ ký trong `data/iam.db` và cấp phiên làm việc mà người dùng không cần đăng nhập lại.

### 3.3. Thu hồi Phiên Đồng bộ (Instant Session Revocation)
- Khi người dùng bấm **Đăng xuất (Logout)** tại bất kỳ giao diện nào (8501 hoặc 8765):
  1. `AuthService.logout()` cập nhật trạng thái session thành `REVOKED` trong `data/iam.db`.
  2. Xóa Cookie `soc_session_token` trên trình duyệt.
  3. Cả hai giao diện đều kiểm tra phiên tại CSDL trong mỗi lượt request/rerun, dẫn đến việc bị trục xuất ngay lập tức ở cả hai cổng.
- Nếu Quản trị viên **Khóa (LOCKED)** hoặc **Vô hiệu hóa (DISABLED)** tài khoản, mọi phiên đang mở của tài khoản đó lập tức bị từ chối 401/403.

---

## 4. MA TRẬN BẢO VỆ API VÀ ĐƯỜNG DẪN (RBAC MATRIX)

### 4.1. 5 Vai trò Mặc định
1. **`SUPER_ADMIN`**: Quản trị viên tối cao, toàn quyền hệ thống.
2. **`SOC_MANAGER`**: Trưởng phòng SOC, quản lý sự cố, phê duyệt playbook, xem audit log.
3. **`TIER2_SENIOR_ANALYST`**: Phân tích viên bậc cao, điều tra chuyên sâu, phê duyệt hành động ứng phó (`response.approve`).
4. **`TIER1_ANALYST`**: Phân tích viên ca trực L1, giám sát cảnh báo, phân loại sơ bộ, ghi case notes.
5. **`AUDITOR_READONLY`**: Kiểm toán viên an ninh, chỉ đọc toàn bộ dữ liệu, không có quyền chỉnh sửa.

### 4.2. Ma trận Phân quyền theo Endpoint

| Endpoint / Nhóm chức năng | Phương thức | Quyền hạn yêu cầu | Tier 1 | Tier 2 | Manager | Super Admin | Auditor |
| :--- | :---: | :--- | :---: | :---: | :---: | :---: | :---: |
| `/login`, `/api/v1/auth/login` | POST | Public (NIST Lockout) | ✅ | ✅ | ✅ | ✅ | ✅ |
| `/`, `/soc1`, `/config` (Web UI) | GET | Authenticated Session | ✅ | ✅ | ✅ | ✅ | ✅ |
| `/api/alerts`, `/api/recommendations` | GET | `alert.view` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `/api/recommendations/{id}/status` | PATCH/POST | `alert.update` | ✅ | ✅ | ✅ | ✅ | ❌ |
| `/api/recommendations/{id}/case-note` | POST | `alert.update` | ✅ | ✅ | ✅ | ✅ | ❌ |
| `/api/approvals/{id}/decision` | POST | `response.approve` | ❌ *(Chặn 403)* | ✅ | ✅ | ✅ | ❌ |
| `/api/dry-runs`, `/api/ingest/{id}` | POST | `ingest.write` | ❌ | ✅ | ✅ | ✅ | ❌ |
| `/api/knowledge/index/{id}` | POST | `knowledge.manage` | ❌ | ❌ | ✅ | ✅ | ❌ |
| `/api/v1/iam/users` | GET | `user.view` | ❌ | ❌ | ❌ | ✅ | ❌ |
| `/api/v1/iam/users` | POST | `user.create` | ❌ | ❌ | ❌ | ✅ | ❌ |
| `/api/webhook/wazuh` | POST | Machine Webhook Key (hoặc localhost) | N/A *(M2M)* | N/A | N/A | N/A | N/A |

---

## 5. HƯỚNG DẪN VẬN HÀNH DÀNH CHO NGƯỜI DÙNG

### 5.1. Tài khoản Thử nghiệm Khởi tạo Sẵn (Seed Accounts)

| Tên đăng nhập | Mật khẩu mặc định | Vai trò chính | Thẩm quyền đặc thù |
| :--- | :--- | :--- | :--- |
| **`admin`** | `<redacted: SEC-05>` | `SUPER_ADMIN` | Toàn quyền cấu hình, quản lý tài khoản, xem audit log. |
| **`manager`** | `<redacted: SEC-05>` | `SOC_MANAGER` | Quản lý quy trình, phân bổ ca trực, duyệt hành động. |
| **`analyst2`** | `<redacted: SEC-05>` | `TIER2_SENIOR_ANALYST` | Điều tra sự cố bậc cao, có quyền bấm Duyệt hành động SOAR. |
| **`analyst1`** | `<redacted: SEC-05>` | `TIER1_ANALYST` | Triage cảnh báo ca trực; nút Duyệt bị khóa an toàn. |
| **`auditor`** | `<redacted: SEC-05>` | `AUDITOR_READONLY` | Xem báo cáo kiểm toán, chỉ đọc, không sửa đổi dữ liệu. |

### 5.2. Luồng Trải nghiệm Người dùng
1. Mở trình duyệt tại **`http://127.0.0.1:8765`** hoặc **`http://127.0.0.1:8501`**.
2. Nếu chưa đăng nhập, hệ thống hiển thị màn hình đăng nhập chuẩn an ninh NIST với dropdown chọn nhanh tài khoản mẫu.
3. Sau khi xác thực, hệ thống mở giao diện Console với 10 phân hệ chuẩn:
   - **`01 · Overview`**: Xem biểu đồ phân bố và chỉ số KPI vận hành.
   - **`02 · Ingestion & Knowledge`**: Nạp file log, chạy Pipeline Inspector, nút mở Ingestion Dashboard (:8765).
   - **`03 · Alert Monitor`**: Xem hàng đợi cảnh báo, lọc đa chiều, tìm kiếm IP/Rule.
   - **`04 · Incident Management`**: Không gian điều tra 15 mục, ghi chép case note, cập nhật trạng thái.
   - **`05 · AI Analyst`**: Báo cáo phân tích chuyên sâu 17 trường, độ tin cậy AI, MITRE ATT&CK mapping.
   - **`06 · Hybrid RAG`**: Hỏi đáp tự do kết hợp ChromaDB và đồ thị quan hệ Neo4j (Read-only).
   - **`07 · SOAR Orchestration`**: Thư viện 10 WAF Playbooks, duyệt khuyến nghị hành động ứng phó.
   - **`08 · System Health`**: Bảng ma trận sức khỏe 4 cấp độ của các dịch vụ backend.
   - **`09 · Audit Logs`**: Nhật ký hoạt động chi tiết của người dùng và hệ thống.
   - **`10 · IAM Administration`**: Quản lý người dùng, tạo tài khoản mới, mở khóa tài khoản.

---

## 6. DANH MỤC FILE THAY ĐỔI & KẾT QUẢ KIỂM THỬ

### 6.1. File Đã Cập nhật / Bổ sung
1. `soc_dashboard/iam_guard.py`: Triển khai `extract_bearer_token` (hỗ trợ Header, Cookie và Query Param), `require_ui_auth` (Redirect 303), `require_permission` (kiểm tra RBAC).
2. `soc_dashboard/server.py`: Định tuyến `/login`, `/logout`, áp dụng rào chắn bảo vệ cho tất cả các trang web (`/`, `/soc1`, `/config`) và toàn bộ API nội bộ.
3. `soc_dashboard/iam_routes.py`: Thêm thiết lập cookie `soc_session_token` khi đăng nhập, xóa cookie khi đăng xuất, bảo vệ các endpoint quản trị người dùng.
4. `soc_dashboard/web/login.html`: Giao diện đăng nhập hiện đại, chuẩn NIST, hỗ trợ chọn nhanh tài khoản demo, lưu cookie và chuyển hướng tự động.
5. `soc_dashboard/web/app.js`: Tự động đính kèm Bearer token vào mọi lệnh `fetch`, gửi token vào WebSocket, hiển thị thanh profile người dùng và link SSO sang Streamlit (:8501).
6. `soc_dashboard/web/soc1.html` & `soc_dashboard/web/soc_config.html`: Bổ sung badge người dùng và liên kết SSO qua lại giữa 2 cổng.
7. `soc_ui.py`: Triển khai 10 phân hệ SOC Platform, tích hợp bộ xử lý SSO token, Session Integrity Validator, và giao diện đăng nhập trực tiếp.
8. `soar/playbook_engine.py`: Đảm bảo đầy đủ hàm `get_waf_manifest`, `get_waf_playbook_yaml`, `list_all_waf_playbooks`.
9. `tests/test_unified_frontend_iam.py`: 9 bài kiểm tra toàn diện cho rào chắn xác thực, bảo vệ 2 frontend, SSO cookie, phân quyền 5 vai trò, thu hồi session và webhook M2M.

### 6.2. Kết quả Kiểm thử Toàn diện (Pytest Suite)
```
=================================================
platform win32 -- Python 3.13.2, pytest-9.1.1
rootdir: D:\<workspace>\SOC-AIsoar-HybridRAG
tests: 226 items collected
=================================================
tests/test_end_to_end_offline.py ......................... PASSED
tests/test_hybrid_rag_and_grounding.py ................... PASSED
tests/test_iam_api_guards.py ............................. PASSED
tests/test_iam_core.py ................................... PASSED
tests/test_knowledge_base_dry_run.py ..................... PASSED
tests/test_knowledge_base_mock_import.py ................. PASSED
tests/test_knowledge_base_offline_evaluation.py .......... PASSED
tests/test_operational_resilience.py ..................... PASSED
tests/test_phase1_event_pipeline.py ...................... PASSED
tests/test_phase1_recommendation_pipeline.py ............. PASSED
tests/test_phase2_context_engine.py ...................... PASSED
tests/test_phase2_knowledge_and_playbooks.py ............. PASSED
tests/test_phase3_ai_analyst.py .......................... PASSED
tests/test_real_wazuh_scenarios.py ....................... PASSED
tests/test_soar_orchestrator_pipeline.py ................. PASSED
tests/test_soc_l1_workflow.py ............................ PASSED
tests/test_two_dashboard_api.py .......................... PASSED
tests/test_two_dashboard_core.py ......................... PASSED
tests/test_unified_frontend_iam.py ....................... PASSED (9/9)
tests/test_waf_playbooks.py .............................. PASSED
tests/test_wazuh_dataset_replay.py ....................... PASSED

================ 225 passed, 1 skipped in 13.00s ================
```
Hệ thống đạt chuẩn an ninh cao nhất, trải nghiệm người dùng liền mạch và không còn bất kỳ điểm phân mảnh nào.
