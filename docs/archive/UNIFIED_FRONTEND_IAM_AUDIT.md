# 🔍 BÁO CÁO KIỂM TOÁN HIỆN TRẠNG 2 FRONTEND & HỆ THỐNG IAM (MISSION 1 AUDIT)
## Dự án: SOC – AI-SOAR-HybridRAG
**Ngày thực hiện:** 07/11/2026  
**Mục tiêu:** Khảo sát toàn diện 2 cổng frontend 8501 và 8765, kiến trúc backend, cơ chế session, lỗ hổng truy cập trực tiếp và xây dựng phương án hợp nhất.

---

## 1. BẢNG SO SÁNH HIỆN TRẠNG 2 FRONTEND

| Tiêu chí | Cổng 8501 (SOC L1 Console) | Cổng 8765 (Ingestion & Knowledge Dashboard) |
| :--- | :--- | :--- |
| **File khởi chạy** | `soc_ui.py` | `soc_dashboard/server.py` |
| **Lệnh thực thi** | `streamlit run soc_ui.py --server.port 8501` | `python -m soc_dashboard.server` |
| **Framework** | **Streamlit** (Python Reactive / Tornado / WebSockets) | **Starlette** (ASGI Framework) + HTML5 / CSS3 / Vanilla JS |
| **Giao diện & Template** | Sinh động bằng Streamlit widgets, DataFrame, KPI strip, markdown tabs | Tĩnh (`soc_dashboard/web/index.html`, `soc1.html`, `soc_config.html`, `app.js`) |
| **Backend sử dụng** | Trực tiếp gọi Python ORM/Stores (`RecommendationStore`, `SOAROrchestrator`, `AuthService`, `RBACService`) | Starlette REST API endpoints (`/api/*`, `/api/v1/*`) + WebSockets (`/ws/events`) |
| **Trách nhiệm chính** | Phân tích cảnh báo L1, điều tra chi tiết (15 mục), playbook WAF, hỏi đáp Knowledge Q&A, quản lý tài khoản IAM | Tiếp nhận dataset Wazuh (datatest.zip), chạy Dry-run kiểm tra mapping, xem Live Neo4j topology, chỉnh sửa config SOAR |
| **Cơ chế Auth hiện tại** | Lưu trong `st.session_state` (chỉ cục bộ trên tab Streamlit hiện tại) | Yêu cầu header `Authorization: Bearer <token>` trên một số API v1; **chưa bảo vệ các trang HTML** |
| **Lỗ hổng truy cập** | Nếu truy cập trực tiếp sẽ hiện form đăng nhập Streamlit, nhưng chưa đồng bộ với 8765 | **Bất kỳ ai mở `http://127.0.0.1:8765/` đều vào được giao diện Ingestion mà không cần đăng nhập!** |

---

## 2. KIỂM TOÁN CHI TIẾT CÁC ENDPOINTS VÀ FILE TĨNH TRÊN PORT 8765

### 2.1. Các Trang Giao diện HTML (Hiện chưa có Auth Barrier):
1. `GET /` -> Trả về `soc_dashboard/web/index.html` (Ingestion & Knowledge Base).
2. `GET /soc1` hoặc `/soc1.html` -> Trả về `soc_dashboard/web/soc1.html` (SOC1 Analyst Board).
3. `GET /config` hoặc `/soc_config.html` -> Trả về `soc_dashboard/web/soc_config.html` (Cấu hình SOAR).
4. `GET /styles.css`, `GET /app.js` -> Tệp tài nguyên frontend.

### 2.2. Các Nhóm API trên Backend Starlette:
- **Nhóm Public:** `GET /api/health`
- **Nhóm M2M Webhook Ingestion:** `POST /api/webhook/wazuh`, `POST /api/alerts` (Bảo vệ bởi `X-SOC-Webhook-Key` hoặc `X-SOAR-Webhook-Token`).
- **Nhóm Quản trị IAM:** `POST /api/v1/auth/login`, `POST /api/v1/auth/logout`, `GET /api/v1/auth/me`, `POST /api/v1/auth/change-password`, `/api/v1/iam/*` (Bảo vệ bởi Bearer token).
- **Nhóm Ingestion & Tri thức (Chưa có Auth Cookie/Session bắt buộc khi gọi từ Web HTML):**
  - `GET /api/catalog`
  - `POST /api/dry-runs`
  - `POST /api/ingest/{run_id}`
  - `GET /api/graph/status`
  - `POST /api/graph/check-live`
  - `GET, PUT /api/knowledge/config`
  - `GET /api/knowledge/sources`
  - `POST /api/knowledge/dry-run`
  - `POST /api/knowledge/retrieval-test`
- **Nhóm SOAR & Playbooks:**
  - `GET /api/v1/recommendations`
  - `PATCH /api/v1/recommendations/{id}/status`
  - `POST /api/v1/approvals/{id}/decision`
  - `GET /api/v1/playbooks/waf`
  - `GET /api/soar/config`, `POST /api/soar/config`
- **Nhóm WebSocket Stream:** `WebSocket /ws/events`

---

## 3. CƠ CHẾ SESSION & AUTHENTICATION HIỆN CÓ

1. **Database Source of Truth:**
   - Cơ sở dữ liệu quan hệ SQLite WAL đặt tại `data/iam.db` (hỗ trợ PostgreSQL qua `IAM_DATABASE_URL`).
   - Mật khẩu băm bằng thuật toán Argon2id chuẩn NIST SP 800-63B.
   - Phiên làm việc (Session) lưu trữ mã băm SHA-256 (`token_hash`) của Bearer token ngẫu nhiên 256-bit CSPRNG.
   - Timeout: 30 phút nhàn rỗi (idle timeout) và 12 giờ tuyệt đối (absolute timeout).
   - Tuyệt đối không lưu mật khẩu hoặc session trong Neo4j hoặc ChromaDB.

2. **Gốc rễ sự thiếu đồng bộ giữa 2 frontend:**
   - Port 8501 (Streamlit) duy trì trạng thái đăng nhập trong `st.session_state` (bộ nhớ process/session của Streamlit).
   - Port 8765 (Starlette) phục vụ tệp HTML tĩnh với JavaScript (`app.js`) dùng `fetch()` không có header `Authorization` hay Cookie session.
   - Khi người dùng đăng nhập ở cổng 8501, trình duyệt không gửi thông tin sang cổng 8765 vì 2 ứng dụng chưa dùng chung cơ chế **Cookie SSO (Single Sign-On)**.
   - Cổng 8765 chỉ kiểm tra `_require_local(request)` (kiểm tra IP 127.0.0.1) mà **chưa kiểm tra session người dùng** đối với các trang HTML và API Ingestion.

---

## 4. KẾT LUẬN & ĐỀ XUẤT PHƯƠNG ÁN HỢP NHẤT (UNIFICATION STRATEGY)

Để đáp ứng đầy đủ yêu cầu của Mission 2, 3, 4, 5 mà không làm gián đoạn bất kỳ chức năng nào:

1. **Chia sẻ Phiên Toàn diện qua Cookie SSO (`soc_session_token`):**
   - Khi người dùng đăng nhập (ở bất kỳ đâu hoặc qua Unified Login Screen), hệ thống cấp một cookie `soc_session_token` (Path=/, SameSite=Lax, HttpOnly=False để JS đọc được hoặc HttpOnly=True với Auth Endpoint).
   - Cả 2 cổng đều chạy trên cùng Hostname `127.0.0.1`, do đó cookie này được trình duyệt tự động gửi kèm đến cả cổng 8765 lẫn các yêu cầu nội bộ!
   - Starlette `iam_guard.py` được mở rộng để chấp nhận token từ 3 nguồn: (1) Header `Authorization: Bearer <token>`, (2) Cookie `soc_session_token`, (3) Query Param `?token=<token>`.

2. **Khóa Toàn bộ HTML và API trên Cổng 8765 nếu chưa Đăng nhập:**
   - Tạo trang Đăng nhập Tập trung `soc_dashboard/web/login.html` phục vụ tại `GET /login`.
   - Mọi truy cập vào `/`, `/soc1`, `/config`, `/index.html` nếu không có cookie/token hợp lệ trong `data/iam.db` sẽ bị chuyển hướng ngay lập tức (Redirect 303) về `/login?next=...`.
   - `app.js` được cập nhật để tự động đính kèm Bearer token từ cookie/localStorage vào tất cả các lời gọi `fetch()`.

3. **Tích hợp Điểm Truy cập Thống nhất (Unified Portal Navigation & SSO Bridge):**
   - Xây dựng thanh điều hướng thống nhất 10 nhóm chức năng trên giao diện:
     1. Overview (Tổng quan SOC)
     2. Ingestion & Knowledge (Nạp dữ liệu & Tri thức)
     3. Alert Monitor (Theo dõi cảnh báo)
     4. Incident Management (Quản lý ca sự cố)
     5. AI Analyst (Điều tra chuyên sâu AI)
     6. Hybrid RAG (Truy vấn GraphRAG & Vector)
     7. SOAR Orchestration (Playbooks & Phê duyệt)
     8. System Health (Trạng thái hệ thống)
     9. Audit Logs (Nhật ký hoạt động & IAM)
     10. IAM Administration (Quản lý tài khoản & phân quyền)
   - Cung cấp liên kết SSO mượt mà giữa Ingestion Dashboard và Streamlit Console (truyền token an toàn, Streamlit tự nhận diện danh tính và bỏ qua màn hình đăng nhập lặp lại).
   - Nếu đăng xuất (Logout) ở bất kỳ đâu -> Thu hồi session trong `data/iam.db` -> Cả 2 cổng đều lập tức mất quyền truy cập.
