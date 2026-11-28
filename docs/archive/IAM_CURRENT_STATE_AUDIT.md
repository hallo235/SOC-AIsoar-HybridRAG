# 🔍 KIỂM TOÁN HIỆN TRẠNG QUẢN TRỊ DANH TÍNH (IAM CURRENT STATE AUDIT)
## Dự án: SOC – AI-SOAR-HybridRAG
**Thời điểm**: 2026-11-07 | **Tiêu chuẩn**: NIST SP 800-63B / OWASP ASVS 4.0

---

## 1. ĐÁNH GIÁ THỰC TRẠNG TRƯỚC KHI TRIỂN KHAI

Trước khi triển khai Phase IAM, toàn bộ repository `SOC-AIsoar-HybridRAG` ở trạng thái:

1. **Xác thực Người dùng (Authentication)**:
   * **Streamlit UI (`soc_ui.py`)**: `0%` - Không có màn hình đăng nhập, không có tài khoản, ai mở cổng `8501` đều có toàn quyền thao tác.
   * **Starlette API (`soc_dashboard/server.py`)**: `0%` - Không yêu cầu Bearer token hoặc Session cookie; chỉ kiểm tra `_require_local(request)` (kiểm tra IP nguồn có phải localhost).
2. **Phân quyền Truy cập (Authorization & RBAC)**:
   * Không có bảng phân quyền, không có vai trò Analyst L1, L2, Admin, Viewer.
   * Mọi hành động can thiệp (mô phỏng chặn IP, chuyển trạng thái case, tạo ghi chú) được thực hiện ẩn danh hoặc gán cứng nhãn `reviewed_by="SOC1 Analyst"`.
3. **Cơ sở dữ liệu Danh tính (Identity Store)**:
   * Không có bảng `users`, `roles`, `permissions`, `sessions` trong bất kỳ cơ sở dữ liệu nào (`recommendations.db`, `Neo4j`, `ChromaDB`).
4. **Quản lý Phiên (Session Management)**:
   * Hoàn toàn vắng bóng; không có timeout, không thể thu hồi phiên (revoke session).
5. **Nhật ký Kiểm toán Quản trị (IAM Audit Trail)**:
   * Đã có bảng `audit_log` cho sự kiện SOAR, nhưng chưa có nhật ký cho các hành động quản trị (đăng nhập, đổi mật khẩu, gán quyền, khóa tài khoản).

---

## 2. KẾ HOẠCH HÀNH ĐỘNG KHẮC PHỤC

* Xây dựng module IAM độc lập và mạnh mẽ tại [`soar/iam/`](file:///d:/<workspace>/SOC-AIsoar-HybridRAG/soar/iam).
* Sử dụng SQLAlchemy ORM kết nối tới Cơ sở dữ liệu Quan hệ (`data/iam.db` hoặc PostgreSQL).
* Áp dụng mã hóa mật khẩu tối tân **Argon2id**.
* Xây dựng **Hybrid RBAC** với 5 vai trò mặc định và danh mục hơn 40 quyền hạn chi tiết.
* Tích hợp Authentication Gate cho Streamlit và Auth Guard Middleware cho Starlette API.
