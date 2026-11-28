# 🛡️ THIẾT KẾ BẢO MẬT HỆ THỐNG IAM (IAM SECURITY DESIGN)
## Dự án: SOC – AI-SOAR-HybridRAG
**Tiêu chuẩn**: NIST SP 800-63B / OWASP Top 10 (2021) / CIS Benchmarks

---

## 1. CÁC BIỆN PHÁP KIỂM SOÁT BẢO MẬT (SECURITY CONTROLS)

1. **Thuật toán Băm Mật khẩu Argon2id**:
   * Không lưu plaintext password dưới bất kỳ hình thức nào.
   * Tham số: $64 \text{ MB memory}$, $3 \text{ iterations}$, $4 \text{ parallelism}$.
2. **Cơ chế Chống Tấn công Dò quét (Brute-Force Protection)**:
   * **Ngưỡng khóa**: Nếu đăng nhập sai quá $5$ lần liên tiếp trong $15$ phút $\rightarrow$ Khóa tài khoản tạm thời $15$ phút (`locked_until`).
   * **Thông báo lỗi chung (Generic Login Error)**: Hệ thống luôn phản hồi `"Tên đăng nhập hoặc mật khẩu không chính xác"` để chống tấn công phân tích người dùng (User Enumeration).
3. **Quản lý Vòng đời Phiên làm việc (Session Lifecycle)**:
   * **Mã phiên (Session Token)**: Chuỗi ngẫu nhiên 256-bit tạo bởi CSPRNG (`secrets.token_urlsafe(32)`).
   * **Bảo vệ Token**: Chỉ lưu mã băm SHA-256 (`token_hash`) trong cơ sở dữ liệu.
   * **Idle Timeout**: $30$ phút nếu không có hoạt động phát sinh từ người dùng.
   * **Absolute Timeout**: $12$ giờ bắt buộc đăng nhập lại.
   * **Đăng xuất chủ động (Logout)**: Đánh dấu `revoked_at` ngay lập tức, vô hiệu hóa token trên toàn hệ thống.
4. **Phòng Chống Leo Thang Đặc Quyền (Privilege Escalation Prevention)**:
   * **Chống tự nâng quyền (Self-Escalation)**: Người dùng không thể tự gán thêm role cho chính mình.
   * **Bảo vệ Super Admin cuối cùng**: Hệ thống từ chối vô hiệu hóa hoặc xóa tài khoản Super Admin cuối cùng đang hoạt động.
   * **Bảo vệ Vai trò Hệ thống (System Roles)**: Các vai trò hệ thống có cờ `is_system = True`, cấm xóa qua dịch vụ IAM.
5. **Nhật ký Kiểm toán IAM**:
   * Mọi sự kiện đăng nhập, đăng xuất, đổi mật khẩu, cấp quyền, thu hồi phiên đều được ghi lại với trường `sanitized_metadata` (tự động loại bỏ mật khẩu, token, secret).
   * Audit records được ứng dụng ghi theo hướng append-only; quyền quản trị CSDL vẫn có thể sửa dữ liệu trực tiếp, vì vậy không tuyên bố bất biến ở cấp database.

---

## 2. QUY TRÌNH KHỞI TẠO SIÊU QUẢN TRỊ AN TOÀN (BOOTSTRAP SUPER ADMIN)

* `python -m soar.iam.cli bootstrap` chỉ khởi tạo/cập nhật roles và permissions; không tạo bất kỳ user nào.
* Tạo Super Admin có chủ đích bằng `python -m soar.iam.cli create-admin --username <name> --email <email>`. CLI nhập và xác nhận password một cách tương tác; không có password mặc định hoặc tự sinh password được in vào log.
* Super Admin mới được tạo với `must_change_password = True`.
* Không tồn tại cơ chế tự động tạo hoặc ghi đè tài khoản khi ứng dụng khởi động.
