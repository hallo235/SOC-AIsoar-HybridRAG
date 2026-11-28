# ADR-003: Kiến trúc Phân quyền Lai (Hybrid RBAC) & Permission Catalog

## Trạng thái: ĐÃ PHÊ DUYỆT (ACCEPTED)
**Ngày quyết định**: 2026-11-07  
**Bối cảnh**: Hệ thống SOC có nhiều nhóm người dùng với trách nhiệm chuyên môn khác nhau: Analyst trực ca Level 1, Chuyên viên điều tra Level 2, Quản trị viên SOC, Chuyên viên kiểm toán Auditor và Quản trị viên hệ thống Super Admin. Việc kiểm tra quyền theo tên Role cố định (`if user.role == "Admin"`) dẫn đến nợ kỹ thuật nghiêm trọng (Role Explosion) và thiếu linh hoạt.

## Quyết định
1. **Thiết kế Mô hình Phân quyền Lai (Hybrid Role-Based Access Control)**:
   - Tách biệt rành mạch giữa **Vai trò (Role)** và **Quyền hạn hạt mịn (Fine-grained Permission)**.
   - Mã nguồn nghiệp vụ chỉ kiểm tra mã quyền (`has_permission("response.approve")`), tuyệt đối không kiểm tra chuỗi Role cứng.
   - Hỗ trợ User sở hữu nhiều Role (Many-to-Many).
   - Quyền hạn của User là hợp tuyển (Union) của tất cả Permissions thuộc các Roles mà User được gán.
2. **Permission Catalog chuẩn hóa theo Domain**:
   - `dashboard.*` (`view`, `view_sensitive`)
   - `alert.*` (`view`, `classify`, `update`, `escalate`)
   - `incident.*` (`view`, `create`, `update`, `assign`, `close`)
   - `ai_analyst.*` (`run`)
   - `hybrid_rag.*` (`query`)
   - `security_context.*` (`view`)
   - `playbook.*` (`view`, `create`, `update`, `delete`, `execute`)
   - `response.*` (`recommend`, `request_approval`, `approve`, `reject`, `execute`)
   - `user.*` (`view`, `create`, `update`, `disable`, `reset_password`, `revoke_session`)
   - `role.*` (`view`, `create`, `update`, `delete`, `assign_permission`)
   - `audit.*` (`view`, `export`)
   - `system.*` (`config.view`, `config.update`)
3. **5 Vai trò Mặc định của Hệ thống (Default System Roles)**:
   * **Super Admin**: Quản trị định danh, quản lý người dùng, phân quyền, cấu hình hệ thống.
   * **SOC Admin**: Quản trị vận hành trung tâm SOC, quản lý kịch bản Playbook, cấu hình ngưỡng rule.
   * **SOC Analyst L2**: Điều tra chuyên sâu sự cố, chạy AI Analyst, truy vấn Hybrid Graph RAG, phê duyệt hành động (nếu được cấp quyền).
   * **SOC Analyst L1**: Trực ban giám sát alert, thẩm định false positive ban đầu, ghi chú case, chuyển cấp (escalate) lên L2.
   * **Auditor / Viewer**: Quyền chỉ đọc (Read-only) phục vụ kiểm toán tuân thủ.
4. **Hỗ trợ Custom Roles**: Cho phép Super Admin tạo thêm các nhóm quyền tùy biến cho các đơn vị đối tác hoặc thanh tra viên.
5. **Chống Leo thang Đặc quyền (Privilege Escalation Prevention)**:
   - Ngăn người dùng tự gán thêm role cho chính mình.
   - Ngăn người dùng gán các quyền mà bản thân họ không sở hữu.
   - Ngăn xóa bỏ hoặc vô hiệu hóa tài khoản Super Admin cuối cùng đang hoạt động.
   - Khóa cấm xóa 5 System Roles mặc định.

## Hệ quả
* **Tích cực**: Linh hoạt mở rộng, bảo mật đa tầng, đáp ứng kiểm toán PCI-DSS và ISO 27001.
* **Tiêu cực**: Cần bộ nhớ đệm (Cache) hoặc truy vấn join khi xác thực quyền hạn trên mỗi request; giải quyết bằng cách nạp danh mục permission vào session token khi đăng nhập.
