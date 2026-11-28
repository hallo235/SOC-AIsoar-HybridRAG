# 📊 MA TRẬN VAI TRÒ & QUYỀN HẠN (IAM ROLE-PERMISSION MATRIX)
## Dự án: SOC – AI-SOAR-HybridRAG
**Phiên bản**: `3.0.0` | **Tổng số Quyền**: 42 Mã quyền chi tiết

---

## 1. DANH MỤC 42 QUYỀN HẠN CHI TIẾT (PERMISSION CATALOG)

| Phân hệ (Module) | Mã quyền (Permission Code) | Mô tả hành động được phép |
| :--- | :--- | :--- |
| **Dashboard** | `dashboard.view` | Xem các chỉ số KPI, biểu đồ tổng quan SOC L1 |
| | `dashboard.view_sensitive` | Xem chi tiết thông tin mạng nhạy cảm (Internal IPs, topology) |
| **Alert** | `alert.view` | Xem danh sách và chi tiết các cảnh báo an ninh |
| | `alert.classify` | Phân loại trạng thái alert (True Positive, False Positive) |
| | `alert.update` | Cập nhật thông tin, gán nhãn cho alert |
| | `alert.escalate` | Chuyển cấp xử lý cảnh báo từ L1 lên L2 |
| **Incident / Case** | `incident.view` | Xem danh sách và chi tiết hồ sơ sự cố Case L1 |
| | `incident.create` | Khởi tạo hồ sơ sự cố mới |
| | `incident.update` | Cập nhật nhiệm vụ (tasks) và ghi chú (notes) trong Case |
| | `incident.assign` | Phân công người phụ trách xử lý Case |
| | `incident.close` | Đóng và kết luận hồ sơ sự cố |
| **AI Analyst** | `ai_analyst.run` | Kích hoạt phân tích chuyên sâu 17 trường từ AI Gemini |
| | `hybrid_rag.query` | Thực hiện hỏi đáp, tra cứu đồ thị tri thức và vector store |
| | `security_context.view` | Xem chi tiết bối cảnh mạng và bằng chứng đối chiếu MITRE |
| **Playbook** | `playbook.view` | Xem danh mục 10 WAF Playbooks và nội dung YAML 16 mục |
| | `playbook.create` | Thêm mới kịch bản Playbook vào hệ thống |
| | `playbook.update` | Chỉnh sửa nội dung quy trình DAG Playbook |
| | `playbook.delete` | Xóa bỏ kịch bản Playbook tùy biến |
| | `playbook.execute` | Kích hoạt chạy quy trình phản ứng của Playbook |
| **Response** | `response.recommend` | Đưa ra kiến nghị phản ứng ngăn chặn (Advisory Mode) |
| | `response.request_approval` | Tạo yêu cầu phê duyệt can thiệp (`appr-<id>`) |
| | `response.approve` | **Phê duyệt** yêu cầu can thiệp an ninh (Duyệt chặn IP) |
| | `response.reject` | **Bác bỏ** yêu cầu can thiệp an ninh |
| | `response.execute` | **Thực thi** can thiệp thật tới thiết bị mạng (Firewall/EDR API) |
| **User** | `user.view` | Xem danh sách tài khoản người dùng và trạng thái |
| | `user.create` | Tạo mới tài khoản người dùng nội bộ |
| | `user.update` | Cập nhật thông tin, kích hoạt / vô hiệu hóa tài khoản |
| | `user.disable` | Khóa tài khoản người dùng |
| | `user.reset_password` | Đặt lại mật khẩu cho tài khoản người dùng |
| | `user.revoke_session` | Buộc đăng xuất (hủy phiên làm việc) của người dùng |
| **Role** | `role.view` | Xem danh sách vai trò và quyền hạn được gán |
| | `role.create` | Tạo vai trò tùy biến mới (Custom Role) |
| | `role.update` | Sửa đổi mô tả và danh mục quyền của vai trò |
| | `role.delete` | Xóa vai trò tùy biến (khóa cấm xóa vai trò hệ thống) |
| | `role.assign_permission` | Gán hoặc gỡ quyền hạn khỏi vai trò |
| **Audit** | `audit.view` | Xem nhật ký kiểm toán hệ thống và nhật ký IAM |
| | `audit.export` | Xuất file báo cáo kiểm toán tuân thủ |
| **System** | `system.config.view` | Xem cấu hình ngưỡng SOAR và thông số hệ thống |
| | `system.config.update` | Cập nhật cấu hình ngưỡng, model AI và quy tắc an toàn |

---

## 2. MA TRẬN PHÂN QUYỀN TRÊN 5 VAI TRÒ MẶC ĐỊNH

| Mã quyền (Permission Code) | Super Admin | SOC Admin | SOC Analyst L2 | SOC Analyst L1 | Auditor / Viewer |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `dashboard.view` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `dashboard.view_sensitive` | ✅ | ✅ | ✅ | ❌ | ❌ |
| `alert.view` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `alert.classify` | ❌ | ✅ | ✅ | ✅ | ❌ |
| `alert.update` | ❌ | ✅ | ✅ | ✅ | ❌ |
| `alert.escalate` | ❌ | ✅ | ✅ | ✅ | ❌ |
| `incident.view` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `incident.create` | ❌ | ✅ | ✅ | ❌ | ❌ |
| `incident.update` | ❌ | ✅ | ✅ | ✅ | ❌ |
| `incident.assign` | ❌ | ✅ | ✅ | ❌ | ❌ |
| `incident.close` | ❌ | ✅ | ✅ | ❌ | ❌ |
| `ai_analyst.run` | ❌ | ✅ | ✅ | ❌ | ❌ |
| `hybrid_rag.query` | ✅ | ✅ | ✅ | ❌ | ❌ |
| `security_context.view` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `playbook.view` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `playbook.create` | ❌ | ✅ | ❌ | ❌ | ❌ |
| `playbook.update` | ❌ | ✅ | ❌ | ❌ | ❌ |
| `playbook.delete` | ❌ | ✅ | ❌ | ❌ | ❌ |
| `playbook.execute` | ❌ | ✅ | ✅ | ❌ | ❌ |
| `response.recommend` | ❌ | ✅ | ✅ | ✅ | ❌ |
| `response.request_approval` | ❌ | ✅ | ✅ | ✅ | ❌ |
| `response.approve` | ❌ | ✅ | ✅ | ❌ | ❌ |
| `response.reject` | ❌ | ✅ | ✅ | ❌ | ❌ |
| `response.execute` | ❌ | ❌ | ❌ | ❌ | ❌ |
| `user.view` | ✅ | ✅ | ❌ | ❌ | ❌ |
| `user.create` | ✅ | ❌ | ❌ | ❌ | ❌ |
| `user.update` | ✅ | ❌ | ❌ | ❌ | ❌ |
| `user.disable` | ✅ | ❌ | ❌ | ❌ | ❌ |
| `user.reset_password` | ✅ | ❌ | ❌ | ❌ | ❌ |
| `user.revoke_session` | ✅ | ✅ | ❌ | ❌ | ❌ |
| `role.view` | ✅ | ✅ | ❌ | ❌ | ❌ |
| `role.create` | ✅ | ❌ | ❌ | ❌ | ❌ |
| `role.update` | ✅ | ❌ | ❌ | ❌ | ❌ |
| `role.delete` | ✅ | ❌ | ❌ | ❌ | ❌ |
| `role.assign_permission` | ✅ | ❌ | ❌ | ❌ | ❌ |
| `audit.view` | ✅ | ✅ | ❌ | ❌ | ✅ |
| `audit.export` | ✅ | ✅ | ❌ | ❌ | ✅ |
| `system.config.view` | ✅ | ✅ | ❌ | ❌ | ❌ |
| `system.config.update` | ✅ | ❌ | ❌ | ❌ | ❌ |

> [!IMPORTANT]
> **Điểm mấu chốt về an toàn**:
> 1. `Super Admin` phụ trách quản trị định danh và phân quyền, **KHÔNG** tự động có quyền can thiệp nghiệp vụ (`response.approve`, `incident.close`).
> 2. `SOC Analyst L1` chỉ được phân loại alert, ghi chú và escalate, **KHÔNG** thể tự phê duyệt hành động ngăn chặn (`response.approve`).
> 3. Quyền `response.execute` mặc định **KHÓA TOÀN BỘ** đối với mọi vai trò theo triết lý Advisory-First.
