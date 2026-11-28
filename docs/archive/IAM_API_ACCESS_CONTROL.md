# 🚪 KIỂM SOÁT TRUY CẬP API (IAM API ACCESS CONTROL SPECIFICATION)
## Dự án: SOC – AI-SOAR-HybridRAG
**Cổng API**: Starlette ASGI Server (:8765) & WebSocket Stream

---

## 1. PHÂN LOẠI DANH MỤC ENDPOINTS

Toàn bộ các routes trong hệ thống được phân thành 5 nhóm kiểm soát an ninh:

| Nhóm Endpoint | Định danh | Cơ chế Bảo vệ | Danh sách Routes tiêu biểu |
| :--- | :---: | :--- | :--- |
| **1. Public Endpoints** | `PUBLIC` | Mở công khai không cần token | `GET /api/health`, `POST /api/v1/auth/login`, `GET /favicon.ico` |
| **2. Machine-to-Machine** | `M2M` | Shared Webhook Key (`X-SOC-Webhook-Key`) | `POST /api/webhook/wazuh`, `POST /api/alerts` |
| **3. Authenticated Only** | `AUTH` | Yêu cầu Session Bearer Token hợp lệ | `POST /api/v1/auth/logout`, `GET /api/v1/auth/me`, `POST /api/v1/auth/change-password` |
| **4. Permission-Protected**| `RBAC` | Yêu cầu Bearer Token + Permission cụ thể | `/api/v1/recommendations*`, `/api/v1/approvals*`, `/api/v1/iam/*` |
| **5. Internal / Localhost**| `INTERNAL`| Ràng buộc gọi từ địa chỉ Loopback | Các tiện ích gỡ lỗi và cấu hình sâu |

---

## 2. MA TRẬN BẢO VỆ ENDPOINTS THEO MÃ QUYỀN (RBAC GUARDS)

```text
GET    /api/v1/recommendations                --> require_permission("alert.view")
GET    /api/v1/recommendations/{id}           --> require_permission("alert.view")
PATCH  /api/v1/recommendations/{id}/status    --> require_permission("alert.update")
POST   /api/v1/recommendations/{id}/case-note --> require_permission("incident.update")
POST   /api/v1/recommendations/{id}/case-task --> require_permission("incident.update")
POST   /api/v1/approvals/{id}/decision        --> require_permission("response.approve")
GET    /api/v1/playbooks/waf                  --> require_permission("playbook.view")
GET    /api/v1/playbooks/waf/{id}             --> require_permission("playbook.view")
POST   /api/v1/alerts/simulate                --> require_permission("alert.classify")
GET    /api/v1/iam/users                      --> require_permission("user.view")
POST   /api/v1/iam/users                      --> require_permission("user.create")
PATCH  /api/v1/iam/users/{id}                 --> require_permission("user.update")
POST   /api/v1/iam/users/{id}/reset-password  --> require_permission("user.reset_password")
GET    /api/v1/iam/roles                      --> require_permission("role.view")
POST   /api/v1/iam/roles                      --> require_permission("role.create")
GET    /api/v1/iam/permissions                --> require_permission("role.view")
GET    /api/v1/iam/audit-logs                 --> require_permission("audit.view")
```

---

## 3. CƠ CHẾ BẢO VỆ M2M WEBHOOK INGESTION

Điểm tiếp nhận log Wazuh (`/api/webhook/wazuh`) hoàn toàn tách biệt khỏi phiên làm việc của người dùng. Cảm biến hoặc Wazuh server gửi HTTP POST kèm header:
`X-SOC-Webhook-Key: <SECRET_KEY>`
Nếu không có key hoặc key sai, hệ thống trả về mã `401 Unauthorized` hoặc `403 Forbidden` ngay lập tức, ngăn ngừa việc đưa log giả mạo vào SOAR.
