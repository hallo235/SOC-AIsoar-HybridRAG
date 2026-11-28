# 🗄️ LƯỢC ĐỒ CƠ SỞ DỮ LIỆU IAM (IAM DATABASE SCHEMA)
## Dự án: SOC – AI-SOAR-HybridRAG
**Hệ quản trị**: PostgreSQL (production/local configured) hoặc SQLite WAL fallback, quản lý bằng SQLAlchemy 2.0 và Alembic.

---

## 1. SƠ ĐỒ THỰC THỂ QUAN HỆ (ER DIAGRAM)

```mermaid
erDiagram
    USERS ||--o{ USER_ROLES : "has"
    ROLES ||--o{ USER_ROLES : "assigned_to"
    ROLES ||--o{ ROLE_PERMISSIONS : "contains"
    PERMISSIONS ||--o{ ROLE_PERMISSIONS : "granted_to"
    USERS ||--o{ SESSIONS : "owns"
    USERS ||--o{ IAM_AUDIT_LOGS : "acts_or_targeted"

    USERS {
        string id PK "UUIDv4 / usr-<hex>"
        string username UK "Tên đăng nhập (chữ thường, unique)"
        string email UK "Email người dùng (unique)"
        string password_hash "Chuỗi băm Argon2id"
        string display_name "Tên hiển thị đầy đủ"
        string status "ACTIVE, DISABLED, LOCKED, MUST_CHANGE_PWD"
        boolean must_change_password "Bắt buộc đổi mật khẩu lần đầu"
        integer failed_login_attempts "Đếm số lần đăng nhập sai"
        datetime locked_until "Thời điểm hết khóa tạm thời"
        datetime created_at "Thời điểm tạo"
        datetime updated_at "Thời điểm cập nhật"
        datetime last_login_at "Lần đăng nhập gần nhất"
    }

    ROLES {
        string id PK "UUIDv4 / role-<code-lower>"
        string name UK "Tên vai trò (SUPER_ADMIN, TIER1_ANALYST, SOAR_OPERATOR...)"
        string description "Mô tả trách nhiệm vai trò"
        boolean is_system "True: Vai trò hệ thống bất biến không thể xóa"
        boolean is_active "Trạng thái hoạt động"
        datetime created_at "Thời điểm tạo"
        datetime updated_at "Thời điểm cập nhật"
    }

    PERMISSIONS {
        string id PK "UUIDv4 / perm-<code-slug>"
        string code UK "Mã quyền chuẩn (e.g. alert.view, response.approve)"
        string description "Mô tả hành vi được phép"
        string module "Phân hệ (dashboard, alert, incident, response, user...)"
        datetime created_at "Thời điểm khởi tạo"
    }

    USER_ROLES {
        string user_id PK,FK "Khóa ngoại trỏ tới USERS.id"
        string role_id PK,FK "Khóa ngoại trỏ tới ROLES.id"
        datetime assigned_at "Thời điểm gán vai trò"
        string assigned_by "Người thực hiện gán quyền"
    }

    ROLE_PERMISSIONS {
        string role_id PK,FK "Khóa ngoại trỏ tới ROLES.id"
        string permission_id PK,FK "Khóa ngoại trỏ tới PERMISSIONS.id"
        datetime granted_at "Thời điểm gán quyền"
    }

    SESSIONS {
        string id PK "UUIDv4 / sess-<hex>"
        string user_id FK "Khóa ngoại trỏ tới USERS.id"
        string token_hash UK "Băm SHA-256 của Session Bearer Token"
        datetime created_at "Thời điểm phát hành session"
        datetime expires_at "Thời điểm hết hạn tuyệt đối (Absolute Expire)"
        datetime last_activity_at "Thời điểm hoạt động gần nhất (Idle Check)"
        datetime revoked_at "Thời điểm bị thu hồi / đăng xuất (nếu có)"
        string client_ip "Địa chỉ IP nguồn của client"
        string user_agent "User-Agent trình duyệt hoặc API caller"
    }

    IAM_AUDIT_LOGS {
        string id PK "UUIDv4 / iam-audit-<hex>"
        string actor_user_id "ID người thực hiện thao tác"
        string actor_username "Tên người thực hiện"
        string target_user_id "ID đối tượng bị tác động"
        string action "LOGIN, LOGOUT, CREATE_USER, CHANGE_PASSWORD..."
        string resource_type "USER, ROLE, PERMISSION, SESSION, RESPONSE"
        string resource_id "ID tài nguyên liên quan"
        string result "SUCCESS, FAILED, DENIED"
        datetime timestamp "Thời điểm UTC ISO 8601"
        string sanitized_metadata "JSON metadata đã lọc sạch bí mật"
    }
```

---

## 2. CHÍNH SÁCH CHỈ MỤC & RÀNG BUỘC TOÀN VẸN

1. **Foreign Keys**: Bắt buộc bật `PRAGMA foreign_keys = ON;` trên SQLite và ràng buộc `ON DELETE CASCADE` phù hợp đối với bảng trung gian `USER_ROLES` và `ROLE_PERMISSIONS`.
2. **Indexes**:
   * Index trên `USERS(username)`, `USERS(email)`.
   * Index trên `SESSIONS(token_hash)`.
   * Index trên `SESSIONS(user_id, revoked_at, expires_at)`.
   * Index trên `IAM_AUDIT_LOGS(actor_user_id, timestamp)`.

Tài liệu hiện hành về cả IAM và SOAR persistence, ERD, PostgreSQL migrations, backup/restore và VPS deployment nằm tại [PostgreSQL Architecture and Operations](POSTGRESQL_ARCHITECTURE.md).
