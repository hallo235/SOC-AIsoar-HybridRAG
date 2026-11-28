# 🏛️ KIẾN TRÚC HỆ THỐNG QUẢN TRỊ DANH TÍNH (IAM ARCHITECTURE SPECIFICATION)
## Dự án: SOC – AI-SOAR-HybridRAG
**Mô hình**: Enterprise Hybrid RBAC + Unified Identity Provider

---

## 1. SƠ ĐỒ KIẾN TRÚC TỔNG THỂ IAM

```mermaid
flowchart TD
    subgraph CLIENTS["Tầng Ứng Dụng (Consumers)"]
        UI["Streamlit SOC Console (:8501)\n(Session State + Auth Barrier)"]
        REST["Starlette REST API (:8765)\n(Bearer Token Auth Guard)"]
        WS["WebSocket Stream (:8765/ws/events)\n(Ticket / Token Guard)"]
        M2M["Wazuh / Sensor Webhook\n(M2M HMAC / API Key)"]
    end

    subgraph IAM_CORE["Lõi Quản Trị Danh Tính (soar/iam)"]
        AUTH_MGR["Authentication Manager\n(Login, Lockout, Password Policy)"]
        HASH_ENG["Password Hasher\n(Argon2id / Fallback Bcrypt)"]
        SESS_ENG["Session Engine\n(SHA-256 Token Hash, Idle/Abs Timeout)"]
        RBAC_ENG["Hybrid RBAC Engine\n(Roles, Permissions, Effective Perms)"]
        AUDIT_LOGGER["IAM Audit Logger\n(Security Events & Admin Actions)"]
        BOOTSTRAP["Bootstrap Service\n(One-time Safe Super Admin Init)"]
    end

    subgraph STORAGE["Tầng Cơ Sở Dữ Liệu Quan Hệ (Source of Truth)"]
        SQLA["SQLAlchemy 2.0 Engine & Session Pool"]
        DB_SQLITE[("SQLite WAL: data/iam.db\n(Môi trường Lab / Dev)")]
        DB_PG[("PostgreSQL Cluster\n(Môi trường Production)")]
    end

    UI -->|Session Token| AUTH_MGR
    REST -->|Bearer Token| AUTH_MGR
    WS -->|Token Auth| AUTH_MGR
    M2M -->|Separate M2M Auth| REST

    AUTH_MGR <--> HASH_ENG
    AUTH_MGR <--> SESS_ENG
    AUTH_MGR <--> RBAC_ENG
    AUTH_MGR --> AUDIT_LOGGER
    BOOTSTRAP --> AUTH_MGR

    AUTH_MGR <--> SQLA
    RBAC_ENG <--> SQLA
    SESS_ENG <--> SQLA
    AUDIT_LOGGER <--> SQLA

    SQLA --> DB_SQLITE
    SQLA -.->|Config: IAM_DATABASE_URL| DB_PG
```

---

## 2. NGUYÊN TẮC THIẾT KẾ CỐT LÕI

1. **Relational Source of Truth**: Toàn bộ định danh người dùng và quyền hạn được lưu trữ trong cơ sở dữ liệu quan hệ, tách biệt với Neo4j và ChromaDB.
2. **Unified Identity**: Định danh duy nhất được chia sẻ xuyên suốt giữa giao diện Streamlit và dịch vụ API Starlette.
3. **Backend-Enforced**: Mọi thẩm định quyền đều thực thi tại tầng backend logic.
4. **Zero Trust Client**: Không tin cậy dữ liệu role/user_id do client tự khai báo; mọi định danh được giải mã từ `token_hash` trong database.
5. **No Public Registration**: Chỉ có Quản trị viên (Super Admin hoặc SOC Admin được phân quyền) mới có thể tạo người dùng mới.
