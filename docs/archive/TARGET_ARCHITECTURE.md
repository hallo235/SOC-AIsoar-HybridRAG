# 🏛️ KIẾN TRÚC MỤC TIÊU NỀN TẢNG (TARGET ARCHITECTURE SPECIFICATION)
## Dự án: SOC – AI-SOAR-HybridRAG
**Phiên bản**: `3.0.0-enterprise-iam` | **Tiêu chuẩn**: Zero Trust Architecture + AI-SOAR Native

---

## 1. MÔ TẢ TỔNG THỂ KIẾN TRÚC PHÂN TẦNG (8 LOGICAL LAYERS)

Hệ thống được thiết kế theo mô hình 8 tầng độc lập, hướng dịch vụ (service-oriented), đảm bảo tính tách biệt rành mạch giữa thu thập, phân tích, suy luận, quản trị và kiểm soát người dùng:

```mermaid
flowchart TD
    subgraph L1["Layer 1: Security Telemetry Sources (External Infra)"]
        WZ["Wazuh SIEM / HIDS"]
        WAF["ModSecurity / Cloud WAF"]
        WIN_EDR["Windows 10 Endpoint Telemetry"]
        WAF_EDR["WAF Host EDR Agent"]
    end

    subgraph L2["Layer 2: Integration & Ingestion Gateway (:8765)"]
        ADAPT["Source Adapters (Wazuh, EDR, Sysmon)"]
        WH_M2M["M2M Webhook Ingestion Gate (HMAC / Key Auth)"]
        VAL["Schema Validator & Normalizer"]
        DEDUP["Canonical Dedup (SHA-256 / 300s Sliding Cache)"]
        ROUTER["Event Stream Router"]
    end

    subgraph L3["Layer 3: Security Context & Cross-Source Correlation"]
        CORR["Cross-Source Correlation Engine"]
        CTX_NET["Network Context (IP, Subnet, Port)"]
        CTX_ASSET["Asset & Host Context"]
        CTX_IDENT["Identity & User Context"]
        TI_ENRICH["Threat Intelligence Enrichment"]
    end

    subgraph L4["Layer 4: Hybrid RAG Engine"]
        NEO4J[("Neo4j Knowledge Graph\n(:7687 Bolt - Network Topology)")]
        CHROMA[("ChromaDB Vector Store\n(Semantic MITRE ATT&CK & Sigma)")]
        FUSION["Context Fusion Engine & Provenance Tracker"]
    end

    subgraph L5["Layer 5: AI Analyst Subsystem"]
        AI_CORE["AI Analyst Inference (Gemini 3.5 Flash)"]
        DET_FALLBACK["Deterministic Rule-Grounded Fallback Engine"]
        SCHEMA17["17-Field Stable AnalystResult Schema"]
        GROUNDING["Evidence Grounding & Anti-Hallucination Guard"]
    end

    subgraph L6["Layer 6: SOAR Core Orchestration & Governance"]
        ORCH["SOAR Orchestrator"]
        RULE_ENG["Deterministic Rule Engine"]
        CASE_MGR["Native SOC L1 Case Manager (6 Tasks)"]
        PB_ENGINE["Modular DAG Playbook Engine (WAF-001..WAF-010)"]
        HITL["Human-in-the-Loop Approval Store (appr-<id>)"]
        AUDIT["Immutable Audit Trail (SHA-256)"]
    end

    subgraph L7["Layer 7: IAM & Governance Subsystem"]
        IAM_DB[("Relational Source of Truth\n(SQLAlchemy: SQLite / PostgreSQL)")]
        AUTH_SVC["Authentication Service (Argon2id + Brute-force Lock)"]
        RBAC_SVC["Hybrid RBAC Engine (5 Default Roles + Custom Roles)"]
        PERM_CAT["Permission Catalog (40+ Fine-grained Codes)"]
        SESS_MGR["Session Manager (Idle 30m / Absolute 12h)"]
        IAM_AUDIT["IAM Governance Audit Logger"]
    end

    subgraph L8["Layer 8: SOC Management & Investigation Console"]
        ST_DASH["Streamlit SOC L1 Console (:8501)\n(Role-Aware Navigation & Permission Guard)"]
        STARLETTE["Starlette ASGI API Gateway (:8765)\n(Backend-Enforced Bearer Token Guards)"]
        WS_STREAM["WebSocket Real-time Event Stream (/ws/events)"]
    end

    L1 -->|HTTPS Telemetry| L2
    L2 -->|NormalizedAlert| L3
    L3 <-->|Context Queries| L4
    L3 -->|Enriched Alert| L6
    L6 <-->|Synthesize Reasoning| L5
    L5 <-->|Evidence & Provenance| L4
    L6 -->|Store Decisions| L7
    L7 -->|Auth & RBAC Guards| L8
    L6 -->|Stream Events| L8
```

---

## 2. PHÂN ĐỊNH TRÁCH NHIỆM HẠ TẦNG VÀ LÕI AI-SOAR

| Thành phần | Đơn vị phụ trách | Trách nhiệm cụ thể | Ranh giới kỹ thuật |
| :--- | :--- | :--- | :--- |
| **Máy chủ & Mạng** | Đội ngũ Hạ tầng (Infra) | Triển khai server, cân bằng tải, firewall vật lý | Không thuộc phạm vi code của SOAR |
| **Sensors & Collectors** | Đội ngũ Hạ tầng (Infra) | Cài đặt Wazuh Agent, ModSecurity WAF, Sysmon, Windows EDR | SOAR không viết lại collector hoặc agent |
| **Ingestion Gateway** | **AI-SOAR Platform** | Adapter tiếp nhận HTTP POST, xác thực M2M, lọc mức cảnh báo $\ge 7$, băm SHA-256 chống trùng lặp | Cổng Starlette `:8765/api/webhook/wazuh` |
| **Tri thức & RAG** | **AI-SOAR Platform** | Đồ thị mạng Neo4j, Vector embeddings ChromaDB, Context fusion | Độc lập không lưu IAM credentials |
| **Điều tra AI** | **AI-SOAR Platform** | Phân tích 17 trường, neo giữ bằng chứng (evidence grounding) | Không bịa đặt IOC, CVE, Rule ID |
| **SOAR & Case** | **AI-SOAR Platform** | 10 Playbooks WAF, tạo Case L1, luồng phê duyệt con người | Advisory-first (`executed: false`) |
| **IAM & Governance** | **AI-SOAR Platform** | Quản lý định danh, Argon2id, 5 vai trò Hybrid RBAC, Permission Catalog | Backend-enforced trên cả Starlette và Streamlit |

---

## 3. THIẾT KẾ CƠ SỞ DỮ LIỆU ĐA TẦNG (POLYGLOT PERSISTENCE)

Hệ thống áp dụng kiến trúc phân tách ranh giới lưu trữ dữ liệu nghiêm ngặt:

1. **Cơ sở dữ liệu Quan hệ (IAM & SOAR State)**:
   * **Source of Truth**: Lưu trữ Users, Roles, Permissions, UserRoles, RolePermissions, Sessions, IAM Audit Logs và SOAR Recommendations.
   * **Công nghệ**: SQLAlchemy 2.0 ORM abstraction, mặc định SQLite WAL mode tại `data/iam.db` và `data/recommendations.db`, hỗ trợ cấu hình chuyển sang PostgreSQL qua `IAM_DATABASE_URL`.
2. **Cơ sở dữ liệu Đồ thị (Security Knowledge Graph)**:
   * **Công nghệ**: Neo4j (:7687 Bolt).
   * **Nội dung**: Các thực thể mạng liên kết (`Host`, `Process`, `IPAddress`, `Port`, `NetworkConnection`, `Technique`).
3. **Cơ sở dữ liệu Vector (Semantic Knowledge Retrieval)**:
   * **Công nghệ**: ChromaDB (Cosine similarity).
   * **Nội dung**: Embeddings của tài liệu MITRE ATT&CK, Sigma Rules, WAF documentation.

---

## 4. TIÊU CHUẨN AN TOÀN & BẢO MẬT BẮT BUỘC

* **Zero Plaintext Password**: 100% mật khẩu được băm bằng Argon2id kèm salt ngẫu nhiên bảo mật cao.
* **Backend-Enforced Authorization**: Không phụ thuộc vào trạng thái frontend (`st.session_state`), mọi API backend đều kiểm tra Bearer token.
* **Separation of Duties (SoD)**: Phân tách quyền đề xuất (`response.recommend`), quyền yêu cầu duyệt (`response.request_approval`), quyền phê duyệt (`response.approve`) và quyền thực thi (`response.execute`).
* **Human-in-the-Loop Safe Guard**: Mọi tác vụ ngăn chặn đều ở chế độ kiến nghị, tuyệt đối không tự ý can thiệp phá hủy hệ thống thật.
