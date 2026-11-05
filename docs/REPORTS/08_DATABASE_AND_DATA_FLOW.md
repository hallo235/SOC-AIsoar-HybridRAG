# CƠ SỞ DỮ LIỆU VÀ LUỒNG DỮ LIỆU HỆ THỐNG (DATABASE & DATA FLOW)
## DỰ ÁN: SOC-AIsoar-HybridRAG
### Phân tích Toàn diện Cơ sở Dữ liệu Đồ thị Neo4j, Vectorstore ChromaDB, Lưu trữ Bền vững SQLite & Vòng đời Dữ liệu

---

## 1. TỔNG QUAN KIẾN TRÚC DỮ LIỆU HỆ THỐNG

Dự án **SOC-AIsoar-HybridRAG** sử dụng mô hình kiến trúc lưu trữ đa công nghệ (Polyglot Persistence Architecture), trong đó mỗi loại cơ sở dữ liệu đảm nhận một vai trò chuyên biệt tối ưu cho từng loại dữ liệu an ninh:

1. **Neo4j AuraDB / Neo4j Graph Database**: Lưu trữ dữ liệu quan hệ hành vi kết nối mạng có cấu trúc và đồ thị tri thức an ninh (MITRE ATT&CK, Atomic Red Team).
2. **ChromaDB Vector Database**: Lưu trữ các embedding ngữ nghĩa của tài liệu an ninh mạng phi cấu trúc và log mạng dạng văn bản.
3. **SQLite (`data/recommendations.db`)**: Lưu trữ quan hệ ACID có tính bền vững (Persistence) cho các kiến nghị của SOAR, hồ sơ vụ việc (`CASE-{id}`), trạng thái phê duyệt và nhật ký kiểm toán bất biến (Audit Trail).

```mermaid
graph TD
    subgraph Neo4jDB["1. Neo4j Graph Database (Graph LPG)"]
        N_Host["Host"]
        N_Proc["Process"]
        N_IP["IPAddress"]
        N_Port["Port"]
        N_Event["NetworkConnection / PortBind"]
        N_Tech["Technique / AttackTactic"]
    end

    subgraph ChromaDB["2. ChromaDB Vectorstore (HNSW Index)"]
        C_WFP["Tài liệu Hướng dẫn WFP (5156/5158)"]
        C_MITRE["Tài liệu Kỹ thuật T1071 / T1190"]
        C_LogDoc["Chunked Network Log Documents"]
    end

    subgraph SQLiteDB["3. SQLite Relational Store (WAL Mode)"]
        S_Recs["Table: recommendations"]
        S_Case["Incident Case Files & Tasks"]
        S_Audit["Append-Only Audit Trail"]
        S_Appr["Human-In-The-Loop Approval Records"]
    end

    RawLog["Log Cảnh báo Thô (Wazuh / WFP)"] -->|Batch Cypher UNWIND| Neo4jDB
    RawLog -->|Text Split & Embedding| ChromaDB
    Pipeline["SOAR Orchestrator Pipeline"] -->|ACID Persistence| SQLiteDB
    Neo4jDB -->|Context Retrieval| Pipeline
    ChromaDB -->|Semantic Retrieval| Pipeline
```

---

## 2. PHÂN TÍCH SCHEMA CƠ SỞ DỮ LIỆU ĐỒ THỊ (NEO4J SCHEMA)

### A. Sơ đồ Thực thể và Quan hệ (Graph Entity-Relationship Diagram)

```mermaid
erDiagram
    Host ||--o{ Process : RUNS
    Process ||--o{ NetworkConnection : TRIGGERED
    Process ||--o{ PortBind : TRIGGERED
    Process ||--o{ Technique : ASSOCIATED_WITH_ATTACK
    NetworkConnection }o--|| IPAddress : FROM_IP
    NetworkConnection }o--|| IPAddress : TO_IP
    NetworkConnection }o--|| Port : TO_PORT
    PortBind }o--|| IPAddress : ON_IP
    PortBind }o--|| Port : ON_PORT
    AttackScenario ||--o{ Technique : MAPS_TO_TECHNIQUE
    AttackScenario ||--o{ Tool : USES_TOOL
    Technique ||--o{ AttackTactic : HAS_TACTIC

    Host {
        string name PK
        string source
    }
    Process {
        string pid
        string path
        string name
        string source
    }
    IPAddress {
        string ip PK
        string source
    }
    Port {
        string number PK
        string protocol
        string source
    }
    NetworkConnection {
        int event_id
        string timestamp
        string direction
        string source
    }
    PortBind {
        int event_id
        string timestamp
        string source
    }
    Technique {
        string id PK
        string title
        string source
    }
    AttackTactic {
        string id PK
        string name
        string name_vi
    }
    Tool {
        string name PK
        string type
    }
    AttackScenario {
        string id PK
        string title
        string platform
    }
```

### B. Chi tiết các Node Labels & Thuộc tính (Properties)

| Node Label | Thuộc tính chính | Kiểu dữ liệu | Mô tả kỹ thuật |
| :--- | :--- | :---: | :--- |
| **`Host`** | `name`<br>`source` | String<br>String | Tên máy trạm/máy chủ.<br>Nguồn dữ liệu (`historical_dataset` hoặc tên tệp upload). |
| **`Process`** | `pid`<br>`path`<br>`name`<br>`source` | String<br>String<br>String<br>String | Process ID (ví dụ: `4824`).<br>Đường dẫn thực thi (`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`).<br>Tên ngắn của tiến trình (`powershell.exe`, `nginx`).<br>Nguồn dữ liệu. |
| **`IPAddress`** | `ip`<br>`source` | String<br>String | Địa chỉ IPv4/IPv6 (`198.51.100.88`, `10.0.1.10`). |
| **`Port`** | `number`<br>`protocol`<br>`source` | String<br>String<br>String | Số cổng dịch vụ (`80`, `443`, `4444`, `1337`).<br>Giao thức mạng (`TCP`, `UDP`, `6`, `17`). |
| **`NetworkConnection`** | `event_id`<br>`timestamp`<br>`direction`<br>`source` | Integer<br>String<br>String<br>String | Mã sự kiện (5156).<br>Thời điểm kết nối ISO-8601.<br>Chiều kết nối (`Inbound` hoặc `Outbound`). |
| **`PortBind`** | `event_id`<br>`timestamp`<br>`source` | Integer<br>String<br>String | Mã sự kiện mở cổng (5158).<br>Thời điểm bind cổng. |
| **`Technique`** | `id`<br>`title`<br>`source` | String<br>String<br>String | Mã kỹ thuật MITRE ATT&CK (ví dụ `T1190`, `T1059`).<br>Tên kỹ thuật (`Exploit Public-Facing Application`). |
| **`AttackTactic`** | `id`<br>`name`<br>`name_vi` | String<br>String<br>String | Mã chiến thuật (`TA0001` đến `TA0040`).<br>Tên tiếng Anh và giải nghĩa tiếng Việt. |
| **`Tool`** | `name`<br>`type` | String<br>String | Tên công cụ tấn công (`sqlmap`, `Burp Suite`, `Mimikatz`). |
| **`AttackScenario`** | `id`<br>`title`<br>`platform` | String<br>String<br>String | Kịch bản mô phỏng tấn công từ Atomic Red Team. |

### C. Chi tiết các Loại Quan hệ (Relationship Types)

- `(:Host)-[:RUNS]->(:Process)`: Máy chủ đang thực thi tiến trình tương ứng.
- `(:Process)-[:TRIGGERED]->(:NetworkConnection)`: Tiến trình khởi tạo hoặc chấp nhận kết nối mạng (Event 5156).
- `(:Process)-[:TRIGGERED]->(:PortBind)`: Tiến trình mở cổng lắng nghe trên máy (Event 5158).
- `(:Process)-[:ASSOCIATED_WITH_ATTACK]->(:Technique)`: Tiến trình có dấu hiệu khớp với kỹ thuật tấn công MITRE.
- `(:NetworkConnection)-[:FROM_IP]->(:IPAddress)`: Địa chỉ IP khởi tạo kết nối (Source IP).
- `(:NetworkConnection)-[:TO_IP]->(:IPAddress)`: Địa chỉ IP đích nhận kết nối (Destination IP).
- `(:NetworkConnection)-[:TO_PORT]->(:Port)`: Cổng mạng đích.
- `(:PortBind)-[:ON_IP]->(:IPAddress)`: Địa chỉ IP mà tiến trình bind cổng (`0.0.0.0` = mọi interface).
- `(:PortBind)-[:ON_PORT]->(:Port)`: Cổng mạng dịch vụ đang lắng nghe.
- `(:AttackScenario)-[:MAPS_TO_TECHNIQUE]->(:Technique)`: Kịch bản tấn công ánh xạ kỹ thuật ATT&CK.
- `(:AttackScenario)-[:USES_TOOL]->(:Tool)`: Kịch bản sử dụng công cụ tấn công cụ thể.
- `(:Technique)-[:HAS_TACTIC]->(:AttackTactic)`: Kỹ thuật thuộc chiến thuật an ninh tương ứng.

---

## 3. CƠ SỞ DỮ LIỆU VECTOR (CHROMADB COLLECTIONS & METADATA)

### A. Vị trí Lưu trữ
Cơ sở dữ liệu Vector được lưu trữ cố định trên đĩa cứng tại thư mục:
`d:\quang_nguyen_ptit\SOC-AIsoar-HybridRAG\chroma_db/`
Bao gồm:
- Tệp SQLite metadata: `chroma.sqlite3`.
- Thư mục UUID chỉ mục HNSW (Hierarchical Navigable Small World): Chứa các tệp nhị phân `data_level0.bin`, `header.bin`, `length.bin`, `link_lists.bin`.

### B. Cấu trúc Metadata của Document
Mỗi đoạn văn bản (chunk) được gắn metadata chặt chẽ:
```json
{
  "source": "wfp_events_guide",
  "topic": "EventID_5156_Network_Connection_Allowed",
  "category": "host_network_monitoring"
}
```
hoặc đối với log mạng:
```json
{
  "source": "soc_5156_5158_test.json",
  "event_id": 5156,
  "hostname": "ecommerce-web-production"
}
```

### C. Cơ chế Truy xuất
- Sử dụng mô hình embedding: `models/gemini-embedding-2` (hoặc fallback `gemini-embedding-001`).
- Số lượng tài liệu lấy ra: $k=2$.
- Độ tương đồng tính theo khoảng cách Cosine Distance.

---

## 4. LƯU TRỮ BỀN VỮNG SQLITE (`data/recommendations.db`)

### A. Thiết kế Bảng `recommendations`
Cơ sở dữ liệu lưu trữ toàn bộ các khuyến nghị, trạng thái Case và nhật ký phê duyệt của hệ thống được quản lý bởi `soar/recommendation/store.py`:

```sql
CREATE TABLE IF NOT EXISTS recommendations (
    recommendation_id TEXT PRIMARY KEY,
    correlation_id TEXT NOT NULL,
    alert_id TEXT NOT NULL,
    fingerprint TEXT UNIQUE,
    source TEXT NOT NULL,
    source_mode TEXT NOT NULL,
    dataset_id TEXT,
    domain TEXT NOT NULL,
    attack_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence REAL NOT NULL,
    risk_score INTEGER NOT NULL,
    summary TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    knowledge_refs_json TEXT NOT NULL,
    playbook_json TEXT NOT NULL,
    proposed_actions_json TEXT NOT NULL,
    execution_mode TEXT NOT NULL,
    status TEXT NOT NULL,
    analyst_review_json TEXT NOT NULL,
    source_alert_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_rec_correlation ON recommendations(correlation_id);
CREATE INDEX IF NOT EXISTS idx_rec_alert ON recommendations(alert_id);
CREATE INDEX IF NOT EXISTS idx_rec_status ON recommendations(status);
```

### B. Các Cột JSON Quan trọng
1. **`evidence_json`**: Chứa toàn bộ mảng đối tượng `ContextEvidence` đã lấy từ Graph RAG.
2. **`playbook_json`**: Chứa kết quả thực thi kịch bản WAF Playbook, các bước hoàn thành (S1-S4) và action đề xuất.
3. **`proposed_actions_json`**: Mảng các hành động đề xuất (`action`, `target`, `reason`, `executed: false`, `requires_approval: true`).
4. **`analyst_review_json`**:
   - Chứa thông tin hồ sơ sự cố (`case_file`): Mã `CASE-{id}`, danh mục Observables, 6 tasks điều tra.
   - Chứa dữ liệu phê duyệt (`approval`): Quyết định của Analyst, người duyệt (`reviewed_by`), ghi chú (`decision_note`), thời điểm duyệt (`reviewed_at`).
5. **`source_alert_json`**: Chứa toàn bộ payload cảnh báo đã được làm sạch (`NormalizedAlert`).

### C. Chế độ Ghi WAL Mode (Write-Ahead Logging)
Trong SQLite, nếu nhiều luồng cùng ghi đồng thời (ví dụ: Starlette Server nhận webhook liên tục trong khi Streamlit UI đang đọc dữ liệu để vẽ biểu đồ), database mặc định sẽ bị lỗi `sqlite3.OperationalError: database is locked`.
Hệ thống giải quyết triệt để vấn đề này bằng cách tự động kích hoạt chế độ **WAL Mode**:
```python
conn.execute("PRAGMA journal_mode=WAL;")
```
Cho phép các tiến trình đọc và tiến trình ghi hoạt động song song mà không xung đột khóa.

---

## 5. VÒNG ĐỜI DỮ LIỆU TOÀN HỆ THỐNG (DATA LIFECYCLE)

```mermaid
stateDiagram-v2
    [*] --> Ingested : Wazuh Webhook / Dataset Replay
    Ingested --> Normalized : Normalizer làm sạch & che giấu [REDACTED]
    Normalized --> Fingerprinted : Băm SHA-256 Idempotent
    Fingerprinted --> Dropped_Duplicate : Trùng Fingerprint trong Database
    Fingerprinted --> Evaluated : Deterministic Rule Engine (0-Cost)
    Evaluated --> Enriched : Neo4j Graph + ChromaDB Top-2
    Enriched --> Analyzed : Gemini AI Analyst (17 trường JSON)
    Analyzed --> Recommended : Playbook Engine (executed: false)
    Recommended --> Case_Opened : Native SOC1 Case Manager (CASE-id)
    Case_Opened --> Saved_SQLite : Ghi xuống recommendations.db (Status=NEW)
    Saved_SQLite --> Pending_Approval : Có hành động cần duyệt (BLOCK/KILL)
    Pending_Approval --> Approved_Resolved : Analyst phê duyệt (Status=RESOLVED)
    Pending_Approval --> Rejected_Dismissed : Analyst bác bỏ (Status=DISMISSED)
    Approved_Resolved --> Audit_Archived : Audit Trail cập nhật vĩnh viễn
    Rejected_Dismissed --> Audit_Archived
    Dropped_Duplicate --> [*]
    Audit_Archived --> [*]
```

---

## 6. QUẢN TRỊ AN TOÀN DỮ LIỆU

1. **Bảo vệ Tính Bất biến (Immutability)**:
   - Các bản ghi kiểm toán (`AuditRecord`) chỉ được thêm mới (Append-Only), không hỗ trợ cập nhật hay xóa bản ghi.
2. **Không Truy cập Dữ liệu Production Trái phép**:
   - Toàn bộ kết nối Neo4j sử dụng tham số an toàn trong `.env`.
   - Các thao tác dọn dẹp chỉ xóa dữ liệu có nhãn nguồn upload tạm (`n.source <> 'historical_dataset'`), bảo vệ nguyên vẹn tập dữ liệu mẫu nền tảng.
