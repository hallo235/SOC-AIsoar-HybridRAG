# BÁO CÁO KỸ THUẬT: HỆ THỐNG SƠ ĐỒ KIẾN TRÚC TỔNG THỂ (ARCHITECTURE DIAGRAMS)
## TỔNG HỢP 7 SƠ ĐỒ CHUẨN HÓA CỦA NỀN TẢNG AI-SOAR SOC

---

## 1. GIỚI THIỆU

Tài liệu này tổng hợp toàn bộ 7 sơ đồ kiến trúc kỹ thuật của hệ thống **SOC-AIsoar-HybridRAG** (Tên cũ: `SOC-aichat-graphRAG`), được thiết kế trực quan bằng cú pháp **Mermaid**. Mỗi sơ đồ phản ánh chính xác cấu trúc thực tế của mã nguồn trong repository, thể hiện rành mạch luồng dữ liệu, mối quan hệ phụ thuộc giữa các module, cơ chế xử lý tuần tự, máy trạng thái và mô hình triển khai hạ tầng.

---

## 2. SƠ ĐỒ 1: KIẾN TRÚC TỔNG THỂ HỆ THỐNG (OVERALL ARCHITECTURE)

Sơ đồ này mô tả cấu trúc phân tầng toàn diện từ nguồn phát sinh cảnh báo bên ngoài, qua cổng tiếp nhận, động cơ SOAR cốt lõi, hệ thống tri thức Graph RAG, tầng suy luận AI Analyst, đến tầng lưu trữ và giao diện SOC Console.

```mermaid
flowchart TD
    subgraph EXT["1. Threat Detection & Ingestion Layer"]
        WAF["ModSecurity / WAF Engine"]
        WIN["Windows Endpoints / Sysmon"]
        WAZUH["Wazuh Manager (ossec-integratord)"]
        WEBHOOK["Starlette Webhook Endpoint (:8765/api/webhook/wazuh)"]
        WAF --> WAZUH
        WIN --> WAZUH
        WAZUH -->|HTTP POST JSON| WEBHOOK
    end

    subgraph INGEST["2. Ingestion & Quality Gate"]
        ING_FILTER["Ingestion Filter (min_rule_level >= 7)"]
        NORM["Alert Normalizer (WazuhAlert)"]
        DEDUP["Deduplication Engine (SHA-256 / 300s Sliding Cache)"]
        WEBHOOK --> ING_FILTER
        ING_FILTER --> NORM
        NORM --> DEDUP
    end

    subgraph ORCH["3. SOAR Core Orchestration Engine"]
        ORCHESTRATOR["SOAR Orchestrator (orchestrator.py)"]
        CTX_ENG["Context Engine (context_engine.py)"]
        AI_ANALYST["AI Analyst (ai_analyst.py)"]
        PB_ENG["Playbook Engine (playbook_engine.py)"]
        CASE_MGR["Native Case Manager (case_management.py)"]
        
        DEDUP -->|Accepted Alert| ORCHESTRATOR
        ORCHESTRATOR --> CTX_ENG
        ORCHESTRATOR --> AI_ANALYST
        ORCHESTRATOR --> PB_ENG
        ORCHESTRATOR --> CASE_MGR
    end

    subgraph KNOWLEDGE["4. Hybrid Knowledge & Graph RAG"]
        GRAPH_RAG["Graph RAG Core (graph_rag.py)"]
        NEO4J[("Neo4j Knowledge Graph (:7687)")]
        CHROMADB[("ChromaDB Vector Store (Local KB)")]
        GEMINI_CYPHER["Gemini 2.5/3.5 Cypher Generator"]
        
        CTX_ENG --> GRAPH_RAG
        GRAPH_RAG --> GEMINI_CYPHER
        GEMINI_CYPHER --> NEO4J
        GRAPH_RAG --> CHROMADB
    end

    subgraph INTELLIGENCE["5. AI Inference & Playbooks"]
        GEMINI_ANALYST["Gemini 3.5 Flash / Deterministic Fallback"]
        YAML_PLAYBOOKS["10 WAF Playbooks (playbooks/waf/manifest.yaml)"]
        
        AI_ANALYST --> GEMINI_ANALYST
        PB_ENG --> YAML_PLAYBOOKS
    end

    subgraph PERSISTENCE["6. Storage, Audit & SOC Dashboard"]
        SQLITE[("SQLite Database (data/recommendations.db)")]
        AUDIT["Immutable Audit Log (soar/audit.py)"]
        WS_SERVER["WebSocket Server (:8765/ws/alerts)"]
        STREAMLIT["Streamlit SOC L1 Console (:8501)"]
        
        ORCHESTRATOR --> SQLITE
        ORCHESTRATOR --> AUDIT
        ORCHESTRATOR --> WS_SERVER
        WS_SERVER -.->|Realtime Push| STREAMLIT
        SQLITE -.->|Query History| STREAMLIT
    end
```

### Giải thích kiến trúc:
1. **Phân tách trách nhiệm rõ ràng (Separation of Concerns)**: Tầng tiếp nhận (Starlette) hoàn toàn tách biệt với tầng trình diễn (Streamlit) và tầng phân tích (Orchestrator).
2. **Cơ chế lọc sớm (Early Filtering)**: Cảnh báo không hợp lệ hoặc trùng lặp bị ngắt ngay tại Ingestion Gate, không tiêu tốn chi phí gọi LLM hay truy vấn đồ thị.
3. **Graph RAG đóng vai trò neo tri thức (Grounding)**: Cung cấp bằng chứng thực tế từ cơ sở dữ liệu đồ thị Neo4j giúp AI Analyst loại bỏ hoàn toàn hiện tượng ảo giác (hallucination).

---

## 2. SƠ ĐỒ 2: QUAN HỆ PHỤ THUỘC GIỮA CÁC THÀNH PHẦN (COMPONENT & DEPENDENCY DIAGRAM)

Sơ đồ này biểu diễn mối quan hệ import và phụ thuộc trực tiếp giữa các module mã nguồn trong repository.

```mermaid
classDiagram
    class SOAROrchestrator {
        +context_engine: ContextEngine
        +ai_analyst: AIAnalyst
        +playbook_engine: PlaybookEngine
        +case_manager: SOC1CaseManager
        +recommendation_store: RecommendationStore
        +orchestrate(raw_alert, source, source_mode)
    }

    class ContextEngine {
        +build_context_query(alert)
        +enrich_alert(alert)
    }

    class GraphRAG {
        +query_graph_rag(question)
        +local_kb_fallback(question)
    }

    class AIAnalyst {
        +client: GeminiClient
        +analyze(alert, context)
        -_build_offline_result(alert, reason)
    }

    class PlaybookEngine {
        +manifest: dict
        +select_playbook(alert, attack_type)
        +run(alert, context)
    }

    class SOC1CaseManager {
        +create_case_from_orchestration(alert, analysis, rec)
        +generate_l1_tasks(case_id, attack_type)
    }

    class RecommendationStore {
        +db_path: Path
        +save_recommendation(rec)
        +get_all_recommendations()
    }

    class IngestionGate {
        +filter_wazuh_alert(payload)
        +normalize_wazuh_alert(payload)
        +ingest_wazuh_alert(payload)
    }

    class StarletteServer {
        +app: Starlette
        +webhook_wazuh(request)
        +websocket_endpoint(ws)
    }

    class StreamlitUI {
        +render_dashboard()
        +render_investigation_view()
    }

    StarletteServer --> IngestionGate : invokes
    StarletteServer --> SOAROrchestrator : dispatches
    SOAROrchestrator --> ContextEngine : uses
    ContextEngine --> GraphRAG : queries
    SOAROrchestrator --> AIAnalyst : invokes
    SOAROrchestrator --> PlaybookEngine : invokes
    SOAROrchestrator --> SOC1CaseManager : invokes
    SOAROrchestrator --> RecommendationStore : persists
    StreamlitUI --> RecommendationStore : reads
    StreamlitUI --> SOAROrchestrator : triggers manual runs
```

---

## 3. SƠ ĐỒ 3: LUỒNG TUẦN TỰ TIẾP NHẬN CẢNH BÁO (ALERT INGESTION SEQUENCE)

Mô tả chi tiết quá trình bắt tay HTTP, kiểm tra hợp lệ, chống trùng lặp và phản hồi ngay lập tức cho Wazuh Manager.

```mermaid
sequenceDiagram
    autonumber
    participant WZ as Wazuh Manager
    participant SS as Starlette Server (:8765)
    participant IG as Ingestion Filter
    participant NM as Alert Normalizer
    participant DP as Deduplication Engine
    participant OR as SOAR Orchestrator

    WZ->>SS: POST /api/webhook/wazuh (Payload JSON)
    SS->>IG: Validate Structure & Rules (min_level >= 7)
    alt Rule Level < 7 or Group not enabled
        IG-->>SS: Discarded (Below threshold)
        SS-->>WZ: HTTP 200 OK {"status": "DISCARDED", "reason": "Low severity"}
    else Rule Valid
        IG->>NM: Normalize Raw Fields to WazuhAlert
        NM->>DP: Check SHA-256 Fingerprint (Sliding 300s window)
        alt Cache Hit (Duplicate Payload)
            DP-->>SS: Duplicate Alert Identified
            SS-->>WZ: HTTP 200 OK {"status": "DUPLICATE", "alert_id": "ALT-001"}
        else Cache Miss (New Alert)
            DP->>DP: Store Fingerprint in Cache
            DP-->>SS: Verified Unique Alert
            SS-->>WZ: HTTP 202 Accepted {"status": "ACCEPTED", "alert_id": "ALT-001"}
            SS->>OR: Asynchronously dispatch to SOAR Orchestrator
        end
    end
```

---

## 4. SƠ ĐỒ 4: LUỒNG PHÂN TÍCH AI & GRAPH RAG HYBRID (AI & GRAPH RAG SEQUENCE)

Minh họa cách thức Context Engine phối hợp với Gemini Cypher Generator, Neo4j, ChromaDB và AI Analyst để đưa ra kết luận phân tích không ảo giác.

```mermaid
sequenceDiagram
    autonumber
    participant OR as SOAR Orchestrator
    participant CE as Context Engine
    participant GR as Graph RAG Engine
    participant GC as Gemini Cypher Generator
    participant NJ as Neo4j Graph Database
    participant CH as ChromaDB Vector Store
    participant AA as AI Analyst (Gemini 3.5 Flash)

    OR->>CE: enrich_alert(normalized_alert)
    CE->>CE: build_context_query(Entities: IP, Rule, URL)
    CE->>GR: query_graph_rag(query_string)
    
    par Dual Retrieval Path
        GR->>GC: Generate Cypher Query for entities
        GC-->>GR: Return Cypher: MATCH (t:Technique)...
        GR->>NJ: Execute Cypher Query
        NJ-->>GR: Graph Subgraph (Assets, Tactics, Links)
    and Vector Path
        GR->>CH: Similarity Search on Alert Description
        CH-->>GR: Relevant Threat Intel Snippets
    end

    alt Neo4j / Gemini Offline
        GR->>GR: Execute local_kb_fallback()
    end

    GR-->>CE: Consolidated Knowledge Context
    CE-->>OR: Enriched Alert with Graph Telemetry
    OR->>AA: analyze(enriched_alert, context)
    AA->>AA: Assemble System Prompt + 17 Schema Rules
    AA->>AA: Evaluate Payload & Status Code (403 vs 200)
    AA-->>OR: Return AnalystResult (Validated Schema)
```

---

## 5. SƠ ĐỒ 5: LUỒNG XỬ LÝ CA WAF SQL INJECTION (WAF SQLI CASE SEQUENCE)

Mô tả vòng đời xử lý kịch bản cụ thể WAF SQL Injection từ phát hiện chữ ký OWASP CRS đến khi tạo Case và chờ Analyst duyệt chặn IP.

```mermaid
sequenceDiagram
    autonumber
    participant ATT as Attacker (198.51.100.42)
    participant WAF as Reverse Proxy ModSecurity
    participant SOAR as SOAR Ingestion & Orchestrator
    participant RAG as Graph RAG Context
    participant AI as AI Analyst
    participant PE as Playbook Engine (WAF-001)
    participant CM as Case Manager
    participant SOC as SOC Level 1 Analyst (UI)

    ATT->>WAF: POST /login.php?id=1' UNION SELECT 1,users...
    WAF->>WAF: Rule 100201 Match (OWASP CRS SQLi) -> Block HTTP 403
    WAF->>SOAR: Forward Alert via Webhook (Rule 100201, HTTP 403)
    SOAR->>SOAR: Ingest, Normalize & Check Dedup
    SOAR->>RAG: Retrieve DB Topology for Target 10.0.1.10
    RAG-->>SOAR: Web Server has backend MySQL on 10.0.2.15
    SOAR->>AI: Evaluate Attack Severity & Payload Impact
    AI-->>SOAR: TRUE_POSITIVE_BLOCKED (High Severity, Conf: 0.95)
    SOAR->>PE: Run Playbook WAF-001 (SQL Injection DAG)
    PE->>PE: Evaluate S1-S4 -> Recommend BLOCK_IP (executed=False)
    SOAR->>CM: Create CASE-ALT-WAF-SQLI-001 + 6 Tasks
    SOAR->>SOC: Push WebSocket Alert to Dashboard Console
    SOC->>SOC: Review Evidence & Click "Approve BLOCK_IP"
    SOC->>SOAR: Dispatch Action via Approved Integration
```

---

## 6. SƠ ĐỒ 6: MÁY TRẠNG THÁI QUY TRÌNH WORKFLOW (WORKFLOW STATE MACHINE)

Toàn bộ quy trình xử lý của SOAR được mô hình hóa qua máy trạng thái 9 bước xác định, đảm bảo tính toàn vẹn trạng thái trong mọi điều kiện (kể cả khi mất kết nối mạng hoặc lỗi ngoại lệ).

```mermaid
stateDiagram-v2
    [*] --> RECEIVED: Webhook payload nhận được
    RECEIVED --> INGESTED: Vượt qua bộ lọc Ingestion Gate
    RECEIVED --> DISCARDED: Rule Level < 7 hoặc ngoài phạm vi
    
    INGESTED --> NORMALIZED: Chuyển đổi thành công schema WazuhAlert
    NORMALIZED --> DUPLICATE: SHA-256 trùng trong sliding window 300s
    NORMALIZED --> CONTEXT_ENRICHED: Graph RAG truy vấn hoàn tất
    
    CONTEXT_ENRICHED --> ANALYZED: AI Analyst trả về 17 trường hợp lệ
    CONTEXT_ENRICHED --> ANALYZED_FALLBACK: Lỗi Gemini -> Dùng rule-based offline
    
    ANALYZED --> PLAYBOOK_SELECTED: Khớp mã WAF-001 -> WAF-010
    ANALYZED_FALLBACK --> PLAYBOOK_SELECTED
    
    PLAYBOOK_SELECTED --> RECOMMENDATION_GENERATED: Đề xuất hành động Advisory
    RECOMMENDATION_GENERATED --> PENDING_APPROVAL: Khởi tạo Case L1 & Chờ Analyst
    
    PENDING_APPROVAL --> COMPLETED: Analyst duyệt hành động & Đóng Case
    PENDING_APPROVAL --> REJECTED: Analyst từ chối đề xuất
    
    DISCARDED --> [*]
    DUPLICATE --> [*]
    COMPLETED --> [*]
    REJECTED --> [*]
```

---

## 7. SƠ ĐỒ 7: KIẾN TRÚC TRIỂN KHAI HẠ TẦNG (DEPLOYMENT ARCHITECTURE)

Sơ đồ mô tả không gian mạng, các cổng giao tiếp và các dịch vụ chạy thực tế trên máy chủ triển khai.

```mermaid
flowchart TB
    subgraph DMZ["Mạng DMZ / External Edge"]
        CLIENT["Web Client / Tác nhân mạng"]
        MODSEC["Nginx + ModSecurity WAF (:80, :443)"]
        CLIENT -->|HTTP Requests| MODSEC
    end

    subgraph SEC_MGMT["Mạng Giám sát An ninh (Security Ops Zone)"]
        WAZUH_SRV["Wazuh Manager Server (:1514, :55000)"]
        MODSEC -.->|ossec-agent log stream| WAZUH_SRV
    end

    subgraph SOAR_SRV["Máy chủ Nền tảng AI-SOAR (Localhost / Docker)"]
        subgraph APPS["Application Services"]
            STARLETTE["Starlette Ingestion Server\n(Port: 8765 / Uvicorn)\n- /api/webhook/wazuh\n- /api/health\n- /ws/alerts"]
            STREAMLIT["Streamlit SOC L1 Console\n(Port: 8501)\n- soc_ui.py Dashboard\n- Case Management View"]
        end

        subgraph DATA_ENGINES["Data & Knowledge Stores"]
            SQLITE_DB[("SQLite Database\ndata/recommendations.db\n(WAL Mode enabled)")]
            CHROMA_DB[("ChromaDB Vector Store\ndata/chroma_db\n(Embeddings KB)")]
            NEO4J_DB[("Neo4j Graph Database\n(Port: 7687 Bolt, 7474 HTTP)\nKnowledge Graph")]
        end

        subgraph CLOUD_AI["Cloud AI Services"]
            GEMINI_API["Google Gemini Pro / Flash API\n(HTTPS Outbound :443)"]
        end

        WAZUH_SRV -->|HTTP Webhook POST| STARLETTE
        STARLETTE --> SQLITE_DB
        STARLETTE --> GEMINI_API
        STARLETTE --> NEO4J_DB
        STARLETTE --> CHROMA_DB
        STREAMLIT --> SQLITE_DB
        STREAMLIT -.->|WebSocket Client| STARLETTE
    end
```

### Thông số cấu hình cổng mạng và dịch vụ:
* **Port 8765 (TCP)**: Starlette Server (Webhook Ingestion, REST APIs, WebSocket real-time broadcast).
* **Port 8501 (TCP)**: Streamlit SOC Level 1 Web Dashboard.
* **Port 7687 (TCP)**: Neo4j Bolt Protocol (Kết nối Graph Database).
* **Port 7474 (TCP)**: Neo4j Web Browser Console (Quản trị trực quan đồ thị tri thức).
* **Port 443 (TCP Outbound)**: Kết nối HTTPS an toàn ra Google Gemini API endpoint.
* **Port 1514 (UDP/TCP)**: Wazuh Agent to Manager communication channel.
