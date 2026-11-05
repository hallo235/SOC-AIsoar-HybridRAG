# TỔNG HỢP HỆ THỐNG SƠ ĐỒ KIẾN TRÚC VÀ QUY TRÌNH (ARCHITECTURE DIAGRAMS)
## DỰ ÁN: SOC-AIsoar-HybridRAG
### Hệ thống 9 Sơ đồ Chuẩn hóa Mermaid: Kiến trúc Tổng thể, Thành phần, Tuần tự Xử lý, Playbook, Vòng đời Sự cố & Triển khai

---

## 1. SƠ ĐỒ KIẾN TRÚC TỔNG THỂ (OVERALL SYSTEM ARCHITECTURE)

```mermaid
flowchart TD
    subgraph DataSources["TẦNG 1: NGUỒN CẢNH BÁO (DATA SOURCES)"]
        WazuhSIEM["Wazuh SIEM / WAF (Active-Responses Webhook)"]
        DatasetZip["Dataset Replay (datatest.zip - 8 Alerts)"]
        LogFiles["WFP Log JSON (EventID 5156 / 5158)"]
        WazuhSim["Wazuh Alert Simulator (6 Scenarios)"]
    end

    subgraph SOARCore["TẦNG 2: LÕI ĐIỀU PHỐI SOAR (SOAR CORE ENGINE)"]
        Ingest["soar.ingestion (Ingestion & Trace ID)"]
        Norm["soar.normalizer (Redaction & SHA-256 Fingerprint)"]
        RuleEng["soar.rule_engine (0-Cost Deterministic Engine)"]
        Workflow["soar.workflow (17-State Finite State Machine)"]
        Audit["soar.audit (Immutable Audit Trail)"]
    end

    subgraph HybridRAG["TẦNG 3: TRUY XUẤT TRI THỨC LAI (HYBRID RAG)"]
        Neo4j[("Neo4j AuraDB (Host, Process, Port, Technique)")]
        Chroma[("ChromaDB Vector (WFP Docs, MITRE T1190/T1071)")]
        Retriever["soar.knowledge_retriever (Parameterized Cypher)"]
        ContextEng["soar.context_engine (Indicator Extraction)"]
    end

    subgraph AIAnalyst["TẦNG 4: TRỢ LÝ PHÂN TÍCH AI (AI SECURITY ANALYST)"]
        GeminiCore["Google Gemini 3.5 Flash (Fallback Lite)"]
        PromptEng["Anti-Hallucination Prompt Template"]
        Schema17["17-Field Standardized JSON Output"]
        Grounding["Evidence Grounding & Citation Check"]
    end

    subgraph PlaybookEngine["TẦNG 5: KỊCH BẢN PHẢN ỨNG (PLAYBOOK & CASE ENGINE)"]
        Playbooks["10 Modular WAF YAML Playbooks (WAF-001 - 010)"]
        DAGEngine["soar.playbook_engine (Step-Based Execution S1-S4)"]
        CaseMgr["soar.case_management (Native CASE-id & Tasks)"]
        ApprStore["soar.approval_store (Human-in-the-Loop)"]
        ActionAdvisory["Advisory Action Dispatcher (Safe Mode)"]
    end

    subgraph Presentation["TẦNG 6: GIAO DIỆN & LƯU TRỮ (SOC L1 CONSOLE)"]
        StreamlitUI["Streamlit Console (soc_ui.py - 5 Tabs)"]
        StarletteAPI["Starlette Server & WebSocket (Port 8765)"]
        SQLiteStore[("SQLite recommendations.db (WAL Mode)")]
    end

    DataSources --> Ingest --> Norm --> RuleEng
    Norm --> Workflow
    Norm --> Audit
    RuleEng --> ContextEng
    ContextEng --> Retriever --> Neo4j
    ContextEng --> Chroma
    ContextEng --> Grounding --> GeminiCore
    PromptEng --> GeminiCore --> Schema17
    Schema17 --> DAGEngine
    Playbooks --> DAGEngine
    DAGEngine --> CaseMgr
    DAGEngine --> ApprStore --> ActionAdvisory
    ActionAdvisory --> SQLiteStore
    CaseMgr --> SQLiteStore
    SQLiteStore --> StreamlitUI
    StarletteAPI <--> StreamlitUI
```

---

## 2. SƠ ĐỒ THÀNH PHẦN CHI TIẾT (COMPONENT ARCHITECTURE)

```mermaid
graph LR
    subgraph PackageSOAR["Package: soar"]
        Orchestrator["SOAROrchestrator"]
        Schemas["NormalizedAlert / Redaction"]
        Normalizer["normalizer & fingerprinting"]
        Ingestion["ingest_wazuh_alert"]
        RuleEngine["RuleEngine"]
        ContextEngine["ContextEngine"]
        KnowledgeRetriever["KnowledgeRetriever"]
        AIAnalyst["AIAnalyst"]
        PlaybookEngine["PlaybookEngine"]
        CaseManager["SOC1CaseManager"]
        ApprovalStore["ApprovalStore"]
        Workflow["WorkflowStateMachine"]
        Audit["AuditTrail"]
        ConfigManager["ConfigManager"]
        RecommendationStore["RecommendationStore"]
    end

    subgraph PackageDashboard["Package: soc_dashboard"]
        Server["Starlette App (server.py)"]
        EventHub["EventHub (WebSocket Broadcast)"]
        Core["MockPipeline & Dataset Catalog"]
    end

    subgraph PackageUI["User Interfaces"]
        StreamlitConsole["soc_ui.py (Streamlit 5 Tabs)"]
        StreamlitChat["app.py (RAG Chatbot)"]
    end

    Orchestrator --> Ingestion
    Orchestrator --> Schemas
    Orchestrator --> Normalizer
    Orchestrator --> RuleEngine
    Orchestrator --> ContextEngine
    Orchestrator --> KnowledgeRetriever
    Orchestrator --> AIAnalyst
    Orchestrator --> PlaybookEngine
    Orchestrator --> CaseManager
    Orchestrator --> ApprovalStore
    Orchestrator --> Workflow
    Orchestrator --> Audit
    Orchestrator --> RecommendationStore

    Server --> Orchestrator
    Server --> EventHub
    StreamlitConsole --> Orchestrator
    StreamlitConsole --> RecommendationStore
    StreamlitChat --> KnowledgeRetriever
```

---

## 3. BIỂU ĐỒ TUẦN TỰ TIẾP NHẬN CẢNH BÁO (ALERT INGESTION SEQUENCE)

```mermaid
sequenceDiagram
    autonumber
    actor Wazuh as Wazuh SIEM / WAF
    participant Server as Starlette Server (/api/webhook/wazuh)
    participant Ingest as soar.ingestion
    participant Norm as soar.normalizer
    participant Store as RecommendationStore (SQLite)
    participant Orch as SOAROrchestrator

    Wazuh->>Server: HTTP POST /api/webhook/wazuh (Raw Alert JSON)
    Server->>Server: _require_local() & Size Check (<6 MiB)
    Server->>Orch: process_raw_alert(raw_alert)
    Orch->>Ingest: ingest_wazuh_alert(raw_alert)
    Ingest->>Norm: compute_record_fingerprint(raw_alert)
    Norm-->>Ingest: SHA-256 Fingerprint
    Ingest->>Store: get_by_fingerprint(fingerprint)
    
    alt Trường hợp Trùng lặp (Duplicate Alert)
        Store-->>Ingest: Existing Recommendation Found
        Ingest-->>Orch: status = "DUPLICATE"
        Orch-->>Server: OrchestrationResult (status="DUPLICATE")
        Server-->>Wazuh: HTTP 200 OK (Idempotent: Alert Ignored)
    else Trường hợp Cảnh báo Mới (Accepted Alert)
        Store-->>Ingest: None
        Ingest->>Norm: normalize_wazuh_alert() & redact_sensitive_dict()
        Norm-->>Ingest: NormalizedAlert Object
        Ingest-->>Orch: status = "accepted", normalized_alert, trace_id
        Orch->>Orch: Tiếp tục chuyển sang Stage 2 (Enrichment)
        Server-->>Wazuh: HTTP 202 Accepted (alert_id, trace_id)
    end
```

---

## 4. BIỂU ĐỒ TUẦN TỰ TRUY XUẤT HYBRID RAG (HYBRID RAG RETRIEVAL SEQUENCE)

```mermaid
sequenceDiagram
    autonumber
    participant Orch as SOAROrchestrator
    participant Context as ContextEngine
    participant GraphRAG as graph_rag / KnowledgeRetriever
    participant Neo4j as Neo4j AuraDB (Bolt)
    participant VectorRAG as base_rag / ChromaDB
    participant Fallback as Local KB Fallback

    Orch->>Context: enrich(NormalizedAlert)
    Context->>Context: extract_indicators (IP, Rule ID, Process)
    
    par Truy vấn Nhánh 1: Graph RAG
        Context->>GraphRAG: retrieve_for_alert(alert)
        alt Neo4j Online
            GraphRAG->>Neo4j: Parameterized Cypher Query (Timeout 3.5s)
            Neo4j-->>GraphRAG: Graph Nodes & Relationships Data
        else Neo4j Offline / Lỗi mạng
            GraphRAG->>Fallback: Tra cứu WAF_ATTACK_MITRE_MAPPING
            Fallback-->>GraphRAG: Local MITRE Facts (T1190, T1059,...)
        end
        GraphRAG-->>Context: List[ContextEvidence] (Graph Ground Truth)
    and Truy vấn Nhánh 2: Vector RAG
        Context->>VectorRAG: query_vector_database(question, k=2)
        VectorRAG->>VectorRAG: Cosine Similarity Search
        VectorRAG-->>Context: Top-2 Theoretical Document Chunks
    end

    Context->>Context: Context Fusion (Graph Evidence + Vector Docs)
    Context-->>Orch: ContextResult (evidence_count, status="SUCCESS")
```

---

## 5. BIỂU ĐỒ TUẦN TỰ PHÂN TÍCH AI ANALYST (AI ANALYST SEQUENCE)

```mermaid
sequenceDiagram
    autonumber
    participant Orch as SOAROrchestrator
    participant Analyst as AIAnalyst
    participant LLM as Google Gemini 3.5 Flash
    participant Guard as Grounding Verification

    Orch->>Analyst: analyze(NormalizedAlert, ContextResult)
    Analyst->>Analyst: _build_prompt (Grounded System Instruction)
    
    alt Có API Key & Cho phép Live
        Analyst->>LLM: invoke(Prompt with Alert & Context)
        LLM-->>Analyst: Raw JSON Response (17 Fields)
        Analyst->>Analyst: _normalize_model_output (Regex Clean Fences)
        Analyst->>Guard: _filter_evidence_refs(refs, valid_evidence_ids)
        Guard-->>Analyst: Validated Grounded References
        Analyst->>Analyst: _build_result (AnalystResult Dataclass)
    else Mất mạng / Thiếu Key / Model Timeout
        Analyst->>Analyst: _build_offline_result (Deterministic Fallback)
        Analyst->>Analyst: Điền đủ 17 trường JSON bằng luật nội bộ
    end

    Analyst-->>Orch: AnalystResult (17 trường chuẩn hóa)
```

---

## 6. SƠ ĐỒ QUY TRÌNH KỊCH BẢN WAF PLAYBOOK (WAF PLAYBOOK WORKFLOW)

```mermaid
flowchart TD
    Start(["Nhận Alert & AI Analysis"]) --> SelectPB{"Chọn Playbook phù hợp"}
    
    SelectPB -->|SQLi| PB1["WAF-001: SQL Injection"]
    SelectPB -->|XSS| PB2["WAF-002: Cross-Site Scripting"]
    SelectPB -->|RCE| PB3["WAF-003: Remote Code Execution"]
    SelectPB -->|LFI| PB4["WAF-004: Local File Inclusion"]
    SelectPB -->|Flood| PB5["WAF-005: HTTP Flood / DoS"]
    SelectPB -->|Other| PB_Other["WAF-006 đến WAF-010"]

    subgraph DAG_Execution["Thực thi 4 Bước DAG Playbook"]
        S1["Bước S1: Xác thực WAF Rule Match & Payload Signature"] --> S2["Bước S2: Đối chiếu HTTP Status Code (403 Blocked vs 200 OK)"]
        S2 --> S3["Bước S3: Tương quan Graph RAG với Database/Host"]
        S3 --> S4["Bước S4: Đánh giá Khai thác & Sinh Khuyến nghị"]
    end

    PB1 --> DAG_Execution
    PB2 --> DAG_Execution
    PB3 --> DAG_Execution
    PB4 --> DAG_Execution
    PB5 --> DAG_Execution
    PB_Other --> DAG_Execution

    DAG_Execution --> ActionGen["Sinh Proposed Action (BLOCK_IP / ISOLATE)"]
    ActionGen --> SafeGuard["AdvisoryActionHandler (executed: false, status: RECOMMENDED_ONLY)"]
    SafeGuard --> EndPB(["Chuyển sang Cổng Duyệt SOC L1"])
```

---

## 7. BIỂU ĐỒ VÒNG ĐỜI SỰ CỐ (INCIDENT LIFECYCLE STATE DIAGRAM)

```mermaid
stateDiagram-v2
    [*] --> RECEIVED : Nhận Alert từ Wazuh
    RECEIVED --> NORMALIZED : Chuẩn hóa schema & Redaction
    NORMALIZED --> ENRICHED : Hoàn thành truy vấn Graph RAG
    ENRICHED --> ANALYZING : Đưa vào AI Analyst
    ANALYZING --> ANALYZED : Hoàn tất suy luận 17 trường
    ANALYZED --> RECOMMENDED : Khớp Playbook DAG
    RECOMMENDED --> CASE_INITIALIZED : Khởi tạo CASE-id nội bộ
    CASE_INITIALIZED --> PENDING_APPROVAL : Yêu cầu duyệt hành động (BLOCK/KILL)
    
    state Human_Review {
        PENDING_APPROVAL --> APPROVED : Chuyên viên SOC bấm APPROVE
        PENDING_APPROVAL --> REJECTED : Chuyên viên SOC bấm REJECT
    }

    APPROVED --> RESOLVED : Áp dụng khuyến nghị & Đóng case
    REJECTED --> DISMISSED : Đánh dấu False Positive & Đóng case
    RESOLVED --> [*]
    DISMISSED --> [*]
```

---

## 8. SƠ ĐỒ CƠ SỞ DỮ LIỆU TOÀN CỤC (DATABASE ARCHITECTURE)

```mermaid
erDiagram
    RECOMMENDATIONS {
        string recommendation_id PK
        string correlation_id
        string alert_id
        string fingerprint UK
        string source
        string attack_type
        string severity
        float confidence
        int risk_score
        string summary
        json evidence_json
        json playbook_json
        json proposed_actions_json
        string execution_mode
        string status
        json analyst_review_json
        json source_alert_json
        string created_at
        string updated_at
    }

    CASE_FILE {
        string case_id PK
        string title
        string priority
        string severity
        string status
        json observables
        json tasks
        json notes
        string verdict
    }

    APPROVAL_RECORD {
        string approval_id PK
        string event_id
        string action
        string target
        string status
        string created_at
        string expires_at
        string decided_at
        string approver
        string decision_note
    }

    NEO4J_GRAPH {
        node Host
        node Process
        node IPAddress
        node Port
        node NetworkConnection
        node Technique
        relationship RUNS
        relationship TRIGGERED
        relationship TO_IP
        relationship TO_PORT
    }

    CHROMADB_VECTORSTORE {
        collection wfp_knowledge
        metadata source
        vector embedding_768d
        string document_text
    }

    RECOMMENDATIONS ||--|| CASE_FILE : embeds_in_analyst_review
    RECOMMENDATIONS ||--|| APPROVAL_RECORD : references_approval
    RECOMMENDATIONS }o--|| NEO4J_GRAPH : extracts_evidence
    RECOMMENDATIONS }o--|| CHROMADB_VECTORSTORE : extracts_theory
```

---

## 9. SƠ ĐỒ TRIỂN KHAI HẠ TẦNG (DEPLOYMENT ARCHITECTURE)

```mermaid
graph TD
    subgraph ClientLayer["TẦNG TRÌNH DUYỆT NGƯỜI DÙNG"]
        Browser["SOC L1 Analyst Web Browser"]
    end

    subgraph HostServer["MÁY CHỦ ỨNG DỤNG (LOCAL / ON-PREMISE SERVER)"]
        subgraph StreamlitApp["Streamlit Frontend (Port 8501)"]
            Console["soc_ui.py (5 Console Tabs)"]
        end

        subgraph StarletteApp["Starlette Backend (Port 8765)"]
            APIGateway["REST API Endpoints (/api/v1/...)"]
            WebSocketHub["WebSocket Event Server (/ws/events)"]
            SOARCore["SOAR Orchestrator & Playbook Engine"]
        end

        subgraph StorageLocal["Local Disk Storage"]
            SQLiteFile[("SQLite: data/recommendations.db (WAL Mode)")]
            ChromaDir[("ChromaDB: ./chroma_db (HNSW Index)")]
            PlaybookDir["YAML Playbooks: playbooks/waf/*.yaml"]
            ConfigJSON["Cấu hình: data/soar_config.json"]
        end
    end

    subgraph CloudServices["DỊCH VỤ ĐÁM MÂY BÊN NGOÀI (EXTERNAL CLOUD)"]
        Neo4jCloud[("Neo4j AuraDB (Bolt Protocol: Port 7687)")]
        GeminiAPI["Google Gemini API (HTTPS: gemini-3.5-flash)"]
    end

    subgraph SecuritySensors["CẢM BIẾN AN NINH MẠNG"]
        WazuhManager["Wazuh SIEM Server / Active Response"]
    end

    Browser -->|HTTP Port 8501| StreamlitApp
    Browser -->|WebSocket Port 8765| WebSocketHub
    WazuhManager -->|HTTP POST Webhook: Port 8765| APIGateway
    APIGateway --> SOARCore
    StreamlitApp --> SOARCore
    SOARCore --> SQLiteFile
    SOARCore --> ChromaDir
    SOARCore --> PlaybookDir
    SOARCore --> ConfigJSON
    SOARCore -->|TLS Bolt / Cypher| Neo4jCloud
    SOARCore -->|REST HTTPS| GeminiAPI
```
