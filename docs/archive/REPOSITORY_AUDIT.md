# REPOSITORY AUDIT REPORT – AI-SOAR SOC PLATFORM

- **Dự án:** AI-SOAR SOC Platform (`SOC-aichat-graphRAG-`)
- **Vai trò thực hiện:** Senior SOC Architect, Senior Python Engineer, AI Engineer, SOAR Engineer
- **Thời gian đánh giá:** 2026-11-04
- **Trạng thái baseline tests:** 89 passed, 1 skipped (90 collected) trong 8.81s

---

## 1. TỔNG QUAN CẤU TRÚC REPOSITORY

Kho lưu trữ gồm 4 mảng chính:
1. **Interactive Investigation & Graph RAG Chatbot:** `app.py`, `soc_ui.py`, `graph_rag.py`, `base_rag.py`.
2. **SOAR Engine & Processing Pipeline (`soar/`):**
   - Ingestion & Normalization: `ingestion.py`, `normalizer.py`, `dataset_loader.py`.
   - Schemas & State: `schemas.py`, `analyst_schemas.py`, `workflow.py`, `audit.py`.
   - Context & Knowledge: `context_engine.py`, `knowledge_retriever.py`, `config_store.py`.
   - Rules & AI Reasoning: `rule_engine.py`, `ai_analyst.py`.
   - Playbooks & Dispatch: `playbook_engine.py`, `approval_store.py`.
   - Persistence: `soar/recommendation/store.py` (SQLite).
   - Simulator: `soar/simulator/wazuh_simulator.py`.
   - Legacy TheHive Connector: `soar/thehive_connector.py` (cần loại bỏ hoàn toàn).
3. **SOC Dashboard & Server (`soc_dashboard/`):**
   - ASGI Server (Starlette): `soc_dashboard/server.py`.
   - Core & Mapping: `soc_dashboard/core.py`.
   - Web Assets: `soc_dashboard/web/` (`soc1.html`, `index.html`, `soc_config.html`, `app.js`, `styles.css`).
4. **Knowledge Base & Graph ETL (`soc_knowledge/` & root scripts):**
   - Catalog & Offline Evaluation: `soc_knowledge/catalog.py`, `soc_knowledge/evaluation.py`, `soc_knowledge/dry_run.py`.
   - ETL scripts: `ingest_cyber_knowledge.py`, `ingest_knowledge.py`, `ingest_log_chroma.py`, `ingest_all_datasets_and_yaml.py`, `ingest_all_logs.py`, `ingest_logs.py`.
   - Knowledge data: `soc_knowledge/`, `chroma_db/`, `datatest.zip`.

---

## 2. PHÂN TÍCH TỪNG MODULE PYTHON & ENTRYPOINTS

### 2.1. Các Entrypoint Thực Tế

| Entrypoint | Công nghệ | Mục đích | Module phụ thuộc |
|---|---|---|---|
| `app.py` | Streamlit (Port 8501) | Chatbot điều tra vết log hệ thống (WFP Event 5156/5158), sinh Cypher tự động truy vấn Neo4j + ChromaDB | `base_rag.py`, `neo4j`, `langchain_chroma`, `langchain_google_genai` |
| `soc_ui.py` | Streamlit (Port 8502) | Giao diện nạp log JSON vào ChromaDB và hỏi đáp song song Base RAG vs Hybrid Graph RAG | `graph_rag.py`, `base_rag.py`, `ingest_log_chroma.py` |
| `soc_dashboard/server.py` | Starlette / Uvicorn (Port 8000) | REST API, WebSocket (`/ws/events`), Webhook tiếp nhận alert (`/api/alerts/wazuh`, `/api/dry-runs`), phục vụ Web Dashboard (`/soc1`) | `soar.orchestrator`, `soar.rule_engine`, `soar.approval_store`, `soar.recommendation.store`, `soc_knowledge` |
| `soar/dataset_loader.py` | Python CLI (`-m soar.dataset_loader`) | Phát lại (replay) tập log từ file ZIP/JSONL vào pipeline SOAR | `soar.normalizer`, `soar.orchestrator` |
| `soar/simulator/wazuh_simulator.py` | Python CLI (`-m soar.simulator.wazuh_simulator`) | Giả lập phát sinh alert WAF/Web Wazuh và đẩy vào Webhook SOAR | `urllib.request` |

### 2.2. Phân tích Module Chi Tiết

#### Nhóm Graph RAG & Investigation
- **`graph_rag.py`:** Cốt lõi của Hybrid Graph RAG. Cung cấp hàm `query_graph_rag(user_question) -> (answer, cypher, graph_data)`.
  - Sinh Cypher động qua Gemini LLM.
  - Thực thi truy vấn trên Neo4j AuraDB.
  - Truy vấn ngữ nghĩa trên ChromaDB.
  - Tổng hợp câu trả lời dựa trên bằng chứng đồ thị và lý thuyết.
  - *Đánh giá:* **HOẠT ĐỘNG TỐT - GIỮ NGUYÊN VÀ TÁI SỬ DỤNG**.
- **`base_rag.py`:** Truy vấn Vector DB Chroma + JSON files. Được dùng bởi `app.py` và `soc_ui.py`.
  - *Đánh giá:* **GIỮ**.

#### Nhóm SOAR Ingestion, Schemas & Lifecycle
- **`soar/schemas.py`:** Định nghĩa `NormalizedAlert`, `WorkflowEvent`, `AuditRecord`, `redact_sensitive_dict()`.
  - Có tính năng bảo mật che dấu mật khẩu/token.
  - Chuyển đổi từ raw Wazuh alert (`from_raw_alert`).
  - *Đánh giá:* **CỐT LÕI - GIỮ & NÂNG CẤP TRẠNG THÁI VÒNG ĐỜI**.
- **`soar/normalizer.py`:** Chuẩn hóa Wazuh alert từ các log ModSecurity / Nginx / WAF / DVWA thực tế. Tính fingerprint SHA-256 để chống trùng lặp.
  - *Đánh giá:* **CỐT LÕI - GIỮ**.
- **`soar/ingestion.py`:** Tiếp nhận alert, kiểm tra trùng lặp (in-memory + database), chuẩn hóa, ghi audit log và workflow ban đầu.
  - *Đánh giá:* **CỐT LÕI - GIỮ**.
- **`soar/workflow.py`:** State machine quản lý trạng thái xử lý sự cố.
  - *Đánh giá:* **CỐT LÕI - GIỮ**.
- **`soar/audit.py`:** Quản lý nhật ký kiểm toán (Audit Trail) cho toàn bộ quyết định của SOAR.
  - *Đánh giá:* **CỐT LÕI - GIỮ**.

#### Nhóm AI Analyst & Context Engine
- **`soar/context_engine.py`:** Context Adapter kết nối trực tiếp với `query_graph_rag` từ `graph_rag.py`. Trích xuất indicator (IP, rule_id, process) và thu thập bằng chứng từ Neo4j/ChromaDB.
  - *Đánh giá:* **CỐT LÕI - GIỮ & TỐI ƯU HÓA**.
- **`soar/analyst_schemas.py`:** Định nghĩa schema kết quả phân tích `AnalystResult`, `SeverityAssessment`, `AnalystRecommendation`.
  - *Đánh giá:* **REFACTOR**: Bổ sung đầy đủ 17 trường bắt buộc theo Master Prompt mà không phá vỡ tính tương thích ngược.
- **`soar/ai_analyst.py`:** Tầng phân tích suy luận dựa trên bằng chứng (evidence-grounded). Hỗ trợ cả mock/offline và live Gemini invocation.
  - *Đánh giá:* **REFACTOR**: Hoàn thiện schema output, phòng chống hallucination, mapping MITRE ATT&CK.

#### Nhóm Playbook Engine & Rule Engine
- **`soar/rule_engine.py`:** Đánh giá luật xác định, ánh xạ mức độ nghiêm trọng, phát hiện pattern tấn công, phân loại action (MONITOR, INVESTIGATE, BLOCK, KILL).
  - Có tham chiếu tới `thehive_case_template`.
  - *Đánh giá:* **REFACTOR**: Loại bỏ tham chiếu TheHive, chuyển sang Internal SOC Case.
- **`soar/playbook_engine.py`:** Modular DAG Playbook Engine. Hiện có 7 built-in playbooks (SQLi, Path Traversal, Command Injection, XSS, Brute-force, Webshell, Generic).
  - *Đánh giá:* **REFACTOR & MỞ RỘNG**: Chuẩn hóa thành Playbook Engine tải được cấu hình từ `playbooks/waf/`, hỗ trợ đủ 10 WAF Playbooks theo chuẩn YAML manifest.

#### Nhóm Persistence & Case Management
- **`soar/recommendation/store.py`:** SQLite database lưu trữ toàn bộ khuyến nghị, alert đã xử lý, nhật ký duyệt của analyst và internal case files.
  - *Đánh giá:* **CỐT LÕI - GIỮ**.
- **`soar/approval_store.py`:** Quản lý các yêu cầu phê duyệt hành động (Human-in-the-loop).
  - *Đánh giá:* **CỐT LÕI - GIỮ**.
- **`soar/thehive_connector.py`:** Module kết nối TheHive bên ngoài.
  - *Đánh giá:* **LOẠI BỎ TOÀN BỘ (OBSOLETE / OUT OF SCOPE)**.

#### Nhóm Dashboard & API
- **`soc_dashboard/server.py`:** Server Starlette cung cấp giao diện SOC1, Webhook, API endpoints.
  - *Đánh giá:* **CỐT LÕI - GIỮ & NÂNG CẤP**: Loại bỏ TheHive keys khỏi API responses, hoàn thiện API cho WAF Playbooks và Case Management.
- **`soc_dashboard/core.py`:** Hàm helper phân tích dataset, format preview, mapping configuration.
  - *Đánh giá:* **CỐT LÕI - GIỮ**.

---

## 3. PHÂN LOẠI THÀNH PHẦN THEO YÊU CẦU DỰ ÁN

| Danh mục | Thành phần | Trạng thái hiện tại | Kế hoạch hành động |
|---|---|---|---|
| **Hoạt động tốt, Cần giữ** | `graph_rag.py`, `base_rag.py`, `app.py`, `soc_ui.py`, `soar/schemas.py`, `soar/ingestion.py`, `soar/normalizer.py`, `soar/dataset_loader.py`, `soar/workflow.py`, `soar/audit.py`, `soar/approval_store.py`, `soar/recommendation/store.py`, `soar/simulator/wazuh_simulator.py`, `soc_dashboard/server.py`, `soc_dashboard/core.py` | Ổn định, 89 unit tests pass | Bảo tồn 100%, không viết lại từ đầu |
| **Cần Refactor** | `soar/orchestrator.py` | Đang import TheHiveConnector | Gỡ bỏ TheHive, hợp nhất với Internal SOC1 Case Engine |
| **Cần Refactor** | `soar/rule_engine.py` | Có trường thehive_case_template | Đổi sang case_template nội bộ |
| **Cần Refactor** | `soar/analyst_schemas.py` & `soar/ai_analyst.py` | Chưa có đủ 17 trường bắt buộc theo Master Prompt | Bổ sung đầy đủ 17 trường chuẩn hóa, backward compatible |
| **Cần Refactor** | `soar/context_engine.py` | Context enrichment đơn giản | Bổ sung WAF context, destination IP, port mapping |
| **Cần Mở rộng** | `soar/playbook_engine.py` & `playbooks/waf/` | Mới có 7 playbook hardcoded | Xây dựng thư mục `playbooks/waf/` gồm 10 Playbooks YAML + manifest, engine đọc động |
| **Trùng lặp / Thừa** | `soar/thehive_connector.py` | Client TheHive không dùng | XÓA |
| **File rác / Scratch** | `Untitled-1.ipynb` | Jupyter notebook kiểm tra test lẻ | XÓA |
| **File không dùng** | `check_nodes.py`, `unzip_and_inspect.py` | Script test thủ công từ giai đoạn đầu | Tinh gọn hoặc lưu vào scratch |

---

## 4. MA TRẬN PHỤ THUỘC (DEPENDENCY GRAPH)

```mermaid
graph TD
    subgraph Ingestion
        WazuhSim[wazuh_simulator.py] -->|HTTP POST| Srv[soc_dashboard/server.py]
        Zip[datatest.zip] -->|load_dataset| DLoader[soar/dataset_loader.py]
        DLoader --> Norm[soar/normalizer.py]
        Srv --> Ingest[soar/ingestion.py]
        Ingest --> Norm
        Norm --> Schemas[soar/schemas.py]
    end

    subgraph Core SOAR
        Ingest --> Orch[soar/orchestrator.py]
        Orch --> Ctx[soar/context_engine.py]
        Orch --> Rules[soar/rule_engine.py]
        Orch --> AI[soar/ai_analyst.py]
        Orch --> PB[soar/playbook_engine.py]
        Orch --> RecStore[soar/recommendation/store.py]
        Orch --> Appr[soar/approval_store.py]
        Orch --> Audit[soar/audit.py]
        Orch --> WF[soar/workflow.py]
    end

    subgraph Graph RAG
        Ctx --> GRAG[graph_rag.py]
        GRAG --> Neo4j[(Neo4j AuraDB)]
        GRAG --> Chroma[(ChromaDB)]
        GRAG --> Gemini[Gemini LLM]
        AI --> Gemini
    end

    subgraph Presentation
        Srv --> UI1[soc_dashboard/web/soc1.html]
        AppStreamlit[app.py / soc_ui.py] --> GRAG
        AppStreamlit --> RecStore
    end
```

---

## 5. ĐÁNH GIÁ RỦI RO KHI THAY ĐỔI

1. **Rủi ro khi loại bỏ `TheHiveConnector`:**
   - Các bài test `test_soar_orchestrator_pipeline.py` và `test_two_dashboard_api.py` có assertion kiểm tra `thehive_result` hoặc `"thehive": "mock_first"`.
   - *Biện pháp giảm thiểu:* Thay thế bằng `InternalSOC1CaseResult` / `soc1_case_file`, cập nhật các test assertion tương ứng để đảm bảo 100% test pass.
2. **Rủi ro khi mở rộng `AnalystResult`:**
   - Các component UI và test đang đọc thuộc tính cũ như `observations`, `inferences`, `recommendations`, `severity_assessment`.
   - *Biện pháp giảm thiểu:* Giữ nguyên các trường cũ, bổ sung thêm các trường chuẩn hóa theo Master Prompt (`alert_id`, `classification`, `attack_type`, `mitre_techniques`, `evidence`, `reasoning`, `false_positive_assessment`, `recommended_actions`, `playbook_id`, `analyst_notes`, `requires_human_review`).
3. **Rủi ro hồi quy Graph RAG:**
   - `query_graph_rag()` đang được gọi bởi `soc_ui.py` và `context_engine.py`.
   - *Biện pháp giảm thiểu:* Giữ nguyên chữ ký `query_graph_rag(user_question) -> tuple[str, str, list[str]]`.

---

## 6. KẾT LUẬN & BƯỚC TIẾP THEO

Repository đang ở trạng thái kỹ thuật tốt, có nền tảng vững chắc với 89 unit tests đã pass.
Chúng ta sẽ tiến hành ngay **PHASE 2 (Cleanup & TheHive Removal)** theo đúng nguyên tắc không gián đoạn.
