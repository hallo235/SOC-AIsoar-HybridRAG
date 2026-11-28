# MA TRẬN TRUY VẾT TÍNH NĂNG (FEATURE TRACEABILITY MATRIX)
## DỰ ÁN: SOC-AIsoar-HybridRAG
### Bảng Ánh xạ Tính năng, Tệp Mã nguồn, Lớp/Hàm Thực thi, Đầu vào, Đầu ra, Bộ Kiểm thử & Trạng thái Hoàn thiện

---

## 1. NGUYÊN TẮC ÁNH XẠ VÀ PHÂN LOẠI TRẠNG THÁI

Bảng ma trận truy vết (Traceability Matrix) được thiết kế nhằm giúp người phát triển, chuyên viên kiểm thử và hội đồng đánh giá có thể truy ngược trực tiếp từ bất kỳ yêu cầu nghiệp vụ nào đến đúng tệp mã nguồn, lớp đối tượng, hàm thực thi, bài kiểm thử tự động tương ứng và trạng thái thực tế trong repository.

### Định nghĩa các Trạng thái Hoàn thiện:
- **`TESTED`**: Chức năng đã được triển khai hoàn chỉnh bằng mã nguồn và có bài kiểm thử tự động Pytest xác nhận đạt yêu cầu (PASS).
- **`IMPLEMENTED`**: Đã có mã nguồn hoàn chỉnh, hoạt động trên giao diện hoặc môi trường thực tế nhưng chưa có bài unit test riêng biệt.
- **`CONFIGURED`**: Đã có cấu hình trong hệ thống nhưng phụ thuộc vào thông tin xác thực từ dịch vụ bên ngoài.
- **`PLANNED`**: Đã thiết kế giao diện interface / stub hook an toàn sẵn sàng cho tích hợp tương lai.

---

## 2. BẢNG MA TRẬN TRUY VẾT TÍNH NĂNG TOÀN HỆ THỐNG

| Nhóm chức năng | Tên tính năng (Feature) | Tệp mã nguồn (File Path) | Tên Lớp / Hàm (Class / Function) | Dữ liệu Đầu vào (Input) | Dữ liệu Đầu ra (Output) | Tệp Test Tương ứng (Test Suite) | Trạng thái (Status) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :---: |
| **Ingestion** | Tiếp nhận Webhook Wazuh | `soc_dashboard/server.py` | `DashboardService.receive_alert` | HTTP POST JSON request | JSON response (HTTP 202 Accepted) | `tests/test_two_dashboard_api.py` | `TESTED` |
| **Ingestion** | Đọc tệp Dataset ZIP Streaming | `soar/dataset_loader.py` | `read_dataset_records` | Đường dẫn `datatest.zip`, limit | Iterator `RecordReadResult` | `tests/test_wazuh_dataset_replay.py` | `TESTED` |
| **Ingestion** | Tiếp nhận File Alert rời | `soar/ingestion.py` | `ingest_wazuh_file` | Đường dẫn file `.json` hoặc `.jsonl` | Dictionary status, alerts list | `tests/test_phase1_event_pipeline.py` | `TESTED` |
| **Deduplication** | Băm Fingerprint SHA-256 | `soar/normalizer.py` | `compute_record_fingerprint` | Raw alert dictionary | Chuỗi băm SHA-256 (64 hex chars) | `tests/test_phase1_event_pipeline.py` | `TESTED` |
| **Deduplication** | Kiểm tra trùng lặp bộ nhớ & DB | `soar/orchestrator.py` | `SOAROrchestrator.process_raw_alert` | Raw alert, `seen_alerts` set | `OrchestrationResult(status="DUPLICATE")` | `tests/test_soar_orchestrator_pipeline.py` | `TESTED` |
| **Normalization** | Làm sạch dữ liệu nhạy cảm | `soar/schemas.py` | `redact_sensitive_dict` | Payload lồng nhau (dict/list/str) | Payload đã che giấu `[REDACTED]` | `tests/test_phase1_event_pipeline.py` | `TESTED` |
| **Normalization** | Chuẩn hóa schema Wazuh Alert | `soar/schemas.py` | `NormalizedAlert.from_raw_alert` | Raw alert dictionary | Đối tượng `NormalizedAlert` (22 trường) | `tests/test_phase1_event_pipeline.py` | `TESTED` |
| **Normalization** | Bóc tách log thực tế dataset | `soar/normalizer.py` | `normalize_wazuh_dataset_record` | Bản ghi thô từ dataset | Dictionary payload chuẩn hóa | `tests/test_wazuh_dataset_replay.py` | `TESTED` |
| **Rule Engine** | Phân loại dải IP nội bộ | `soar/rule_engine.py` | `RuleEngine.is_private_or_allowlisted` | Chuỗi địa chỉ IP | Boolean (`True` nếu RFC 1918) | `tests/test_phase1_recommendation_pipeline.py` | `TESTED` |
| **Rule Engine** | Đánh giá luật tĩnh 0-LLM cost | `soar/rule_engine.py` | `RuleEngine.evaluate` | `NormalizedAlert`, graph evidence | Đối tượng `RuleDecision` (verdict, risk) | `tests/test_phase1_recommendation_pipeline.py` | `TESTED` |
| **Context** | Trích xuất chỉ số định danh | `soar/context_engine.py` | `ContextEngine.extract_indicators` | `NormalizedAlert` | Danh sách Tuple `(entity_type, value)` | `tests/test_phase2_context_engine.py` | `TESTED` |
| **Context** | Làm giàu bối cảnh an ninh | `soar/context_engine.py` | `ContextEngine.enrich` | `NormalizedAlert` | Đối tượng `ContextResult` | `tests/test_phase2_context_engine.py` | `TESTED` |
| **Graph RAG** | Dịch Cypher tự động bằng LLM | `graph_rag.py` | `query_graph_database` | Chuỗi câu hỏi tự nhiên | Chuỗi câu lệnh Cypher chuẩn | `tests/test_phase2_context_engine.py` | `TESTED` |
| **Graph RAG** | Truy vấn thực thể Neo4j | `graph_rag.py` | `query_graph_rag` | Câu hỏi điều tra mạng | Tuple `(answer, cypher, graph_data)` | `tests/test_phase2_context_engine.py` | `TESTED` |
| **Graph RAG** | Nạp log mạng theo batch UNWIND | `app.py` | `process_and_ingest_log` | File upload JSON Event 5156/5158 | Nút và quan hệ ghi vào Neo4j | Manual UI Validation | `IMPLEMENTED` |
| **Knowledge** | Parameterized Cypher an toàn | `soar/knowledge_retriever.py` | `KnowledgeRetriever.retrieve_for_alert` | `NormalizedAlert`, allow_live flag | Đối tượng `RetrievedKnowledge` | `tests/test_phase2_knowledge_and_playbooks.py` | `TESTED` |
| **Knowledge** | Fallback tri thức an ninh cục bộ | `soar/knowledge_retriever.py` | `WAF_ATTACK_MITRE_MAPPING` | Loại tấn công (`sqli`, `lfi`,...) | MITRE Tactic, Technique, Tools | `tests/test_phase2_knowledge_and_playbooks.py` | `TESTED` |
| **Knowledge** | Nạp Atomic Red Team lên Neo4j | `scripts/ingest_cyber_knowledge.py`| `parse_metadata_yamls` | Thư mục 104 file YAML metadata | Đồ thị Scenarios, Techniques trên DB | Manual Script Execution | `IMPLEMENTED` |
| **Vector RAG** | Khởi tạo Embedding dự phòng | `base_rag.py` | `get_embeddings` | Không có | `GoogleGenerativeAIEmbeddings` | `tests/test_end_to_end_offline.py` | `TESTED` |
| **Vector RAG** | Tìm kiếm ngữ nghĩa ChromaDB | `base_rag.py` | `_query_chroma` | Chuỗi câu hỏi, tham số $k=2$ | Tuple `(context_text, docs_list)` | `tests/test_end_to_end_offline.py` | `TESTED` |
| **Vector RAG** | Nạp tài liệu tri thức WFP | `scripts/ingest_knowledge.py` | `RecursiveCharacterTextSplitter` | Danh sách tài liệu văn bản | Chỉ mục HNSW lưu tại `./chroma_db` | Manual Script Execution | `IMPLEMENTED` |
| **Vector RAG** | Nạp log mạng JSON vào Chroma | `ingest_log_chroma.py` | `ingest_json_to_chroma` | Đường dẫn file log JSON | Số lượng Document đã nạp vào DB | `tests/test_end_to_end_offline.py` | `TESTED` |
| **AI Analyst** | Xây dựng prompt ràng buộc | `soar/ai_analyst.py` | `AIAnalyst._build_prompt` | `NormalizedAlert`, Context | Chuỗi System Instruction nghiêm ngặt | `tests/test_phase3_ai_analyst.py` | `TESTED` |
| **AI Analyst** | Lọc trích dẫn chống ảo giác | `soar/ai_analyst.py` | `AIAnalyst._filter_evidence_refs` | Evidence refs từ LLM, valid IDs | Danh sách `evidence_refs` sạch 100% | `tests/test_phase3_ai_analyst.py` | `TESTED` |
| **AI Analyst** | Chuẩn hóa kết quả 17 trường | `soar/ai_analyst.py` | `AIAnalyst._build_result` | Raw payload dictionary từ LLM | Đối tượng `AnalystResult` (17 trường) | `tests/test_phase3_ai_analyst.py` | `TESTED` |
| **AI Analyst** | Suy luận ngoại tuyến dự phòng | `soar/ai_analyst.py` | `AIAnalyst._build_offline_result` | `NormalizedAlert`, Context | Đối tượng `AnalystResult` offline | `tests/test_phase3_ai_analyst.py` | `TESTED` |
| **AI Analyst** | Tích hợp gọi Live Gemini LLM | `soar/ai_analyst.py` | `AIAnalyst.analyze` | `NormalizedAlert`, Context | `AnalystResult` từ Gemini 3.5 Flash | `tests/test_phase3_ai_analyst.py` (Smoke) | `CONFIGURED` / `TESTED` |
| **Playbooks** | Nạp mục lục 10 WAF Playbooks | `soar/playbook_engine.py` | `PlaybookEngine.get_waf_manifest`| Đường dẫn `manifest.yaml` | Dictionary danh mục 10 playbooks | `tests/test_waf_playbooks.py` | `TESTED` |
| **Playbooks** | Đọc nội dung kịch bản YAML | `soar/playbook_engine.py` | `get_waf_playbook_yaml` | Mã playbook (ví dụ `"WAF-001"`) | Dictionary nội dung file YAML | `tests/test_waf_playbooks.py` | `TESTED` |
| **Playbooks** | Thực thi kịch bản DAG 4 bước | `soar/playbook_engine.py` | `PlaybookEngine.run` | `NormalizedAlert`, Context | `PlaybookExecutionResult` | `tests/test_waf_playbooks.py` | `TESTED` |
| **Playbooks** | Bộ điều hướng an toàn Advisory | `soar/playbook_engine.py` | `AdvisoryActionHandler.execute` | Action type, target, params | Dictionary (`executed: false`) | `tests/test_waf_playbooks.py` | `TESTED` |
| **Playbooks** | Giao diện cắm ghép Firewall thật| `soar/playbook_engine.py` | `FutureBlockIPActionPlugin` | Action type, target, params | Dictionary stub ready status | `tests/test_waf_playbooks.py` | `PLANNED` |
| **Case Mgmt** | Tạo hồ sơ vụ việc Native SOC L1 | `soar/case_management.py` | `SOC1CaseManager.create_case` | `NormalizedAlert`, template, summary | `SOC1CaseResult` (`CASE-{id}`) | `tests/test_two_dashboard_core.py` | `TESTED` |
| **Case Mgmt** | Tự động trích xuất IOCs | `soar/case_management.py` | `SOC1CaseManager.extract_observables`| `NormalizedAlert` | Danh sách Observables (IP, URI, Rule)| `tests/test_two_dashboard_core.py` | `TESTED` |
| **Case Mgmt** | Khởi tạo 6 nhiệm vụ chuẩn SOC1 | `soar/case_management.py` | `SOC1CaseManager.get_default_tasks` | Không có | Danh sách 6 tasks `TSK-01..06` | `tests/test_two_dashboard_core.py` | `TESTED` |
| **Approval** | Khởi tạo yêu cầu phê duyệt | `soar/approval_store.py` | `ApprovalStore.create_request` | Event ID, trace ID, action, target | Đối tượng `ApprovalRecord` (`PENDING`) | `tests/test_soar_orchestrator_pipeline.py`| `TESTED` |
| **Approval** | Ghi nhận quyết định của Analyst | `soar/approval_store.py` | `ApprovalStore.record_decision` | Approval ID, decision, approver | `ApprovalRecord` (`APPROVED`/`REJECTED`)| `tests/test_soar_orchestrator_pipeline.py`| `TESTED` |
| **Workflow** | Chuyển đổi trạng thái sự cố | `soar/workflow.py` | `WorkflowStateMachine.add_event` | Tên phase (trong 17 states), status | Đối tượng `WorkflowEvent` | `tests/test_phase1_event_pipeline.py` | `TESTED` |
| **Audit** | Lưu vết kiểm toán bất biến | `soar/audit.py` | `AuditTrail.add_record` | Actor, action, result, trace ID | Đối tượng `AuditRecord` | `tests/test_phase1_event_pipeline.py` | `TESTED` |
| **Persistence** | Khởi tạo Database SQLite WAL | `soar/recommendation/store.py`| `RecommendationStore._init_db` | Đường dẫn `recommendations.db` | Bảng và chỉ mục SQLite WAL mode | `tests/test_phase1_recommendation_pipeline.py` | `TESTED` |
| **Persistence** | Lưu bản ghi kiến nghị sự cố | `soar/recommendation/store.py`| `RecommendationStore.save_recommendation`| Payload kiến nghị SOAR | Dictionary bản ghi đã lưu vào DB | `tests/test_phase1_recommendation_pipeline.py` | `TESTED` |
| **Persistence** | Cập nhật trạng thái sự cố & Case| `soar/recommendation/store.py`| `RecommendationStore.update_status` | Rec ID, status, decision note | Dictionary bản ghi đã cập nhật | `tests/test_two_dashboard_api.py` | `TESTED` |
| **Simulation** | Phát sinh cảnh báo Wazuh giả lập| `soar/simulator/wazuh_simulator.py`| `build_wazuh_alert` | Tên kịch bản (`sqli`, `xss`,...) | Raw Wazuh JSON payload | `tests/test_real_wazuh_scenarios.py` | `TESTED` |
| **Master Orch** | Điều phối toàn diện pipeline 7 bước| `soar/orchestrator.py` | `SOAROrchestrator.process_raw_alert`| Raw alert JSON, source, is_mock | Đối tượng `OrchestrationResult` | `tests/test_soar_orchestrator_pipeline.py`| `TESTED` |
| **Dashboard** | Giao diện điều khiển Streamlit 5 Tab | `soc_ui.py` | Toàn bộ script UI Streamlit | Thao tác người dùng qua Web browser | Render giao diện trực quan 5 tabs | Manual UI Inspection | `IMPLEMENTED` |
| **Dashboard** | Kênh WebSocket thời gian thực | `soc_dashboard/server.py` | `EventHub.publish` & `websocket_events`| Sự kiện hệ thống (`new-alert`,...) | JSON broadcast tới WebSocket clients | `tests/test_two_dashboard_api.py` | `TESTED` |
| **Dashboard** | Endpoint mô phỏng trực tiếp | `soc_dashboard/server.py` | `DashboardService.simulate_web_alert`| HTTP POST JSON kịch bản | Kết quả điều phối SOAR Pipeline | `tests/test_two_dashboard_api.py` | `TESTED` |
