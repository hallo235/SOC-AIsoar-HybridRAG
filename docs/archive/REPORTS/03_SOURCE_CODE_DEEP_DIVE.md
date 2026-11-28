# MỔ XẺ CHI TIẾT TỪNG TỆP MÃ NGUỒN (SOURCE CODE DEEP DIVE)
## DỰ ÁN: SOC-AIsoar-HybridRAG
### Phân tích Chi tiết Toàn bộ Tệp Mã Nguồn Cốt lõi theo Tiêu chuẩn 16 Mục Kỹ thuật

---

## MỤC LỤC CÁC TỆP MÃ NGUỒN ĐƯỢC PHÂN TÍCH

1. [`app.py`](#1-apppy) — Giao diện Điều tra Lai Streamlit & Quản lý Nạp Log Neo4j
2. [`base_rag.py`](#2-base_ragpy) — Truy xuất Sự kiện Thô & Tài liệu Lý thuyết Top-2 (ChromaDB + JSON)
3. [`graph_rag.py`](#3-graph_ragpy) — Truy vấn Đồ thị Tự động Sinh Cypher (Neo4j Graph RAG)
4. [`ingest_log_chroma.py`](#4-ingest_log_chromapy) — Nạp Log Mạng Windows Filtering Platform vào Vector DB
5. [`soc_ui.py`](#5-soc_uipy) — Bảng Điều khiển SOC Cấp 1 Hoàn chỉnh (5 Tabs Console)
6. [`soar/orchestrator.py`](#6-soarorchestratorpy) — Nhạc trưởng Điều phối Toàn diện Pipeline SOAR
7. [`soar/schemas.py`](#7-soarschemaspy) — Cấu trúc Dữ liệu Chuẩn hóa & Cơ chế Che giấu Thông tin Nhạy cảm
8. [`soar/normalizer.py`](#8-soarnormalizerpy) — Chuẩn hóa Log Wazuh & Thuật toán Băm Fingerprint Idempotency
9. [`soar/ingestion.py`](#9-soaringestionpy) — Cổng Tiếp nhận Cảnh báo & Khử Trùng lặp
10. [`soar/rule_engine.py`](#10-soarrule_enginepy) — Động cơ Luật Tất định Phân loại Hành động 0-Cost
11. [`soar/context_engine.py`](#11-soarcontext_enginepy) — Động cơ Kết nối Ngữ cảnh Bằng chứng Đồ thị
12. [`soar/knowledge_retriever.py`](#12-soarknowledge_retrieverpy) — Truy xuất Tri thức An ninh An toàn bằng Parameterized Cypher
13. [`soar/ai_analyst.py`](#13-soarai_analystpy) — Trợ lý Phân tích AI SOC L1 Ràng buộc Bằng chứng & Schema 17 Trường
14. [`soar/analyst_schemas.py`](#14-soaranalyst_schemaspy) — Khai báo Cấu trúc Schema Phân tích AI Chuẩn hóa
15. [`soar/playbook_engine.py`](#15-soarplaybook_enginepy) — Động cơ Thực thi Kịch bản Phản ứng Dạng Đồ thị DAG
16. [`soar/case_management.py`](#16-soarcase_managementpy) — Hệ thống Quản trị Hồ sơ Sự cố Nội bộ Native SOC L1
17. [`soar/approval_store.py`](#17-soarapproval_storepy) — Bộ Quản lý Phê duyệt Quyết định Can thiệp Human-in-the-Loop
18. [`soar/workflow.py`](#18-soarworkflowpy) — Máy Trạng thái Hữu hạn Vòng đời Sự cố (17 States)
19. [`soar/audit.py`](#19-soarauditpy) — Nhật ký Kiểm toán Bất biến (Immutable Audit Trail)
20. [`soar/config_store.py`](#20-soarconfig_storepy) — Quản lý Cấu hình Tập trung SOAR
21. [`soar/recommendation/store.py`](#21-soarrecommendationstorepy) — Quản lý Lưu trữ Bền vững SQLite WAL Mode
22. [`soar/dataset_loader.py`](#22-soardataset_loaderpy) — Đọc và Phát lại Dataset Wazuh Replay (datatest.zip)
23. [`soar/simulator/wazuh_simulator.py`](#23-soarsimulatorwazuh_simulatorpy) — Bộ Mô phỏng Phát sinh Cảnh báo Wazuh JSON
24. [`soc_dashboard/server.py`](#24-soc_dashboardserverpy) — Starlette Web API Gateway & WebSocket Server
25. [`soc_dashboard/core.py`](#25-soc_dashboardcorepy) — Lõi Xử lý Thử nghiệm Dry-Run & Mapping WFA

---

## 1. `app.py`

- **Đường dẫn**: `app.py` (506 dòng mã nguồn)
- **Mục đích tồn tại**: Đóng vai trò là giao diện Chatbot Streamlit tương tác ban đầu, cho phép người dùng tải lên các tệp log JSON sự kiện mạng Windows Filtering Platform (EventID 5156, 5158), nạp trực tiếp vào đồ thị Neo4j theo batch, và thực hiện truy vấn so sánh giữa hai chế độ: Base RAG và Hybrid Graph RAG.
- **Vai trò trong kiến trúc**: Nằm ở Layer 6 (Presentation) kết nối với Layer 3 (Hybrid RAG).
- **Import quan trọng**:
  - `streamlit as st`: Xây dựng giao diện Web UI.
  - `neo4j.GraphDatabase`: Kết nối và thực thi truy vấn đồ thị Cypher.
  - `langchain_chroma.Chroma`: Truy vấn cơ sở dữ liệu Vector.
  - `langchain_google_genai.ChatGoogleGenerativeAI`: Gọi mô hình Gemini (`models/gemini-3.5-flash` và fallback `models/gemini-3.1-flash-lite`).
  - `base_rag.query_base_rag`: Hàm thực thi chế độ Base RAG.
- **Class được định nghĩa**: Không định nghĩa class, triển khai dạng kịch bản hàm chức năng hướng tương tác UI.
- **Function được định nghĩa**:
  - `check_neo4j_connection()` (dòng 75-82): Kiểm tra kết nối tới Neo4j AuraDB bằng `verify_connectivity()`.
  - `get_embeddings()` (dòng 85-89): Khởi tạo mô hình embedding `models/gemini-embedding-2`, fallback sang `gemini-embedding-001`.
  - `query_vector_db(question)` (dòng 92-103): Truy vấn ChromaDB lấy Top-2 chunks tài liệu lý thuyết.
  - `generate_cypher_query(question, uploaded_source)` (dòng 105-157): Sử dụng LLM để chuyển câu hỏi ngôn ngữ tự nhiên thành câu lệnh Cypher dựa trên schema graph chuẩn.
  - `query_graph_db(cypher_query, uploaded_source)` (dòng 159-220): Thực thi Cypher trên Neo4j, tự động chèn filter `WHERE n.source <> 'historical_dataset'` nếu người dùng muốn lọc log mới upload.
  - `send_batch(driver, event_id, batch)` (dòng 223-227): Thực thi Cypher Batching UNWIND tối ưu tốc độ ghi nút mạng.
  - `process_and_ingest_log(uploaded_file)` (dòng 229-320): Bóc tách file JSON log người dùng tải lên và nạp vào Neo4j với giới hạn 10,000 dòng.
- **Input**: Câu hỏi của người dùng dạng văn bản qua ô `st.chat_input`, tệp tải lên `.json` chứa log WFP.
- **Quy trình xử lý bên trong**:
  1. Người dùng nhập câu hỏi trên giao diện.
  2. Nếu chọn "Base RAG": Gọi hàm `query_base_rag()` đọc từ ChromaDB và file JSON tạm thời trong `.streamlit_uploads/`.
  3. Nếu chọn "Hybrid Graph RAG":
     - Bước 1: LLM dịch câu hỏi sang câu lệnh Cypher theo Schema đồ thị đã khai báo.
     - Bước 2: Tự động tiêm bộ lọc nguồn `source` nếu cần, chạy trên Neo4j AuraDB để lấy `graph_context`.
     - Bước 3: Truy vấn ChromaDB để lấy `vector_context`.
     - Bước 4: Ghép `graph_context` (đáp án tuyệt đối) và `vector_context` (tài liệu lý thuyết) vào prompt tổng hợp và gửi tới Gemini LLM.
- **Output**: Câu trả lời dạng Markdown trên giao diện Streamlit, kèm các thanh expander hiển thị câu Cypher đã sinh và dữ liệu thô trả về.
- **Module gọi nó**: Người dùng chạy thông qua lệnh `streamlit run app.py`.
- **Module nó gọi**: `base_rag.py`, các thư viện `langchain`, `neo4j`, `dotenv`.
- **Database/API sử dụng**: Neo4j Database (Cypher), ChromaDB (Vectorstore), Google Gemini API (LLM & Embeddings).
- **Xử lý Exception**: Bọc các khối truy vấn trong `try...except`, có fallback Cypher (`MATCH (p:Process) RETURN p.name, p.pid LIMIT 10`) khi câu lệnh do LLM sinh ra bị lỗi cú pháp.
- **Cơ chế Logging**: Sử dụng cơ chế thông báo trực quan trên giao diện Streamlit (`st.sidebar.error`, `st.sidebar.info`, `st.spinner`).
- **Trạng thái triển khai**: `IMPLEMENTED` & `TESTED` (vận hành thực tế trên giao diện Streamlit).
- **Test liên quan**: `tests/test_end_to_end_offline.py`.

---

## 2. `base_rag.py`

- **Đường dẫn**: `base_rag.py` (415 dòng mã nguồn)
- **Mục đích tồn tại**: Hiện thực hóa kỹ thuật Base RAG truyền thống nhằm đối chứng với Graph RAG. Đọc các sự kiện mạng thô trực tiếp từ tệp JSON và tra cứu tài liệu lý thuyết trong ChromaDB mà **không sử dụng cấu trúc đồ thị Neo4j**.
- **Vai trò trong kiến trúc**: Layer 3 (RAG Layer - Baseline component).
- **Import quan trọng**: `langchain_chroma.Chroma`, `langchain_google_genai.ChatGoogleGenerativeAI`, `langchain_core.prompts.ChatPromptTemplate`.
- **Class được định nghĩa**: Không.
- **Function được định nghĩa**:
  - `get_embeddings()` (dòng 44-60): Khởi tạo embedding model với cơ chế fallback dự phòng.
  - `_query_chroma(question, k=2)` (dòng 63-116): Tìm kiếm ngữ nghĩa trong ChromaDB lấy $k=2$ tài liệu phù hợp nhất.
  - `_read_json_events(filepath, max_records=200)` (dòng 122-268): Đọc tệp log JSON/JSONL, phân tích EventID 5156 (Inbound/Outbound connection) và 5158 (Port bind), định dạng thành chuỗi văn bản tuyến tính.
  - `query_base_rag(question, json_file_path)` (dòng 274-393): Hàm thực thi chính, kết hợp ngữ cảnh JSON và ngữ cảnh ChromaDB để sinh câu trả lời qua Gemini LLM.
- **Input**: `question` (chuỗi câu hỏi), `json_file_path` (đường dẫn tệp log JSON tùy chọn).
- **Quy trình xử lý bên trong**:
  1. Gọi `_query_chroma` lấy 2 đoạn tài liệu lý thuyết tương đồng nhất.
  2. Nếu có `json_file_path`, mở file đọc tối đa 200 dòng, bóc tách các trường IP, port, process của Event 5156/5158 ghép thành chuỗi.
  3. Ghép hai nguồn dữ liệu vào `ChatPromptTemplate` với chỉ dẫn nghiêm ngặt: Trả lời dựa trên sự kiện thô, dùng lý thuyết giải thích ý nghĩa.
  4. Gửi tới Gemini LLM thông qua LangChain Pipeline (`prompt | llm | StrOutputParser()`).
- **Output**: Tuple `(answer: str, docs: list)`.
- **Module gọi nó**: `app.py`, `soc_ui.py`.
- **Module nó gọi**: Google Gemini API, ChromaDB local.
- **Database/API sử dụng**: ChromaDB (`./chroma_db`), Google Gemini API.
- **Xử lý Exception**: Bọc lỗi đọc file và lỗi API LLM, trả về chuỗi thông báo lỗi dạng `[LỖI BASE RAG]: ...`.
- **Cơ chế Logging**: In console qua `print` trong khối `if __name__ == "__main__"`.
- **Trạng thái triển khai**: `IMPLEMENTED` & `TESTED`.
- **Test liên quan**: `tests/test_end_to_end_offline.py`.

---

## 3. `graph_rag.py`

- **Đường dẫn**: `graph_rag.py` (260 dòng mã nguồn)
- **Mục đích tồn tại**: Hiện thực hóa kỹ thuật **Hybrid Graph RAG**, sử dụng LLM dịch câu hỏi tự nhiên thành Cypher Query, truy vấn dữ liệu quan hệ trên Neo4j AuraDB, kết hợp với tài liệu lý thuyết ChromaDB để tạo ra câu trả lời toàn diện, chính xác cao.
- **Vai trò trong kiến trúc**: Layer 3 (Hybrid RAG Layer - Graph component).
- **Import quan trọng**: `neo4j.GraphDatabase`, `langchain_chroma.Chroma`, `langchain_google_genai.ChatGoogleGenerativeAI`.
- **Class được định nghĩa**: Không.
- **Function được định nghĩa**:
  - `query_graph_database(user_question)` (dòng 23-81): Sinh Cypher từ câu hỏi và thực thi trên Neo4j.
  - `query_vector_database(user_question)` (dòng 83-102): Truy vấn ChromaDB lấy $k=2$ tài liệu lý thuyết tương tự.
  - `hybrid_graph_rag_chatbot(question)` (dòng 104-135): Hàm chatbot tổng hợp cả Graph Context và Vector Context.
  - `query_graph_rag(user_question)` (dòng 137-252): Hàm wrapper chuẩn hóa trả về tuple `(answer, cypher_query, graph_data)` phục vụ giao diện Streamlit và SOAR Context Engine.
- **Input**: Chuỗi câu hỏi điều tra bảo mật (ví dụ: *"Có bao nhiêu địa chỉ IP kết nối tới powershell.exe?"*).
- **Quy trình xử lý bên trong**:
  1. **Cypher Generation**: Dùng Gemini LLM với System Prompt chứa toàn bộ Graph Schema (các Node `Host`, `Process`, `IPAddress`, `Port`, `NetworkConnection`, `PortBind` và các Relationship `RUNS`, `TRIGGERED`, `FROM_IP`, `TO_IP`, `TO_PORT`, `ON_IP`, `ON_PORT`).
  2. Bắt buộc LLM tuân thủ quy tắc lọc cổng nguy hiểm (4444, 1337, 8080,...), tiến trình trong thư mục tạm (`temp`, `appdata`).
  3. Mở session Neo4j, thực thi câu lệnh Cypher được sinh ra, thu thập các bản ghi dưới dạng chuỗi dict.
  4. Truy vấn Vector DB ChromaDB lấy tài liệu lý thuyết.
  5. Đưa cả 2 context vào Prompt tổng hợp cuối cùng để sinh lời giải thích logic hoàn chỉnh.
- **Output**: Tuple `(answer: str, cypher_query: str, graph_data: list[str])`.
- **Module gọi nó**: `app.py`, `soc_ui.py`, `soar/context_engine.py`.
- **Module nó gọi**: Neo4j AuraDB driver, ChromaDB, Google Gemini API.
- **Database/API sử dụng**: Neo4j (Bolt protocol), ChromaDB, Gemini LLM API.
- **Xử lý Exception**: Bọc try/catch, nếu Cypher sinh ra bị lỗi cú pháp, tự động kích hoạt truy vấn backup an toàn: `MATCH (p:Process) RETURN p.name, p.pid LIMIT 5`.
- **Cơ chế Logging**: In log ra console qua `print(f"[*] Cypher Query: ...")`.
- **Trạng thái triển khai**: `IMPLEMENTED` & `TESTED`.
- **Test liên quan**: `tests/test_phase2_context_engine.py`.

---

## 4. `ingest_log_chroma.py`

- **Đường dẫn**: `ingest_log_chroma.py` (162 dòng mã nguồn)
- **Mục đích tồn tại**: Công cụ chuyển đổi các bản ghi log mạng Windows Filtering Platform (Event 5156, 5158) từ định dạng thô JSON/JSONL thành các Document có cấu trúc và nạp vào Vector Database ChromaDB.
- **Vai trò trong kiến trúc**: Layer 1 & Layer 3 (Data Ingestion to Vector DB).
- **Import quan trọng**: `langchain_core.documents.Document`, `langchain_chroma.Chroma`, `langchain_google_genai.GoogleGenerativeAIEmbeddings`.
- **Class được định nghĩa**: Không.
- **Function được định nghĩa**:
  - `get_embeddings()` (dòng 21-32): Khởi tạo embedding model dự phòng.
  - `_log_record_to_text(record)` (dòng 35-62): Chuyển đổi một bản ghi JSON log thô thành câu văn bản miêu tả quan hệ kết nối mạng (App, IP nguồn/đích, Cổng, Chiều kết nối).
  - `ingest_json_to_chroma(filepath, source_name, batch_size=200, max_records=5000)` (dòng 64-162): Đọc file theo dòng (stream), gom thành batch 200 items và nạp vào ChromaDB `add_documents`.
- **Input**: Đường dẫn file log JSON/JSONL trên đĩa.
- **Output**: Số nguyên đại diện cho số lượng Document đã nạp thành công vào ChromaDB.
- **Module gọi nó**: `soc_ui.py`, các script nạp dữ liệu.
- **Database/API sử dụng**: ChromaDB (`./chroma_db`), Gemini Embedding API.
- **Xử lý Exception**: Bắt lỗi JSONDecodeError từng dòng để bỏ qua các dòng lỗi mà không làm sập toàn bộ quá trình nạp.
- **Trạng thái triển khai**: `IMPLEMENTED` & `TESTED`.
- **Test liên quan**: `tests/test_end_to_end_offline.py`.

---

## 5. `soc_ui.py`

- **Đường dẫn**: `soc_ui.py` (742 dòng mã nguồn)
- **Mục đích tồn tại**: Là bảng điều khiển tập trung hoàn chỉnh (Unified SOC Level 1 Incident Response & Graph RAG Console) xây dựng bằng Streamlit. Cung cấp không gian làm việc chuyên nghiệp cho chuyên viên phân tích SOC L1.
- **Vai trò trong kiến trúc**: Layer 6 (Presentation Console).
- **Import quan trọng**: `soar.orchestrator.SOAROrchestrator`, `soar.playbook_engine.playbook_engine`, `soar.recommendation.store.recommendation_store`, `pandas`, `streamlit`.
- **5 Tabs chuyên biệt**:
  1. **Tab 1: 📊 Alert Overview**: 6 thẻ KPI Metrics (Total, Critical, High, Medium, Low, Pending), 3 biểu đồ phân bố Severity, Attack Type, Source.
  2. **Tab 2: 🚨 Alert Management**: Bảng dữ liệu lọc và tìm kiếm theo Attack Type, Severity, Status; xuất báo cáo CSV.
  3. **Tab 3: 🔍 Alert Deep-Dive & AI Analyst**: Xem chi tiết 17 trường phân tích AI, bảng Observables/IOCs, 6 nhiệm vụ điều tra sự cố (`TSK-01` đến `TSK-06`), sơ đồ kỹ thuật MITRE ATT&CK, nút bấm Duyệt hành động (Approve / Reject), và form thêm ghi chú của Analyst.
  4. **Tab 4: 🛡️ WAF Playbook Center**: Trình hiển thị và kiểm tra nội dung 10 file YAML kịch bản WAF Playbook (`WAF-001` đến `WAF-010`).
  5. **Tab 5: 💬 Hybrid Graph RAG Investigation**: Chatbot hỏi đáp an ninh đa năng và giao diện nạp log WFP trực tiếp lên Neo4j/ChromaDB.
- **Input**: Tương tác người dùng qua các bộ lọc, nút bấm, form nhập liệu.
- **Output**: Hiển thị bảng điều khiển trực quan, cập nhật trạng thái Case vào SQLite database.
- **Database/API sử dụng**: SQLite `data/recommendations.db`, Neo4j AuraDB, ChromaDB.
- **Trạng thái triển khai**: `IMPLEMENTED` (Hoàn chỉnh 742 dòng mã).
- **Test liên quan**: Kiểm thử tích hợp thông qua `tests/test_real_wazuh_scenarios.py`.

---

## 6. `soar/orchestrator.py`

- **Đường dẫn**: `soar/orchestrator.py` (500 dòng mã nguồn)
- **Mục đích tồn tại**: Đây là **Module nhạc trưởng quan trọng nhất của hệ thống SOAR**. Điều phối tuần tự một cảnh báo bảo mật đi qua toàn bộ 7 giai đoạn (Stages) từ tiếp nhận, chuẩn hóa, làm giàu bối cảnh, đánh giá luật tĩnh, phân tích AI, thực thi playbook đến khởi tạo hồ sơ sự cố và lưu trữ lâu dài.
- **Vai trò trong kiến trúc**: Lõi điều phối trung tâm (Core Pipeline Orchestrator).
- **Import quan trọng**: `AIAnalyst`, `RuleEngine`, `ContextEngine`, `PlaybookEngine`, `SOC1CaseManager`, `ApprovalStore`, `RecommendationStore`, `WorkflowStateMachine`, `AuditTrail`.
- **Class được định nghĩa**:
  - `OrchestrationResult` (dòng 26-51): Dataclass chứa toàn bộ kết quả của quá trình điều phối: status, trace_id, event_id, alert, rule_decision, ai_analysis, playbook_execution, recommendation, case_result, approval_request, workflow_events, audit_records, errors, pipeline_stages.
  - `SOAROrchestrator` (dòng 53-500): Lớp điều phối master.
- **7 Giai đoạn Xử lý Bên trong `process_raw_alert()`**:
  - **Stage 1 (INGESTION)**: Gọi `ingest_wazuh_alert()`, tính SHA-256 fingerprint. Nếu trùng trong `seen_alerts` hoặc database, lập tức trả về `DUPLICATE` (bảo đảm Idempotency). Chuẩn hóa thành `NormalizedAlert`.
  - **Stage 2 (GRAPH_ENRICHMENT)**: Trích xuất IP, Process, RuleID; nếu bật live traversal, gọi `ContextEngine.enrich()` và `knowledge_retriever` để truy vấn Neo4j; nếu offline thì trả về `MOCK_ONLY`.
  - **Stage 3 (RULE_EVALUATION)**: Đưa `NormalizedAlert` qua `RuleEngine.evaluate()` để lấy quyết định tất định 0-cost (`KILL`, `BLOCK`, `INVESTIGATE`, `MONITOR`).
  - **Stage 4 (AI_REASONING)**: Gọi `AIAnalyst.analyze()` đối chiếu với bằng chứng đã thu thập để sinh kết quả phân tích 17 trường.
  - **Stage 5 (PLAYBOOK_EXECUTION)**: Chạy `PlaybookEngine.run()`, tự động chọn playbook phù hợp (ví dụ `WAF-001` cho SQLi) và chạy quy trình DAG.
  - **Stage 6 (ACTION_DISPATCH)**: Nếu rule yêu cầu phê duyệt hoặc action là BLOCK/KILL, tự động tạo yêu cầu trong `ApprovalStore` (Human-in-the-loop); khởi tạo `CASE-{event_id}` qua `SOC1CaseManager`.
  - **Stage 7 (RECOMMENDATION_GENERATION)**: Đóng gói toàn bộ kiến nghị ở chế độ `advisory_only` (`executed: false`), lưu xuống cơ sở dữ liệu bền vững SQLite `recommendations.db`.
- **Output**: Đối tượng `OrchestrationResult`.
- **Module gọi nó**: `soc_dashboard/server.py`, `soc_ui.py`, các bài kiểm thử `tests/`.
- **Database/API sử dụng**: SQLite `recommendations.db`, Neo4j, ChromaDB, Gemini API.
- **Trạng thái triển khai**: `TESTED` (100% logic đã được kiểm chứng qua các test suite).
- **Test liên quan**: `tests/test_soar_orchestrator_pipeline.py` (8/8 pass), `tests/test_real_wazuh_scenarios.py` (12/12 pass).

---

## 7. `soar/schemas.py`

- **Đường dẫn**: `soar/schemas.py` (210 dòng mã nguồn)
- **Mục đích tồn tại**: Định nghĩa các mô hình dữ liệu cốt lõi (Data Models) và cơ chế che giấu dữ liệu nhạy cảm (Data Redaction).
- **Vai trò trong kiến trúc**: Layer 2 (Data Foundation).
- **Hàm `redact_sensitive_dict(data)`** (dòng 14-32):
  - Đệ quy duyệt qua các trường dictionary, list, string.
  - Tìm kiếm các từ khóa nhạy cảm: `password`, `passwd`, `token`, `secret`, `auth`, `cookie`, `session`, `bearer`.
  - Thay thế giá trị bằng chuỗi `[REDACTED]` và dùng regex ẩn token Bearer nhằm bảo vệ an toàn thông tin trước khi log được đưa vào RAG hoặc LLM.
- **Class `NormalizedAlert`** (dòng 34-165):
  - Chứa 22 trường dữ liệu bắt buộc đại diện cho một cảnh báo đã chuẩn hóa.
  - Hàm `validate()`: Kiểm tra tính toàn vẹn, ném `ValueError` nếu thiếu các trường bắt buộc như `alert_id`, `rule_id`, `timestamp`.
  - Phương thức khởi tạo `from_raw_alert()`: Tự động trích xuất thông tin HTTP (method, url, status code), IP, agent name và gán mã định danh duy nhất.
- **Class `WorkflowEvent` & `AuditRecord`** (dòng 168-210): Cấu trúc dữ liệu ghi nhận chuyển đổi trạng thái và nhật ký kiểm toán.
- **Trạng thái triển khai**: `TESTED` (được sử dụng xuyên suốt toàn bộ dự án).
- **Test liên quan**: `tests/test_phase1_event_pipeline.py`.

---

## 8. `soar/normalizer.py`

- **Đường dẫn**: `soar/normalizer.py` (161 dòng mã nguồn)
- **Mục đích tồn tại**: Chuyên biệt hóa việc bóc tách log Wazuh từ các bộ dữ liệu thực tế (như `datatest.zip`) và sinh mã định danh vân tay (Fingerprinting) đảm bảo tính Idempotent.
- **Vai trò trong kiến trúc**: Layer 2 (Normalization & Deduplication).
- **Function quan trọng**:
  - `compute_record_fingerprint(raw_alert)` (dòng 19-34):
    1. Trích xuất 6 trường cốt lõi: `id`, `timestamp`, `rule_id`, `srcip`, `url`, `location`.
    2. Chuyển thành chuỗi JSON sắp xếp theo thứ tự khóa (`sort_keys=True`).
    3. Mã hóa UTF-8 và tính hàm băm **SHA-256**.
    4. Trả về chuỗi băm hex 64 ký tự. Đảm bảo cùng một nội dung cảnh báo luôn cho ra duy nhất một fingerprint cố định.
  - `normalize_wazuh_dataset_record(raw_record, dataset_id, source_mode)` (dòng 36-161):
    1. Kiểm tra tính hợp lệ của dictionary đầu vào.
    2. Trích xuất an toàn các trường có thể bị thiếu (ví dụ nếu thiếu `id`, tự sinh `dataset-{fingerprint[:16]}`).
    3. Bóc tách HTTP status code (nếu ModSecurity ghi `Access denied`, tự động gán HTTP 403).
    4. Cắt tỉa `full_log` nếu vượt quá giới hạn an toàn 4096 bytes để chống tấn công làm cạn kiệt bộ nhớ (Denial of Service).
    5. Gọi `redact_sensitive_dict()` để làm sạch dữ liệu.
- **Trạng thái triển khai**: `TESTED`.
- **Test liên quan**: `tests/test_wazuh_dataset_replay.py` (12/12 pass).

---

## 9. `soar/ingestion.py`

- **Đường dẫn**: `soar/ingestion.py` (165 dòng mã nguồn)
- **Mục đích tồn tại**: Cổng tiếp nhận (Ingestion Gateway) xử lý các cảnh báo đơn lẻ hoặc tệp cảnh báo (JSON/JSONL), tích hợp sẵn cơ chế kiểm tra trùng lặp và ghi vết kiểm toán ban đầu.
- **Vai trò trong kiến trúc**: Layer 2 (Ingestion).
- **Function quan trọng**:
  - `_alert_fingerprint(raw_alert)`: Băm SHA-256 toàn bộ payload alert.
  - `_ensure_trace_id(source, event_id, raw_alert)`: Sinh mã truy vết phân tán duy nhất dạng `trace-{source}-{event_id}-{hash}`.
  - `ingest_wazuh_alert(raw_alert, source, is_mock, seen_alerts)`:
    - Nếu fingerprint đã nằm trong tập `seen_alerts`, trả về `status: "duplicate"`.
    - Chuẩn hóa alert qua `normalize_wazuh_alert()`.
    - Khởi tạo máy trạng thái `WorkflowStateMachine` và ghi bản ghi `AuditRecord` đầu tiên.
  - `ingest_wazuh_file(file_path)`: Đọc và bóc tách tệp log nhiều dòng.
- **Trạng thái triển khai**: `TESTED`.
- **Test liên quan**: `tests/test_phase1_event_pipeline.py`.

---

## 10. `soar/rule_engine.py`

- **Đường dẫn**: `soar/rule_engine.py` (235 dòng mã nguồn)
- **Mục đích tồn tại**: Động cơ đưa ra quyết định sơ bộ có tính tất định (Deterministic Rule Engine) dựa trên chữ ký regex và chính sách mạng nội bộ, **hoàn toàn không tiêu tốn token của LLM**.
- **Vai trò trong kiến trúc**: Layer 2 (Classification & Decision Engine).
- **Các mẫu chữ ký được khai báo**:
  - `PATTERNS_KILL`: Phát hiện lệnh shell tương tác hoặc webshell (`cmd.exe`, `powershell.exe`, `/bin/sh`, `c99`, `r57`, `wso`, `nc -e`).
  - `PATTERNS_LFI_RFI`: Phát hiện duyệt thư mục và đọc tệp nhạy cảm (`../`, `/etc/passwd`, `win.ini`, `php://filter`).
  - `PATTERNS_SQLI`: Phát hiện tiêm mã SQL (`union select`, `select * from`, `' or 1=1`, `sleep()`).
  - `PATTERNS_CMDI`: Phát hiện chèn lệnh hệ điều hành (`;cat`, `|whoami`, `&&id`).
  - `PATTERNS_XSS`: Phát hiện mã kịch bản độc hại (`<script>`, `alert(`, `onerror=`).
  - `PATTERNS_BRUTE`: Phát hiện dò mật khẩu (`authentication failed`, `brute force`).
  - `RFC1918_NETWORKS`: Dải mạng nội bộ an toàn `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`.
- **Class `RuleDecision`**: Chứa verdict (`KILL`, `BLOCK`, `INVESTIGATE`, `MONITOR`), severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`), risk_score (1-100), requires_approval, target, reason.
- **Class `RuleEngine`**:
  - `is_private_or_allowlisted(ip)`: Kiểm tra IP có thuộc dải loopback hoặc private network RFC 1918 không. Nếu là IP nội bộ, hệ thống **không bao giờ đề xuất chặn IP bừa bãi** để tránh gây nghẽn dịch vụ nội bộ (DoC - Denial of Service).
  - `evaluate(alert, graph_evidence)`:
    - Nếu khớp `PATTERNS_KILL`: Đưa ra verdict `KILL` (tiến trình độc hại), severity `CRITICAL`, risk_score 95, yêu cầu duyệt (`requires_approval: True`).
    - Nếu khớp `PATTERNS_SQLI` / `LFI` / `CMDI`: Nếu IP là public $\rightarrow$ Đưa ra verdict `BLOCK`, severity `HIGH`/`CRITICAL`, risk_score 85-90.
    - Nếu IP là private $\rightarrow$ Chuyển thành `INVESTIGATE`, risk_score giảm xuống mức cảnh báo điều tra.
    - Mặc định các cảnh báo mức thấp: `MONITOR`.
- **Trạng thái triển khai**: `TESTED`.
- **Test liên quan**: `tests/test_phase1_recommendation_pipeline.py` (9/9 pass).

---

## 11. `soar/context_engine.py`

- **Đường dẫn**: `soar/context_engine.py` (284 dòng mã nguồn)
- **Mục đích tồn tại**: Cầu nối bổ sung bối cảnh an ninh từ Graph RAG vào cảnh báo SOAR.
- **Vai trò trong kiến trúc**: Giao tiếp giữa Layer 2 và Layer 3.
- **Class `ContextEvidence`**: Biểu diễn một bằng chứng an ninh cụ thể: `evidence_id`, `source`, `entity_type` (`ip`, `rule_id`, `process`), `entity_value`, `relationship`, `description`, `retrieved_at`, `confidence`.
- **Class `ContextEngine`**:
  - `extract_indicators(alert)`: Trích xuất các thực thể định danh từ alert (IP, Process name, Rule ID).
  - `enrich(alert)`: Tạo câu hỏi ngữ nghĩa, gọi `graph_rag.query_graph_rag()`, phân tích kết quả trả về và bóc tách thành danh sách các đối tượng `ContextEvidence`.
- **Trạng thái triển khai**: `TESTED`.
- **Test liên quan**: `tests/test_phase2_context_engine.py` (9/9 pass).

---

## 12. `soar/knowledge_retriever.py`

- **Đường dẫn**: `soar/knowledge_retriever.py` (412 dòng mã nguồn)
- **Mục đích tồn tại**: Lớp truy xuất tri thức an ninh cấu trúc chuyên sâu từ Neo4j AuraDB.
- **Vai trò trong kiến trúc**: Layer 3 (Graph Knowledge Layer).
- **Tính năng kỹ thuật nổi bật**:
  - **Parameterized Cypher**: Nghiêm cấm nối chuỗi câu lệnh Cypher để ngăn chặn nguy cơ Cypher Injection. Toàn bộ tham số được truyền qua dictionary `$params`.
  - **Giới hạn thời gian (Timeout Guard)**: Khởi tạo với `DEFAULT_QUERY_TIMEOUT = 3.5s` và `LIMIT 10`.
  - **Fallback Cục bộ (`local_kb_fallback`)**: Tích hợp sẵn từ điển `WAF_ATTACK_MITRE_MAPPING` ánh xạ chi tiết:
    - `sqli` $\rightarrow$ T1190 (Exploit Public-Facing Application) / TA0001 (Initial Access).
    - `lfi` $\rightarrow$ T1083 (File & Directory Discovery) / TA0007 (Discovery).
    - `xss` $\rightarrow$ T1059.007 (JavaScript) / TA0002 (Execution).
    - `command_injection` $\rightarrow$ T1059 (Command & Scripting Interpreter).
    - `brute_force` $\rightarrow$ T1110.003 (Password Spraying).
    - `webshell` $\rightarrow$ T1505.003 (Web Shell Persistence).
- **Trạng thái triển khai**: `TESTED`.
- **Test liên quan**: `tests/test_phase2_knowledge_and_playbooks.py` (12/12 pass).

---

## 13. `soar/ai_analyst.py`

- **Đường dẫn**: `soar/ai_analyst.py` (494 dòng mã nguồn)
- **Mục đích tồn tại**: Trợ lý phân tích bảo mật thông minh có căn cứ bằng chứng (Evidence-Grounded AI Analyst) dành riêng cho SOC Level 1.
- **Vai trò trong kiến trúc**: Layer 4 (AI Reasoning Layer).
- **Tính năng cốt lõi**:
  - **System Instruction Chống Bịa đặt (Anti-Hallucination Prompt)**:
    Yêu cầu LLM chỉ phân tích dựa trên alert và danh sách `evidence_ids` được cấp. Tuyệt đối không tự suy diễn các IP hoặc lỗ hổng không xuất hiện trong bối cảnh.
  - **Kiểm tra chéo Bằng chứng (`_filter_evidence_refs`)**: Mọi khuyến nghị của AI bắt buộc phải kèm danh sách `evidence_refs`. Hàm này sẽ lọc bỏ bất kỳ ID nào mà AI tự bịa đặt ra ngoài danh sách bằng chứng thực tế.
  - **Cơ chế Fallback Offline An toàn (`_build_offline_result`)**:
    Khi hệ thống chạy offline, mất mạng hoặc thiếu `GEMINI_API_KEY`, tự động kích hoạt bộ phân tích bằng luật cứng, điền đầy đủ 17 trường JSON chuẩn mực mà không gây crash pipeline.
- **Output**: Đối tượng `AnalystResult`.
- **Trạng thái triển khai**: `TESTED`.
- **Test liên quan**: `tests/test_phase3_ai_analyst.py` (5 passed, 1 skipped).

---

## 14. `soar/analyst_schemas.py`

- **Đường dẫn**: `soar/analyst_schemas.py` (176 dòng mã nguồn)
- **Mục đích tồn tại**: Định nghĩa schema dữ liệu phân tích chuẩn hóa cho AI Analyst.
- **Vai trò trong kiến trúc**: Layer 4 (Data Contract).
- **Chi tiết Class `AnalystResult`**:
  - Đồng bộ hóa 17 trường bắt buộc: `alert_id`, `classification`, `severity`, `confidence` (float 0.0-1.0), `summary`, `attack_type`, `source_ip`, `destination_ip`, `affected_asset`, `mitre_techniques`, `evidence`, `reasoning`, `false_positive_assessment`, `recommended_actions`, `playbook_id`, `analyst_notes`, `requires_human_review`.
  - Tự động đồng bộ hai chiều giữa `summary` và `alert_summary`, chuẩn hóa `confidence` dạng chữ (`high`, `medium`) thành số thực (`0.9`, `0.75`).
- **Trạng thái triển khai**: `TESTED`.
- **Test liên quan**: `tests/test_phase3_ai_analyst.py`.

---

## 15. `soar/playbook_engine.py`

- **Đường dẫn**: `soar/playbook_engine.py` (1364 dòng mã nguồn)
- **Mục đích tồn tại**: Động cơ điều phối và thực thi các kịch bản ứng phó sự cố WAF Playbook theo mô hình đồ thị có hướng không chu trình (DAG).
- **Vai trò trong kiến trúc**: Layer 5 (Playbook Execution).
- **Cơ chế Action Handler & Safety Guard**:
  - `AdvisoryActionHandler`: Bộ xử lý mặc định, luôn gán `executed: False` và `status: "RECOMMENDED_ONLY"`. Đảm bảo an toàn tuyệt đối cho hệ thống.
  - `FutureBlockIPActionPlugin` & `FutureKillProcessActionPlugin`: Các lớp cắm ghép mở rộng cho tương lai.
- **Quy trình Thực thi 4 Bước (Step-based DAG)**:
  - `S1` (Validate Alert): Xác thực rule match và mã lỗi WAF.
  - `S2` (Enrich Context): Đối chiếu HTTP status code (403 vs 200).
  - `S3` (Graph Correlation): Truy vấn liên kết đồ thị tới cơ sở dữ liệu.
  - `S4` (Determine Action): Đề xuất biện pháp ngăn chặn và thời gian duy trì.
- **Quản lý Playbooks**: Nạp động 10 tệp YAML từ `playbooks/waf/`, cung cấp hàm `get_waf_manifest()` và `get_waf_playbook_yaml()`.
- **Trạng thái triển khai**: `TESTED`.
- **Test liên quan**: `tests/test_waf_playbooks.py` (4/4 pass).

---

## 16. `soar/case_management.py`

- **Đường dẫn**: `soar/case_management.py` (159 dòng mã nguồn)
- **Mục đích tồn tại**: Hệ thống quản lý hồ sơ sự cố nội bộ (Native SOC Level 1 Incident & Case Management Engine), thay thế hoàn toàn TheHive bên ngoài để loại bỏ sự phụ thuộc hạ tầng phức tạp.
- **Vai trò trong kiến trúc**: Layer 5 (Incident Management).
- **Quy trình 6 Nhiệm vụ Điều tra Chuẩn (`get_default_tasks`)**:
  - `TSK-01`: Tiếp nhận & Trích xuất IOCs (IP, URI, Rule) — `SOAR Auto` hoàn thành.
  - `TSK-02`: Đối chiếu GraphRAG & Tri thức MITRE ATT&CK — `SOAR AI` hoàn thành.
  - `TSK-03`: Thẩm định tính hợp lệ (True Positive vs False Positive) — Chờ `Analyst` thẩm định.
  - `TSK-04`: Đánh giá mức độ ảnh hưởng hệ thống (Impact Analysis) — Chờ `Analyst` đánh giá.
  - `TSK-05`: Thực thi biện pháp ngăn chặn (Block IP / WAF Rule / Isolate) — Chờ phê duyệt.
  - `TSK-06`: Kết luận & Đóng hồ sơ sự cố (Final Verdict & Closure) — Chờ đóng case.
- **Tự động Trích xuất Observables**: Nhận diện IP tấn công (`ioc: True`), URL Payload (`ioc: True`), Target Host (`ioc: False`), Wazuh Rule (`ioc: False`).
- **Trạng thái triển khai**: `TESTED`.
- **Test liên quan**: `tests/test_two_dashboard_core.py`.

---

## 17. `soar/approval_store.py`

- **Đường dẫn**: `soar/approval_store.py` (133 dòng mã nguồn)
- **Mục đích tồn tại**: Lưu trữ và quản lý các yêu cầu phê duyệt hành động can thiệp có tính chất rủi ro cao (Human-in-the-Loop Approval).
- **Vai trò trong kiến trúc**: Layer 5 (Human Oversight).
- **Đặc tính kỹ thuật**:
  - Mỗi yêu cầu phê duyệt có mã `appr-{uuid[:10]}`.
  - **Thời gian hết hạn tự động**: Mặc định 30 phút (`expires_at = now + 30m`). Nếu quá hạn, yêu cầu chuyển thành `EXPIRED` và không thể phê duyệt để tránh việc thực thi các hành động phản ứng đã lỗi thời.
  - Ghi nhận đầy đủ thông tin: Người duyệt (`approver`), ghi chú quyết định (`decision_note`), thời điểm duyệt (`decided_at`).
- **Trạng thái triển khai**: `TESTED`.
- **Test liên quan**: `tests/test_soar_orchestrator_pipeline.py`.

---

## 18. `soar/workflow.py`

- **Đường dẫn**: `soar/workflow.py` (90 dòng mã nguồn)
- **Mục đích tồn tại**: Máy trạng thái hữu hạn (Finite State Machine) quản lý các chuyển đổi trạng thái vòng đời sự cố.
- **Vai trò trong kiến trúc**: Layer 2 (State Tracking).
- **17 Trạng thái Hợp lệ (`WORKFLOW_STATES`)**:
  `RECEIVED`, `NORMALIZED`, `ENRICHED`, `ANALYZING`, `ANALYZED`, `RECOMMENDED`, `IN_PROGRESS`, `RESOLVED`, `PENDING_APPROVAL`, `APPROVED`, `REJECTED`, `EXECUTING`, `SUCCEEDED`, `FAILED`, `ESCALATED`, `CASE_INITIALIZED`, `RECOMMENDATION_CREATED`.
- **Trạng thái triển khai**: `TESTED`.
- **Test liên quan**: `tests/test_phase1_event_pipeline.py`.

---

## 19. `soar/audit.py`

- **Đường dẫn**: `soar/audit.py` (64 dòng mã nguồn)
- **Mục đích tồn tại**: Lưu trữ nhật ký kiểm toán không thể sửa đổi (Append-Only Audit Trail) phục vụ giám sát tuân thủ và giải trình điều tra sự cố.
- **Vai trò trong kiến trúc**: Layer 2 (Governance & Compliance).
- **Trường dữ liệu ghi nhận**: `audit_id`, `trace_id`, `event_id`, `timestamp`, `actor` (thành phần thực hiện), `action` (hành vi), `result` (kết quả), `details`.
- **Trạng thái triển khai**: `TESTED`.
- **Test liên quan**: `tests/test_phase1_event_pipeline.py`.

---

## 20. `soar/config_store.py`

- **Đường dẫn**: `soar/config_store.py` (122 dòng mã nguồn)
- **Mục đích tồn tại**: Quản lý cấu hình tập trung cho toàn bộ hệ thống SOAR, lưu trữ cố định tại file `data/soar_config.json`.
- **Vai trò trong kiến trúc**: Layer 2 (Configuration Management).
- **Các nhóm cấu hình**:
  - `WazuhConfig`: `min_rule_level` (mặc định 7), `enabled_groups`, `deduplication_window_seconds` (300s).
  - `AgentConfig`: `model` (`gemini-3.5-flash`), `advisory_only_mode` (`True`), `human_in_the_loop_required` (`True`).
  - `Neo4jKnowledgeConfig`: `max_graph_hops` (2), `query_timeout_seconds` (5s), `live_traversal_enabled` (`True`).
  - `PlaybookConfig`: `execution_mode` (`ADVISORY`).
- **Trạng thái triển khai**: `TESTED`.
- **Test liên quan**: `tests/test_two_dashboard_api.py`.

---

## 21. `soar/recommendation/store.py`

- **Đường dẫn**: `soar/recommendation/store.py` (382 dòng mã nguồn)
- **Mục đích tồn tại**: Quản lý cơ sở dữ liệu lưu trữ bền vững (Persistence Store) cho các khuyến nghị của SOAR bằng SQLite.
- **Vai trò trong kiến trúc**: Layer 6 (Persistence Layer).
- **Tính năng nổi bật**:
  - Đường dẫn tệp mặc định: `data/recommendations.db`.
  - Hỗ trợ chạy in-memory (`:memory:`) phục vụ unit test.
  - Thiết lập chế độ **SQLite WAL (Write-Ahead Logging)** cho phép đọc ghi đồng thời mà không bị khóa database (`database is locked`).
  - Bảng `recommendations` với các chỉ mục: `idx_rec_correlation`, `idx_rec_alert`, `idx_rec_status`.
  - Đảm bảo tính Idempotency: Cột `fingerprint UNIQUE` ngăn chặn việc chèn trùng bản ghi.
- **Trạng thái triển khai**: `TESTED`.
- **Test liên quan**: `tests/test_phase1_recommendation_pipeline.py`.

---

## 22. `soar/dataset_loader.py`

- **Đường dẫn**: `soar/dataset_loader.py` (566 dòng mã nguồn)
- **Mục đích tồn tại**: Đọc và phát lại (Replay) các tập dữ liệu thực tế từ tệp nén `datatest.zip` hoặc tệp log JSON/JSONL vào pipeline SOAR.
- **Vai trò trong kiến trúc**: Layer 1 (Data Ingestion & Testing).
- **Tính năng an toàn**:
  - Kiểm tra chống tấn công giải nén Zip Slip (`FORBIDDEN_PATH_CHARS = ("..", "\\..", "../")`).
  - Đọc tệp streaming trực tiếp từ bộ nhớ đệm (`io.BytesIO`) không cần ghi file tạm ra đĩa cứng.
  - Thu thập thống kê bộ dữ liệu: phân bố Rule ID, mức độ rule level, dải IP nguồn duy nhất, khoảng thời gian min/max timestamp.
- **Trạng thái triển khai**: `TESTED`.
- **Test liên quan**: `tests/test_wazuh_dataset_replay.py` (12/12 pass).

---

## 23. `soar/simulator/wazuh_simulator.py`

- **Đường dẫn**: `soar/simulator/wazuh_simulator.py` (256 dòng mã nguồn)
- **Mục đích tồn tại**: Sinh cảnh báo Web/WAF chuẩn định dạng Wazuh Alert JSON và gửi HTTP POST mô phỏng tới endpoint webhook của hệ thống.
- **Vai trò trong kiến trúc**: Layer 1 (Testing & Simulation).
- **6 Kịch bản sẵn có**:
  - `sqli`: Rule 31103, URL `/api/v1/auth/login?user=admin' UNION SELECT...`
  - `lfi`: Rule 31101, URL `/admin/../../../etc/passwd`
  - `xss`: Rule 31102, URL `/search?q=<script>alert('xss')</script>`
  - `command_injection`: Rule 31104, URL `/tools/ping?target=127.0.0.1;cat /etc/passwd`
  - `brute_force`: Rule 30101, HTTP 401 Unauthorized
  - `webshell`: Rule 31105, Process `powershell.exe` thực thi lệnh mã hóa Base64
- **Trạng thái triển khai**: `TESTED`.
- **Test liên quan**: `tests/test_real_wazuh_scenarios.py`.

---

## 24. `soc_dashboard/server.py`

- **Đường dẫn**: `soc_dashboard/server.py` (846 dòng mã nguồn)
- **Mục đích tồn tại**: Cổng API Gateway và máy chủ Web thời gian thực xây dựng bằng Starlette và Uvicorn chạy tại cổng `8765`.
- **Vai trò trong kiến trúc**: Layer 6 (Backend API & Communication Gateway).
- **Hệ thống Endpoint RESTful & WebSocket**:
  - `POST /api/webhook/wazuh`: Tiếp nhận cảnh báo thời gian thực từ Wazuh Manager.
  - `GET /api/v1/recommendations`: Danh sách kiến nghị lưu trong database.
  - `GET /api/v1/recommendations/{id}`: Chi tiết kiến nghị.
  - `PATCH /api/v1/recommendations/{id}/status`: Cập nhật trạng thái sự cố.
  - `POST /api/v1/approvals/{id}/decision`: Ghi nhận quyết định phê duyệt (Approve/Reject).
  - `GET /api/v1/playbooks/waf`: Danh sách 10 kịch bản WAF Playbook YAML.
  - `POST /api/v1/alerts/simulate`: Endpoint sinh alert mô phỏng kiểm thử.
  - `WebSocket /ws/events`: Kênh phát thông báo sự kiện thời gian thực tới các dashboard client.
- **Cơ chế an toàn**: Hàm `_require_local()` kiểm tra chỉ cho phép truy cập từ localhost/loopback trong môi trường phát triển.
- **Trạng thái triển khai**: `TESTED`.
- **Test liên quan**: `tests/test_two_dashboard_api.py` (8/8 pass).

---

## 25. `soc_dashboard/core.py`

- **Đường dẫn**: `soc_dashboard/core.py` (754 dòng mã nguồn)
- **Mục đích tồn tại**: Cung cấp logic thử nghiệm Dry-Run, phân loại tệp log, trích xuất cấu trúc trường (Mapping WFA) và mô phỏng pipeline đồ thị trong bộ nhớ khi không có kết nối cơ sở dữ liệu thật.
- **Vai trò trong kiến trúc**: Layer 6 (Dashboard Supporting Logic).
- **Thành phần quan trọng**:
  - `DEFAULT_WFA_MAPPING`: Bảng ánh xạ trường chuẩn Windows Filtering Platform (`EventID`, `TimeCreated`, `Hostname`, `ProcessID`, `Application`, `SourceAddress`,...).
  - `MockGraphRepository`: Mô phỏng đồ thị trong bộ nhớ phục vụ kiểm thử đơn vị.
  - `MockPipeline`: Chạy thử nghiệm nạp dữ liệu Dry-Run và kiểm tra tính hợp lệ trước khi ghi thật.
- **Trạng thái triển khai**: `TESTED`.
- **Test liên quan**: `tests/test_two_dashboard_core.py` (8/8 pass).

---

## 26. CÁC TỆP SCRIPT PHỤ TRỢ (`scripts/`)

- **`scripts/ingest_cyber_knowledge.py`**:
  - Đọc 104 tệp YAML Atomic Red Team từ thư mục `data/Security-Datasets/datasets/atomic/_metadata/`.
  - Phân tích và tạo các Node `AttackScenario`, `Technique`, `AttackTactic`, `Tool` cùng quan hệ `USES_TOOL`, `MAPS_TO_TECHNIQUE`, `HAS_TACTIC` trên Neo4j.
  - Thiết lập ràng buộc duy nhất (`CONSTRAINT IF NOT EXISTS`) trên Neo4j để đảm bảo tính Idempotency.
- **`scripts/ingest_knowledge.py`**:
  - Khởi tạo danh sách tài liệu tri thức về WFP Event 5156/5158, kỹ thuật MITRE ATT&CK C2 T1071.
  - Sử dụng `RecursiveCharacterTextSplitter` chia thành các chunk 1000 ký tự (overlap 100 ký tự).
  - Nạp các vector vào cơ sở dữ liệu ChromaDB cục bộ.
- **`scripts/check_nodes.py`**:
  - Script nhanh kiểm tra số lượng Node và Label hiện có trên cơ sở dữ liệu Neo4j AuraDB.
