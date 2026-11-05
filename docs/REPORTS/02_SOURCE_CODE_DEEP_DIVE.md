# PHÂN TÍCH CHUYÊN SÂU MÃ NGUỒN CỐT LÕI (SOURCE CODE DEEP DIVE)

**Mã tài liệu:** `REPORTS-02`  
**Dự án:** `SOC-AIsoar-HybridRAG` (Tên cũ: `SOC-aichat-graphRAG`)  
**Phương pháp phân tích:** Rà soát tĩnh (Static Code Review), kiểm tra chữ ký hàm, luồng dữ liệu (Data-flow) và đối chiếu các bài test hồi quy thực tế.

---

## 1. FILE: `soar/orchestrator.py`

### 1. Vai Trò
Là **nhạc trưởng trung tâm (Central Orchestrator)** của toàn bộ hệ thống SOAR, chịu trách nhiệm nhận cảnh báo thô và điều phối tuần tự qua 7 giai đoạn xử lý nghiêm ngặt.

### 2. Chức Năng
- Quản lý pipeline 7 bước: 1. Ingestion/Normalization, 2. Context Enrichment, 3. Rule Evaluation, 4. AI Reasoning, 5. Playbook Execution, 6. Action Dispatch/Case Management, 7. Recommendation Generation.
- Kiểm soát chế độ Mock vs Live (`is_mock`, `live_enrichment_enabled`).
- Tạo và trả về đối tượng `OrchestrationResult` chứa toàn bộ vết xử lý và bằng chứng.

### 3. Class và Function Quan Trọng
- `class SOAROrchestrator`: Lớp điều phối chính (dòng 56 - 486).
- `def process_raw_alert(self, raw_alert, source="wazuh", is_mock=True) -> OrchestrationResult`: Hàm xử lý cảnh báo cốt lõi (dòng 91).
- `def orchestrate(...)`: Hàm bí danh (alias) tương thích chuẩn SOAR (dòng 81).
- `class OrchestrationResult`: Dataclass đóng gói kết quả toàn diện (dòng 23).

### 4. Input
- `raw_alert`: Dictionary chứa payload cảnh báo JSON từ Wazuh / WAF / Windows.
- `source`: Chuỗi định danh nguồn phát sinh (mặc định `"wazuh"`).
- `is_mock`: Boolean cờ chế độ kiểm thử hoặc vận hành thực tế.

### 5. Processing
1. Gọi `ingest_wazuh_alert` để chuẩn hóa và kiểm tra fingerprint SHA-256.
2. Nếu duplicate hoặc lỗi schema, lập tức dừng và trả về kết quả tương ứng.
3. Kích hoạt `ContextEngine.enrich` truy vấn quan hệ từ Neo4j / KB cục bộ.
4. Chạy `RuleEngine.evaluate` để xác định verdict ban đầu (`BLOCK`, `INVESTIGATE`...).
5. Chạy `AIAnalyst.analyze` để lấy phân tích 17 trường và nhận diện loại tấn công.
6. Chạy `PlaybookEngine.run` để khớp và sinh các bước DAG tương ứng (`WAF-001` ~ `WAF-010`).
7. Gọi `SOC1CaseManager.create_case` tạo Case nội bộ và 6 nhiệm vụ trực ban.
8. Lưu bản ghi vào SQLite thông qua `RecommendationStore.save_recommendation`.

### 6. Output
- Đối tượng `OrchestrationResult` gồm: `status`, `trace_id`, `event_id`, `alert`, `rule_decision`, `ai_analysis`, `playbook_execution`, `case_result`, `recommendation`, `pipeline_stages`.

### 7. Dependency
- `soar.ingestion`, `soar.normalizer`, `soar.rule_engine`, `soar.context_engine`, `soar.ai_analyst`, `soar.playbook_engine`, `soar.case_management`, `soar.recommendation.store`, `soar.audit`.

### 8. Caller
- `soc_dashboard.server.receive_alert` (Webhook tiếp nhận cảnh báo).
- `soc_ui.py` (Streamlit Quick Simulator).
- Các bộ test trong `tests/` (`test_soar_orchestrator_pipeline.py`, `test_real_wazuh_scenarios.py`).

### 9. Called Components
- `Ingestion`, `Normalizer`, `ContextEngine`, `RuleEngine`, `AIAnalyst`, `PlaybookEngine`, `SOC1CaseManager`, `RecommendationStore`, `AuditTrail`.

### 10. Ví Dụ Thực Tế
```python
orch = SOAROrchestrator()
res = orch.orchestrate({
    "id": "ALT-001", "timestamp": "2026-10-16T08:00:00Z",
    "rule": {"id": "100201", "level": 12, "description": "SQL Injection"},
    "data": {"srcip": "198.51.100.42", "url": "/login.php?id=1' UNION SELECT..."}
})
# res.status -> 'PENDING_APPROVAL'
# res.ai_analysis['attack_type'] -> 'sql_injection'
# res.playbook_execution['waf_playbook_id'] -> 'WAF-001'
```

### 11. Trạng Thái
`IMPLEMENTED, TESTED` (Kiểm thử tại `tests/test_soar_orchestrator_pipeline.py`).

### 12. Vị Trí Source
[`soar/orchestrator.py`](file:///d:/quang_nguyen_ptit/SOC-aichat-graphRAG-/soar/orchestrator.py), dòng 1 - 496.

---

## 2. FILE: `soar/ingestion.py`

### 1. Vai Trò
Cổng đón tiếp cảnh báo đầu vào, chịu trách nhiệm băm mã định danh duy nhất (Fingerprinting) và khử trùng lặp (Deduplication) để tránh quá tải cho hệ thống.

### 2. Chức Năng
- Tính toán chuỗi SHA-256 fingerprint từ payload cảnh báo.
- Duy trì danh sách `seen_alerts` trong bộ nhớ và đối chiếu với database.
- Gắn `trace_id` duy nhất xuyên suốt vòng đời cảnh báo.

### 3. Class và Function Quan Trọng
- `def _alert_fingerprint(raw_alert: Dict[str, Any]) -> str` (dòng 12): Băm SHA-256 có sắp xếp khóa (`sort_keys=True`).
- `def ingest_wazuh_alert(raw_alert, ...) -> Dict[str, Any]` (dòng 45): Kiểm tra tính hợp lệ và khử trùng lặp.
- `def _ensure_trace_id(source, event_id, raw_alert) -> str` (dòng 17): Khởi tạo trace ID chuẩn.

### 4. Input
- `raw_alert`: Dictionary dữ liệu thô.
- `seen_alerts`: Set tập hợp các fingerprint đã nhận.

### 5. Processing
- Serialize payload sang JSON với các khóa sắp xếp theo thứ tự alphabet.
- Sinh chuỗi SHA-256 64 ký tự hex.
- Nếu chuỗi đã tồn tại trong `seen_alerts`: Trả về `status: "duplicate"`.
- Nếu chưa có: Khởi tạo State Machine, Audit Log và trả về `status: "accepted"`.

### 6. Output
- Dictionary chứa: `status` (`"accepted"`, `"duplicate"`, `"error"`), `trace_id`, `fingerprint`, `normalized_alert`.

### 7. Dependency
- `hashlib`, `json`, `soar.schemas`, `soar.workflow`, `soar.audit`.

### 8. Caller
- `soar.orchestrator.SOAROrchestrator.process_raw_alert`.

### 9. Called Components
- `NormalizedAlert.from_raw_alert`, `WorkflowStateMachine`, `AuditTrail`.

### 10. Ví Dụ Thực Tế
- Raw alert: `{"id": "01", "rule": {"id": "31103"}, "timestamp": "2026-10-16T08:00:00Z"}`
- Fingerprint: `aae159cad88f8d22...` -> Nhận lần 1: `status: accepted`; Nhận lần 2: `status: duplicate`.

### 11. Trạng Thái
`IMPLEMENTED, TESTED` (Kiểm thử tại `tests/test_phase1_event_pipeline.py`).

### 12. Vị Trí Source
[`soar/ingestion.py`](file:///d:/quang_nguyen_ptit/SOC-aichat-graphRAG-/soar/ingestion.py), dòng 1 - 165.

---

## 3. FILE: `soar/schemas.py`

### 1. Vai Trò
Kho chứa định nghĩa các cấu trúc dữ liệu cốt lõi (Domain Schemas) của hệ thống SOAR và cơ chế bảo vệ dữ liệu nhạy cảm (Data Masking).

### 2. Chức Năng
- Định nghĩa dataclass `NormalizedAlert`: Mô hình chuẩn hóa thống nhất cho mọi cảnh báo an ninh.
- Định nghĩa dataclass `AuditRecord`: Lưu trữ vết kiểm toán phục vụ pháp lý.
- Cung cấp hàm làm sạch dữ liệu nhạy cảm `redact_sensitive_dict`.

### 3. Class và Function Quan Trọng
- `@dataclass class NormalizedAlert` (dòng 71 - 210): Cấu trúc 22 trường thuộc tính.
- `classmethod from_raw_alert(cls, raw_alert, ...)` (dòng 99): Factory method chuẩn hóa từ dictionary thô sang đối tượng có kiểu dữ liệu chặt chẽ.
- `def redact_sensitive_dict(data: Dict[str, Any]) -> Dict[str, Any]` (dòng 30): Masking token, API keys, password, secret thành `[REDACTED]`.

### 4. Input
- Dictionary dữ liệu cảnh báo thô từ Wazuh CRS, Syslog hoặc EventLog.

### 5. Processing
- Trích xuất an toàn các trường dị biệt: `rule.id`, `rule.level`, `srcip`/`src_ip`, `dstip`/`dst_ip`, `url`/`url_path`, `method`/`http_method`.
- Chuyển đổi mã HTTP status sang kiểu số nguyên (`int`), fallback sang 403 nếu có dấu hiệu `modsec_action == "Access denied"`.
- Lọc bỏ các giá trị secret trước khi gán vào `raw_event`.

### 6. Output
- Instance của lớp `NormalizedAlert`.

### 7. Dependency
- `dataclasses`, `re`, `datetime`, `typing`.

### 8. Caller
- Hầu hết các module trong `soar/` (`ingestion`, `normalizer`, `rule_engine`, `ai_analyst`, `playbook_engine`).

### 9. Called Components
- Thư viện chuẩn Python.

### 10. Ví Dụ Thực Tế
Input: `{"id": "01", "rule": {"id": "100201"}, "timestamp": "...", "data": {"srcip": "10.0.1.5", "api_key": "secret123"}}`  
Output: `NormalizedAlert(alert_id="01", rule_id="100201", ip="10.0.1.5", raw_event={"api_key": "[REDACTED]"})`.

### 11. Trạng Thái
`IMPLEMENTED, TESTED`.

### 12. Vị Trí Source
[`soar/schemas.py`](file:///d:/quang_nguyen_ptit/SOC-aichat-graphRAG-/soar/schemas.py), dòng 1 - 210.

---

## 4. FILE: `soar/rule_engine.py`

### 1. Vai Trò
Thực hiện đánh giá luật tất định (**Deterministic Rule Evaluation**) dựa trên luật cứng (Rule-based heuristics), hoạt động độc lập hoàn toàn với mô hình AI nhằm đảm bảo tính ổn định tối thiểu.

### 2. Chức Năng
- Phân tích các dấu hiệu từ URL, mô tả rule, level và context bằng chứng để đưa ra phán quyết (`verdict`).
- Xác định mức độ nghiêm trọng (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) và mức độ ưu tiên xử lý (`P1`, `P2`, `P3`).
- Gán nhãn các hành động ứng phó ban đầu (`BLOCK`, `KILL`, `INVESTIGATE`, `CONTAIN`, `MONITOR`).

### 3. Class và Function Quan Trọng
- `class RuleEngine` (dòng 52 - 239).
- `def evaluate(self, alert: NormalizedAlert, evidence: List[Any] = None) -> RuleDecision` (dòng 130).
- `class RuleDecision` (dòng 23): Chứa `rule_id`, `verdict`, `severity`, `priority`, `mitre_techniques`, `recommended_playbook`.

### 4. Input
- Đối tượng `NormalizedAlert` và danh sách `evidence` trích xuất từ đồ thị.

### 5. Processing
- Kiểm tra các mẫu regex cho SQLi (`union select`, `information_schema`), RCE (`;cat`, `powershell -enc`), LFI (`/etc/passwd`).
- Nếu rule_level >= 12 hoặc khớp chữ ký nghiêm trọng: `verdict = "BLOCK"`, `priority = "P1"`, `severity = "CRITICAL"`.
- Nếu rule_level từ 8 đến 11: `verdict = "INVESTIGATE"`, `priority = "P2"`, `severity = "HIGH"`.

### 6. Output
- Instance `RuleDecision`.

### 7. Dependency
- `soar.schemas.NormalizedAlert`.

### 8. Caller
- `soar.orchestrator.SOAROrchestrator` (Stage 3).

### 9. Called Components
- Thư viện chuẩn Python.

### 10. Ví Dụ Thực Tế
Cảnh báo SQLi level 12 -> `verdict = "BLOCK"`, `recommended_playbook = "PB-WEB-SQLI"`, `severity = "CRITICAL"`.

### 11. Trạng Thái
`IMPLEMENTED, TESTED` (Kiểm thử tại `tests/test_phase1_event_pipeline.py`).

### 12. Vị Trí Source
[`soar/rule_engine.py`](file:///d:/quang_nguyen_ptit/SOC-aichat-graphRAG-/soar/rule_engine.py), dòng 1 - 239.

---

## 5. FILE: `soar/context_engine.py`

### 1. Vai Trò
Là **Context Adapter** kết nối giữa dữ liệu cảnh báo và hệ thống tri thức bên ngoài, đóng gói kết quả truy vấn đồ thị thành danh sách bằng chứng (`ContextEvidence`).

### 2. Chức Năng
- Gọi hàm `query_graph_rag` để tìm kiếm thông tin quan hệ mạng và tiến trình liên quan đến IP/Host của alert.
- Hỗ trợ cơ chế tự động chuyển sang tri thức cục bộ (`local_kb_fallback`) khi đồ thị Neo4j không khả dụng.
- Đóng gói dữ liệu thành `ContextResult`.

### 3. Class và Function Quan Trọng
- `class ContextEngine` (dòng 63 - 284).
- `def enrich(self, alert: NormalizedAlert, allow_live_graph: bool = False) -> ContextResult` (dòng 76).
- `class ContextEvidence` (dòng 18): Chứa `evidence_id`, `entity_type`, `entity_value`, `relationship`, `confidence`.

### 4. Input
- Đối tượng `NormalizedAlert`.
- Cờ `allow_live_graph` (chỉ bật khi có cấu hình kết nối Neo4j).

### 5. Processing
- Xây dựng câu hỏi tự nhiên từ thông tin IP và Host của alert: `"Tìm các kết nối và tiến trình liên quan đến IP {ip}"`.
- Gọi `graph_rag.query_graph_rag`.
- Chuyển đổi dữ liệu bản ghi đồ thị (`graph_data`) thành danh sách các node và relationship.
- Nếu không có dữ liệu trả về hoặc `allow_live_graph=False`: Trích xuất tri thức tĩnh từ bộ nhớ đệm `knowledge_retriever`.

### 6. Output
- Instance `ContextResult` chứa danh sách các `evidence`.

### 7. Dependency
- `graph_rag.query_graph_rag`, `soar.schemas.NormalizedAlert`, `soar.knowledge_retriever`.

### 8. Caller
- `soar.orchestrator.SOAROrchestrator` (Stage 2).

### 9. Called Components
- `graph_rag.py`, `knowledge_retriever.py`.

### 10. Ví Dụ Thực Tế
Alert IP `198.51.100.42` -> Neo4j tìm thấy quan hệ `(Process:nginx)-[:TRIGGERED]->(NetworkConnection)-[:TO_IP]->(198.51.100.42)` -> Trả về bằng chứng `EV-GRAPH-01`.

### 11. Trạng Thái
`IMPLEMENTED, TESTED` (Kiểm thử tại `tests/test_phase2_context_engine.py`).

### 12. Vị Trí Source
[`soar/context_engine.py`](file:///d:/quang_nguyen_ptit/SOC-aichat-graphRAG-/soar/context_engine.py), dòng 1 - 284.

---

## 6. FILE: `graph_rag.py`

### 1. Vai Trò
Thực hiện kỹ thuật **Hybrid Graph RAG**, kết hợp sức mạnh truy vấn quan hệ logic của Neo4j và tìm kiếm ngữ nghĩa văn bản của ChromaDB thông qua mô hình ngôn ngữ lớn (Gemini).

### 2. Chức Năng
- Phân tích câu hỏi tự nhiên của chuyên gia an ninh và dịch sang câu lệnh truy vấn đồ thị Cypher.
- Chạy Cypher trên cơ sở dữ liệu Neo4j.
- Truy vấn tài liệu liên quan trong vector store ChromaDB (`query_base_rag`).
- Tổng hợp ngữ cảnh và sinh câu trả lời giải thích chi tiết.

### 3. Class và Function Quan Trọng
- `def query_graph_rag(question: str) -> Tuple[str, str, List[Any]]` (dòng 52 - 114): Hàm trọng tâm trả về bộ 3 giá trị: `(answer, cypher_query, graph_data)`.
- `def generate_cypher_query(question: str) -> str`: Sinh câu lệnh Cypher từ schema định nghĩa sẵn.

### 4. Input
- Chuỗi câu hỏi tự nhiên (ví dụ: `"Các IP nào đang kết nối tới cổng 4444?"`).

### 5. Processing
1. Sử dụng Prompt Template định nghĩa các nhãn Node (`Host`, `Process`, `IPAddress`, `Port`, `NetworkConnection`) và Relationship (`RUNS`, `TRIGGERED`, `FROM_IP`, `TO_IP`) để yêu cầu Gemini sinh câu Cypher duy nhất.
2. Kết nối Neo4j bằng driver `GraphDatabase.driver` và thực thi câu Cypher.
3. Đồng thời gọi `base_rag.query_base_rag(question)` để lấy các đoạn văn bản tài liệu liên quan từ ChromaDB.
4. Gộp kết quả đồ thị và tài liệu làm prompt đưa vào LLM để sinh lời bình giải thích.

### 6. Output
- `answer`: Lời giải thích tự nhiên của AI.
- `cypher`: Câu lệnh Cypher được sinh tự động.
- `graph_data`: Danh sách các bản ghi thô trả về từ Neo4j session.

### 7. Dependency
- `neo4j`, `langchain_google_genai.ChatGoogleGenerativeAI`, `base_rag.query_base_rag`.

### 8. Caller
- `soar.context_engine.ContextEngine`.
- `soc_ui.py` (Tab 5: Hybrid Graph RAG Investigation).
- `app.py`.

### 9. Called Components
- Neo4j Database Server, Google Gemini API, ChromaDB (`base_rag`).

### 10. Ví Dụ Thực Tế
- Input: `"Tìm tiến trình mở cổng nguy hiểm"`
- Output: `cypher: "MATCH (p:Process)-[:TRIGGERED]->(e:PortBind)-[:ON_PORT]->(pt:Port) WHERE pt.number IN ['4444','1337'] RETURN p.name, pt.number"`

### 11. Trạng Thái
`IMPLEMENTED, TESTED` (Được tái sử dụng trực tiếp xuyên suốt hệ thống).

### 12. Vị Trí Source
[`graph_rag.py`](file:///d:/quang_nguyen_ptit/SOC-aichat-graphRAG-/graph_rag.py), dòng 1 - 114.

---

## 7. FILE: `soar/ai_analyst.py`

### 1. Vai Trò
Là **AI Analyst Agent** đại diện cho trí tuệ nhân tạo của hệ thống SOC, chịu trách nhiệm đọc hiểu toàn bộ alert và ngữ cảnh, đánh giá nguy cơ, phát hiện cảnh báo giả và đề xuất hướng xử lý.

### 2. Chức Năng
- Phân tích ngữ cảnh an ninh bằng Gemini với định dạng đầu ra ép kiểu JSON chặt chẽ.
- Cung cấp cơ chế tự phục hồi thông minh (`_build_offline_result`): Khi Gemini timeout hoặc không có API key, tự động chuyển sang chế độ phân tích luật cơ sở (Rule-grounded Fallback) mà vẫn đảm bảo đủ 17 trường schema.

### 3. Class và Function Quan Trọng
- `class AIAnalyst` (dòng 55 - 486).
- `def analyze(self, alert: NormalizedAlert, context: Any = None) -> AnalystResult` (dòng 345).
- `def _build_offline_result(self, alert, context) -> AnalystResult` (dòng 293): Cơ chế fallback tất định.
- `def _build_prompt(self, alert, context) -> str` (dòng 79): Xây dựng prompt chứa đầy đủ bằng chứng và schema yêu cầu.

### 4. Input
- Đối tượng `NormalizedAlert`.
- Đối tượng `ContextResult` chứa danh sách `evidence`.

### 5. Processing
- Tổng hợp thông tin alert và bằng chứng thành System Prompt.
- Gửi yêu cầu tới `ChatGoogleGenerativeAI(model="gemini-3.5-flash")`.
- Parse kết quả JSON trả về; đối chiếu và xác thực các tham chiếu bằng chứng (`_filter_evidence_refs`).
- Nếu có ngoại lệ phát sinh: Gọi `_build_offline_result` để sinh kết quả dự phòng chuẩn xác, gán `status = "PARTIAL"` hoặc `"ERROR"`.

### 6. Output
- Đối tượng `AnalystResult` chứa đủ 17 trường thuộc tính chuẩn.

### 7. Dependency
- `langchain_google_genai`, `soar.analyst_schemas.AnalystResult`, `soar.schemas.NormalizedAlert`.

### 8. Caller
- `soar.orchestrator.SOAROrchestrator` (Stage 4).

### 9. Called Components
- Google Gemini API client hoặc nội bộ hàm fallback.

### 10. Ví Dụ Thực Tế
Phân tích alert SQLi -> Trả về `attack_type = "sql_injection"`, `confidence = 0.85`, `playbook_id = "WAF-001"`, `mitre_techniques = ["T1190"]`, `false_positive_assessment = "Low..."`.

### 11. Trạng Thái
`IMPLEMENTED, TESTED` (Kiểm thử tại `tests/test_phase3_ai_analyst.py` và `test_real_wazuh_scenarios.py:320`).

### 12. Vị Trí Source
[`soar/ai_analyst.py`](file:///d:/quang_nguyen_ptit/SOC-aichat-graphRAG-/soar/ai_analyst.py), dòng 1 - 486.

---

## 8. FILE: `soar/analyst_schemas.py`

### 1. Vai Trò
Định nghĩa cấu trúc dữ liệu chuẩn mực cho kết quả đầu ra của AI Analyst Agent, đáp ứng 100% yêu cầu 17 trường dữ liệu của đề bài.

### 2. Chức Năng
- Khai báo dataclass `AnalystResult`.
- Đảm bảo tính tương thích ngược với các trường thuộc tính cũ (`alert_summary`, `severity_assessment`, `observations`, `inferences`, `recommendations`).

### 3. Class và Function Quan Trọng
- `@dataclass class AnalystResult` (dòng 15 - 192).
- `def to_dict(self) -> Dict[str, Any]` (dòng 115): Chuyển đổi thành từ điển có cấu trúc phục vụ lưu trữ JSON.

### 4. Bảng 17 Trường Dữ Liệu Cốt Lõi
1. `alert_id` (str)
2. `classification` (str)
3. `severity` (str)
4. `confidence` (float)
5. `summary` (str)
6. `attack_type` (str)
7. `source_ip` (str)
8. `destination_ip` (str)
9. `affected_asset` (str)
10. `mitre_techniques` (List[str])
11. `evidence` (List[Dict])
12. `reasoning` (str)
13. `false_positive_assessment` (Any)
14. `recommended_actions` (List[Dict])
15. `playbook_id` (str)
16. `analyst_notes` (str)
17. `requires_human_review` (bool)

### 5. Trạng Thái
`IMPLEMENTED, TESTED`.

### 6. Vị Trí Source
[`soar/analyst_schemas.py`](file:///d:/quang_nguyen_ptit/SOC-aichat-graphRAG-/soar/analyst_schemas.py), dòng 1 - 192.

---

## 9. FILE: `soar/playbook_engine.py`

### 1. Vai Trò
Là **động cơ điều phối và thực thi Playbook (Playbook Engine)**, quản lý danh mục và kích hoạt quy trình phản ứng theo mô hình đồ thị có hướng không chu trình (DAG).

### 2. Chức Năng
- Quản lý danh mục 10 Playbook WAF chuẩn (`WAF-001` ~ `WAF-010`).
- Khớp Playbook phù hợp với alert (`select_playbook`).
- Thực thi các bước DAG tuần tự và sinh đề xuất can thiệp (`AdvisoryActionHandler`).
- Nạp và phân tích file manifest (`playbooks/waf/manifest.yaml`) và file YAML chi tiết.

### 3. Class và Function Quan Trọng
- `class PlaybookEngine` (dòng 1285 - 1364): Quản lý vòng đời và registry của các playbook.
- `class BasePlaybook` (dòng 158): Lớp cơ sở định nghĩa giao diện chung (`playbook_id`, `waf_playbook_id`, `matches`, `execute`).
- 10 Playbook Classes tương ứng:
  - `SQLInjectionPlaybook` (dòng 224, `WAF-001`)
  - `XSSPlaybook` (dòng 426, `WAF-002`)
  - `CommandInjectionPlaybook` (dòng 523, `WAF-003`)
  - `LFIPlaybook` (dòng 610, `WAF-004`)
  - `HTTPFloodPlaybook` (dòng 916, `WAF-005`)
  - `DirectoryTraversalPlaybook` (dòng 969, `WAF-006`)
  - `FileUploadPlaybook` (dòng 1022, `WAF-007`)
  - `WebScannerPlaybook` (dòng 1074, `WAF-008`)
  - `AuthenticationAttackPlaybook` (dòng 1128, `WAF-009`)
  - `WAFEvasionPlaybook` (dòng 1180, `WAF-010`)
- `def list_all_waf_playbooks() -> List[Dict]`: Đọc từ manifest YAML.
- `def get_waf_playbook_yaml(waf_id: str) -> str`: Đọc nội dung file YAML.

### 4. Input
- Đối tượng `NormalizedAlert` (hoặc dictionary thô).
- Đối tượng `ContextResult`.

### 5. Processing
- Lần lượt gọi phương thức `.matches(alert)` của từng Playbook theo thứ tự ưu tiên.
- Nếu không có playbook nào khớp: Tự động kích hoạt `GenericPlaybook` làm fallback.
- Khởi tạo danh sách các bước DAG (`PlaybookStepResult`), thiết lập `action_dispatch` với thuộc tính bắt buộc `executed = False`, `status = "RECOMMENDED_ONLY"`.

### 6. Output
- Instance `PlaybookExecutionResult` chứa danh sách bước thực thi, hành động đề xuất và mã WAF ID.

### 7. Dependency
- `pyyaml`, `soar.schemas.NormalizedAlert`, `soar.context_engine.ContextResult`.

### 8. Caller
- `soar.orchestrator.SOAROrchestrator` (Stage 5).
- `soc_ui.py` (Tab 4: WAF Playbook Center).
- `soc_dashboard.server` (`/api/v1/playbooks/waf`).

### 9. Called Components
- Thư viện đọc file YAML cục bộ.

### 10. Trạng Thái
`IMPLEMENTED, TESTED` (Kiểm thử tại `tests/test_waf_playbooks.py`).

### 11. Vị Trí Source
[`soar/playbook_engine.py`](file:///d:/quang_nguyen_ptit/SOC-aichat-graphRAG-/soar/playbook_engine.py), dòng 1 - 1364.

---

## 10. FILE: `soar/case_management.py`

### 1. Vai Trò
Thay thế hoàn toàn phần mềm bên thứ ba (TheHive), cung cấp **hệ thống quản trị hồ sơ sự cố nội bộ (Native SOC Level 1 Case Management)**.

### 2. Chức Năng
- Khởi tạo hồ sơ vụ việc `CASE-<ALERT_ID>`.
- Gán nhãn bảo mật TLP (`TLP:AMBER`), PAP (`PAP:GREEN`) và độ ưu tiên (P1/P2/P3).
- Tự động trích xuất các đối tượng khả nghi (Observables) như IP, URL, Port, Hostname, Process Name.
- Thiết lập sẵn 6 nhiệm vụ tiêu chuẩn của trực ban Level 1 (`TSK-01` ~ `TSK-06`).

### 3. Class và Function Quan Trọng
- `class SOC1CaseManager` (dòng 32 - 158).
- `def create_case(...) -> SOC1CaseResult` (dòng 40): Khởi tạo case.
- `def extract_observables(alert: NormalizedAlert) -> List[Dict]` (dòng 115): Trích xuất IoC tự động.
- `class SOC1CaseResult` (dòng 20): Chứa `case_id`, `title`, `tasks`, `observables`, `status`.

### 4. Input
- `alert`: `NormalizedAlert`.
- `rule_decision`: Kết quả từ Rule Engine.
- `ai_analysis`: Kết quả từ AI Analyst (tùy chọn).

### 5. Output
- Instance `SOC1CaseResult`.

### 6. Trạng Thái
`IMPLEMENTED, TESTED` (Kiểm thử tại `tests/test_soar_orchestrator_pipeline.py:80`).

### 7. Vị Trí Source
[`soar/case_management.py`](file:///d:/quang_nguyen_ptit/SOC-aichat-graphRAG-/soar/case_management.py), dòng 1 - 158.

---

## 11. FILE: `soar/recommendation/store.py`

### 1. Vai Trò
Quản lý **lưu trữ bền vững (Persistence Layer)** cho toàn bộ khuyến nghị xử lý và hồ sơ sự cố của SOAR bằng SQLite, bảo đảm an toàn dữ liệu sau khi khởi động lại server.

### 2. Chức Năng
- Khởi tạo bảng `recommendations` và các index (`idx_rec_alert`, `idx_rec_status`).
- Hỗ trợ lưu trữ với tính năng chống trùng lặp (Idempotency) dựa trên `recommendation_id`, `fingerprint` hoặc `alert_id`.
- Cập nhật trạng thái sự cố và đồng bộ hóa ghi chú của trực ban vào Case File.
- Làm sạch kiểu dữ liệu an toàn trước khi insert vào SQLite (loại bỏ Mock object).

### 3. Class và Function Quan Trọng
- `class RecommendationStore` (dòng 22 - 415).
- `def save_recommendation(self, rec: Dict[str, Any]) -> Dict[str, Any]` (dòng 150).
- `def list_recommendations(...) -> List[Dict]` (dòng 255): Hỗ trợ filter theo status, severity, attack_type.
- `def update_status(...) -> Optional[Dict]` (dòng 280): Chuyển đổi trạng thái và ghi nhận analyst review.

### 4. Bảng Trạng Thái Sự Cố Hợp Lệ (Valid Statuses)
`NEW`, `RECEIVED`, `NORMALIZED`, `ENRICHED`, `ANALYZING`, `ANALYZED`, `RECOMMENDED`, `ACKNOWLEDGED`, `IN_PROGRESS`, `IN_REVIEW`, `ESCALATED`, `RESOLVED`, `DISMISSED`, `FAILED`.

### 5. Trạng Thái
`IMPLEMENTED, TESTED` (Kiểm thử tại `tests/test_phase1_recommendation_pipeline.py`).

### 6. Vị Trí Source
[`soar/recommendation/store.py`](file:///d:/quang_nguyen_ptit/SOC-aichat-graphRAG-/soar/recommendation/store.py), dòng 1 - 415.

---

## 12. FILE: `soc_dashboard/server.py`

### 1. Vai Trò
Là **cổng giao tiếp mạng và backend máy chủ (Web & API Server)**, triển khai trên nền tảng bất đồng bộ Starlette và Uvicorn.

### 2. Chức Năng
- Cung cấp HTTP Webhook `/api/webhook/wazuh` tiếp nhận luồng sự kiện từ Wazuh Manager.
- Cung cấp toàn bộ REST API endpoints tra cứu và cập nhật trạng thái sự cố (`/api/v1/recommendations/*`).
- Cung cấp WebSocket `/ws/events` thông báo sự kiện theo thời gian thực tới web client.
- Phục vụ giao diện tĩnh của SOC Level 1 Web Board (`/soc1`).
- Áp dụng kiểm soát truy cập loopback `_require_local` bảo vệ hệ thống.

### 3. Route Định Tuyến Chính
- `POST /api/webhook/wazuh`: Nhận cảnh báo Wazuh JSON.
- `GET /soc1`: Phục vụ file `soc1.html`.
- `GET /api/health`: Báo cáo trạng thái các module phụ trợ.
- `GET /api/v1/recommendations`: Lấy danh sách khuyến nghị có lọc.
- `POST /api/v1/recommendations/{id}/status`: Cập nhật trạng thái sự cố.
- `GET /api/v1/playbooks/waf`: Liệt kê 10 WAF Playbooks.
- `WebSocket /ws/events`: Kênh broadcast sự kiện realtime.

### 4. Trạng Thái
`IMPLEMENTED, TESTED` (Kiểm thử tại `tests/test_two_dashboard_api.py`).

### 5. Vị Trí Source
[`soc_dashboard/server.py`](file:///d:/quang_nguyen_ptit/SOC-aichat-graphRAG-/soc_dashboard/server.py), dòng 1 - 846.

---

## 13. FILE: `soc_ui.py`

### 1. Vai Trò
Là **Bàn làm việc tương tác toàn diện của Trực ban SOC Level 1 (SOC L1 Analyst Console)**, xây dựng trên nền tảng Streamlit.

### 2. Cấu Trúc 5 Tab Nghiệp Vụ
- **Tab 1: 📊 Alert Overview:** Thống kê 6 chỉ số KPI cốt lõi (Total, Critical, High, Medium, Low, Pending); biểu đồ cột phân bố Severity, Attack Type, Nguồn và Trạng thái; sơ đồ quy trình xử lý.
- **Tab 2: 🚨 Alert Management:** Bộ lọc 4 thành phần (Severity, Trạng thái, Loại tấn công, Ô tìm kiếm từ khóa); bảng dữ liệu `st.dataframe` hỗ trợ chọn nhanh alert.
- **Tab 3: 🔍 Alert Deep-Dive & AI Analyst:**
  - Banner hiển thị Severity, Status, Confidence, Risk Score.
  - Phân tích chi tiết của AI Analyst (17 trường: Tóm tắt, Lập luận, Đánh giá False Positive, Trích dẫn Bằng chứng).
  - Bản đồ MITRE ATT&CK và liên kết tri thức Graph RAG.
  - Quy trình thực thi Modular DAG Playbook.
  - **Trung tâm hành động trực ban (Analyst Actions):** Tiếp nhận (`ACKNOWLEDGED`), Chuyển cấp Level 2 (`ESCALATED`), Đánh dấu False Positive (`DISMISSED`), Phê duyệt chặn IP mô phỏng (Simulate Block), Đóng sự cố (`RESOLVED`), Thêm ghi chú hồ sơ Case.
  - Trình xem JSON so sánh Raw Wazuh Event vs Normalized Alert.
- **Tab 4: 🛡️ WAF Playbook Center:** Trực quan hóa danh mục 10 Playbook WAF, hiển thị thông tin tài sản áp dụng và trình xem mã nguồn YAML chuẩn 16 mục.
- **Tab 5: 💬 Hybrid Graph RAG Investigation:** Khung hỏi đáp điều tra an ninh bằng ngôn ngữ tự nhiên (Base RAG vs Hybrid Graph RAG) và công cụ nạp file log JSON/JSONL vào ChromaDB.

### 3. Thanh Bên (Sidebar)
- Trạng thái kết nối: Neo4j Graph, ChromaDB Vector, SOAR Engine, Case Manager.
- **Quick Alert Simulator:** Menu chọn kịch bản (SQLi, XSS, RCE, LFI, Command Injection, Brute-force) và nút bấm kích hoạt chạy ngay qua SOAR Pipeline.

### 4. Trạng Thái
`IMPLEMENTED, TESTED`.

### 5. Vị Trí Source
[`soc_ui.py`](file:///d:/quang_nguyen_ptit/SOC-aichat-graphRAG-/soc_ui.py), dòng 1 - 450.
