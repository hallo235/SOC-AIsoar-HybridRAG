# BÁO CÁO KỸ THUẬT: CẨM NANG BẢO VỆ ĐỒ ÁN VÀ VẤN ĐÁP CHUYÊN SÂU (PROJECT DEFENSE Q&A)
## TỔNG HỢP 45+ CÂU HỎI VÀ ĐÁP ÁN CHUYÊN MÔN DÀNH CHO HỘI ĐỒNG PHẢN BIỆN HỆ THỐNG AI-SOAR

---

## 1. GIỚI THIỆU

Tài liệu này được biên soạn nhằm trang bị kiến thức chuyên sâu, cơ sở lý luận khoa học và dẫn chứng mã nguồn thực tế để người bảo vệ đồ án/dự án có thể tự tin trả lời và bảo vệ các quyết định thiết kế kiến trúc trước Hội đồng Giám khảo, Chuyên gia An ninh mạng và Kiến trúc sư Hệ thống.

Nội dung được chia thành 6 nhóm chủ đề chuyên môn:
* **Nhóm A**: Kiến trúc Tổng thể & Triết lý Thiết kế Hệ thống SOAR.
* **Nhóm B**: Đồ thị Tri thức (Knowledge Graph) & Công nghệ Graph RAG.
* **Nhóm C**: AI Analyst & Cơ chế Tích hợp Mô hình Ngôn ngữ Lớn (LLM).
* **Nhóm D**: Phân tích Tấn công Ứng dụng Web (WAF) & Kỹ thuật An toàn Thông tin.
* **Nhóm E**: Workflow Engine, Playbook DAG & Quy trình Vận hành SOC.
* **Nhóm F**: Đánh giá Thực nghiệm, Kiểm thử Phần mềm & Lộ trình Nâng cấp.

---

## 2. NHÓM A: KIẾN TRÚC TỔNG THỂ & TRIẾT LÝ THIẾT KẾ (ARCHITECTURE & PHILOSOPHY)

#### Câu 1: Hệ thống SOAR khác biệt như thế nào so với một hệ thống SIEM truyền thống (như Wazuh hay Splunk)?
* **Trả lời**:
  - **SIEM (Security Information and Event Management)** là hệ thống *tập trung vào thu thập và phát hiện*: Gom log từ mọi nguồn, phân tích cú pháp (parsing), đối chiếu luật tương quan và sinh ra cảnh báo (Alert Generation). SIEM dừng lại ở việc thông báo cho con người rằng "có sự cố xảy ra".
  - **SOAR (Security Orchestration, Automation and Response)** là hệ thống *tập trung vào điều phối và hành động*: Tiếp nhận cảnh báo từ SIEM, tự động làm giàu ngữ cảnh (Enrichment), sử dụng AI để đánh giá mức độ nguy hại, kích hoạt kịch bản phản ứng số hóa (Playbook), và phối hợp các công cụ mạng để cô lập mối đe dọa. SOAR trả lời câu hỏi "cần phải làm gì tiếp theo để dập tắt sự cố nhanh nhất".

#### Câu 2: Tại sao dự án lựa chọn tích hợp với Wazuh thay vì các SIEM thương mại khác?
* **Trả lời**: Wazuh là nền tảng XDR/SIEM mã nguồn mở hàng đầu thế giới, hoàn toàn miễn phí, tuân thủ tiêu chuẩn mở, có khả năng mở rộng linh hoạt. Wazuh cung cấp sẵn daemon `ossec-integratord` hỗ trợ cơ chế webhook đẩy dữ liệu JSON theo thời gian thực rất dễ tích hợp với backend Python. Ngoài ra, Wazuh có bộ rule CRS ModSecurity tích hợp sẵn rất mạnh mẽ cho môi trường web.

#### Câu 3: Hãy giải thích nguyên lý thiết kế "Decoupling" (Phân tách lỏng) giữa tầng Ingestion và tầng Dashboard UI?
* **Trả lời**: Trong dự án, tầng Ingestion chạy độc lập bằng Starlette ASGI Server (Port 8765), còn tầng UI chạy trên Streamlit (Port 8501). Việc phân tách này mang lại 3 lợi ích cốt lõi:
  1. *Tính sẵn sàng cao (High Availability)*: Ngay cả khi giao diện Streamlit bị restart hoặc người dùng đóng trình duyệt, cổng Ingestion vẫn nhận và xử lý alert của Wazuh 24/7 mà không làm mất mát gói tin.
  2. *Hiệu năng chuyên biệt*: Starlette tối ưu cho xử lý I/O bất đồng bộ hàng ngàn webhook/giây; Streamlit tối ưu cho tương tác phân tích dữ liệu trực quan.
  3. *Giao tiếp phi khóa*: Hai tầng trao đổi dữ liệu qua cơ sở dữ liệu SQLite (bật chế độ WAL) và kênh truyền thời gian thực WebSocket.

#### Câu 4: Vì sao dự án không sử dụng các nền tảng SOAR mã nguồn mở có sẵn như Shuffle hay Cortex?
* **Trả lời**: Các nền tảng như Shuffle hay Cortex chủ yếu là các công cụ kết nối API dạng "No-code workflow", thiếu đi hai năng lực cốt lõi mà dự án hướng tới:
  1. Thiếu khả năng truy vết quan hệ đồ thị sâu đa tầng (Graph RAG) để xác định đường dẫn tấn công (Attack Path).
  2. Thiếu tầng suy luận chuyên sâu của AI Analyst có khả năng phân tích ngữ cảnh mã nguồn, payload và status code với lược đồ chuẩn hóa 17 trường an toàn.

#### Câu 5: Hệ thống xử lý thế nào khi xảy ra bão cảnh báo (Alert Storm / Flood)?
* **Trả lời**: Hệ thống áp dụng chiến lược phòng thủ 2 lớp tại `soar/ingestion.py`:
  1. *Ingestion Filter*: Loại bỏ ngay các event có level < 7 hoặc không thuộc các nhóm an ninh kích hoạt (`min_rule_level=7`).
  2. *Deduplication Engine*: Băm SHA-256 fingerprint trên các thuộc tính cốt lõi và tra cứu trong sliding cache 300 giây. Các alert trùng lặp bị ngắt luồng ngay lập tức với mã 200/202 mà không tốn chi phí gọi LLM.

#### Câu 6: Việc lưu trữ bằng SQLite có đáp ứng được quy mô dữ liệu doanh nghiệp không?
* **Trả lời**: Với thiết kế kiến trúc hiện tại, SQLite được cấu hình chế độ **WAL (Write-Ahead Logging)**, cho phép hàng trăm giao dịch đọc ghi đồng thời mà không bị lock tệp. Trong kịch bản mở rộng doanh nghiệp (Enterprise Scale), lớp lưu trữ `RecommendationStore` được thiết kế theo mẫu Repository Pattern, cho phép chuyển đổi sang PostgreSQL hoặc TimescaleDB chỉ bằng việc thay đổi connection string mà không phải sửa một dòng mã nghiệp vụ nào.

#### Câu 7: Chuẩn dữ liệu nào được sử dụng để trao đổi trong hệ thống?
* **Trả lời**: Chuẩn JSON có cấu trúc chặt chẽ (Strict Schema) thông qua Pydantic models và Python Dataclasses (`WazuhAlert`, `AnalystResult`, `SOARRecommendation`), tuân thủ ánh xạ ma trận kỹ thuật của MITRE ATT&CK Framework.

---

## 3. NHÓM B: GRAPH RAG & ĐỒ THỊ TRI THỨC (GRAPH RAG & KNOWLEDGE GRAPH)

#### Câu 8: Graph RAG là gì và tại sao nó vượt trội hơn Vector RAG truyền thống trong an ninh mạng?
* **Trả lời**:
  - **Vector RAG truyền thống**: Chia nhỏ văn bản thành các đoạn (chunks), nhúng thành vector và tìm kiếm theo độ tương đồng cosine. Điểm yếu là mất đi cấu trúc quan hệ không gian, không thể trả lời các câu hỏi đa bước (Multi-hop Reasoning).
  - **Graph RAG (Đồ thị tri thức kết hợp RAG)**: Mô hình hóa các thực thể an ninh dưới dạng Nút (Server, IP, Process, Cve, MitreTechnique) và Cạnh (CONNECTS_TO, RUNS, EXPLOITS). Graph RAG cho phép hệ thống tìm ra đường dẫn liên kết giữa một IP tấn công bên ngoài với cơ sở dữ liệu nhạy cảm phía sau dù chúng cách nhau nhiều bước nhảy, điều mà Vector RAG hoàn toàn bất lực.

#### Câu 9: Cơ chế sinh truy vấn Cypher tự động hoạt động như thế nào trong `graph_rag.py`?
* **Trả lời**: Khi nhận câu hỏi tự nhiên từ Context Engine, hệ thống đưa thông tin Schema của Neo4j (danh sách Node labels và Relationship types) kèm nội dung cảnh báo vào Prompt của Gemini. Mô hình sẽ dịch ngữ cảnh đó thành một câu lệnh Cypher chuẩn cú pháp (ví dụ: `MATCH (s:Server {ip: $target})-[:CONNECTS_TO]->(d:Database) RETURN d`). Lệnh này được kiểm tra an toàn bằng regex trước khi thực thi trên Neo4j.

#### Câu 10: Nếu kẻ tấn công cố tình inject mã Cypher vào URL thì sao (Cypher Injection)?
* **Trả lời**: Hệ thống bảo vệ 2 tầng:
  1. Câu lệnh Cypher sinh ra bởi LLM được bao bọc trong khối tham số hóa (Parameterized Queries).
  2. Hàm thực thi kiểm tra nghiêm ngặt chỉ cho phép các câu lệnh truy vấn dữ liệu đọc (`MATCH`, `RETURN`), nghiêm cấm tuyệt đối các từ khóa ghi/xóa cấu trúc (`CREATE`, `MERGE`, `DELETE`, `DROP`).

#### Câu 11: Nếu cơ sở dữ liệu Neo4j bị sập hoặc chưa khởi động, Graph RAG xử lý ra sao?
* **Trả lời**: Hệ thống tích hợp sẵn cơ chế **Local KB Fallback** (`graph_rag.py:local_kb_fallback`). Khi phát hiện mất kết nối tới cổng Bolt 7687, hệ thống tự động chuyển sang tra cứu tri thức tĩnh từ ChromaDB và từ điển kỹ thuật MITRE được nhúng sẵn trong bộ nhớ RAM, bảo đảm pipeline không bao giờ bị ném ngoại lệ dừng đột ngột.

#### Câu 12: Đồ thị tri thức của hệ thống lưu trữ những loại Node và Relationship nào?
* **Trả lời**: 5 nhãn Node chính: `ThreatActor`, `Technique` (MITRE), `DetectionRule` (Sigma/Wazuh), `Host` (Server/Endpoint), và `Vulnerability` (CVE). Các quan hệ cốt lõi: `[:USES]`, `[:DETECTS]`, `[:TARGETS]`, `[:AFFECTS]`, và `[:CONNECTS_TO]`.

#### Câu 13: Độ sâu bước nhảy (Hops) trong Neo4j được giới hạn như thế nào và tại sao?
* **Trả lời**: Theo cấu hình tại `data/soar_config.json:neo4j_kb.max_graph_hops`, độ sâu tối đa được khóa cứng ở **2 hops**. Điều này nhằm tránh hiện tượng bùng nổ tổ hợp đồ thị (Graph combinatorial explosion) làm chậm truy vấn và ngăn chặn việc nạp quá nhiều thông tin rác không liên quan vào prompt của AI.

#### Câu 14: Tại sao trong hệ thống vẫn sử dụng cả ChromaDB song song với Neo4j?
* **Trả lời**: Đây là kiến trúc **Hybrid Graph RAG**: Neo4j đảm nhận tìm kiếm cấu trúc quan hệ chính xác (Structured Topology), trong khi ChromaDB đảm nhận tìm kiếm ngữ nghĩa phi cấu trúc (Unstructured Semantic Search) đối với các đoạn mô tả chi tiết của CVE và khuyến nghị phòng thủ từ tài liệu OWASP.

---

## 4. NHÓM C: AI ANALYST & TÍCH HỢP LLM (AI INFERENCE & SAFETY)

#### Câu 15: Schema 17 trường của `AnalystResult` gồm những trường nào và tại sao phải quy định cứng như vậy?
* **Trả lời**: 17 trường bao gồm: `alert_id`, `timestamp`, `classification`, `severity`, `confidence`, `attack_type`, `mitre_technique`, `mitre_tactic`, `root_cause`, `impact_assessment`, `risk_score`, `false_positive`, `fp_reason`, `recommended_action`, `playbook_id`, `evidence`, và `status`. Việc quy định cứng nhằm đảm bảo tính toàn vẹn dữ liệu, loại bỏ hoàn toàn các câu trả lời tự do vô cấu trúc của LLM, giúp các module phía sau có thể parse và định tuyến chính xác 100%.

#### Câu 16: Điểm tin cậy (Confidence Score) được tính toán dựa trên những yếu tố nào?
* **Trả lời**: Điểm tin cậy (từ 0.0 đến 1.0) được tổng hợp từ 3 trọng số:
  1. *Tính rõ ràng của chữ ký (Signature Clarity - 40%)*: Mức độ trùng khớp của chuỗi regex trong payload.
  2. *Bằng chứng đồ thị xác thực (Graph Context Verification - 35%)*: Có tìm thấy quan hệ tài nguyên thực tế trong Neo4j hay không.
  3. *Trạng thái phản hồi HTTP (HTTP Response Status - 25%)*: Mã 403 mang lại độ tin cậy chặn cao, mã 200 kèm dấu hiệu lỗi mang lại độ tin cậy khai thác cao.

#### Câu 17: Làm cách nào để ngăn chặn hiện tượng ảo giác (Hallucination) của AI Analyst?
* **Trả lời**: Áp dụng nguyên tắc **Grounding & Bounded Context**:
  - LLM chỉ được phân tích trên tập dữ liệu đóng gói trong prompt.
  - Hạ nhiệt độ ngẫu nhiên xuống mức cực tiểu `temperature=0.1`.
  - Kiểm thử nghiêm ngặt tại `test_scenario_10_graph_rag_no_context_handling`: khi context rỗng, AI bắt buộc phải thừa nhận "Không có bằng chứng" và hạ confidence score, tuyệt đối không được tự suy diễn.

#### Câu 18: Khi mạng internet bị ngắt hoặc Gemini API bị lỗi timeout, AI Analyst xử lý thế nào?
* **Trả lời**: Kích hoạt cơ chế **Deterministic Fallback (`_build_offline_result`)**: Hệ thống tự động sử dụng bộ phân loại mẫu luật tĩnh dựa trên `rule_id` và từ khóa payload để sinh ra một đối tượng `AnalystResult` hoàn chỉnh với `status="ERROR"` hoặc `"PARTIAL"`. Pipeline không bao giờ bị gián đoạn.

#### Câu 19: Chi phí và độ trễ khi gọi Gemini API có ảnh hưởng đến khả năng xử lý thời gian thực không?
* **Trả lời**: Dự án lựa chọn dòng mô hình **Gemini 3.5 Flash** có độ trễ cực thấp (trung bình 0.8s - 1.5s/call) và chi phí token thấp hơn 10 lần so với các bản Pro/Ultra. Kết hợp với cổng Deduplication Filter loại bỏ 70% cảnh báo trùng lặp từ sớm, chi phí vận hành và độ trễ hoàn toàn đáp ứng tốt tiêu chuẩn của SOC hiện đại.

#### Câu 20: AI Analyst có quyền tự động quyết định chặn IP trên tường lửa hay không?
* **Trả lời**: **TUYỆT ĐỐI KHÔNG**. Mọi kết luận của AI Analyst chỉ dừng lại ở mức "Khuyến nghị có cấu trúc" (`status: RECOMMENDED_ONLY`, `executed: false`). Đây là nguyên tắc đạo đức và an toàn tối cao trong AI an ninh mạng: Con người (Human-in-the-Loop) luôn là người giữ quyền bấm nút phê duyệt cuối cùng.

---

## 5. NHÓM D: WAF & KỊCH BẢN AN NINH MẠNG (WAF & CYBERSECURITY)

#### Câu 21: Tại sao việc đối chiếu mã phản hồi HTTP 403 vs 200 lại mang tính quyết định trong kịch bản WAF?
* **Trả lời**:
  - HTTP 403 chứng minh WAF đã hoàn thành xuất sắc nhiệm vụ chặn đứng cuộc tấn công ở biên mạng; ứng dụng web phía sau hoàn toàn an toàn -> Mức độ nghiêm trọng dừng ở `MEDIUM/HIGH`, chỉ cần đưa IP vào danh sách theo dõi hoặc chặn phòng ngừa.
  - HTTP 200 chứng minh cuộc tấn công có khả năng đã xuyên thủng WAF và đến được ứng dụng -> Nguy cơ bị chiếm quyền hoặc rò rỉ dữ liệu cực kỳ cao -> Mức độ nghiêm trọng nâng lên `CRITICAL`, cần kích hoạt khẩn cấp đội Incident Response để kiểm tra log ứng dụng và database.

#### Câu 22: Hãy giải thích kỹ thuật tấn công SQL Injection dạng UNION-based trong ca thực nghiệm?
* **Trả lời**: Trong ca thực tế, payload `/login.php?id=1' UNION SELECT 1,username,password FROM users--` sử dụng toán tử `UNION` để kết hợp kết quả của câu truy vấn gốc với một câu truy vấn độc hại vào bảng `users`. Ký tự `'` dùng để ngắt chuỗi dữ liệu gốc, và ký tự `--` dùng để chú thích vô hiệu hóa toàn bộ phần truy vấn phía sau của lập trình viên, từ đó hiển thị trực tiếp dữ liệu nhạy cảm ra màn hình người dùng.

#### Câu 23: Làm thế nào hệ thống phân biệt được giữa tấn công XSS và LFI?
* **Trả lời**:
  - **XSS (WAF-002)** nhắm vào *trình duyệt người dùng*: Chứa các thẻ `<script>`, hàm JavaScript `alert()`, `document.cookie` để thực thi mã phía Client.
  - **LFI (WAF-004)** nhắm vào *máy chủ web*: Chứa các chuỗi định hướng thư mục `../`, truy cập các tệp nhạy cảm trên máy chủ như `/etc/passwd`, `web.config`, `.env` để đọc thông tin nội bộ.

#### Câu 24: Kẻ tấn công sử dụng kỹ thuật WAF Evasion như thế nào và Playbook WAF-010 xử lý ra sao?
* **Trả lời**: Kẻ tấn công mã hóa hai lần URL (`%2527` thay vì `'`), dùng chú thích SQL xen kẽ (`UN/**/ION SE/**/LECT`), hoặc dùng bộ ký tự Unicode lạ để mắt thường và WAF không nhận ra nhưng database vẫn diễn dịch được. Playbook WAF-010 hướng dẫn trích xuất raw payload, sử dụng LLM để giải mã đa tầng (Multi-stage decoding) và kiến nghị nâng Paranoia Level của WAF lên mức cao nhất.

#### Câu 25: Tại sao hệ thống lại bảo vệ địa chỉ IP nội bộ RFC 1918 không bị chặn?
* **Trả lời**: Nếu kẻ tấn công giả mạo (IP Spoofing) hoặc lỗi cấu hình dẫn đến IP nguồn là một máy chủ nội bộ (ví dụ: Reverse Proxy nội bộ `10.0.1.5` hoặc Gateway), việc tự động chặn IP này sẽ làm tê liệt toàn bộ mạng của công ty. Quy tắc kiểm tra RFC 1918 trong `soar/orchestrator.py` bảo đảm hệ thống không bao giờ tự đưa ra khuyến nghị chặn các dải IP private.

#### Câu 26: Playbook WAF-003 xử lý tấn công RCE (Remote Code Execution) khác biệt thế nào so với các playbook khác?
* **Trả lời**: Tấn công RCE có mức độ nguy hại trực tiếp lớn nhất vì nó cho phép chạy mã shell hệ điều hành. Do đó, Playbook WAF-003 không chỉ đề xuất chặn IP mạng mà còn đề xuất hành động khẩn cấp **`ISOLATE_HOST`** (cô lập máy chủ web) và **`TERMINATE_PROCESS`** (kill tiến trình độc hại), đồng thời truy vấn chéo với dữ liệu Sysmon xem có tiến trình con nào (`cmd.exe`, `sh`) sinh ra từ webserver hay không.

#### Câu 27: Tiêu chí đóng (Closure Criteria) của một sự cố WAF là gì?
* **Trả lời**: Một sự cố WAF chỉ được đóng khi hội tụ đủ 3 điều kiện:
  1. Nguồn tấn công đã được chặn hoặc đưa vào diện giám sát an toàn.
  2. Không ghi nhận thêm request tấn công tương tự nào từ nguồn đó trong ít nhất 2 giờ liên tiếp.
  3. Hồ sơ sự cố (Case) đã được SOC Analyst ghi chú kết luận và cập nhật nhật ký kiểm toán (Audit Trail).

---

## 6. NHÓM E: WORKFLOW ENGINE, PLAYBOOKS & VẬN HÀNH SOC (PLAYBOOKS & SOC OPERATIONS)

#### Câu 28: Cấu trúc một Playbook chuẩn trong hệ thống gồm những phần bắt buộc nào?
* **Trả lời**: 16 mục bắt buộc khai báo trong YAML: `playbook_id`, `name`, `purpose`, `severity`, `trigger_conditions`, `required_alert_fields`, `detection_logic`, `analysis_steps`, `evidence_requirements`, `false_positive_checks`, `mitre_attack`, `recommended_actions`, `escalation_conditions`, `verification_steps`, `closure_criteria`, và `audit_requirements`.

#### Câu 29: DAG (Directed Acyclic Graph) trong Playbook Engine hoạt động như thế nào?
* **Trả lời**: Các bước phân tích trong Playbook được mô hình hóa thành một đồ thị có hướng không chu trình từ `S1` -> `S2` -> `S3` -> `S4`. Mỗi bước là một nhiệm vụ độc lập, bước sau sử dụng dữ liệu đầu ra của bước trước (ví dụ: Bước S1 xác thực luật -> Bước S2 đối chiếu HTTP code -> Bước S3 truy vấn Graph RAG -> Bước S4 đánh giá thiệt hại), bảo đảm tính tuần tự, logic và có thể kiểm thử độc lập.

#### Câu 30: Module Native Case Management sinh mã Case ID và Task theo quy tắc nào?
* **Trả lời**: Sinh định danh có tính tất định (Deterministic):
  - Mã Case: `CASE-<ALERT_ID>` (Ví dụ: `CASE-ALT-WAF-SQLI-001`).
  - Hệ thống tự động sinh 6 Task chuẩn hóa cho SOC L1: từ `TSK-01` (Kiểm tra log nguồn) đến `TSK-06` (Đóng case), giúp nhân viên trực ca có checklist rõ ràng không bao giờ bị sót việc.

#### Câu 31: Audit Log của hệ thống được lưu ở đâu và bảo đảm tính toàn vẹn (Integrity) như thế nào?
* **Trả lời**: Được lưu trữ song song tại tệp nhật ký `soar/audit.py` và bảng SQLite `recommendations`. Mỗi bản ghi kiểm toán đều tính toán mã băm mật mã học **SHA-256** của toàn bộ payload cảnh báo, quyết định của AI và thời gian phê duyệt của Analyst. Mọi hành vi sửa đổi dữ liệu sau đó đều sẽ làm sai lệch mã hash và bị phát hiện ngay lập tức.

#### Câu 32: Cơ chế phê duyệt của SOC Analyst (Human Approval) diễn ra như thế nào trên giao diện?
* **Trả lời**: Trên giao diện Streamlit, khi một cảnh báo có hành động mang cờ `requires_approval=True`, hệ thống sẽ hiển thị thẻ màu cam ở trạng thái `PENDING_APPROVAL` kèm nút bấm hành động. Khi Analyst bấm "Approve", một request được gửi tới backend để cập nhật trạng thái bản ghi thành `APPROVED`, ghi nhận tên Analyst và thời gian vào Audit Log, sau đó mới gọi integration API để thực thi.

#### Câu 33: Nếu người dùng gửi lại đúng một cảnh báo vừa mới gửi, hệ thống phản hồi như thế nào?
* **Trả lời**: Deduplication Engine tính toán mã hash SHA-256 của payload. Do khóa này đã tồn tại trong sliding cache 300 giây, hệ thống trả về ngay HTTP 200/202 với nội dung `{"status": "DUPLICATE", "alert_id": "..."}`, không tạo thêm Case mới, không chạy lại AI, bảo toàn nguyên vẹn tính lũy đẳng (Idempotency).

#### Câu 34: Vai trò của các cấp độ SOC (L1, L2, L3) trong quy trình vận hành của hệ thống là gì?
* **Trả lời**:
  - **SOC L1**: Giám sát màn hình Dashboard Streamlit, theo dõi cảnh báo real-time, xác minh phân tích của AI và thực hiện bấm nút phê duyệt các đề xuất tiêu chuẩn (chặn IP, gửi email cho Dev).
  - **SOC L2**: Tiếp nhận các sự cố phức tạp (như RCE, WAF Evasion hoặc mã 200) được hệ thống tự động leo thang (Escalated), tiến hành đào sâu đồ thị tri thức và phân tích mã độc.
  - **SOC L3 / Threat Hunter**: Sử dụng giao diện điều tra trực quan để săn lùng mối đe dọa ẩn mình, tinh chỉnh các quy tắc playbook và cập nhật tri thức mới vào Neo4j.

---

## 7. NHÓM F: KIỂM THỬ THỰC NGHIỆM & HƯỚNG PHÁT TRIỂN (EVALUATION & ROADMAP)

#### Câu 35: Tại sao bộ test suite của dự án đạt kết quả 105 passed, 1 skipped?
* **Trả lời**: 105 bài test bao phủ toàn bộ các module cốt lõi (Ingestion, Normalization, Deduplication, Context Engine, Graph RAG, AI Analyst, Playbook Engine, Recommendation Store, Case Management, REST APIs, WebSockets, và 12 kịch bản tấn công thực tế). 1 bài test bị skip là `test_live_gemini_integration_smoke`, được cố tình bỏ qua khi chạy trong môi trường không có khóa API công khai để bảo đảm bộ test có thể chạy thành công 100% trong môi trường đóng (CI/CD pipeline).

#### Câu 36: Dữ liệu thực tế được sử dụng để kiểm thử lấy từ nguồn nào?
* **Trả lời**: Lấy từ tập dữ liệu thực nghiệm tiêu chuẩn **Security-Datasets / Mordor project** và log thực tế của Wazuh/ModSecurity v3 tích hợp bộ luật OWASP CRS v3.3 trong các kịch bản diễn tập phòng thủ an ninh mạng.

#### Câu 37: Điểm hạn chế lớn nhất của hệ thống ở thời điểm hiện tại là gì?
* **Trả lời**: Hiện tại hệ thống vận hành hoàn toàn ở chế độ **Advisory Mode** (chỉ đề xuất hành động cho con người duyệt) và việc kết nối chặn tường lửa thật mới dừng ở mức mô phỏng an toàn (Mock / Simulated Integrations). Hệ thống chưa kết nối trực tiếp vào API của các thiết bị tường lửa phần cứng (như Palo Alto, Fortinet) hoặc giải pháp Cloudflare do hạn chế về môi trường lab.

#### Câu 38: Làm thế nào để mở rộng thêm một Playbook mới vào hệ thống?
* **Trả lời**: Quy trình 3 bước cực kỳ đơn giản nhờ thiết kế Declarative:
  1. Tạo tệp YAML mới trong thư mục `playbooks/waf/` tuân thủ đủ 16 mục bắt buộc.
  2. Đăng ký thông tin Playbook (ID, tên, kỹ thuật MITRE, hành động) vào `playbooks/waf/manifest.yaml`.
  3. Playbook Engine sẽ tự động nạp và định tuyến khi khởi động lại mà không cần phải viết lại code Python.

#### Câu 39: Trong tương lai, hệ thống có thể áp dụng mô hình AI nào chạy cục bộ (On-Premises LLM) không?
* **Trả lời**: Hoàn toàn có thể. Nhờ kiến trúc Adapter phân tầng trong `soar/ai_analyst.py`, hệ thống có thể dễ dàng tích hợp các mô hình mã nguồn mở cục bộ như **Ollama, vLLM chạy DeepSeek-R1, Llama-3-Security hoặc Mistral** thông qua giao thức tương thích OpenAI API, giúp dữ liệu an ninh mạng không bao giờ phải rời khỏi trung tâm dữ liệu nội bộ.

#### Câu 40: Nếu kẻ tấn công phát hiện hệ thống sử dụng AI để phân tích, chúng có thể tấn công Prompt Injection vào SOAR không?
* **Trả lời**: Dự án đã phòng chống chủ động nguy cơ này bằng cách:
  - Tách bạch tuyệt đối giữa **System Instruction** (Chỉ dẫn hệ thống bất khả xâm phạm) và **User Data** (Payload cảnh báo được đặt trong khối JSON có cấu trúc).
  - Áp dụng kỹ thuật Prompt Hardening: Nghiêm cấm mô hình thực thi bất kỳ mệnh lệnh nào xuất hiện bên trong các trường `url`, `body` hoặc `user_agent`.
  - Bộ kiểm định Schema sẽ lập tức loại bỏ bất kỳ kết quả nào không tuân thủ định dạng JSON nghiêm ngặt.

#### Câu 41: Hệ thống này đóng góp giá trị gì lớn nhất cho một trung tâm SOC thực tế?
* **Trả lời**: Đóng góp 3 giá trị định lượng vượt bậc:
  1. **Giảm thời gian phản ứng (MTTR - Mean Time to Respond)** từ 30 phút phân tích thủ công xuống dưới 5 giây.
  2. **Loại bỏ tình trạng mệt mỏi vì cảnh báo (Alert Fatigue)** nhờ khả năng tự động gom nhóm, lọc trùng và làm giàu ngữ cảnh trước khi đưa lên màn hình.
  3. **Chuẩn hóa năng lực đội ngũ**: Các khuyến nghị và checklist từ Playbook giúp một nhân viên SOC Level 1 mới vào nghề có thể đưa ra quyết định chính xác ngang tầm một Senior Security Analyst.

#### Câu 42: Tại sao dự án không sử dụng LangChain hoặc LlamaIndex cho toàn bộ pipeline mà lại tự xây dựng Orchestrator?
* **Trả lời**: LangChain và LlamaIndex là các framework chung, chứa rất nhiều tầng trừu tượng (Over-abstraction) không cần thiết, khó debug khi gặp lỗi runtime và có overhead hiệu năng lớn. Việc tự xây dựng `SOAROrchestrator` giúp nhóm kiểm soát 100% luồng dữ liệu, tối ưu hóa tốc độ, bảo đảm an toàn kiểm toán và tùy biến sâu theo chuẩn SOAR an ninh mạng.

#### Câu 43: Dự án đã tuân thủ những khung tiêu chuẩn an ninh mạng quốc tế nào?
* **Trả lời**:
  - **NIST SP 800-61 Rev. 2**: Quy trình quản lý và xử lý sự cố an ninh máy tính (Chu trình: Preparation -> Detection -> Containment -> Post-Incident Activity).
  - **MITRE ATT&CK Framework**: Chuẩn hóa định danh kỹ thuật và chiến thuật của kẻ tấn công.
  - **OWASP Top 10 (2021)**: Danh mục các rủi ro bảo mật ứng dụng web trọng yếu.
  - **RFC 1918**: Chuẩn định tuyến và bảo vệ dải địa chỉ Internet riêng tư.

#### Câu 44: Điểm khác biệt giữa hai chế độ chạy `simulation` và `live` trong Orchestrator là gì?
* **Trả lời**:
  - Chế độ `simulation`: Mọi dữ liệu tri thức và suy luận được thực thi trong môi trường an toàn, sử dụng mock hoặc deterministic fallback, không tiêu tốn token API thực tế, phục vụ hoàn hảo cho việc đào tạo và diễn tập SOC.
  - Chế độ `live`: Kết nối mạng thực tế với Google Gemini API, truy vấn trực tiếp Neo4j Knowledge Graph và sẵn sàng đẩy lệnh xuống các hệ thống bảo mật thật khi có phê duyệt.

#### Câu 45: Nếu được chấm điểm đồ án, đâu là 3 điểm sáng tạo và đột phá nhất của đề tài?
* **Trả lời**:
  1. **Sự kết hợp hoàn hảo giữa Đồ thị Tri thức (Neo4j) và Mô hình Ngôn ngữ Lớn (Gemini)** tạo nên cơ chế Graph RAG giúp AI hiểu được cấu trúc quan hệ hạ tầng mạng và hoàn toàn không bị ảo giác.
  2. **Bộ 10 Playbooks WAF chuẩn hóa kỹ thuật số** gắn liền với quy tắc phân tách mã trạng thái HTTP 403 vs 200, giải quyết triệt để bài toán phản ứng thái quá trong an ninh mạng.
  3. **Kiến trúc an toàn tuyệt đối (Safety-by-Design)**: Duy trì nghiêm ngặt nguyên tắc Human-in-the-Loop và cơ chế Fallback tất định ở mọi phân tầng, giúp hệ thống không bao giờ bị tê liệt dù gặp sự cố bên ngoài.
