# PHÂN TÍCH CHUYÊN SÂU CƠ CHẾ TRUY XUẤT TRI THỨC LAI (HYBRID RAG ANALYSIS)
## DỰ ÁN: SOC-AIsoar-HybridRAG
### Khảo cứu Kỹ thuật Toàn diện: Graph RAG (Neo4j), Vector RAG (ChromaDB), Hợp nhất Bối cảnh (Context Fusion) & Cơ sở Tri thức An ninh

---

## 1. GIỚI THIỆU CHUNG VỀ HYBRID RAG TRONG DỰ ÁN

Trong các ứng dụng trí tuệ nhân tạo truyền thống, **RAG (Retrieval-Augmented Generation)** thường chỉ dựa vào cơ sở dữ liệu vector. Tuy nhiên, trong lĩnh vực **Giám sát An toàn Thông tin (SOC)**, Vector RAG bộc lộ những hạn chế chết người:
- Không thể suy luận đa bước (Multi-hop Reasoning): Ví dụ không thể tìm ra *"Tiến trình nào đã tạo kết nối mạng sau khi tải một tệp đáng ngờ từ cổng 4444?"*.
- Dễ nhầm lẫn giữa các thực thể có tên tương tự (ví dụ: nhầm lẫn giữa IP nguồn và IP đích).
- Không có cấu trúc phân cấp định danh thực thể.

Để giải quyết bài toán này, **SOC-AIsoar-HybridRAG** triển khai kiến trúc **Hybrid RAG** độc đáo, kết hợp song song hai luồng dữ liệu:
1. **Graph RAG (Dữ liệu Đồ thị - Fact-Grounded)**: Đại diện cho dữ liệu hành vi thực tế (Ground Truth) được mô hình hóa trên **Neo4j**.
2. **Vector RAG (Dữ liệu Ngữ nghĩa - Semantic Knowledge)**: Đại diện cho tài liệu lý thuyết, quy chuẩn an ninh, hướng dẫn WFP được lưu trữ trên **ChromaDB**.

```mermaid
flowchart LR
    subgraph QueryInput["User Question / Security Alert"]
        Q["Câu hỏi / Chỉ số Alert (IP, Rule, Process)"]
    end

    subgraph BranchGraph["Nhánh 1: Graph RAG (Neo4j)"]
        G1["LLM Cypher Generation / Parameterized Cypher"] --> G2["Neo4j AuraDB Traversal"]
        G2 --> G3["Graph Context (Thực thể & Quan hệ thực)"]
    end

    subgraph BranchVector["Nhánh 2: Vector RAG (ChromaDB)"]
        V1["Embedding Model (gemini-embedding-2)"] --> V2["ChromaDB Vectorstore (k=2)"]
        V2 --> V3["Vector Context (Tài liệu lý thuyết ATTT)"]
    end

    subgraph Fusion["Tầng Hợp nhất Ngữ cảnh (Context Fusion)"]
        F1["Context Engine / Prompt Synthesizer"]
        F2["Quy tắc: Graph Context là chân lý tuyệt đối, Vector Context giải thích ý nghĩa"]
    end

    subgraph LLMAnswer["Kết quả Đầu ra"]
        Out["Câu trả lời / Báo cáo AI Analyst có căn cứ"]
    end

    Q --> G1
    Q --> V1
    G3 --> F1
    V3 --> F1
    F1 --> F2 --> Out
```

---

## 2. PHÂN TÍCH CHUYÊN SÂU GRAPH RAG (NEO4J)

### A. Mô hình Cơ sở Dữ liệu Đồ thị Neo4j
Neo4j được cấu hình lưu trữ đồ thị thuộc tính (Labeled Property Graph - LPG). Cơ sở dữ liệu chạy trên môi trường đám mây **Neo4j AuraDB** hoặc máy chủ cục bộ với các thông số kết nối nạp từ `.env`:
- `NEO4J_URI`: `bolt://...` hoặc `neo4j+s://...`
- `NEO4J_USER`: Tên tài khoản quản trị (mặc định `neo4j`)
- `NEO4J_PASSWORD`: Mật khẩu kết nối an toàn

### B. Graph Schema Thực tế Trong Repository
Dựa trên mã nguồn `app.py` (dòng 120-136), `graph_rag.py` (dòng 27-46) và `scripts/ingest_cyber_knowledge.py`:

```mermaid
graph TD
    Host["Host (name, source)"]
    Process["Process (pid, path, name, source)"]
    IPAddress["IPAddress (ip, source)"]
    Port["Port (number, protocol, source)"]
    NetConn["NetworkConnection (event_id, timestamp, direction, source)"]
    PortBind["PortBind (event_id, timestamp, source)"]
    Technique["Technique (id, title, source)"]
    Tactic["AttackTactic (id, name, name_vi)"]
    Tool["Tool (name, type)"]
    Scenario["AttackScenario (id, title, platform)"]

    Host -->|RUNS| Process
    Process -->|TRIGGERED| NetConn
    Process -->|TRIGGERED| PortBind
    Process -->|ASSOCIATED_WITH_ATTACK| Technique
    NetConn -->|FROM_IP| IPAddress
    NetConn -->|TO_IP| IPAddress
    NetConn -->|TO_PORT| Port
    PortBind -->|ON_IP| IPAddress
    PortBind -->|ON_PORT| Port

    Scenario -->|MAPS_TO_TECHNIQUE| Technique
    Scenario -->|USES_TOOL| Tool
    Technique -->|HAS_TACTIC| Tactic
```

#### Chi tiết các Nhãn Node (Labels) và Thuộc tính (Properties):
1. **`Host`**: Đại diện cho máy chủ hoặc máy trạm.
   - Thuộc tính: `name` (tên máy tính), `source` (nhãn nguồn dữ liệu).
2. **`Process`**: Đại diện cho tiến trình thực thi trên hệ điều hành.
   - Thuộc tính: `pid` (Process ID), `path` (đường dẫn thực thi), `name` (tên file thực thi, ví dụ `powershell.exe`, `nginx`), `source`.
3. **`IPAddress`**: Đại diện cho địa chỉ IPv4/IPv6.
   - Thuộc tính: `ip` (chuỗi IP), `source`.
4. **`Port`**: Đại diện cho cổng mạng dịch vụ.
   - Thuộc tính: `number` (số cổng, ví dụ 80, 443, 4444), `protocol` (TCP, UDP), `source`.
5. **`NetworkConnection`**: Đại diện cho sự kiện kết nối mạng (Windows Event ID 5156).
   - Thuộc tính: `event_id`, `timestamp`, `direction` (Inbound / Outbound), `source`.
6. **`PortBind`**: Đại diện cho sự kiện tiến trình mở cổng lắng nghe (Windows Event ID 5158).
   - Thuộc tính: `event_id`, `timestamp`, `source`.
7. **`Technique`**: Đại diện cho kỹ thuật tấn công MITRE ATT&CK.
   - Thuộc tính: `id` (ví dụ `T1190`), `title` (tên kỹ thuật), `source`.
8. **`AttackTactic`**: Đại diện cho chiến thuật tấn công MITRE ATT&CK (`TA0001` đến `TA0040`).
9. **`Tool`**: Các công cụ tấn công của kẻ xâm nhập (`sqlmap`, `Mimikatz`, `Burp Suite`).
10. **`AttackScenario`**: Các kịch bản tấn công mẫu từ Atomic Red Team.

### C. Cơ chế Trích xuất Thực thể (Entity Extraction)
Trong `soar/context_engine.py` (hàm `extract_indicators`), hệ thống trích xuất tự động các thực thể từ `NormalizedAlert`:
- Địa chỉ IP nguồn (`alert.ip`)
- Mã luật Wazuh (`alert.rule_id`)
- Tên tiến trình gây ra sự cố (`alert.process`)

### D. Cơ chế Sinh Câu lệnh Cypher (Cypher Generation)
Trong `graph_rag.py` (dòng 23-63) và `app.py` (dòng 105-156):
Hệ thống sử dụng **Prompt Engineering** chuyên sâu để hướng dẫn Gemini LLM dịch câu hỏi tự nhiên thành Cypher:
- Cung cấp toàn bộ danh mục Nodes và Relationships.
- Định nghĩa rõ quy tắc phân tách dữ liệu: Thuộc tính `source = 'historical_dataset'` đại diện cho log nền; `source <> 'historical_dataset'` đại diện cho file log mới nạp.
- Định nghĩa các dấu hiệu bất thường:
  - Cổng nguy hiểm: `4444, 4445, 1337, 9999, 8080, 5555, 6666, 7777, 8888, 31337`.
  - Tiến trình đáng ngờ: Đường dẫn chứa `temp`, `tmp`, `appdata`.
  - Tiến trình bind port: Dấu hiệu của Reverse Shell / Backdoor Listener.

### E. Truy vấn Đồ thị và Xử lý Kết quả (Graph Querying & Processing)
Trong `graph_rag.py` (dòng 65-81):
```python
driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))
try:
    with driver.session() as session:
        result = session.run(cypher_query)
        for record in result:
            graph_context.append(str(record.data()))
except Exception as e:
    with driver.session() as session:
        backup_result = session.run("MATCH (p:Process) RETURN p.name, p.pid LIMIT 5")
        graph_context = [str(rec.data()) for rec in backup_result]
finally:
    driver.close()
```
- Kết quả từ Neo4j được serialize thành mảng chuỗi biểu diễn JSON của các bản ghi đồ thị, gửi trực tiếp tới bước Hợp nhất Bối cảnh.

---

## 3. PHÂN TÍCH CHUYÊN SÂU VECTOR RAG (CHROMADB)

### A. Document Ingestion (Nạp tài liệu)
Tri thức văn bản được quản lý tại tệp `scripts/ingest_knowledge.py` và lưu trữ cục bộ tại `./chroma_db/`. Danh mục tài liệu bao gồm:
1. Hướng dẫn chi tiết về Windows Filtering Platform (WFP) Event ID 5156 (Network Connection Allowed).
2. Hướng dẫn chi tiết về WFP Event ID 5158 (Port Bind Allowed).
3. Tài liệu phân tích kỹ thuật MITRE ATT&CK:
   - T1071 (Application Layer Protocol: Web Protocols, DNS C2).
   - T1190 (Exploit Public-Facing Application: SQLi, RCE).
   - T1059 (Command and Scripting Interpreter: PowerShell, Bash).
   - T1083 (File and Directory Discovery: LFI, Path Traversal).

### B. Chunking & Text Splitting (Phân đoạn văn bản)
Trong `scripts/ingest_knowledge.py`:
- Sử dụng `RecursiveCharacterTextSplitter` từ thư viện LangChain:
  - `chunk_size = 1000` ký tự.
  - `chunk_overlap = 100` ký tự.
  - Ký tự phân tách ưu tiên: `["\n\n", "\n", " ", ""]`.
- Phân đoạn giúp bảo đảm các khái niệm an ninh hoàn chỉnh nằm trọn vẹn trong một chunk, không bị cắt đứt giữa chừng.

### C. Mô hình Embedding (Vector Embedding Model)
Trong `base_rag.py` và `ingest_knowledge.py`:
- Sử dụng mô hình **Google Generative AI Embeddings**:
  - Model chính: `models/gemini-embedding-2`
  - Model dự phòng (Fallback): `models/gemini-embedding-001`
- Không gian vector đa chiều giúp tính toán chính xác khoảng cách ngữ nghĩa giữa câu hỏi điều tra và tài liệu kỹ thuật.

### D. Lưu trữ Vector và Tìm kiếm Tương đồng (Vector Storage & Similarity Search)
- Cơ sở dữ liệu: **ChromaDB** cục bộ (`./chroma_db`).
- Cấu trúc: Lưu trữ SQLite metadata (`chroma.sqlite3`) kết hợp chỉ mục tìm kiếm không gian láng giềng gần nhất **HNSW (Hierarchical Navigable Small World)**.
- Tham số tìm kiếm: $k=2$ (Top-2 documents có độ tương đồng Cosine cao nhất).
- Trích xuất Metadata: Mỗi document lưu kèm trường `metadata={"source": "wfp_events_guide"}` hoặc `metadata={"source": "mitre_attack_techniques"}`.

---

## 4. CƠ CHẾ HỢP NHẤT TRUY XUẤT LAI (HYBRID RETRIEVAL & CONTEXT FUSION)

### A. Cách Phối hợp Hai Nguồn Ngữ cảnh
Trong `app.py` (dòng 468-495) và `soar/orchestrator.py`:
Hệ thống thiết lập một **Chính sách Hợp nhất Bắt buộc (Mandatory Fusion Policy)** với các quy tắc vàng:

```
QUY TẮC HỢP NHẤT BỐI CẢNH (FUSION RULES):
1. GRAPH CONTEXT LÀ ĐÁP ÁN TUYỆT ĐỐI (GROUND TRUTH):
   Dữ liệu trong Graph Context là các thực thể mạng (IP, Process, Port) thực sự tồn tại trong hệ thống.
   LLM BẮT BUỘC phải đọc trực tiếp tên, IP, PID có trong Graph Context.
2. VECTOR CONTEXT LÀ TÀI LIỆU GIẢI NGHĨA (THEORETICAL EXPLANATION):
   Dữ liệu trong Vector Context dùng để giải thích tại sao hành vi đó nguy hiểm, thuộc kỹ thuật MITRE nào,
   và khuyến nghị phòng thủ ra sao.
3. NGHIÊM CẤM TỰ BỊA ĐẶT (ANTI-HALLUCINATION):
   Nếu Graph Context không có IP nào, LLM phải trả lời "Không tìm thấy trong log đồ thị",
   tuyệt đối không lấy IP mẫu trong tài liệu lý thuyết để gán cho dữ liệu thực tế.
```

### B. Thứ tự và Luồng Truy vấn
1. **Bước 1 (Graph Retrieval)**: Trích xuất indicator từ câu hỏi $\rightarrow$ Sinh Cypher $\rightarrow$ Chạy trên Neo4j $\rightarrow$ Thu thập mảng bản ghi.
2. **Bước 2 (Vector Retrieval)**: Embedding câu hỏi $\rightarrow$ Truy vấn ChromaDB $\rightarrow$ Lấy Top-2 chunks văn bản.
3. **Bước 3 (Fusion Prompting)**: Nạp cả hai khối dữ liệu vào mẫu Prompt chung:
   ```text
   DỮ LIỆU ĐỒ THỊ (Graph Context):
   {graph_context}

   TÀI LIỆU LÝ THUYẾT (Vector Context):
   {vector_context}

   Câu hỏi: {question}
   ```
4. **Bước 4 (LLM Inference)**: Gemini 3.5 Flash tổng hợp và trả lời.

### C. Xử lý Trường hợp Một Nguồn Không Có Kết quả
- **Nếu Graph DB không có kết quả (Graph Empty)**:
  - `graph_context = "Không tìm thấy vết log tương ứng trên đồ thị."`
  - Hệ thống vẫn trả về kiến thức lý thuyết từ Vector DB để giải thích về khái niệm được hỏi, nhưng ghi chú rõ: *"Không phát hiện thấy hành vi này trong hệ thống mạng đang điều tra."*
- **Nếu Vector DB không có kết quả (Vector Empty / Offline)**:
  - Hệ thống chỉ dựa vào Graph Context để liệt kê danh sách các IP, tiến trình thực tế.
- **Nếu cả hai nguồn đều lỗi**:
  - Hệ thống kích hoạt cơ chế `_build_offline_result` của Rule Engine dựa trên các trường có sẵn của Alert để đưa ra nhận định.

### D. Giới hạn của Phương pháp Hiện tại
1. **Phụ thuộc vào chất lượng Cypher sinh bởi LLM**: Nếu câu hỏi quá phức tạp hoặc diễn đạt mơ hồ, LLM có thể sinh câu lệnh Cypher sai cú pháp (được cứu nguy bằng Fallback query nhưng sẽ mất độ chính xác của câu hỏi).
2. **Độ trễ truy vấn**: Việc thực hiện 2 lần gọi (1 lần gọi LLM sinh Cypher + 1 lần gọi LLM tổng hợp kết quả) làm tăng thời gian phản hồi (khoảng 2.0 - 4.5 giây).

---

## 5. CƠ SỞ TRI THỨC AN NINH (CYBERSECURITY KNOWLEDGE BASE)

### A. Tri thức Thực tế Đã Triển Khai Trong Repository
1. **MITRE ATT&CK Mappings**:
   - Được ánh xạ tĩnh trong `soar/knowledge_retriever.py` (`WAF_ATTACK_MITRE_MAPPING`) cho 6 lớp tấn công web.
   - Được bóc tách động từ 104 tệp YAML Atomic Red Team (`scripts/ingest_cyber_knowledge.py`).
2. **Sigma Rules & WAF CRS Signatures**:
   - Tích hợp 10 kịch bản WAF Playbooks (`playbooks/waf/*.yaml`) tương ứng với các bộ luật ModSecurity CRS (Rule 100201 đến 100210, Rule 31101 đến 31105).
3. **WFP Event Knowledge Base**:
   - Nạp vào ChromaDB giải thích chi tiết cấu trúc Event 5156, 5158 và các mã cổng C2 nguy hiểm.

### B. Tri thức Đã Thiết Kế Danh mục (Configured / Planned)
Trong module `soc_knowledge/catalog.py`:
- `mitre_attack_enterprise`: Cấu hình nhận diện bundle STIX 2.1 JSON (`enterprise-attack-19.2.json`).
- `sigma_rules`: Cấu hình danh mục luật Sigma YAML.
- `nvd_cve_2`: Cấu hình định dạng API NIST NVD CVE 2.0.
- `cisa_kev`: Cấu hình catalog lỗ hổng bị khai thác thực tế CISA KEV (`CC0-1.0`).
- *Lưu ý*: `network_downloads_enabled: False` — Hệ thống tuân thủ nguyên tắc không tự động tải dữ liệu lạ từ Internet trong quá trình vận hành; chỉ sử dụng các tệp tri thức đã được kiểm tra (provenance) lưu trong `data/knowledge_sources/`.

---

## 6. VÍ DỤ TRUY VẤN MINH HỌA (QUERY WALKTHROUGH)

Dưới đây là một ví dụ truy vấn thực tế được kiểm thử trên hệ thống:

### Câu hỏi Người dùng / SOC Analyst:
> *"Tiến trình powershell.exe trong file log mới đang kết nối tới IP nào và hành vi này có nguy hiểm không?"*

### Bước 1: Sinh Cypher Query (Gemini LLM)
```cypher
MATCH (p:Process {name: 'powershell.exe'})-[:TRIGGERED]->(nc:NetworkConnection)-[:TO_IP]->(ip:IPAddress)
WHERE p.source <> 'historical_dataset'
RETURN DISTINCT p.name, p.pid, ip.ip, nc.direction
```

### Bước 2: Dữ liệu Đồ thị Thực tế Trả về (Neo4j Graph Context)
*(Dữ liệu thực tế từ tệp log mẫu `test_sample_log.json`)*:
```json
[
  {"p.name": "powershell.exe", "p.pid": "4824", "ip.ip": "198.51.100.99", "nc.direction": "Outbound"},
  {"p.name": "powershell.exe", "p.pid": "4824", "ip.ip": "203.0.113.55", "nc.direction": "Outbound"}
]
```

### Bước 3: Dữ liệu Tài liệu Lý thuyết Trả về (ChromaDB Vector Context)
*(Dữ liệu thực tế từ `chroma_db`)*:
```text
[Nguồn: wfp_events_guide]
Dấu hiệu nghi ngờ với Event 5156: Tiến trình lạ (powershell.exe, cmd.exe) kết nối Outbound tới IP bên ngoài
trên các cổng phi tiêu chuẩn. Khi phân tích cần chú ý đặc biệt tới công cụ scripting như PowerShell
thường được kẻ tấn công dùng để thực thi payload Command and Control (C2).
[Nguồn: mitre_attack_techniques]
MITRE ATT&CK T1059.001: PowerShell là công cụ mạnh mẽ thường bị lạm dụng để tải mã độc từ xa.
```

### Bước 4: Câu trả lời Tổng hợp Cuối cùng (LLM Grounded Response)
```markdown
Dựa trên dữ liệu đồ thị hệ thống và tri thức an toàn thông tin:

1. **Kết nối mạng thực tế của tiến trình:**
   Tiến trình `powershell.exe` (PID: 4824) trong file log mới nạp đang thực hiện 2 kết nối Outbound (kết nối ra ngoài) tới các địa chỉ IP:
   - `198.51.100.99`
   - `203.0.113.55`

2. **Đánh giá mức độ an ninh:**
   - **Mức độ rủi ro: CAO (HIGH RISK)**.
   - **Căn cứ:** Theo quy chuẩn WFP và MITRE ATT&CK (T1059.001), việc tiến trình PowerShell tự ý khởi tạo kết nối Outbound ra các địa chỉ IP công cộng là dấu hiệu đặc trưng của hành vi tải payload độc hại hoặc thiết lập kênh điều khiển C2 (Command & Control).
   - **Khuyến nghị:** Cần cô lập máy chủ DMZ chứa PID 4824 và kiểm tra lịch sử dòng lệnh (ScriptBlock Logging) của PowerShell.
```
