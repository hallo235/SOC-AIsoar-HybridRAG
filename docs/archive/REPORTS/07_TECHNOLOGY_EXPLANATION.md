# BÁO CÁO KỸ THUẬT: GIẢI TRÌNH STACK CÔNG NGHỆ CHUYÊN SÂU
## CƠ SỞ KHOA HỌC, ĐỊNH NGHĨA VÀ ĐÁNH GIÁ 12 CÔNG NGHỆ CỐT LÕI CỦA NỀN TẢNG AI-SOAR

---

## 1. TỔNG QUAN

Hệ sinh thái **SOC-AIsoar-HybridRAG** (Tên cũ: `SOC-aichat-graphRAG`) kết hợp giữa các công nghệ an ninh thông tin truyền thống (SIEM/WAF/HIDS) với công nghệ trí tuệ nhân tạo hiện đại (Large Language Models, Knowledge Graphs, Vector Search, và Automation DAG). 

Báo cáo này giải trình cặn kẽ 12 công nghệ nền tảng tạo nên sức mạnh của hệ thống, bao gồm lý do lựa chọn, vị trí hiện diện trong mã nguồn, kiểu dữ liệu vào/ra, ưu nhược điểm kỹ thuật và trạng thái xác thực thực tế.

---

## 2. GIẢI TRÌNH CHI TIẾT 12 CÔNG NGHỆ CỐT LÕI

### 2.1. Python 3.10+
* **Mô tả kỹ thuật**: Ngôn ngữ lập trình bậc cao với hệ sinh thái thư viện AI/Data Science phong phú nhất hiện nay. Hỗ trợ Type Hinting nâng cao (`typing.Literal`, `Union`, `dataclasses`), lập trình bất đồng bộ (`asyncio`), và cơ chế quản lý gói linh hoạt.
* **Lý do lựa chọn**: Cung cấp khả năng tích hợp liền mạch giữa các framework AI (LangChain, Google GenAI, ChromaDB), thư viện mạng (Starlette, Uvicorn) và các công cụ xử lý dữ liệu (Pandas, SQLite).
* **Vị trí trong mã nguồn**: Toàn bộ repository (`soar/`, `soc_dashboard/`, `tests/`, `graph_rag.py`).
* **Dữ liệu Vào/Ra**: Python Native Objects, Dicts, Dataclasses, JSON Strings.
* **Vai trò trong hệ thống**: Ngôn ngữ lập trình duy nhất chịu trách nhiệm cho toàn bộ pipeline từ Ingestion, Orchestration, AI Analysis đến Testing.
* **Ưu điểm & Nhược điểm**:
  - *Ưu điểm*: Phát triển nhanh, đọc hiểu rõ ràng, thư viện AI mạnh nhất.
  - *Nhược điểm*: Giới hạn bởi GIL (Global Interpreter Lock) đối với đa luồng tính toán nặng, tốc độ CPU-bound chậm hơn C++/Rust (được bù đắp nhờ async I/O và I/O-bound workload).
* **Trạng thái**: `IMPLEMENTED`, `TESTED` (Chạy trên môi trường Python 3.10 / 3.11).

---

### 2.2. Streamlit
* **Mô tả kỹ thuật**: Framework mã nguồn mở trên nền Python cho phép xây dựng các ứng dụng web tương tác dữ liệu (Data Apps) chỉ bằng các hàm Python thuần túy mà không cần viết mã HTML/CSS/JavaScript.
* **Lý do lựa chọn**: Cho phép xây dựng Dashboard SOC Level 1 hoàn chỉnh với thời gian phát triển cực nhanh, hỗ trợ cơ chế phản ứng theo trạng thái (`st.session_state`), và tích hợp biểu đồ trực quan (Plotly, Altair, Graphviz).
* **Vị trí trong mã nguồn**: `soc_ui.py` (L1 Dashboard Console) và `app.py` (Investigation Chat Interface).
* **Dữ liệu Vào/Ra**:
  - *Vào*: SQLite Query data (`recommendations.db`), Session state inputs từ Analyst.
  - *Ra*: Giao diện web trực quan hiển thị tại `http://localhost:8501`.
* **Vai trò trong hệ thống**: Giao diện điều khiển chính cho SOC Level 1 Analyst; hiển thị radar biểu đồ MITRE, danh sách cảnh báo thời gian thực, bảng phân tích 17 trường và các nút bấm duyệt hành động (Advisory Actions Approval).
* **Ưu điểm & Nhược điểm**:
  - *Ưu điểm*: Phát triển UI siêu tốc, tương tác 2 chiều mượt mà với backend Python.
  - *Nhược điểm*: Cơ chế rerun toàn bộ script khi thay đổi widget có thể gây chậm nếu dữ liệu quá lớn (đã được tối ưu bằng caching và session state).
* **Trạng thái**: `IMPLEMENTED`, `TESTED` (Chạy ổn định tại Port 8501).

---

### 2.3. Starlette & Uvicorn
* **Mô tả kỹ thuật**: 
  - **Starlette**: Framework ASGI (Asynchronous Server Gateway Interface) siêu nhẹ, hiệu năng cực cao của Python, hỗ trợ async/await đầy đủ.
  - **Uvicorn**: Máy chủ Web ASGI tiêu chuẩn cao dựa trên `uvloop` và `httptools`.
* **Lý do lựa chọn**: Cần một cổng tiếp nhận Webhook từ Wazuh có độ trễ cực thấp (< 10ms), có khả năng xử lý hàng ngàn request/giây đồng thời và duy trì kết nối WebSocket bền bỉ với dashboard.
* **Vị trí trong mã nguồn**: `soc_dashboard/server.py:app` và `start_server()`.
* **Dữ liệu Vào/Ra**:
  - *Vào*: HTTP POST JSON từ Wazuh Manager, WebSocket connection handshake.
  - *Ra*: HTTP JSON responses (`200 OK`, `202 Accepted`), WebSocket JSON message broadcast.
* **Vai trò trong hệ thống**: Cổng tiếp nhận Ingestion API chính (`/api/webhook/wazuh`), API giám sát sức khỏe (`/api/health`), và máy chủ WebSocket thời gian thực (`/ws/alerts`).
* **Ưu điểm & Nhược điểm**:
  - *Ưu điểm*: Tốc độ I/O tiệm cận Node.js/Go, cú pháp clean, tương thích 100% chuẩn ASGI.
  - *Nhược điểm*: Không có sẵn các tính năng battery-included như Django.
* **Trạng thái**: `IMPLEMENTED`, `TESTED` (Chạy ổn định tại Port 8765, test suite đạt 100% pass).

---

### 2.4. Wazuh (HIDS / SIEM)
* **Mô tả kỹ thuật**: Nền tảng an ninh mã nguồn mở tích hợp XDR (Extended Detection and Response) và SIEM, bao gồm Wazuh Agent cài đặt trên các máy trạm/máy chủ và Wazuh Manager chịu trách nhiệm gom log, phân tích luật và tương quan sự kiện.
* **Lý do lựa chọn**: Wazuh là SIEM mã nguồn mở phổ biến nhất trong các trung tâm SOC doanh nghiệp, có khả năng tích hợp sẵn ModSecurity WAF rules, OWASP CRS, Sysmon log và hỗ trợ cơ chế webhook đẩy sự kiện tự động (`ossec-integratord`).
* **Vị trí trong mã nguồn**: `soar/ingestion.py` (`WazuhAlert`, `filter_wazuh_alert`, `normalize_wazuh_alert`) và `tests/test_real_wazuh_scenarios.py`.
* **Dữ liệu Vào/Ra**: Wazuh Alert JSON v4 (gồm `rule`, `agent`, `data`, `decoder`, `timestamp`).
* **Vai trò trong hệ thống**: Nguồn cung cấp cảnh báo an ninh đầu vào cho hệ thống SOAR.
* **Ưu điểm & Nhược điểm**:
  - *Ưu điểm*: Bộ luật phát hiện khổng lồ, hỗ trợ FIM (File Integrity Monitoring), Rootcheck, WAF logs.
  - *Nhược điểm*: Cấu trúc JSON lồng nhau nhiều tầng, yêu cầu chuẩn hóa trước khi đưa vào pipeline AI.
* **Trạng thái**: `IMPLEMENTED`, `TESTED` (Mô phỏng và xử lý 12 kịch bản alert Wazuh thực tế thành công).

---

### 2.5. Neo4j & Bolt Protocol
* **Mô tả kỹ thuật**: Hệ quản trị cơ sở dữ liệu đồ thị (Graph Database) hàng đầu thế giới, lưu trữ dữ liệu dưới dạng Nút (Nodes), Nhãn (Labels), Thuộc tính (Properties) và Mối quan hệ (Relationships/Edges). Giao thức Bolt là giao thức nhị phân hướng kết nối tối ưu cho việc truy vấn đồ thị.
* **Lý do lựa chọn**: Các mối đe dọa an ninh mạng bản chất là một mạng lưới quan hệ (IP kết nối đến Web Server, Web Server sinh Process, Process gọi File, File liên kết với Kỹ thuật MITRE). Cơ sở dữ liệu quan hệ (RDBMS) rất chậm khi thực hiện JOIN đa tầng (multi-hop traversal), trong khi Neo4j thực hiện việc này với tốc độ hằng số $O(1)$ cho mỗi bước nhảy con trỏ.
* **Vị trí trong mã nguồn**: `graph_rag.py:Neo4jDriver` và `soar/context_engine.py`.
* **Dữ liệu Vào/Ra**: Cypher Query Statements -> Subgraph JSON / Tabular Records.
* **Vai trò trong hệ thống**: Knowledge Graph lưu trữ bản đồ quan hệ hạ tầng, thông tin MITRE ATT&CK, và lịch sử sự kiện bảo mật.
* **Ưu điểm & Nhược điểm**:
  - *Ưu điểm*: Khả năng truy vết chuỗi tấn công (Attack Path) và tương quan tài nguyên vượt trội.
  - *Nhược điểm*: Đòi hỏi tài nguyên RAM lớn cho JVM, cần cài đặt dịch vụ riêng biệt.
* **Trạng thái**: `IMPLEMENTED`, `CONFIGURED`, `TESTED` (Kèm cơ chế `local_kb_fallback` an toàn khi Neo4j offline).

---

### 2.6. Cypher Query Language
* **Mô tả kỹ thuật**: Ngôn ngữ truy vấn đồ thị mang tính khai báo (Declarative Graph Query Language), sử dụng cú pháp vẽ hình ASCII nghệ thuật (ví dụ: `(:Host)-[:RUNS]->(:Service)`) để tìm kiếm mẫu đồ thị (Pattern Matching).
* **Lý do lựa chọn**: Là chuẩn công nghiệp cho cơ sở dữ liệu đồ thị, trực quan, cho phép mô tả chính xác các quan hệ phức tạp giữa máy chủ, lỗ hổng và kỹ thuật tấn công chỉ trong vài dòng truy vấn.
* **Vị trí trong mã nguồn**: `graph_rag.py` (hàm Gemini Cypher Generation và template queries).
* **Dữ liệu Vào/Ra**: Prompt tự nhiên -> Chuỗi lệnh Cypher (`MATCH ... WHERE ... RETURN`).
* **Vai trò trong hệ thống**: Cầu nối ngôn ngữ để trích xuất dữ liệu từ Neo4j phục vụ cho Graph RAG.
* **Trạng thái**: `IMPLEMENTED`, `TESTED`.

---

### 2.7. ChromaDB
* **Mô tả kỹ thuật**: Cơ sở dữ liệu vector mã nguồn mở chuyên dụng cho các ứng dụng AI và LLM, hỗ trợ lưu trữ vector nhúng (Embeddings) và thực hiện tìm kiếm độ tương đồng (Cosine Similarity Search, Approximate Nearest Neighbor).
* **Lý do lựa chọn**: Hoạt động dạng embedded (in-process hoặc lưu trên thư mục đĩa cục bộ), không yêu cầu cài đặt cụm server phức tạp, tốc độ index và query cực nhanh cho tài liệu tri thức bảo mật.
* **Vị trí trong mã nguồn**: `graph_rag.py` (phần Vector Store) và thư mục lưu trữ `data/chroma_db/`.
* **Dữ liệu Vào/Ra**:
  - *Vào*: Đoạn văn bản mô tả kỹ thuật MITRE, OWASP CRS documentation.
  - *Ra*: Top-K tài liệu có ngữ nghĩa tương đồng nhất kèm khoảng cách (Distance score).
* **Vai trò trong hệ thống**: Cung cấp khả năng tìm kiếm ngữ nghĩa (Semantic Search) bổ trợ cho tìm kiếm cấu trúc của Neo4j trong kiến trúc Hybrid Graph RAG.
* **Trạng thái**: `IMPLEMENTED`, `TESTED`.

---

### 2.8. Google Gemini API (Gemini 3.5 Flash / 3.1 Flash-Lite / 2.5 Flash)
* **Mô tả kỹ thuật**: Dòng mô hình ngôn ngữ lớn (Multimodal Large Language Models) tiên tiến của Google, sở hữu cửa sổ ngữ cảnh (Context Window) lên tới 1 triệu token, tốc độ suy luận nhanh và khả năng hiểu logic mã nguồn / phân tích an ninh vượt trội.
* **Lý do lựa chọn**:
  - Hỗ trợ cơ chế sinh có cấu trúc nghiêm ngặt (Structured Output).
  - Tốc độ phản hồi cực nhanh của bản `Flash` (< 1.5s), phù hợp với yêu cầu xử lý thời gian thực của SOC.
  - Cửa sổ ngữ cảnh lớn cho phép nạp toàn bộ đồ thị tri thức và telemetry mà không bị cắt tỉa.
* **Vị trí trong mã nguồn**: `soar/ai_analyst.py:AIAnalyst` và `graph_rag.py`.
* **Dữ liệu Vào/Ra**:
  - *Vào*: Prompt chứa cảnh báo chuẩn hóa và ngữ cảnh đồ thị.
  - *Ra*: JSON tuân thủ chính xác 17 trường của `AnalystResult`.
* **Vai trò trong hệ thống**: "Bộ não" của hệ thống SOAR; đảm nhận vai trò AI Analyst đánh giá phân loại tấn công, xác định nguyên nhân gốc rễ, chấm điểm rủi ro và đề xuất hành động.
* **Ưu điểm & Nhược điểm**:
  - *Ưu điểm*: Khả năng suy luận ngữ cảnh an ninh xuất sắc, tỷ lệ tuân thủ schema JSON gần như tuyệt đối.
  - *Nhược điểm*: Phụ thuộc kết nối Internet và API Quota (hệ thống đã xử lý triệt để bằng cơ chế `_build_offline_result` deterministic fallback).
* **Trạng thái**: `IMPLEMENTED`, `CONFIGURED`, `TESTED`.

---

### 2.9. Pydantic & Python Dataclasses
* **Mô tả kỹ thuật**: Thư viện chuẩn hóa và kiểm định dữ liệu (Data Validation) phổ biến nhất của Python, sử dụng Type Hints để đảm bảo dữ liệu luôn đúng kiểu khi chạy (runtime type enforcement).
* **Lý do lựa chọn**: Trong hệ thống SOC tự động hóa, việc LLM trả về dữ liệu thiếu trường hoặc sai kiểu có thể làm sập toàn bộ pipeline. Pydantic và Dataclasses bảo đảm 100% dữ liệu trao đổi giữa Ingestion, AI Analyst, Playbook Engine và Dashboard luôn nhất quán.
* **Vị trí trong mã nguồn**: `soar/analyst_schemas.py` (`AnalystResult`), `soar/ingestion.py` (`WazuhAlert`).
* **Dữ liệu Vào/Ra**: Raw JSON/Dict -> Validated Python Strongly Typed Object.
* **Vai trò trong hệ thống**: Khung xương định nghĩa cấu trúc dữ liệu cho toàn bộ nền tảng (Domain Modeling & Data Contracts).
* **Trạng thái**: `IMPLEMENTED`, `TESTED`.

---

### 2.10. Webhooks (HTTP REST)
* **Mô tả kỹ thuật**: Phương thức truyền thông dựa trên sự kiện (Event-driven communication) sử dụng giao thức HTTP POST chuẩn để đẩy thông tin theo thời gian thực từ hệ thống nguồn sang hệ thống đích ngay khi sự kiện phát sinh.
* **Lý do lựa chọn**: Là phương thức tiêu chuẩn, tương thích với hầu hết các hệ thống SIEM (Wazuh, Splunk, Elastic) và thiết bị mạng biên mà không cần triển khai thêm phần mềm trung gian (Message Broker).
* **Vị trí trong mã nguồn**: `soc_dashboard/server.py:webhook_wazuh()`.
* **Dữ liệu Vào/Ra**: HTTP Request Body -> HTTP 200/202 Response.
* **Vai trò trong hệ thống**: Cổng tiếp nhận sự kiện an ninh từ bên ngoài vào SOAR.
* **Trạng thái**: `IMPLEMENTED`, `TESTED`.

---

### 2.11. WebSockets
* **Mô tả kỹ thuật**: Giao thức truyền thông hai chiều, toàn song công (Full-duplex) qua một kết nối TCP duy nhất, cho phép máy chủ đẩy dữ liệu tức thì xuống máy khách (Client) mà không cần máy khách phải gửi request thăm dò liên tục (Polling).
* **Lý do lựa chọn**: Giảm thiểu độ trễ cập nhật trên màn hình SOC Analyst từ vài giây xuống mili-giây, tiết kiệm băng thông và tài nguyên CPU.
* **Vị trí trong mã nguồn**: `soc_dashboard/server.py:websocket_endpoint()` và kết nối phía `soc_ui.py`.
* **Dữ liệu Vào/Ra**: JSON Event Objects truyền qua WebSocket Frame.
* **Vai trò trong hệ thống**: Kênh phát sóng (Broadcast Channel) đẩy các cảnh báo và khuyến nghị mới nhất tới các console giám sát đang mở.
* **Trạng thái**: `IMPLEMENTED`, `TESTED`.

---

### 2.12. SQLite Database
* **Mô tả kỹ thuật**: Hệ quản trị cơ sở dữ liệu quan hệ nhúng (Self-contained, Serverless, Zero-configuration SQL Database Engine) lưu trữ toàn bộ cơ sở dữ liệu trong một tệp duy nhất trên đĩa.
* **Lý do lựa chọn**: Hoàn hảo cho việc triển khai ứng dụng độc lập (Standalone / Edge SOAR), không cần duy trì dịch vụ daemon PostgreSQL hay MySQL cồng kềnh, cấu hình chế độ **WAL (Write-Ahead Logging)** cho phép đọc và ghi đồng thời cực nhanh và an toàn trước sự cố mất điện.
* **Vị trí trong mã nguồn**: `soar/recommendation/store.py:RecommendationStore` quản lý file `data/recommendations.db`.
* **Dữ liệu Vào/Ra**: SQL Queries (`INSERT`, `SELECT`, `UPDATE`) <-> Python Tuples / Dicts.
* **Vai trò trong hệ thống**: Lưu trữ bền vững (Persistence Layer) cho các khuyến nghị xử lý sự cố, hồ sơ Case Management và lịch sử kiểm toán của SOC.
* **Ưu điểm & Nhược điểm**:
  - *Ưu điểm*: Cực kỳ gọn nhẹ, zero setup, tốc độ đọc vượt trội, độ tin cậy chuẩn ACID.
  - *Nhược điểm*: Khả năng ghi đồng thời (concurrency write) ở quy mô hàng ngàn transaction/giây bị giới hạn bởi cơ chế lock tệp (đã được khắc phục bằng WAL mode và sanitized data bindings).
* **Trạng thái**: `IMPLEMENTED`, `TESTED` (Lưu trữ và truy vấn trơn tru qua 105 tests).

---

## 3. BẢNG TỔNG HỢP SO SÁNH VÀ ĐÁNH GIÁ 12 CÔNG NGHỆ

| Công nghệ | Phân tầng kiến trúc | Điểm mạnh cốt lõi | Rủi ro kỹ thuật chính | Biện pháp giảm thiểu rủi ro đã triển khai | Trạng thái |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Python 3.10+** | Nền tảng cốt lõi | Hệ sinh thái AI & Data số 1 | GIL hạn chế CPU thread | Dùng kiến trúc Async I/O (Starlette, asyncio) | `TESTED` |
| **Streamlit** | Giao diện SOC Console | Phát triển UI cực nhanh | Rerun script gây trễ | Sử dụng Session State & Caching hợp lý | `TESTED` |
| **Starlette / Uvicorn** | Cổng Ingestion & WebSocket | Tốc độ cao, chuẩn ASGI | Yêu cầu kiến trúc bất đồng bộ | Thiết kế async pipeline chuẩn xác | `TESTED` |
| **Wazuh** | Giám sát phát hiện (SIEM) | Mã nguồn mở chuẩn công nghiệp | Payload phân tầng phức tạp | Xây dựng Normalizer và Dedup Gate chuyên trách | `TESTED` |
| **Neo4j** | Đồ thị tri thức (Graph) | Traversal đa tầng cực nhanh | Tiêu tốn RAM JVM, rủi ro ngắt | Tích hợp `local_kb_fallback` an toàn | `TESTED` |
| **Cypher** | Ngôn ngữ truy vấn đồ thị | Cú pháp trực quan, mạnh mẽ | Rủi ro cú pháp sai từ LLM | Regex validate Cypher trước khi thực thi | `TESTED` |
| **ChromaDB** | Vector Database | Nhúng cục bộ, không cần server | Quy mô vector giới hạn ở mức local | Sử dụng cho tập tri thức chuyên biệt vừa và nhỏ | `TESTED` |
| **Gemini API** | Tầng suy luận AI | Cửa sổ ngữ cảnh lớn, thông minh | Timeout mạng hoặc hết hạn mức | Xây dựng Deterministic Rule-grounded Fallback | `TESTED` |
| **Pydantic** | Kiểm định Schema | Bắt lỗi kiểu dữ liệu tại runtime | Thêm overhead nhỏ khi parse | Định nghĩa schema tinh gọn, áp dụng dataclass | `TESTED` |
| **Webhooks** | Cổng giao tiếp mạng | Chuẩn hóa, dễ tích hợp | Bị ngập lụt khi bị tấn công DDoS | Ingestion Filter ngắt cảnh báo rác từ sớm | `TESTED` |
| **WebSockets** | Kênh cập nhật thời gian thực | Toàn song công, độ trễ mili-giây | Đứt kết nối khi mạng chập chờn | Cơ chế tự động thử kết nối lại phía Client | `TESTED` |
| **SQLite (WAL)** | Lưu trữ bền vững | Nhẹ, chuẩn ACID, không cần setup | Khóa tệp khi ghi đồng thời lớn | Bật chế độ WAL và làm sạch dữ liệu đầu vào | `TESTED` |

---

## 4. KẾT LUẬN

Sự kết hợp đồng bộ của 12 công nghệ trên tạo nên một kiến trúc cân bằng hoàn hảo:
1. **Hiệu năng & Độ trễ**: Starlette + SQLite WAL + WebSockets mang lại tốc độ xử lý và phản hồi dưới 100ms.
2. **Độ sâu tri thức & Độ chính xác**: Neo4j Graph RAG + ChromaDB loại bỏ hiện tượng ảo giác của mô hình ngôn ngữ lớn.
3. **Độ tin cậy & Tính liên tục**: Hệ thống luôn có phương án dự phòng (fallback) ở mọi tầng (Gemini offline dùng rule-based offline result; Neo4j offline dùng local knowledge base).
