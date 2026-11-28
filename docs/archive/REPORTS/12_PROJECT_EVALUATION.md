# ĐÁNH GIÁ TOÀN DIỆN DỰ ÁN VÀ ĐỀ XUẤT PHÁT TRIỂN (PROJECT EVALUATION)
## DỰ ÁN: SOC-AIsoar-HybridRAG
### Phân tích Đa chiều: Ưu điểm Kiến trúc, Đột phá Hybrid RAG, Nợ Kỹ thuật, Rủi ro An toàn & Lộ trình Nâng cấp

---

## 1. ĐÁNH GIÁ CÁC ƯU ĐIỂM NỔI BẬT

### A. Ưu điểm Vượt trội về Kiến trúc Hệ thống
1. **Kiến trúc Phân tầng Đồng bộ (Layered Modular Architecture)**:
   - Hệ thống tách bạch rành mạch 6 lớp (Data Sources, SOAR Core, Hybrid RAG, AI Analyst, Playbook Engine, Presentation).
   - Mỗi thành phần giao tiếp qua các Data Contract chuẩn hóa (`NormalizedAlert`, `RuleDecision`, `ContextResult`, `AnalystResult`), cho phép thay thế hoặc nâng cấp một module mà không gây ảnh hưởng dây chuyền đến các module khác.
2. **Triết lý An toàn Tuyệt đối (Advisory-First & Human-In-The-Loop)**:
   - Khắc phục rủi ro lớn nhất của AI trong An toàn Thông tin: **Nguy cơ tự ý ra lệnh phá hủy hoặc gây gián đoạn dịch vụ**.
   - Mọi hành động can thiệp (Block IP, Isolate Host, Kill Process) đều được gán cờ `executed: false` và bắt buộc phải đi qua cổng phê duyệt có xác nhận của Chuyên viên SOC L1.
3. **Hiệu năng Tối ưu với 0-Cost Deterministic Engine**:
   - Thay vì lãng phí chi phí API gọi LLM cho 100% các sự kiện bảo mật thô, hệ thống sử dụng Deterministic Rule Engine để xử lý và phân loại sơ bộ 80-90% các cảnh báo chỉ trong vài micro-giây.
4. **Bảo đảm Tính Bền vững và Toàn vẹn (ACID Persistence & Immutability)**:
   - Sử dụng SQLite chế độ WAL Mode kết hợp bảng băm SHA-256 Fingerprint bảo đảm tính Idempotent (không trùng lặp sự cố khi mạng gửi lại bản tin).
   - Hệ thống Audit Trail dạng Append-Only bảo đảm khả năng phục vụ điều tra và thanh tra tuân thủ.

### B. Đột phá Kỹ thuật của Kỹ thuật Hybrid RAG
1. **Khắc phục Triệt để Điểm mù của Vector RAG Thuần túy**:
   - Vector RAG truyền thống hoàn toàn thất bại khi gặp các câu hỏi truy vết đa bước qua nhiều nút mạng (Multi-hop Query). Bằng cách kết hợp **Neo4j Labeled Property Graph**, hệ thống truy vết chính xác hành vi: Máy nào $\rightarrow$ Tiến trình nào $\rightarrow$ Kết nối tới IP nào $\rightarrow$ Cổng nào.
2. **Ràng buộc Bằng chứng Thực tế (Evidence Grounding)**:
   - Graph Context là chân lý tuyệt đối (Ground Truth), Vector Context đóng vai trò giải nghĩa lý thuyết. Cơ chế lọc `_filter_evidence_refs` triệt tiêu nguy cơ AI bịa đặt các chỉ số xâm phạm (IOCs).
3. **Cơ chế Chống Đứt gãy Bối cảnh (Graceful Degradation)**:
   - Khi cơ sở dữ liệu đồ thị Neo4j AuraDB bị gián đoạn kết nối, hệ thống không bị crash mà tự động kích hoạt bộ từ điển ánh xạ cục bộ `WAF_ATTACK_MITRE_MAPPING` để duy trì luồng phân tích.

### C. Khả năng Mở rộng và Vận hành Thực tế (Scalability & Maintainability)
1. **Tri thức mã hóa (Knowledge-as-Code)**:
   - 10 Kịch bản WAF Playbooks được viết hoàn toàn dưới dạng tệp YAML chuẩn hóa (`WAF-001` đến `WAF-010`). Đội ngũ SOC có thể tự viết thêm kịch bản mới mà không cần can thiệp vào mã nguồn Python.
2. **Khả năng Giảm tải cho SOC Cấp 1**:
   - Tự động hoàn thành 2 nhiệm vụ điều tra đầu tiên (`TSK-01`: Trích xuất IOCs và `TSK-02`: Đối chiếu MITRE ATT&CK), giúp giảm thời gian phân tích trung bình (MTTR) từ 20 phút xuống dưới 2 giây cho mỗi vụ việc.

---

## 2. PHÂN TÍCH NHỮNG HẠN CHẾ VÀ ĐIỂM NGHẼN KỸ THUẬT (LIMITATIONS)

1. **Độ trễ khi Gọi Mô hình Ngôn ngữ Bên ngoài (External API Latency)**:
   - Việc gọi Google Gemini API phụ thuộc vào tốc độ đường truyền Internet quốc tế và thời gian phản hồi của máy chủ Google (dao động từ 1.2s đến 3.5s).
2. **Phụ thuộc vào Độ chính xác của Câu Cypher sinh tự động**:
   - Mặc dù đã có System Instruction chi tiết, đối với các câu hỏi có cấu trúc ngữ pháp phức tạp hoặc tiếng Việt có dấu, LLM đôi khi sinh ra các câu Cypher có điều kiện lọc chưa tối ưu.
3. **Chưa có Kết nối Thực tế tới Thiết bị Mạng Biên (Hardware Integration)**:
   - Các class `FutureBlockIPActionPlugin` và `FutureKillProcessActionPlugin` hiện tại mới dừng lại ở mức giao diện trừu tượng (Stub Hooks), chưa được kết nối vật lý với các thiết bị Firewall phần cứng (như Fortinet, Palo Alto) hay các dịch vụ Cloudflare API thực tế.
4. **Kích thước Dữ liệu Đồ thị Giới hạn trên Bản Miễn phí**:
   - Neo4j AuraDB phiên bản Free giới hạn số lượng Nodes và Relationships (tối đa 200,000 nodes), đòi hỏi phải có chính sách dọn dẹp log định kỳ (Retention Policy).

---

## 3. PHÂN TÍCH NỢ KỸ THUẬT (TECHNICAL DEBT)

1. **Cảnh báo Thư viện Không dùng nữa (Deprecation Warning)**:
   - Khi chạy test xuất hiện cảnh báo `StarletteDeprecationWarning: Using httpx with starlette.testclient is deprecated; install httpx2 instead`. Cần nâng cấp mã nguồn test client theo chuẩn mới của Starlette trong tương lai.
2. **Mã nguồn Trùng lặp giữa `app.py` và `graph_rag.py`**:
   - Hàm `generate_cypher_query` và prompt Cypher schema xuất hiện ở cả hai tệp `app.py` và `graph_rag.py`. Cần đóng gói thành một module dùng chung duy nhất (`soar/cypher_generator.py`).
3. **Cơ chế Lưu trữ Approval Record Tạm thời trong Bộ nhớ**:
   - `ApprovalStore` hiện tại lưu trữ các yêu cầu duyệt trong `self.approvals: Dict[str, ApprovalRecord]`. Mặc dù đã được đồng bộ một phần xuống SQLite `recommendations.db`, cần thiết kế một bảng riêng `approvals` trong SQLite để đảm bảo tính toàn vẹn 100% khi khởi động lại server.

---

## 4. MA TRẬN ĐÁNH GIÁ HIỆN TRẠNG CHỨC NĂNG

Dưới đây là bảng phân định minh bạch giữa các chức năng đã hoàn thành, đang triển khai và định hướng tương lai:

| Hạng mục chức năng | Trạng thái hiện tại | Mô tả thực tế triển khai |
| :--- | :---: | :--- |
| **Tiếp nhận Webhook Wazuh** | `ĐÃ HOÀN THÀNH` | Endpoint `/api/webhook/wazuh` tiếp nhận log chuẩn JSON. |
| **Khử trùng lặp Idempotency** | `ĐÃ HOÀN THÀNH` | Thuật toán băm SHA-256 từ 6 trường cốt lõi và SQLite Unique key. |
| **Làm sạch dữ liệu nhạy cảm** | `ĐÃ HOÀN THÀNH` | Đệ quy che giấu mật khẩu, token, session cookie thành `[REDACTED]`. |
| **Rule Engine 0-LLM Cost** | `ĐÃ HOÀN THÀNH` | Phân loại hành động bằng Regex và RFC 1918 Private Networks. |
| **Graph RAG Neo4j AuraDB** | `ĐÃ HOÀN THÀNH` | Truy vấn Cypher có tham số, liên kết thực thể Host/Process/IP/Port. |
| **Vector RAG ChromaDB** | `ĐÃ HOÀN THÀNH` | Embedding văn bản tri thức WFP và MITRE ATT&CK với $k=2$. |
| **Bộ não AI Analyst 17 trường** | `ĐÃ HOÀN THÀNH` | Schema `AnalystResult`, cơ chế Fallback Offline, chống hallucination. |
| **10 Kịch bản WAF Playbooks** | `ĐÃ HOÀN THÀNH` | 10 tệp YAML WAF-001 đến WAF-010 thực thi mô hình DAG 4 bước. |
| **Native SOC1 Case Manager** | `ĐÃ HOÀN THÀNH` | Quản lý Case nội bộ độc lập (`CASE-{id}`) với 6 nhiệm vụ điều tra. |
| **Giao diện SOC Console 5 Tab** | `ĐÃ HOÀN THÀNH` | Giao diện Streamlit `soc_ui.py` với đầy đủ KPI, radar MITRE, nút duyệt. |
| **Starlette API & WebSocket** | `ĐÃ HOÀN THÀNH` | Server cổng 8765 phục vụ REST API và phát sự kiện thời gian thực. |
| **Bộ kiểm thử tự động (106 tests)** | `ĐÃ HOÀN THÀNH` | 105 passed, 1 skipped, 0 failed trên môi trường thực tế. |
| **Bộ nhớ đệm Truy vấn RAG (Cache)** | `ĐANG TRIỂN KHAI` | Tích hợp Redis / LRU Cache lưu các câu Cypher phổ biến để giảm độ trễ. |
| **Đồng bộ Bảng Approvals SQLite** | `ĐANG TRIỂN KHAI` | Chuyển toàn bộ `ApprovalRecord` sang bảng chuyên biệt trong database. |
| **Kết nối Firewall API thực tế** | `CHƯA TRIỂN KHAI` | Đã có Stub Interface, chưa cấu hình API gửi lệnh tới router biên. |
| **Tự động Huấn luyện Fine-tuning** | `ĐỀ XUẤT TƯƠNG LAI` | Fine-tune mô hình mã nguồn mở (như Llama-3-Security) chạy on-premise. |
| **Mở rộng Playbook cho Cloud/AWS** | `ĐỀ XUẤT TƯƠNG LAI` | Bổ sung các kịch bản ứng phó sự cố cho AWS GuardDuty và Azure Sentinel. |

---

## 5. CÁC HƯỚNG PHÁT TRIỂN TIẾP THEO (FUTURE ROADMAP)

1. **Triển khai Mô hình LLM Cục bộ (Local LLM / On-Premise Inference)**:
   - Tích hợp framework **vLLM** hoặc **Ollama** chạy các mô hình mã nguồn mở chuyên biệt cho an ninh mạng (như `Qwen2.5-Coder-7B-Instruct` hoặc `Llama-3.1-8B-Instruct`).
   - Giúp hệ thống hoạt động hoàn toàn độc lập (Air-gapped Network) trong các cơ quan nhà nước hoặc ngân hàng mà không cần đưa dữ liệu ra ngoài Internet.
2. **Tối ưu hóa Tốc độ Truy xuất bằng Semantic Cache**:
   - Áp dụng cơ chế Semantic Cache (sử dụng Redis hoặc SQLite) để lưu trữ kết quả phân tích của các alert có mẫu chữ ký tương đồng. Giảm thời gian phản hồi từ 2.0s xuống dưới 50ms cho các cuộc tấn công lặp lại.
3. **Mở rộng Hệ sinh thái Action Plugins**:
   - Hiện thực hóa các class `FutureBlockIPActionPlugin` kết nối trực tiếp với:
     - Cloudflare API (Firewall WAF Rules / IP Access Rules).
     - Fortinet FortiGate REST API.
     - Linux `iptables` / `nftables` thông qua giao thức SSH an toàn.
4. **Nâng cấp Giao diện Điều tra Graph Trực quan (Interactive Graph Visualization)**:
   - Tích hợp thư viện `vis.js` hoặc `Cytoscape.js` vào Streamlit Console, cho phép chuyên viên SOC phóng to, thu nhỏ và kéo thả các nút thực thể mạng trên màn hình.
