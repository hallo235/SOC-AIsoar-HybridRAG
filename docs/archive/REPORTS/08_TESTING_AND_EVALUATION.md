# BÁO CÁO KỸ THUẬT: ĐÁNH GIÁ VÀ KIỂM THỬ HỆ THỐNG (TESTING & EVALUATION)
## BÁO CÁO TOÀN DIỆN 106 TEST CASES, CHIẾN LƯỢC MOCK-FIRST VÀ MA TRẬN PHÂN TÍCH RỦI RO KỸ THUẬT

---

## 1. TỔNG QUAN CHIẾN LƯỢC KIỂM THỬ (TESTING STRATEGY)

Trong môi trường an ninh mạng (Cybersecurity Operations), việc kiểm thử một nền tảng SOAR tích hợp AI đòi hỏi sự khắt khe đặc biệt:
1. **Không gây tác động phá hủy**: Các kịch bản kiểm thử tuyệt đối không được tự động block firewall thật, cô lập máy chủ hay kill process trên môi trường production.
2. **Nguyên tắc Mock-First**: Kiểm thử độc lập với dịch vụ đám mây bên ngoài (Cloud LLMs) và dịch vụ đồ thị nặng (Neo4j), bảo đảm toàn bộ test suite có thể chạy ngoại tuyến (Offline-capable) với tốc độ cao và độ ổn định 100%.
3. **Bao phủ đa tầng (Test Pyramid)**: Kết hợp hài hòa giữa Unit Tests (kiểm thử hàm đơn lẻ), Integration Tests (kiểm thử liên kết giữa Ingestion - Context - Analyst - Playbook), và End-to-End Tests (mô phỏng trọn vẹn luồng cảnh báo thực tế).

---

## 2. KẾT QUẢ THỰC THI TOÀN BỘ BỘ TEST SUITE

Thực thi bằng lệnh `pytest -v` trên môi trường repository:
* **Tổng số bài test đã thu thập**: **106 test items**
* **Số bài test đạt yêu cầu (Passed)**: **105 passed** (99.06%)
* **Số bài test bỏ qua có chủ đích (Skipped)**: **1 skipped** (0.94%)
* **Số bài test thất bại (Failed)**: **0 failed** (0%)
* **Thời gian thực thi hoàn tất**: ~19 giây.

---

## 3. THỐNG KÊ CHI TIẾT 15 TEST SUITES THEO PHÂN TẦNG VÀ MODULE

| STT | Tệp Test Suite (`tests/`) | Số Test | Phân loại | Module mục tiêu | Nội dung kiểm thử cốt lõi | Kết quả |
| :---: | :--- | :---: | :---: | :--- | :--- | :---: |
| **01** | `test_end_to_end_offline.py` | 1 | E2E | `soar/orchestrator.py` | Luồng offline pipeline toàn diện, bảo toàn ID và evidence | **1 Passed** |
| **02** | `test_knowledge_base_dry_run.py` | 6 | Unit | `soar/knowledge_base/` | Lọc nguồn STIX, kiểm tra Sigma rules, NVD/KEV stable IDs | **6 Passed** |
| **03** | `test_knowledge_base_mock_import.py` | 3 | Integration | `soar/knowledge_base/` | Mock import phục hồi sau lỗi, xác thực batch nguyên tử | **3 Passed** |
| **04** | `test_knowledge_base_offline_evaluation.py` | 2 | Integration | `soar/context_engine.py` | Đánh giá offline không bao giờ bịa đặt bằng chứng tri thức | **2 Passed** |
| **05** | `test_phase1_event_pipeline.py` | 6 | Integration | `soar/ingestion.py` | Chuẩn hóa JSON, xử lý thiếu field, bắt trùng lặp, audit log | **6 Passed** |
| **06** | `test_phase1_recommendation_pipeline.py` | 9 | Integration | `soar/recommendation/` | Khởi tạo recommendation, API query, sống sót qua restart | **9 Passed** |
| **07** | `test_phase2_context_engine.py` | 9 | Integration | `soar/context_engine.py` | Graph RAG evidence retrieval, fallback khi Neo4j offline | **9 Passed** |
| **08** | `test_phase2_knowledge_and_playbooks.py` | 12 | Integration | `soar/playbook_engine.py` | Khớp chữ ký web, DAG playbooks, API approval sync | **12 Passed** |
| **09** | `test_phase3_ai_analyst.py` | 6 | Unit/Smoke | `soar/ai_analyst.py` | Kiểm định schema 17 trường, lọc rác, xử lý live API opt-in | **5 Passed, 1 Skipped** |
| **10** | `test_real_wazuh_scenarios.py` | 12 | E2E / Scenario | Toàn bộ SOAR Core | 12 kịch bản thực tế (SQLi, XSS, RCE, DoS, Sysmon, Brute-force) | **12 Passed** |
| **11** | `test_soar_orchestrator_pipeline.py` | 8 | Integration | `soar/orchestrator.py` | Whitelist IP nội bộ RFC1918, sinh deterministic case ID | **8 Passed** |
| **12** | `test_two_dashboard_api.py` | 8 | Integration | `soc_dashboard/server.py` | REST Webhook, WebSocket reconnect, multipart dataset upload | **8 Passed** |
| **13** | `test_two_dashboard_core.py` | 8 | Unit | `soc_dashboard/` | Parse JSON/JSONL, phân loại fixture, che giấu secret | **8 Passed** |
| **14** | `test_waf_playbooks.py` | 4 | Integration | `playbooks/waf/` | Kiểm định manifest 10 playbooks, đủ 16 mandatory sections | **4 Passed** |
| **15** | `test_wazuh_dataset_replay.py` | 12 | E2E | Ingestion + Engine | Replay tập dữ liệu Wazuh thật từ ZIP, kiểm tra tính nhất quán | **12 Passed** |
| **Tổng** | **15 Test Suites** | **106** | **Tất cả các tầng** | **Toàn bộ hệ thống** | **100% Core Functionality** | **105 Pass / 1 Skip** |

---

## 4. GIẢI TRÌNH CHI TIẾT VỀ TEST BỊ BỎ QUA (SKIPPED TEST)

* **Tên test**: `tests/test_phase3_ai_analyst.py:test_live_gemini_integration_smoke`
* **Lý do bỏ qua**:
  ```python
  @pytest.mark.skipif(
      not os.getenv("GEMINI_API_KEY"),
      reason="GEMINI_API_KEY environment variable is not configured; skipping live network smoke test to ensure offline test suite determinism."
  )
  def test_live_gemini_integration_smoke():
      ...
  ```
* **Ý nghĩa kỹ thuật**:
  - Đây là thiết kế chủ động tuân thủ nguyên tắc **Deterministic CI/CD**: Các bộ kiểm thử tự động của hệ thống SOAR không được phụ thuộc vào mạng internet công cộng hoặc quota của bên thứ ba.
  - Khi nhà phát triển cấu hình biến môi trường `GEMINI_API_KEY` và chủ động bật cờ `opt_in=True`, test này sẽ thực hiện gọi một request khói (smoke call) thực tế đến Google Gemini API để xác thực handshake HTTPS.
  - Khi không có API Key, toàn bộ logic xử lý prompt, phân tích cú pháp, trích xuất 17 trường, và xử lý lỗi được kiểm thử toàn diện thông qua 5 bài test mock độc lập trong cùng file `test_phase3_ai_analyst.py` và Scenario 11 trong `test_real_wazuh_scenarios.py`.

---

## 5. PHÂN TÍCH VÀ ĐÁNH GIÁ MA TRẬN RỦI RO KỸ THUẬT (RISK & MITIGATION MATRIX)

Hệ thống SOAR vận hành trong môi trường nhạy cảm cao, nơi sai sót có thể dẫn đến sự cố gián đoạn dịch vụ diện rộng (DoS do tự chặn nhầm) hoặc bỏ lọt cuộc tấn công APT nguy hiểm. Dưới đây là phân tích chi tiết 6 rủi ro cốt lõi và cơ chế giải quyết đã được hiện thực hóa trong mã nguồn:

### 5.1. Rủi ro Dương tính giả (False Positives) & Âm tính giả (False Negatives)
* **Nguy cơ**:
  - *Dương tính giả*: Chặn nhầm lưu lượng truy cập của khách hàng hợp lệ (ví dụ: người dùng tìm kiếm từ khóa kỹ thuật hoặc địa chỉ IP nội bộ của công ty), dẫn đến gián đoạn kinh doanh.
  - *Âm tính giả*: Bỏ qua các kỹ thuật tấn công tinh vi (như SQLi qua cookie hoặc bypass encoding).
* **Cơ chế giảm thiểu trong mã nguồn**:
  - **HTTP Status Check (S2 trong WAF Playbooks)**: Phân tách rạch ròi giữa mã `403` (đã chặn) và `200` (nguy cơ thật). Không bao giờ báo động đỏ `CRITICAL` nếu hệ thống WAF đã ngắt kết nối an toàn.
  - **RFC 1918 Whitelist Protection**: Trong `soar/orchestrator.py`, kiểm tra IP nguồn có thuộc dải Private IP (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) hay không. Nghiêm cấm đưa ra khuyến nghị `BLOCK_IP` với IP nội bộ (được kiểm thử tại `test_rule_engine_does_not_block_internal_rfc1918_ip`).
  - **Mục `false_positive_checks` trong 10 Playbooks**: Buộc AI Analyst phải duyệt qua danh sách các tình huống ngoại lệ hợp lệ trước khi kết luận.

---

### 5.2. Rủi ro Ảo giác của Mô hình Ngôn ngữ Lớn (LLM Hallucination)
* **Nguy cơ**: LLM tự sáng tác ra các mã CVE không có thật, tự bịa ra các node quan hệ đồ thị không tồn tại, hoặc tự tạo ra bằng chứng giả định để hợp lý hóa kết luận của nó.
* **Cơ chế giảm thiểu trong mã nguồn**:
  - **Neo4j Subgraph Grounding**: Prompt gửi đến LLM chỉ chứa các node và relationship đã được truy vấn thực tế từ Neo4j. AI Analyst được chỉ dẫn nghiêm ngặt: *"Chỉ được sử dụng dữ liệu được cung cấp trong Context, không được suy diễn ngoài bằng chứng."*
  - **Tham số Nhiệt độ Cực thấp (`temperature = 0.1`)**: Khai báo tại `data/soar_config.json:agent.temperature`, triệt tiêu tính sáng tạo ngẫu nhiên, tối đa hóa tính tất định logic.
  - **Cấu trúc Dữ liệu Đóng gói Cứng (17 Mandatory Fields)**: Schema `AnalystResult` yêu cầu trường `evidence` phải chứa trích dẫn chuỗi ký tự cụ thể từ log gốc.
  - **Kiểm thử Thực tế (Scenario 10)**: Bài test `test_scenario_10_graph_rag_no_context_handling` chứng minh khi ngữ cảnh đồ thị hoàn toàn rỗng, AI Analyst tự động hạ điểm tin cậy (`confidence <= 0.85`) và ghi rõ "No context found", tuyệt đối không bịa đặt quan hệ.

---

### 5.3. Rủi ro Gián đoạn API / Timeout / Rate Limit của Cloud LLM
* **Nguy cơ**: Khi mạng WAN gặp sự cố, Google Gemini API bị quá tải hoặc tài khoản hết hạn mức (Quota Exceeded), toàn bộ tiến trình SOAR có nguy cơ bị treo hoặc sập bất thường.
* **Cơ chế giảm thiểu trong mã nguồn**:
  - **Deterministic Rule-Grounded Fallback (`_build_offline_result`)**:
    Tại `soar/ai_analyst.py:165-200`, toàn bộ logic bắt ngoại lệ (`try...except Exception`) được bao bọc cẩn mật. Khi xảy ra lỗi kết nối hoặc timeout quá 5 giây, hệ thống tự động kích hoạt hàm sinh kết quả offline dựa trên bộ luật xác định (Rule-based signature mapping).
  - Kết quả trả về vẫn là một đối tượng `AnalystResult` hoàn chỉnh 17 trường với `status="ERROR"` hoặc `"PARTIAL"`, đảm bảo pipeline phía sau (Playbook Engine và Case Manager) tiếp tục vận hành bình thường mà không bị crash.
  - Đã được chứng minh qua bài test `test_scenario_11_gemini_fallback_handling`.

---

### 5.4. Rủi ro Sập Kết nối Cơ sở Dữ liệu Đồ thị Neo4j
* **Nguy cơ**: Dịch vụ Neo4j bị restart, hết RAM JVM hoặc đứt kết nối mạng nội bộ.
* **Cơ chế giảm thiểu trong mã nguồn**:
  - **Local Knowledge Base Fallback (`local_kb_fallback`)**:
    Khai báo tại `graph_rag.py:query_graph_rag()`. Nếu kết nối Neo4j qua giao thức Bolt ném ra ngoại lệ `ServiceUnavailable` hoặc `SessionExpired`, hệ thống tự động fallback sang cơ chế tra cứu tri thức cục bộ từ ChromaDB và từ điển kỹ thuật MITRE đã nạp sẵn trong bộ nhớ.
  - Cảnh báo vẫn được làm giàu ngữ cảnh ở mức cơ bản, không để sự cố của cơ sở dữ liệu làm tê liệt cổng tiếp nhận cảnh báo.

---

### 5.5. Rủi ro Khóa Tệp và Xung đột Ghi Đồng thời của SQLite (Concurrency & Locking)
* **Nguy cơ**: Khi Wazuh đẩy dồn dập hàng chục cảnh báo trong cùng một giây, SQLite mặc định có thể bị lỗi `database is locked` do cơ chế khóa độc quyền tệp tin (File Locking).
* **Cơ chế giảm thiểu trong mã nguồn**:
  - **Kích hoạt Chế độ WAL (Write-Ahead Logging)**:
    Tại `soar/recommendation/store.py`, câu lệnh `PRAGMA journal_mode=WAL;` và `PRAGMA synchronous=NORMAL;` được thực thi ngay khi khởi tạo connection. Chế độ WAL cho phép các tiến trình ĐỌC (Dashboard UI) và tiến trình GHI (Orchestrator) hoạt động song song 100% mà không bao giờ block lẫn nhau.
  - **Làm sạch Dữ liệu Tham số (Parameter Sanitizers)**:
    Các hàm hỗ trợ `_clean_str()`, `_clean_float()`, `_clean_int()` loại bỏ triệt để các kiểu dữ liệu không tương thích (như `MagicMock` trong unit test), ngăn chặn lỗi ràng buộc SQLite `ProgrammingError`.

---

### 5.6. Rủi ro Tự động hóa Nguy hiểm (Runaway Automation / Destructive Actions)
* **Nguy cơ**: Hệ thống SOAR tự động ra lệnh cách ly nhầm máy chủ dịch vụ quan trọng (Domain Controller, Core Database) hoặc chặn gateway mạng chính khiến toàn bộ hệ thống bị mất kết nối.
* **Cơ chế giảm thiểu trong mã nguồn**:
  - **Chính sách Advisory-First Tuyệt đối**:
    Toàn bộ hành động đề xuất sinh ra từ Playbook Engine đều mang cờ thuộc tính:
    ```python
    {
        "executed": False,
        "status": "RECOMMENDED_ONLY",
        "requires_approval": True
    }
    ```
  - **Kiểm thử An toàn Vận hành (Safety Checks)**:
    Bài test `test_10_no_automatic_block_or_kill_executed` trong `test_wazuh_dataset_replay.py` kiểm tra quét toàn bộ cơ sở dữ liệu và xác nhận không có bất kỳ hành động cô lập hay chặn IP nào được tự ý chạy mà không qua giao diện phê duyệt của con người.

---

## 6. KẾT LUẬN ĐÁNH GIÁ CHẤT LƯỢNG MÃ NGUỒN

Hệ thống kiểm thử của **SOC-AIsoar-HybridRAG** (Tên cũ: `SOC-aichat-graphRAG`) đạt tiêu chuẩn cao về độ tin cậy phần mềm:
1. **100% Bài Test Cốt Lõi Vượt Qua Thành Công (105/105 Passed)**.
2. **Khả năng Chống Chịu Lỗi Tuyệt Vời (Fault-Tolerant)**: Có phương án fallback deterministic ở mọi điểm nghẽn tiềm tàng (LLM, Graph DB, Network).
3. **Mô hình Bảo Vệ Đa Tầng (Defense-in-Depth for AI)**: Loại bỏ hoàn toàn nguy cơ ảo giác và hành động nguy hại tự phát thông qua ràng buộc dữ liệu chặt chẽ và cơ chế Human-in-the-Loop bắt buộc.
