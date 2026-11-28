# NHẬT KÝ THAY ĐỔI TINH GỌN VÀ ĐỔI TÊN HỆ THỐNG (CLEANUP & RENAME CHANGELOG)
## DỰ ÁN: SOC-AIsoar-HybridRAG (TÊN CŨ: SOC-aichat-graphRAG)

---

> **Mã tài liệu**: `04_CLEANUP_CHANGELOG.md`  
> **Thời gian cập nhật**: 2026-11-05T07:28:00+07:00  
> **Phiên bản mới**: `2.1.0-clean`  
> **Tác giả**: Senior SOAR Architect & Security Automation Engineer  

---

## 1. TỔNG QUAN CÁC THAY ĐỔI LỚN (MAJOR HIGHLIGHTS)

1. **Đổi tên Dự án Toàn diện**:
   - Tên cũ: `SOC-aichat-graphRAG` (hoặc `SOC-aichat-graphRAG-`)
   - Tên mới chính thức: **`SOC-AIsoar-HybridRAG`**
   - Đã cập nhật trên giao diện Streamlit UI (`soc_ui.py`, `app.py`), bảng điều khiển Starlette (`index.html`, `soc1.html`, `soc_config.html`), mẫu cấu hình (`.env.example`), và hệ thống tài liệu kỹ thuật.

2. **Dọn dẹp và Loại bỏ 5 Thành phần Rác (Unused Items Removed)**:
   - Xóa bỏ `unzip_and_inspect.py` (Script xem thử 2 dòng log từ giai đoạn đầu, không còn sử dụng).
   - Xóa bỏ `ingest_logs.py` (Script cũ trùng lặp, bị thay thế hoàn toàn bởi `ingest_all_logs.py`).
   - Xóa bỏ 2 tệp bản sao lưu database: `data/recommendations.db.bak` và `data/recommendations.db.pending_bak`.
   - Xóa bỏ thư mục trống `blobs/`.

3. **Tổ chức Chuẩn hóa Cấu trúc Mã nguồn (Codebase Restructuring)**:
   - Di chuyển 6 script tiện ích dòng lệnh độc lập từ thư mục gốc vào thư mục chuyên biệt `scripts/`:
     + `scripts/check_nodes.py`: Tiện ích kiểm tra số lượng Node & Relationship trên Neo4j.
     + `scripts/evaluate.py`: Bộ benchmark LLM-as-a-judge so sánh chất lượng Base RAG vs Hybrid Graph RAG.
     + `scripts/ingest_all_logs.py`: Tiện ích tự động giải nén và nạp Event 5156/5158 vào Neo4j.
     + `scripts/ingest_all_datasets_and_yaml.py`: Tiện ích nạp tổng quát tập log Security-Datasets lên Neo4j.
     + `scripts/ingest_cyber_knowledge.py`: Tiện ích bóc tách 104 kịch bản Atomic Red Team vào Neo4j.
     + `scripts/ingest_knowledge.py`: Tiện ích nhúng tài liệu tri thức WFP & ATT&CK vào ChromaDB.
   - Cập nhật cơ chế tìm kiếm đường dẫn tuyệt đối động (`Path(__file__).resolve().parent.parent`) trong 6 script trên để có thể thực thi độc lập từ thư mục gốc hoặc từ bên trong `scripts/`.

4. **Nâng cấp Cơ chế Căn chỉnh Playbook (Playbook ID Alignment)**:
   - Cập nhật hàm `AIAnalyst._build_result` trong `soar/ai_analyst.py`: Tự động đối chiếu và căn chỉnh `playbook_id` với `PlaybookEngine.select_playbook(alert)`, loại trừ triệt để trường hợp LLM trả về mã playbook mặc định `WAF-001` khi phân tích tấn công XSS hoặc các loại tấn công khác.

5. **Kiểm thử Hồi quy Toàn diện (Zero Regression)**:
   - 105 bài kiểm thử tự động vượt qua xuất sắc (`105 Passed`, `1 Skipped`, `0 Failed`).
   - Cổng Ingestion Starlette Server (:8765) và Streamlit Console (:8501) hoạt động ổn định 100%.

---

## 2. NHẬT KÝ CHI TIẾT TỪNG TỆP TIN

### 2.1. Tệp tin đã chỉnh sửa (Modified Files)
* `soc_ui.py`:
  - Dòng 43: Đổi `page_title="SOC Level 1 Console | AI-SOAR GraphRAG"` -> `page_title="SOC Level 1 Console | SOC-AIsoar-HybridRAG"`.
  - Dòng 157: Đổi tiêu đề H1 thành `<h1>🛡️ SOC-AIsoar-HybridRAG | SOC Level 1 Incident Response & Hybrid RAG Console</h1>`.
* `app.py`:
  - Dòng 326: Đổi `page_title="SOC SOAR HybridRAG"` -> `page_title="SOC-AIsoar-HybridRAG"`.
  - Dòng 328: Đổi tiêu đề H1 thành `st.title("🛡️ SOC-AIsoar-HybridRAG - Hệ Thống Điều Tra Sự Cố An Toàn Thông Tin")`.
* `soc_dashboard/web/index.html`:
  - Dòng 7: Cập nhật `<title>SOC-AIsoar-HybridRAG | Security Operations Platform</title>`.
  - Dòng 12, 14: Cập nhật thương hiệu hiển thị thành `SOC-AIsoar-HybridRAG`.
  - Dòng 149: Cập nhật footer `SIGNAL DESK / SOC-AIsoar-HybridRAG`.
* `soc_dashboard/web/soc1.html`:
  - Dòng 6: Cập nhật `<title>SOC-AIsoar-HybridRAG | SOC1 Analyst Board</title>`.
  - Dòng 212: Cập nhật thương hiệu hiển thị `SOC-AIsoar-HybridRAG`.
* `soc_dashboard/web/soc_config.html`:
  - Dòng 85: Cập nhật thương hiệu hiển thị `SOC-AIsoar-HybridRAG`.
* `.env.example`:
  - Dòng 2: Cập nhật tiêu đề mẫu cấu hình `SOC-AIsoar-HybridRAG`.
* `soar/ai_analyst.py`:
  - Căn chỉnh `pb_id` với `playbook_engine.select_playbook(alert)` ngăn ngừa hallucination.
* `docs/REPORTS/*.md`:
  - Cập nhật định danh dự án thành `SOC-AIsoar-HybridRAG` trên toàn bộ 12 tài liệu kỹ thuật.

### 2.2. Tệp tin đã di chuyển (Moved Files)
* `check_nodes.py` -> `scripts/check_nodes.py`
* `evaluate.py` -> `scripts/evaluate.py`
* `ingest_all_logs.py` -> `scripts/ingest_all_logs.py`
* `ingest_all_datasets_and_yaml.py` -> `scripts/ingest_all_datasets_and_yaml.py`
* `ingest_cyber_knowledge.py` -> `scripts/ingest_cyber_knowledge.py`
* `ingest_knowledge.py` -> `scripts/ingest_knowledge.py`

### 2.3. Tệp tin và Thư mục đã xóa bỏ (Deleted Files & Folders)
* `unzip_and_inspect.py`: Đã xóa.
* `ingest_logs.py`: Đã xóa.
* `data/recommendations.db.bak`: Đã xóa.
* `data/recommendations.db.pending_bak`: Đã xóa.
* `blobs/`: Đã xóa thư mục rỗng.

### 2.4. Tệp tin tài liệu mới tạo lập (New Reports Created)
* `docs/REPORTS/01_PRE_CLEANUP_AUDIT.md`: Báo cáo kiểm toán phân loại trước dọn dẹp.
* `docs/REPORTS/02_DEPENDENCY_AUDIT.md`: Báo cáo rà soát phụ thuộc 14 packages.
* `docs/REPORTS/03_POST_CLEANUP_TEST_REPORT.md`: Báo cáo kiểm thử hồi quy 106 tests.
* `docs/REPORTS/04_CLEANUP_CHANGELOG.md`: Nhật ký thay đổi này.
* `docs/REPORTS/CLEANUP_EXECUTION_CHECKPOINT.md`: Checkpoint trạng thái thực thi.

---

## 3. TÌNH TRẠNG CHỨC NĂNG HỆ THỐNG SAU TINH GỌN

| Nhóm chức năng | Trạng thái kỹ thuật | Ghi chú bảo toàn |
| :--- | :---: | :--- |
| **SOAR Core Engine** | `100% OPERATIONAL` | Đầy đủ Ingestion, Normalization, SHA-256 Dedup, Orchestrator, Case Manager, Audit. |
| **Hybrid Graph RAG** | `100% OPERATIONAL` | Neo4j live traversal, Gemini Cypher generator, ChromaDB semantic vector store, Local KB fallback. |
| **AI Analyst Agent** | `100% OPERATIONAL` | Lược đồ 17 trường chuẩn xác, phòng chống ảo giác, fallback tất định khi API lỗi. |
| **10 WAF Playbooks** | `100% OPERATIONAL` | 10 tệp YAML chuẩn 16 mục (`WAF-001` đến `WAF-010`), thực thi DAG advisory an toàn. |
| **SOC Level 1 Dashboard** | `100% OPERATIONAL` | Dual console: Streamlit UI (:8501) và Starlette Webhook/WebSocket Board (:8765). |

---

## 4. KẾT LUẬN

Nền tảng **SOC-AIsoar-HybridRAG** đã hoàn thành xuất sắc đợt tinh gọn kiến trúc, loại bỏ triệt để các mã nguồn thử nghiệm dư thừa, tổ chức lại cây thư mục chuẩn hóa và khẳng định chất lượng phần mềm thông qua 100% các bài kiểm tra hồi quy thành công.
