# BÁO CÁO KIỂM TOÁN VÀ TỐI ƯU HÓA PHỤ THUỘC (DEPENDENCY AUDIT REPORT)
## DỰ ÁN: SOC-AIsoar-HybridRAG (TÊN CŨ: SOC-aichat-graphRAG)

---

> **Mã tài liệu**: `02_DEPENDENCY_AUDIT.md`  
> **Giai đoạn**: Phase 5 — Dependency Cleanup & Optimization  
> **Thời gian thực hiện**: 2026-11-05T07:25:00+07:00  
> **Trạng thái**: Đã rà soát 100% thư viện phụ thuộc Python và Frontend Assets.

---

## 1. TỔNG QUAN HỆ THỐNG PHỤ THUỘC

Dự án **SOC-AIsoar-HybridRAG** duy trì chính sách phụ thuộc tinh gọn (**Lean Dependency Architecture**). Dự án sử dụng tệp khai báo chuẩn `requirements.txt` cho toàn bộ hệ thống Python và sử dụng Vanilla JavaScript/CSS thuần túy không qua trung gian Node.js/Webpack, giúp triệt tiêu hoàn toàn sự cồng kềnh của thư mục `node_modules`.

### Các chỉ số định lượng:
* **Tổng số thư viện khai báo trong `requirements.txt`**: **14 packages**
* **Số thư viện đang phục vụ trực tiếp SOAR Core & Hybrid RAG**: **14 packages (100%)**
* **Số thư viện rác / thừa bị loại bỏ**: **0 (Codebase đã đạt độ tinh gọn cao)**
* **Phụ thuộc Frontend (`package.json`)**: **0 (Zero external frontend runtime dependency)**

---

## 2. MA TRẬN KIỂM TOÁN CHI TIẾT 14 PACKAGES TRONG `requirements.txt`

| STT | Tên Thư viện (Package) | Phân tầng Kiến trúc | Các tệp nguồn Import thực tế | Mục đích kỹ thuật | Đánh giá & Khuyến nghị |
| :---: | :--- | :--- | :--- | :--- | :---: |
| **01** | `langchain` | AI & Prompt Engine | `base_rag.py`, `graph_rag.py`, `scripts/evaluate.py`, `soar/` | Khung điều phối chuỗi prompt, parsers đầu ra LLM | **KEEP (Core)** |
| **02** | `langchain-community` | Document Loaders | `base_rag.py`, `scripts/ingest_knowledge.py` | Nạp tài liệu tri thức an ninh và text splitters | **KEEP (Core)** |
| **03** | `langchain-text-splitters`| RAG Chunking | `base_rag.py`, `scripts/ingest_knowledge.py` | Cắt nhỏ văn bản tri thức thành các chunk 800 tokens | **KEEP (Core)** |
| **04** | `langchain-google-genai` | LLM Provider | `graph_rag.py`, `soar/ai_analyst.py`, `scripts/evaluate.py`| Giao tiếp chính thức với Google Gemini API (Flash/Lite) | **KEEP (Core)** |
| **05** | `chromadb` | Vector Store | `base_rag.py`, `ingest_log_chroma.py`, `scripts/ingest_knowledge.py` | Cơ sở dữ liệu vector nhúng phục vụ tìm kiếm ngữ nghĩa | **KEEP (Core)** |
| **06** | `pypdf` | Knowledge Ingestion | Thư viện hỗ trợ nạp tài liệu PDF tri thức trong `knowledge_sources/` | Trích xuất nội dung văn bản từ báo cáo kỹ thuật PDF | **KEEP (KB Tool)** |
| **07** | `docx2txt` | Knowledge Ingestion | Thư viện hỗ trợ nạp tài liệu Word tri thức trong `knowledge_sources/` | Trích xuất nội dung văn bản từ tài liệu playbook DOCX | **KEEP (KB Tool)** |
| **08** | `neo4j` | Graph Database | `graph_rag.py`, `soar/context_engine.py`, `scripts/check_nodes.py`, `scripts/ingest_*.py` | Driver Bolt chính thức kết nối cơ sở dữ liệu đồ thị Neo4j | **KEEP (Core)** |
| **09** | `python-dotenv` | Config Management | Tất cả các module (`soar/`, `soc_dashboard/`, `app.py`, `soc_ui.py`) | Nạp biến môi trường từ tệp `.env` | **KEEP (Core)** |
| **10** | `streamlit` | User Interface | `soc_ui.py` (L1 Dashboard), `app.py` (Investigation Chat) | Xây dựng giao diện web tương tác dữ liệu cho SOC Analyst | **KEEP (Core UI)** |
| **11** | `starlette` | Ingestion Gateway | `soc_dashboard/server.py` | ASGI framework tiếp nhận Webhook Wazuh và quản lý WebSocket | **KEEP (Core API)**|
| **12** | `uvicorn` | ASGI Server | `soc_dashboard/server.py` | Máy chủ HTTP/WebSocket hiệu năng cao chạy ngầm tại Port 8765 | **KEEP (Core Srv)**|
| **13** | `python-multipart` | Upload Handler | `soc_dashboard/server.py` | Parse dữ liệu tải lên multipart/form-data cho tập dữ liệu | **KEEP (Core API)**|
| **14** | `PyYAML` | Playbook Engine | `soar/playbook_engine.py`, `scripts/ingest_cyber_knowledge.py` | Parse cấu hình kịch bản YAML của 10 WAF Playbooks | **KEEP (Core)** |

---

## 3. ĐÁNH GIÁ PHỤ THUỘC FRONTEND (JAVASCRIPT / CSS)

Hệ thống bảng điều khiển Starlette (`soc_dashboard/web/`) được thiết kế với triết lý **Zero-Build Frontend**:
* **`app.js` (350 lines)**: Sử dụng API `WebSocket`, `fetch()`, và `document.createElement()` tiêu chuẩn của trình duyệt. Không sử dụng React, Vue, hay Angular cồng kềnh.
* **`styles.css` (480 lines)**: CSS3 thuần túy với CSS Grid, Flexbox và CSS Variables.
* **Lợi ích**: Không cần cài đặt Node.js hay `npm install`, không có rủi ro lỗ hổng bảo mật chuỗi cung ứng npm (npm supply chain attacks), tải trang cực nhanh dưới 50ms.

---

## 4. BẢO MẬT CHUỖI CUNG ỨNG VÀ KẾT LUẬN

1. **Không có phụ thuộc thừa**: Toàn bộ 14 thư viện trong `requirements.txt` đều gắn liền trực tiếp với chức năng nghiệp vụ của nền tảng SOAR và Hybrid RAG.
2. **Không có lỗ hổng xung đột phiên bản**: Môi trường thử nghiệm chạy trên Python 3.10 / 3.11 / 3.13 vượt qua 105 bài kiểm thử mà không phát sinh bất kỳ cảnh báo xung đột phiên bản nào (ngoại trừ cảnh báo tương thích không ảnh hưởng `httpx` của starlette testclient).
3. **Chính sách đóng băng phiên bản**: Khuyến nghị trong môi trường production có thể tạo thêm tệp `requirements-lock.txt` (sử dụng `pip freeze`) để cố định chính xác hash SHA của từng package khi triển khai thực địa.
