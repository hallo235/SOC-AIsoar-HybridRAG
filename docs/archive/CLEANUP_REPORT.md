# CLEANUP & DEPRECATION REPORT

- **Dự án:** AI-SOAR SOC Platform (`SOC-aichat-graphRAG-`)
- **Giai đoạn thực hiện:** PHASE 2 – Tinh gọn Repository & Loại bỏ TheHive
- **Thời gian:** 2026-11-04
- **Kết quả kiểm thử:** 89 passed, 1 skipped (0 failures, 100% pass rate)

---

## 1. MỤC TIÊU VÀ PHẠM VI
Loại bỏ hoàn toàn các thành phần TheHive không còn sử dụng theo yêu cầu Master Prompt, thay thế bằng Native SOC Level 1 Incident & Case Management độc lập, tinh gọn các file rác/dead code, đồng thời bảo toàn 100% các thành phần cốt lõi của SOAR, Graph RAG và Streamlit Dashboard.

---

## 2. DANH SÁCH FILE VÀ MODULE ĐÃ XÓA

| STT | File / Đường dẫn | Lý do xóa | Đánh giá rủi ro |
|---|---|---|---|
| 1 | `soar/thehive_connector.py` | Thành phần TheHive API Client và Case Adapter ngoài lề, không còn sử dụng trong kiến trúc SOC độc lập. | Không rủi ro. Đã thay thế bằng `soar/case_management.py`. |
| 2 | `Untitled-1.ipynb` | File Jupyter Notebook nháp thử nghiệm kết nối Neo4j tạm thời, không phục vụ sản phẩm. | Không rủi ro. |

---

## 3. DANH SÁCH MODULE ĐƯỢC TẠO MỚI / THAY THẾ

### `soar/case_management.py` (Mới)
- **Mục đích:** Xây dựng hệ thống quản lý hồ sơ sự cố (Incident Case Management) nội bộ độc lập, chuẩn hóa dành riêng cho SOC Level 1 Analyst.
- **Tính năng chính:**
  - Tự động trích xuất các Observable / IOCs (Attacker IP, Target Host, Attack URI/Payload, Wazuh Detection Rule, MITRE ATT&CK Techniques).
  - Khởi tạo bộ 6 nhiệm vụ điều tra chuẩn SOC Level 1 (`TSK-01` đến `TSK-06`).
  - Gán nhãn TLP/PAP, mức độ nghiêm trọng và trạng thái hồ sơ.
  - Cung cấp `SOC1CaseResult` và singleton `SOC1CaseManager`.

---

## 4. DANH SÁCH FILE ĐÃ CHỈNH SỬA VÀ REFACTOR

### 1. `soar/orchestrator.py`
- Gỡ bỏ import `TheHiveConnector` từ `thehive_connector.py`.
- Tích hợp `SOC1CaseManager` vào quy trình điều phối chính (`SOAROrchestrator`).
- Bổ sung trường `case_result` trên `OrchestrationResult`, đồng thời duy trì thuộc tính ánh xạ tương thích ngược.
- Chuyển toàn bộ luồng tạo Case sang Native SOC L1 Case Engine.

### 2. `soar/rule_engine.py`
- Bổ sung `case_template` làm trường chuẩn hóa của `RuleDecision`, duy trì `thehive_case_template` như một alias đồng bộ tự động để bảo đảm an toàn cho các module tiêu thụ.

### 3. `soar/__init__.py`
- Thay thế export TheHive bằng `SOC1CaseManager` và `SOC1CaseResult`.

### 4. `soc_dashboard/server.py`
- Cập nhật endpoint `/api/health`: Chuyển định danh từ `"thehive": "mock_first"` sang `"case_management": "native_soc1"`, phản ánh chính xác kiến trúc nội bộ.

### 5. `tests/test_soar_orchestrator_pipeline.py`
- Chuyển đổi test kiểm thử từ `test_thehive_connector_mock_creates_deterministic_ids` sang `test_soc1_case_manager_creates_deterministic_ids`.
- Kiểm chứng khả năng sinh Case ID, Observables, và Task list của Native Case Manager.

### 6. `pytest.ini`
- Tạo mới file cấu hình pytest với `pythonpath = .` và `testpaths = tests`, đảm bảo mọi lệnh pytest đều chạy mượt mà không gặp lỗi import đường dẫn.

---

## 5. CÁC THÀNH PHẦN ĐƯỢC GIỮ LẠI BẢO TOÀN
- Toàn bộ Hybrid Graph RAG (`graph_rag.py`, `base_rag.py`, Neo4j AuraDB integration, ChromaDB).
- Streamlit UIs (`app.py`, `soc_ui.py`).
- SOAR Ingestion, Normalization, Deduplication (`ingestion.py`, `normalizer.py`, `dataset_loader.py`).
- State Machine & Audit Trail (`workflow.py`, `audit.py`).
- Human Approval Store (`approval_store.py`).
- SQLite Persistence Store (`soar/recommendation/store.py`).
- Real Wazuh Datasets (`datatest.zip`).

---

## 6. KẾT QUẢ KIỂM THỬ HỒI QUY
```
================== 89 passed, 1 skipped, 1 warning in 6.86s ===================
```
Không có lỗi hồi quy phát sinh.
