# 🧠 THIẾT KẾ PHÂN TÍCH VIÊN AI (AI ANALYST SUBSYSTEM DESIGN)
## Dự án: SOC – AI-SOAR-HybridRAG
**Lược đồ cốt lõi**: 17-Field Structured Grounded AnalystResult

---

## 1. MỤC TIÊU & CHÍNH SÁCH CHỐNG ẢO GIÁC (ANTI-HALLUCINATION)

Trong lĩnh vực an ninh mạng và SOC, ảo giác của mô hình AI (LLM Hallucination) có thể dẫn tới hậu quả tai hại. AI Analyst trong hệ thống tuân thủ nghiêm ngặt các nguyên tắc:
1. **Neo giữ Bằng chứng (Evidence Grounding)**: AI Analyst chỉ được phép suy luận dựa trên dữ liệu sự kiện (`NormalizedAlert`) và ngữ cảnh thu thập được từ Hybrid RAG. Mọi nhận định đều phải có chứng cứ thực tế đính kèm.
2. **Không bịa đặt định danh**: Tuyệt đối không sinh ngẫu nhiên CVE, IOC, kỹ thuật MITRE ATT&CK hoặc tên quy tắc nếu không có trong ngữ cảnh truy xuất.
3. **Kiểm soát Prompt Injection**: Dữ liệu thô từ người dùng hoặc payload URL được làm sạch và đóng gói an toàn (Sanitization) trước khi đưa vào prompt của LLM.

---

## 2. LƯỢC ĐỒ 17 TRƯỜNG CHUẨN (`AnalystResult`)

Mọi kết quả phân tích từ AI Analyst (dù được sinh ra từ Google Gemini hay bộ suy luận tất định Deterministic Fallback) đều phải tuân thủ đúng 17 trường bắt buộc:

| STT | Tên trường | Kiểu dữ liệu | Ý nghĩa kỹ thuật |
| :---: | :--- | :---: | :--- |
| **01** | `alert_summary` | `str` | Tóm tắt ngắn gọn sự cố dựa trên rule Wazuh và payload ghi nhận. |
| **02** | `severity_assessment` | `dict` | Đánh giá mức độ nghiêm trọng gồm `level`, `rationale` và `confidence`. |
| **03** | `observations` | `list` | Các sự kiện và dữ kiện quan sát được từ log telemetry. |
| **04** | `inferences` | `list` | Các suy luận logic về hành vi và mục đích của kẻ tấn công. |
| **05** | `recommendations` | `list` | Danh sách khuyến nghị hành động khắc phục cụ thể. |
| **06** | `uncertainties` | `list` | Các điểm còn nghi vấn cần trực ban con người thẩm định thêm. |
| **07** | `missing_information` | `list` | Các dữ liệu còn thiếu cần điều tra bổ sung (ví dụ: log access đầy đủ). |
| **08** | `limitations` | `list` | Giới hạn kỹ thuật của phạm vi quan sát hiện tại. |
| **09** | `model_metadata` | `dict` | Thông tin mô hình AI (`provider`, `model`, `latency_ms`). |
| **10** | `classification` | `str` | Phân loại sự cố (`SECURITY_INCIDENT`, `POLICY_VIOLATION`, `FALSE_POSITIVE`). |
| **11** | `attack_type` | `str` | Loại tấn công (`sql_injection`, `xss`, `path_traversal`, `brute_force`, v.v.). |
| **12** | `mitre_techniques` | `list[str]` | Danh sách mã kỹ thuật MITRE ATT&CK (ví dụ: `["T1190", "T1059"]`). |
| **13** | `reasoning` | `str` | Lập luận logic chi tiết neo giữ bằng chứng giải thích cho quyết định. |
| **14** | `false_positive_assessment` | `dict` | Đánh giá khả năng cảnh báo giả (`is_likely_false_positive`, `rationale`). |
| **15** | `playbook_id` | `str` | Mã định danh Playbook WAF tương ứng (`WAF-001` đến `WAF-010`). |
| **16** | `analyst_notes` | `str` | Ghi chú điều tra chuyên sâu cho ca trực Level 1/Level 2. |
| **17** | `requires_human_review` | `bool` | Cờ bắt buộc con người phê duyệt (luôn đặt `True` cho sự cố nghiêm trọng). |
