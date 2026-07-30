# BÁO CÁO ĐÁNH GIÁ & ĐỐI CHỨNG CHẤT LƯỢNG RAG VS HYBRID GRAPH RAG
Thời gian thực hiện: 2026-07-16 18:17:55
Mô hình chấm điểm khách quan: Gemini 3.5 Flash (Temperature: 0.0)

## Đánh giá Kịch bản số 1
### Câu hỏi: WFP Event ID 5156 có ý nghĩa bảo mật như thế nào?

| Tiêu chí | Điểm RAG Truyền Thống | Điểm Hybrid Graph RAG |
| :--- | :---: | :---: |
| 1. Tính chính xác thực tế (/10) | 0/10 | 10/10 |
| 2. Tính đầy đủ (/10) | 0/10 | 10/10 |
| 3. Tính rõ ràng & Khuyến nghị (/10) | 0/10 | 10/10 |
| **ĐIỂM TRUNG BÌNH** | **0.0** | **10.0** |

**Nhận xét lý do chấm điểm:**
- *Đối với RAG Truyền Thống:* Hệ thống gặp lỗi kỹ thuật nghiêm trọng trong quá trình nhúng dữ liệu (Error embedding content - 404 NOT_FOUND), dẫn đến việc không thể truy xuất tài liệu và không đưa ra được bất kỳ câu trả lời nào cho người dùng. Do đó, tất cả các tiêu chí đều nhận điểm 0.
- *Đối với Hybrid Graph RAG:* 
  - **Tính chính xác thực tế (10/10):** Câu trả lời định nghĩa hoàn toàn chính xác về WFP Event ID 5156. Các thông tin log thực tế từ máy `WORKSTATION5` (IP nguồn, IP đích Azure `168.63.129.16`, các tiến trình `windowsazureguestagent.exe` và `waappagent.exe`) được truy xuất chính xác và giải thích đúng bản chất kỹ thuật (hoạt động an toàn của Azure VM Agent).
  - **Tính đầy đủ (10/10):** Đáp ứng xuất sắc cả hai khía cạnh: giải thích chi tiết lý thuyết bảo mật của Event ID 5156 (giám sát thời gian thực, ánh xạ PID-to-Network, phát hiện bất thường) và đối chiếu trực tiếp với bằng chứng thực tế từ cơ sở dữ liệu đồ thị (Graph Context).
  - **Tính rõ ràng & Khuyến nghị (10/10):** Báo cáo được trình bày vô cùng chuyên nghiệp dưới góc nhìn của một SOC Analyst. Bố cục rõ ràng, mạch lạc. Các khuyến nghị đưa ra rất thực tế và có giá trị cao cho quản trị viên hệ thống (thiết lập whitelist giảm nhiễu, giám sát tính toàn vẹn tiến trình, cấu hình cảnh báo).

## Đánh giá Kịch bản số 2
### Câu hỏi: Tiến trình nào đang kết nối mạng (Network Connection) trên máy WORKSTATION5?

| Tiêu chí | Điểm RAG Truyền Thống | Điểm Hybrid Graph RAG |
| :--- | :---: | :---: |
| 1. Tính chính xác thực tế (/10) | 0/10 | 10/10 |
| 2. Tính đầy đủ (/10) | 0/10 | 10/10 |
| 3. Tính rõ ràng & Khuyến nghị (/10) | 0/10 | 10/10 |
| **ĐIỂM TRUNG BÌNH** | **0.0** | **10.0** |

**Nhận xét lý do chấm điểm:**
- *Đối với RAG Truyền Thống:* Hệ thống gặp lỗi kỹ thuật nghiêm trọng trong quá trình embedding dữ liệu (`404 NOT_FOUND` cho model `text-embedding-004`), dẫn đến việc không thể truy xuất tài liệu và hoàn toàn không đưa ra được câu trả lời nào cho người dùng. Do đó, nhận điểm 0 ở tất cả các tiêu chí.
- *Đối với Hybrid Graph RAG:* Câu trả lời đạt điểm tối đa nhờ sự xuất sắc trong cả 3 khía cạnh:
  1. **Tính chính xác thực tế:** Truy xuất chính xác các thông tin log thực tế từ cơ sở dữ liệu đồ thị (Neo4j) trên máy WORKSTATION5, bao gồm tên tiến trình (`windowsazureguestagent.exe`, `waappagent.exe`), PID cụ thể (`3428`, `3304`) và đường dẫn thư mục hoạt động chi tiết.
  2. **Tính đầy đủ:** Kết hợp hoàn hảo giữa dữ liệu thực tế (log tiến trình) và kiến thức lý thuyết chuyên môn (giải thích về cơ chế hoạt động của Azure VM Agent, địa chỉ IP đặc biệt `168.63.129.16` và các cổng dịch vụ liên quan).
  3. **Tính rõ ràng & Khuyến nghị:** Báo cáo được trình bày vô cùng chuyên nghiệp dưới dạng báo cáo của Chuyên gia SOC (SOC Analyst), phân loại mức độ nguy hiểm rõ ràng (Bình thường/Thấp) và đưa ra các khuyến nghị hành động rất thực tế, có tính bảo mật cao cho quản trị viên hệ thống.

## Đánh giá Kịch bản số 3
### Câu hỏi: Tiến trình windowsazureguestagent.exe đã thực hiện kết nối tới địa chỉ IP nào?

| Tiêu chí | Điểm RAG Truyền Thống | Điểm Hybrid Graph RAG |
| :--- | :---: | :---: |
| 1. Tính chính xác thực tế (/10) | 0/10 | 10/10 |
| 2. Tính đầy đủ (/10) | 0/10 | 10/10 |
| 3. Tính rõ ràng & Khuyến nghị (/10) | 0/10 | 10/10 |
| **ĐIỂM TRUNG BÌNH** | **0.0** | **10.0** |

**Nhận xét lý do chấm điểm:**
- *Đối với RAG Truyền Thống:* Hệ thống gặp lỗi kỹ thuật nghiêm trọng liên quan đến Embedding Model (`404 NOT_FOUND`), không thể truy xuất tài liệu và không đưa ra được bất kỳ câu trả lời nào cho người dùng. Do đó nhận điểm 0 ở tất cả các tiêu chí.
- *Đối với Hybrid Graph RAG:* 
  - **Tính chính xác:** Trả lời chính xác địa chỉ IP kết nối thực tế là `168.63.129.16` (đây là IP dịch vụ ảo chuẩn của Microsoft Azure).
  - **Tính đầy đủ:** Kết hợp xuất sắc giữa dữ liệu log thực tế (IP, tiến trình) và tri thức lý thuyết chuyên sâu về an toàn thông tin (giải thích cơ chế hoạt động của Azure Guest Agent, vai trò của IP `168.63.129.16` như Heartbeat, DHCP, IMDS).
  - **Tính rõ ràng & Khuyến nghị:** Báo cáo được trình bày vô cùng chuyên nghiệp theo chuẩn SOC Analyst. Đưa ra các khuyến nghị rất thực tế và quan trọng cho quản trị viên (không chặn IP này để tránh lỗi hệ thống, cấu hình whitelist, và kiểm tra chữ ký số để phòng ngừa giả mạo).

## Đánh giá Kịch bản số 4
### Câu hỏi: Có hành vi kết nối mạng nào đáng ngờ xảy ra trên hệ thống WORKSTATION5 không?

| Tiêu chí | Điểm RAG Truyền Thống | Điểm Hybrid Graph RAG |
| :--- | :---: | :---: |
| 1. Tính chính xác thực tế (/10) | 0/10 | 10/10 |
| 2. Tính đầy đủ (/10) | 0/10 | 10/10 |
| 3. Tính rõ ràng & Khuyến nghị (/10) | 0/10 | 10/10 |
| **ĐIỂM TRUNG BÌNH** | **0.0/10** | **10.0/10** |

**Nhận xét lý do chấm điểm:**
- *Đối với RAG Truyền Thống:* Hệ thống gặp lỗi kỹ thuật nghiêm trọng trong quá trình nhúng dữ liệu (Error embedding content - 404 NOT_FOUND), dẫn đến việc không thể truy xuất tài liệu và không đưa ra được bất kỳ câu trả lời nào cho người dùng. Do đó, nhận điểm 0 ở tất cả các tiêu chí.
- *Đối với Hybrid Graph RAG:* 
  - **Tính chính xác:** Xuất sắc. Hệ thống đã truy xuất chính xác các thông tin log thực tế từ cơ sở dữ liệu đồ thị (Neo4j) liên quan đến WORKSTATION5 bao gồm: tên tiến trình (`windowsazureguestagent.exe`, `waappagent.exe`), PID cụ thể, IP đích (`168.63.129.16`), cổng kết nối (80) và hướng kết nối.
  - **Tính đầy đủ:** Rất tốt. Câu trả lời kết hợp hoàn hảo giữa dữ liệu thực tế (bằng chứng log) và tri thức chuyên môn về an toàn thông tin (giải thích về IP ảo "Wire Server IP" của Azure và vai trò của các tiến trình hệ thống).
  - **Tính rõ ràng & Khuyến nghị:** Trình bày chuyên nghiệp theo phong cách của một SOC Analyst, cấu trúc rõ ràng, mạch lạc. Đưa ra các khuyến nghị xử lý rất thực tế và phù hợp cho quản trị viên (Whitelisting, kiểm tra chữ ký số để tránh giả mạo, giám sát cổng).

