# KỊCH BẢN BẢO VỆ VÀ DEMO — SOC-AIsoar-HybridRAG

**Project:** SOC-AIsoar-HybridRAG · **Loại:** kịch bản thuyết trình (10–15 phút) và kịch bản demo ·
**Bản Word:** `docs/final_submission/Kich_Ban_Bao_Ve_Do_An.docx` · **Ngày lập:** 04/12/2026

> Môi trường demo mặc định: máy chủ demo cô lập (`bash scripts/demo/run_demo.sh`) với ba tài khoản cố định `admin`, `soc1`,
> `soc2` và dữ liệu mô phỏng. Kịch bản mặc định **không** thực thi Active Response thật. Mật khẩu nằm trong thư mục demo,
> không có trong Git. Nếu dùng máy chủ thật, chỉ trình chiếu dữ liệu, không bấm duyệt chặn.

## Chuẩn bị trước buổi bảo vệ

| Việc | Cách làm | Kiểm tra |
|---|---|---|
| Khởi động demo | `bash scripts/demo/run_demo.sh` | mở `http://127.0.0.1:8765` được |
| Mở 3 tab trình duyệt | tab 1 `soc1`, tab 2 `soc2`, tab 3 `admin` (mỗi tab đăng nhập riêng) | góc phải hiển thị đúng vai trò |
| Tài liệu dự phòng | bản PDF/Word báo cáo, ảnh chụp màn hình trong `docs/final_submission/figures/` | mở được không cần mạng |
| Gemini | nếu không có mạng hoặc hết hạn mức: hệ thống tự chuyển `AI_DEGRADED` | nói trước với hội đồng đây là hành vi thiết kế |

---

## PHẦN A — KỊCH BẢN THUYẾT TRÌNH (12 phần, khoảng 14 phút)

### A1. Mở đầu và giới thiệu đề tài — 1 phút

- **Lời thoại:** "Kính thưa hội đồng, em xin trình bày đề tài SOC-AIsoar-HybridRAG: tự động hoá vận hành trung tâm SOC bằng
  trí tuệ nhân tạo và truy xuất tăng cường lai. Hệ thống giúp chuyên viên SOC cấp 1 và cấp 2 phân loại, điều tra cảnh báo
  Wazuh nhanh hơn, nhưng không bao giờ tự ý ngăn chặn: mọi hành động đều cần hai người khác nhau phê duyệt."
- **Màn hình:** slide tiêu đề.
- **Nhấn mạnh:** "chỉ khuyến nghị" (advisory-only) và Four-Eyes.
- **Chuyển tiếp:** "Trước hết em xin nêu bài toán SOC mà đề tài giải quyết."

### A2. Bài toán SOC — 1 phút

- **Lời thoại:** "SOC nhận rất nhiều cảnh báo; phần lớn lặp lại hoặc dương tính giả. Chuyên viên phải đọc log, tra MITRE,
  đối chiếu playbook và quyết định chuyển cấp. Nếu dùng LLM trực tiếp thì nhanh nhưng dễ bịa IP, máy hoặc kỹ thuật tấn công,
  và LLM tuyệt đối không được tự ra lệnh chặn."
- **Màn hình:** slide bài toán (bốn yêu cầu: tiếp nhận tin cậy, phân loại nhất quán, điều tra có bằng chứng, ứng phó có
  kiểm soát).
- **Chuyển tiếp:** "Từ bốn yêu cầu đó, em thiết kế kiến trúc như sau."

### A3. Kiến trúc hệ thống — 1,5 phút

- **Lời thoại:** "Wazuh gửi cảnh báo qua webhook HTTPS có token và chữ ký HMAC. SOAR ghi bền vững vào hàng đợi PostgreSQL rồi
  mới xác nhận. Worker xử lý bằng luật, Hybrid RAG và Gemini, tạo khuyến nghị với executed=false, hồ sơ sự cố và đề xuất phê
  duyệt. Chuyên viên làm việc trên console theo vai trò, có trợ lý AI riêng cho từng vai trò."
- **Màn hình:** Hình 2.1 (kiến trúc triển khai).
- **Nhấn mạnh:** API và PostgreSQL chỉ nghe trên loopback; chỉ Nginx mở ra ngoài.
- **Chuyển tiếp:** "Về công nghệ cụ thể…"

### A4. Công nghệ — 1 phút

- **Lời thoại:** "Backend Python 3.13 với Starlette và Uvicorn; SQLAlchemy 2 và Alembic trên PostgreSQL; Hybrid RAG gồm BM25,
  ChromaDB và Neo4j; mô hình ngôn ngữ Google Gemini; giao diện JavaScript thuần; triển khai Ubuntu với Nginx và systemd;
  kết nối lab qua Tailscale."
- **Màn hình:** slide công nghệ.
- **Chuyển tiếp:** "Điểm cốt lõi đầu tiên là Hybrid RAG."

### A5. Hybrid RAG — 1,5 phút

- **Lời thoại:** "Câu hỏi an ninh thường chứa định danh chính xác như mã luật 942100 hay T1110, tìm kiếm vector xử lý kém nên
  em dùng BM25; tìm theo ngữ nghĩa dùng ChromaDB; quan hệ kỹ thuật – chiến thuật – công cụ dùng Neo4j. Bằng chứng được hợp nhất
  theo độ tin cậy nguồn: log trực tiếp và tri thức đã duyệt cao hơn tri thức chưa kiểm duyệt; đoạn nghi chèn lệnh bị cách ly."
- **Màn hình:** Hình 5.1.
- **Nhấn mạnh:** FACT / HYPOTHESIS / GAP và từ chối trả lời khi thiếu bằng chứng.
- **Chuyển tiếp:** "Bằng chứng đó được AI dùng như thế nào?"

### A6. AI Investigation — 1,5 phút

- **Lời thoại:** "Có hai đường dùng Gemini: AI Analyst phân tích từng cảnh báo, và Agent Core trả lời chuyên viên theo vai trò.
  Cả hai đi qua Grounding Guard: mọi IP, máy, người dùng, mã MITRE trong câu trả lời phải có trong bằng chứng đã kiểm chứng,
  nếu không thì câu trả lời bị loại và hệ thống dùng kết quả xác định. Khi Gemini lỗi 429 hay 503, hệ thống chuyển AI_DEGRADED
  nhưng không mất cảnh báo. AI không bao giờ chọn công cụ hay mục tiêu chặn."
- **Màn hình:** Hình 5.1, bảng G-4 (chương 11).
- **Nhấn mạnh:** trong lần chạy G-4, Guard phát hiện và chặn 1 khẳng định không có căn cứ; số "bỏ qua nguy hiểm" bằng 0.
- **Chuyển tiếp:** "Kết quả đó phục vụ quy trình L1 – L2."

### A7. SOC L1/L2 — 1,5 phút

- **Lời thoại:** "L1 xem cảnh báo, hỏi trợ lý, lưu đánh giá chấp nhận, sửa hay bác kết quả AI, rồi chuyển L2 kèm lý do. Máy chủ
  dựng lại gói chuyển giao từ dữ liệu đã lưu, không tin dữ liệu từ trình duyệt. L2 điều tra sâu, săn mối đe doạ, lập kế hoạch
  ứng phó và quyết định phê duyệt."
- **Màn hình:** Hình 7.1.
- **Chuyển tiếp:** "Đầu vào của tất cả là tích hợp Wazuh."

### A8. Tích hợp Wazuh — 1 phút

- **Lời thoại:** "Cảnh báo được lấy dấu vân tay gồm manager, agent, alert id, rule và thời gian. Ràng buộc UNIQUE trong
  PostgreSQL đảm bảo gửi trùng chỉ được ghi một lần. Worker dùng lease và fencing token nên worker chết giữa chừng không gây
  ghi đè. Luồng đẩy đã chạy thật với lab từ 28/11."
- **Màn hình:** Hình 4.1.
- **Chuyển tiếp:** "Phần quan trọng nhất về an toàn là phê duyệt."

### A9. Phê duyệt và bảo mật — 1,5 phút

- **Lời thoại:** "Four-Eyes được kiểm tra ở API và bằng ràng buộc CHECK trong cơ sở dữ liệu, nên dù có lỗi giao diện thì người
  yêu cầu cũng không tự duyệt được. Quyết định đầu tiên là cuối cùng. Phân quyền theo nguyên tắc tối thiểu và tách bạch nhiệm
  vụ: SOAR Developer không được phê duyệt ứng phó. Khi chủ dự án bật thực thi, L2 thấy trước kết quả của việc duyệt: chặn
  thật IP nào trên agent nào, hoặc chỉ ghi quyết định kèm lý do."
- **Màn hình:** ma trận quyền (chương 8), Hình 9.1.
- **Nhấn mạnh:** buổi diễn tập 03/12/2026: một lần chặn thật được đối tác xác nhận; xác nhận 651/652 chưa về SOAR.
- **Chuyển tiếp:** "Em xin demo."

### A10. Demo — 4 phút

Thực hiện Phần B, các bước B2–B13 rút gọn (ưu tiên B3, B6–B9, B11–B12).

### A11. Kết quả — 1 phút

- **Lời thoại:** "Bộ kiểm thử tự động 2039 bài đạt, không lỗi; cùng bộ đó chạy trên PostgreSQL thật cô lập cũng không có lỗi nào. Luồng Wazuh đẩy đã chạy
  thật. Một lần chặn thật qua Active Response đã được đối tác xác nhận. Đánh giá AI trên mười kịch bản tổng hợp cho độ chính xác
  1,0 với Gemini — đây là một lần chạy, không phải benchmark."
- **Màn hình:** bảng nghiệm thu (FINAL_ACCEPTANCE_MATRIX).
- **Chuyển tiếp:** "Em xin kết luận."

### A12. Kết luận — 0,5 phút

- **Lời thoại:** "Đề tài xây dựng được một nền tảng AI-SOAR có căn cứ, an toàn và kiểm chứng được. Hạn chế: kéo từ Indexer còn
  phụ thuộc đối tác, chưa đánh giá Gemini trên dữ liệu thật quy mô lớn, vòng xác nhận kết quả chặn chưa khép kín. Hướng phát
  triển là hoàn thiện vòng EDR, đánh giá live định kỳ và giám sát vận hành. Em xin cảm ơn hội đồng."

---

## PHẦN B — KỊCH BẢN DEMO (15 bước)

| # | Bước | Thao tác | Kết quả mong đợi | Dự phòng |
|---|---|---|---|---|
| B1 | Giới thiệu | mở console, nói ba vai trò | trang đăng nhập/console hiển thị | ảnh chụp màn hình |
| B2 | Dashboard | tab `soc1`: Tổng quan SOC | số cảnh báo mở, MTTA/MTTI đo được, độ sâu hàng đợi | Hình 10.x |
| B3 | Cảnh báo Wazuh mô phỏng | tab `admin`: tạo cảnh báo mô phỏng (quyền `telemetry.replay`) | cảnh báo mới gắn nhãn mô phỏng, không phải `live` | dùng cảnh báo demo có sẵn |
| B4 | Tiếp nhận | chỉ vào thông báo thời gian thực ở chuông | cảnh báo xuất hiện trong hàng đợi | làm mới trang |
| B5 | Hàng đợi/worker | `python -m soar queue inspect` (máy demo) hoặc thẻ "Độ sâu hàng đợi" | `pending 0`, `dead-letter 0` | giải thích bằng Hình 4.1 |
| B6 | AI Investigation | mở cảnh báo trong Khu điều tra | khung bằng chứng 4 lớp, khuyến nghị `executed: false` | — |
| B7 | Evidence/Grounding Guard | mở trợ lý L1: "triage cảnh báo này"; hỏi "sql injection là gì" | câu trả lời tách sự thật/giả thuyết; không có mã trích dẫn; nhãn cách hiểu câu hỏi | nếu `AI_DEGRADED`: chỉ rõ là hành vi thiết kế |
| B8 | L1 review | lưu đánh giá ACCEPTED/MODIFIED | hiển thị "đã lưu" | — |
| B9 | L1 handoff | "Chuyển L2" với lý do ≥ 10 ký tự | trạng thái "Đã chuyển L2"; chuông L2 báo "Chờ L2" | thử lý do ngắn để thấy bị từ chối |
| B10 | L2 investigation | tab `soc2`: mở ca; "Điều tra sâu", "Săn mối đe doạ" | trợ lý L2 trả dòng thời gian, giả thuyết săn, truy vấn | — |
| B11 | Response recommendation | xem "Kế hoạch ứng phó" và dòng preflight | ngăn chặn/loại bỏ/khôi phục/rollback; "Duyệt = chỉ ghi quyết định" (môi trường demo) | — |
| B12 | Four-Eyes | tab `soc1`: thử duyệt chính yêu cầu của mình (không có nút/403); tab `soc2`: Duyệt | `soc1` bị từ chối; `soc2` duyệt thành công | gọi API để thấy HTTP 403 |
| B13 | EDR dry-run | "Trạng thái EDR" → "Kiểm tra kết nối Wazuh" | demo: thực thi TẮT, Manager API "chưa bật"; chỉ đọc, không gửi lệnh | ảnh Hình 10.2 |
| B14 | Audit | tab `admin`: Kiểm toán & hoạt động | thấy đăng nhập, quyết định, chuyển giao | — |
| B15 | Kết luận | quay lại slide | — | — |

**Không làm trong demo mặc định:** bật `SOAR_EDR_LIVE_RESPONSE_ENABLED`, duyệt ca thật trên máy chủ thật, gửi cảnh báo tới
hệ thống đối tác.
