# ADR-005: Quản trị Phản ứng Sự cố Có Con người Giám sát (Human-in-the-Loop Governance)

## Trạng thái: ĐÃ PHÊ DUYỆT (ACCEPTED)
**Ngày quyết định**: 2026-11-07  
**Bối cảnh**: Tự động hóa phản ứng an ninh mạng (Automated SOAR) tiềm ẩn rủi ro phá hủy nghiêm trọng nếu mô hình AI bị ảo giác (hallucination) hoặc rule nhận diện nhầm lưu lượng hợp lệ (False Positive), dẫn đến việc tự động chặn nhầm IP khách hàng, ngắt kết nối máy chủ database hoặc tắt tiến trình hệ điều hành trọng yếu.

## Quyết định
1. **Chính sách Khuyến nghị An toàn Bắt buộc (Advisory-First Policy)**:
   - Toàn bộ 10 Playbooks WAF và SOAR Actions mặc định chạy ở chế độ `status: RECOMMENDED_ONLY` với cờ `executed: false`.
   - Hệ thống tuyệt đối không thực thi các hành động can thiệp thật (Block IP, Isolate Host, Kill Process, Firewall Drop) nếu chưa có phê duyệt chính thức từ người có thẩm quyền.
2. **Quy trình Phân quyền 6 Bước Độc lập (Separation of Response Duties)**:
   - `1. AI Recommendation`: AI đề xuất phương án dựa trên bằng chứng tri thức.
   - `2. Analyst Review`: Chuyên viên L1/L2 thẩm định tính xác thực.
   - `3. Approval Request`: Tạo yêu cầu phê duyệt có mã định danh `appr-<hash>`.
   - `4. Approval Decision`: Người có quyền `response.approve` ra quyết định (Chấp thuận / Từ chối).
   - `5. Authorized Execution`: Quyền `response.execute` chỉ dành riêng cho chức năng thực thi có kiểm soát.
   - `6. Immutable Audit Trail`: Mọi quyết định duyệt/từ chối đều được ghi nhận vĩnh viễn với chữ ký SHA-256 kèm tên người duyệt và lý do.
3. **Phân tách quyền hạn chặt chẽ**:
   - Vai trò `SOC Analyst L1` chỉ có quyền `response.recommend` và `response.request_approval`.
   - Quyền `response.approve` và `response.reject` yêu cầu tối thiểu vai trò `SOC Analyst L2` hoặc `SOC Admin`.
   - Quyền `response.execute` được khóa an toàn và tách biệt khỏi quyền quản trị `Super Admin`.

## Hệ quả
* **Tích cực**: Loại bỏ hoàn toàn nguy cơ mất an toàn vận hành (Runaway Automation), đảm bảo tính giải trình pháp lý và tuân thủ tiêu chuẩn an toàn an ninh mạng quốc tế.
* **Tiêu cực**: Độ trễ ngăn chặn phụ thuộc vào thời gian phản hồi của trực ban con người (Human SLA).
