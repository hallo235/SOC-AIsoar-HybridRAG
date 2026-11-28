# ADR-004: Thực thi Kiểm soát Truy cập Phía Máy chủ (Backend-Enforced Authorization)

## Trạng thái: ĐÃ PHÊ DUYỆT (ACCEPTED)
**Ngày quyết định**: 2026-11-07  
**Bối cảnh**: Hệ thống có 2 cổng giao tiếp người dùng: Giao diện Web trực quan Streamlit (`:8501`) và Máy chủ REST/WebSocket Starlette (`:8765`). Nếu chỉ ẩn/hiện nút bấm trên UI mà không kiểm tra tại backend, kẻ tấn công có thể bỏ qua giao diện và gửi trực tiếp HTTP request tới Starlette API.

## Quyết định
1. **Nguyên tắc "Không bao giờ tin tưởng Client" (Zero Trust Client Boundary)**:
   - Giao diện Streamlit chỉ đóng vai trò lọc hiển thị (UX/UI filtering).
   - Mọi API endpoint thay đổi trạng thái trong Starlette đều bắt buộc phải có Auth Guard middleware/dependency kiểm tra tính hợp lệ của Token và quyền hạn (Permissions) tương ứng.
2. **Cơ chế Token & Session**:
   - Sử dụng Session Token ngẫu nhiên mật mã 256-bit (`secrets.token_urlsafe(32)`).
   - Trong database chỉ lưu SHA-256 băm của Token (`token_hash`) để phòng trường hợp database dump bị rò rỉ.
   - Token được gửi qua Header `Authorization: Bearer <token>` hoặc Session Cookie an toàn (`HttpOnly`, `SameSite=Lax`).
   - Thời gian sống của Session:
     - Idle timeout: 30 phút không hoạt động.
     - Absolute timeout: 12 giờ kể từ khi đăng nhập.
3. **Phân tách Machine-to-Machine (M2M) Ingestion Webhook**:
   - Điểm tiếp nhận log Wazuh/WAF (`/api/webhook/wazuh`) có cơ chế xác thực riêng bằng Shared Secret Header (`X-SOC-Webhook-Key` hoặc `X-Wazuh-Signature`).
   - Tuyệt đối không dùng tài khoản cá nhân Analyst để xác thực Webhook tự động.
   - Đảm bảo luồng Ingestion không bị nghẽn hay gián đoạn khi hệ thống IAM người dùng thay đổi.

## Hệ quả
* **Tích cực**: Miễn nhiễm hoàn toàn trước các cuộc tấn công Broken Access Control (OWASP Top 10 A01:2021).
* **Tiêu cực**: Mọi lời gọi API từ Dashboard hoặc script kiểm thử đều cần truyền kèm Bearer token hợp lệ.
