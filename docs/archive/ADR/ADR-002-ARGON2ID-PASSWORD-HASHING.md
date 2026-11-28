# ADR-002: Chuẩn Hóa Cơ chế Băm Mật khẩu bằng Thuật toán Argon2id

## Trạng thái: ĐÃ PHÊ DUYỆT (ACCEPTED)
**Ngày quyết định**: 2026-11-07  
**Bối cảnh**: Hệ thống bảo mật SOC cần cơ chế băm mật khẩu nội bộ mạnh mẽ, chống lại các hình thức tấn công dò vét (brute-force), tấn công từ điển và tấn công phần cứng GPU/ASIC/FPGA.

## Quyết định
1. **Áp dụng thuật toán Argon2id (RFC 9106)** làm chuẩn băm mật khẩu duy nhất cho mọi tài khoản người dùng:
   - Sử dụng thư viện `argon2-cffi`.
   - Cấu hình tham số khuyến nghị bảo mật OWASP:
     - Memory cost: $65536 \text{ KiB}$ (64 MB)
     - Time cost: 3 iterations
     - Parallelism: 4 lanes
     - Hash length: 32 bytes
     - Salt length: 16 bytes ngẫu nhiên bằng `os.urandom()`
2. **Tuyệt đối không lưu trữ plaintext password**: Mọi thao tác kiểm tra mật khẩu đều thông qua hàm `verify(hash, password)`.
3. **Phòng chống timing attack**: Sử dụng thuật toán so khớp thời gian không đổi (`hmac.compare_digest` hoặc bộ so sánh nội tại của Argon2).
4. **Cơ chế Fallback an toàn**: Nếu môi trường thiếu thư viện `argon2-cffi`, hỗ trợ fallback tương thích sang thuật toán `bcrypt` (độ dài vòng lặp 12) và ghi cảnh báo bảo mật.

## Hệ quả
* **Tích cực**:
  - Tuân thủ tiêu chuẩn an toàn thông tin cấp quân sự / doanh nghiệp cao nhất hiện nay.
  - Kháng cự triệt để các cuộc tấn công offline rainbow table và side-channel.
* **Tiêu cực**: Chi phí tính toán CPU/RAM cho mỗi lần hash tương đối cao; giải quyết bằng rate limiting để chống DoS tài nguyên CPU.
