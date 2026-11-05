# TÀI LIỆU VẬN HÀNH 10 WAF INCIDENT RESPONSE PLAYBOOKS

Hệ thống AI-SOAR được trang bị bộ 10 Playbook tiêu chuẩn xử lý sự cố bảo mật ứng dụng web và tường lửa WAF. Mọi Playbook đều tuân thủ kiến trúc DAG (Directed Acyclic Graph), chia làm 6 giai đoạn chuẩn NIST SP 800-61r2, hoạt động ở chế độ Khuyến nghị An toàn (**Advisory Only Mode**, `executed: false`) và có kế hoạch hoàn tác (**Rollback Procedure**).

---

## BẢNG DANH MỤC 10 WAF PLAYBOOKS

| Mã Playbook | Tên Playbook | Mức Độ | Kỹ Thuật MITRE ATT&CK | File Định Nghĩa |
|:---:|:---|:---:|:---:|:---|
| **WAF-001** | SQL Injection Incident Response | CRITICAL | T1190, T1059 | [`waf_001_sql_injection.yaml`](file:///d:/quang_nguyen_ptit/SOC-aichat-graphRAG-/playbooks/waf/waf_001_sql_injection.yaml) |
| **WAF-002** | Cross-Site Scripting (XSS) Response | HIGH | T1190, T1059.007 | [`waf_002_xss.yaml`](file:///d:/quang_nguyen_ptit/SOC-aichat-graphRAG-/playbooks/waf/waf_002_xss.yaml) |
| **WAF-003** | Remote Code Execution (RCE) Response | CRITICAL | T1190, T1059, T1203 | [`waf_003_rce.yaml`](file:///d:/quang_nguyen_ptit/SOC-aichat-graphRAG-/playbooks/waf/waf_003_rce.yaml) |
| **WAF-004** | Local File Inclusion (LFI) Response | HIGH | T1190, T1083, T1005 | [`waf_004_lfi.yaml`](file:///d:/quang_nguyen_ptit/SOC-aichat-graphRAG-/playbooks/waf/waf_004_lfi.yaml) |
| **WAF-005** | HTTP Flood / DDoS Mitigation | HIGH | T1498, T1499 | [`waf_005_http_flood.yaml`](file:///d:/quang_nguyen_ptit/SOC-aichat-graphRAG-/playbooks/waf/waf_005_http_flood.yaml) |
| **WAF-006** | Directory Traversal Response | HIGH | T1190, T1083 | [`waf_006_directory_traversal.yaml`](file:///d:/quang_nguyen_ptit/SOC-aichat-graphRAG-/playbooks/waf/waf_006_directory_traversal.yaml) |
| **WAF-007** | Malicious File Upload Containment | CRITICAL | T1190, T1505.003 | [`waf_007_file_upload.yaml`](file:///d:/quang_nguyen_ptit/SOC-aichat-graphRAG-/playbooks/waf/waf_007_file_upload.yaml) |
| **WAF-008** | Web Application Scanner Reconnaissance | MEDIUM | T1595, T1595.002 | [`waf_008_scanner_recon.yaml`](file:///d:/quang_nguyen_ptit/SOC-aichat-graphRAG-/playbooks/waf/waf_008_scanner_recon.yaml) |
| **WAF-009** | Web Authentication / Brute-force | HIGH | T1110, T1110.001 | [`waf_009_authentication_attack.yaml`](file:///d:/quang_nguyen_ptit/SOC-aichat-graphRAG-/playbooks/waf/waf_009_authentication_attack.yaml) |
| **WAF-010** | WAF Evasion Technique Response | HIGH | T1027, T1190 | [`waf_010_waf_evasion.yaml`](file:///d:/quang_nguyen_ptit/SOC-aichat-graphRAG-/playbooks/waf/waf_010_waf_evasion.yaml) |

---

## CHI TIẾT VẬN HÀNH TỪNG PLAYBOOK

```mermaid
flowchart TD
    Trigger["1. Trigger & Khớp Rule WAF"] --> Precheck["2. Pre-Checks & Thẩm Định Ngữ Cảnh"]
    Precheck --> Containment["3. Containment (Ngăn Chặn Advisory)"]
    Containment --> Approval{"Phê Duyệt Analyst?"}
    Approval -- Có --> ExecuteSim["Thực Thi Chặn Mô Phỏng"]
    Approval -- Không --> Dismiss["Hủy / Đánh Dấu FP"]
    ExecuteSim --> Eradication["4. Eradication (Triệt Tiêu Lỗ Hổng)"]
    Eradication --> Recovery["5. Recovery (Khôi Phục Dịch Vụ)"]
    Recovery --> Audit["6. Đóng Case & Audit Log"]
```

### 1. WAF-001: SQL Injection Incident Response
- **Mục tiêu:** Phát hiện, cô lập và khắc phục nỗ lực khai thác lỗ hổng tiêm mã SQL qua tham số HTTP GET/POST/Headers.
- **Điều kiện kích hoạt:**
  - Wazuh Rule IDs: `31103`, `100201`, `100220` (ModSecurity SQLi match).
  - Patterns: `union select`, `information_schema`, `' or '1'='1`, `waitfor delay`.
- **Hành động đề xuất (DAG Steps):**
  1. `STEP-01`: Kiểm tra HTTP Status Code (403 Forbidden vs 200 OK).
  2. `STEP-02`: Đề xuất áp dụng WAF IP ban tạm thời 3600 giây đối với Source IP.
  3. `STEP-03`: Tải dump query database để kiểm tra rò rỉ dữ liệu (Exfiltration check).
  4. `STEP-04`: Đề xuất vá tham số với Prepared Statements/Parameterized Queries.
- **Quy trình Hoàn tác (Rollback):** Hủy lệnh chặn IP trên firewall WAF (`ipset del`).

---

### 2. WAF-002: Cross-Site Scripting (XSS) Incident Response
- **Mục tiêu:** Ngăn chặn các kịch bản Stored XSS, Reflected XSS hoặc DOM-based XSS đánh cắp session cookie của người dùng.
- **Điều kiện kích hoạt:**
  - Wazuh Rule IDs: `31102`, `100202`.
  - Patterns: `<script>`, `javascript:`, `onerror=`, `onload=`, `document.cookie`.
- **Hành động đề xuất:**
  1. `STEP-01`: Định vị tham số bị chèn payload và phân tích URL request.
  2. `STEP-02`: Kiểm tra cookie flag (`HttpOnly`, `SameSite`, `Secure`).
  3. `STEP-03`: Kích hoạt bộ lọc HTML Entity Encoding tại reverse proxy.
  4. `STEP-04`: Vô hiệu hóa session của người dùng nếu nghi ngờ bị chiếm quyền điều khiển.

---

### 3. WAF-003: Remote Code Execution (RCE) Incident Response
- **Mục tiêu:** Ứng phó khẩn cấp cuộc tấn công thực thi lệnh hệ điều hành thông qua ứng dụng web.
- **Mức độ:** `CRITICAL` (Ưu tiên P1).
- **Điều kiện kích hoạt:**
  - Wazuh Rule IDs: `31104`, `100203`.
  - Patterns: `;cat /etc/passwd`, `|id`, `$(whoami)`, `powershell.exe -enc`, `cmd.exe /c`.
- **Hành động đề xuất:**
  1. `STEP-01`: Lập tức đề xuất cô lập máy chủ Web bị tấn công khỏi mạng nội bộ.
  2. `STEP-02`: Khóa IP tấn công trên toàn bộ edge gateway.
  3. `STEP-03`: Kiểm tra tiến trình con được sinh ra từ webserver (`nginx`, `apache`, `w3wp.exe`).
  4. `STEP-04`: Thu thập forensic dump bộ nhớ và filesystem timeline.

---

### 4. WAF-004: Local File Inclusion (LFI) Incident Response
- **Mục tiêu:** Ngăn chặn kẻ tấn công đọc các file cấu hình nhạy cảm và file hệ thống máy chủ.
- **Điều kiện kích hoạt:**
  - Wazuh Rule IDs: `31101`, `100204`.
  - Patterns: `../../etc/passwd`, `php://filter`, `php://input`, `win.ini`, `boot.ini`.
- **Hành động đề xuất:**
  1. `STEP-01`: Kiểm tra phản hồi HTTP response length (xác định có rò rỉ file hay không).
  2. `STEP-02`: Chặn truy cập tới file nhạy cảm bằng Nginx location deny.
  3. `STEP-03`: Cấu hình `open_basedir` hạn chế truy cập thư mục của PHP/App runtime.

---

### 5. WAF-005: HTTP Flood / DDoS Mitigation
- **Mục tiêu:** Duy trì tính sẵn sàng của hệ thống dịch vụ trước các đợt tấn công từ chối dịch vụ tầng ứng dụng (Layer 7).
- **Điều kiện kích hoạt:**
  - Wazuh Rule ID: `100205`.
  - Tiêu chí: Lưu lượng truy cập vượt ngưỡng 300 requests/giây từ một nguồn hoặc cụm IP.
- **Hành động đề xuất:**
  1. `STEP-01`: Kích hoạt WAF Rate-Limiting theo IP (10 requests/s per IP).
  2. `STEP-02`: Bật cơ chế kiểm tra JS Challenge / Captcha đối với traffic đáng ngờ.
  3. `STEP-03`: Kiểm tra tình trạng tải CPU và Memory của Application Server.

---

### 6. WAF-006: Directory Traversal Response
- **Mục tiêu:** Phát hiện các nỗ lực thăm dò và duyệt thư mục ngoài phạm vi webroot.
- **Điều kiện kích hoạt:**
  - Wazuh Rule ID: `100206`.
  - Patterns: `%2e%2e%2f`, `..;/`, `..%5c`, `WEB-INF/web.xml`.
- **Hành động đề xuất:**
  1. `STEP-01`: Chuẩn hóa URL decoding để phát hiện các kỹ thuật bypass URL double-encoding.
  2. `STEP-02`: Chặn các request có chứa ký tự thư mục cha trên reverse proxy.
  3. `STEP-03`: Rà soát quyền phân quyền thư mục (chế độ đọc chỉ dành cho tài khoản web).

---

### 7. WAF-007: Malicious File Upload Containment
- **Mục tiêu:** Ngăn chặn việc tải lên webshell hoặc mã thực thi trái phép vào thư mục chia sẻ công khai.
- **Mức độ:** `CRITICAL`.
- **Điều kiện kích hoạt:**
  - Wazuh Rule ID: `100207`.
  - Dấu hiệu: File upload có đuôi `.php`, `.jsp`, `.aspx`, `.phtml` hoặc magic bytes giả mạo.
- **Hành động đề xuất:**
  1. `STEP-01`: Cách ly và chuyển file tải lên vào thư mục kiểm dịch (`/quarantine`).
  2. `STEP-02`: Vô hiệu hóa quyền thực thi (`chmod -x`, `noexec`) trên thư mục upload.
  3. `STEP-03`: Quét file bằng ClamAV / VirusTotal scanner.
  4. `STEP-04`: Đổi tên file ngẫu nhiên theo SHA-256 và lưu trữ trên Object Storage độc lập.

---

### 8. WAF-008: Web Application Scanner Reconnaissance
- **Mục tiêu:** Nhận diện và cản trở các công cụ do thám tự động của tin tặc.
- **Điều kiện kích hoạt:**
  - Wazuh Rule ID: `100208`.
  - Dấu hiệu: User-Agent hoặc payload chứa `sqlmap`, `nikto`, `acunetix`, `nmap`, `nessus`, `dirbuster`.
- **Hành động đề xuất:**
  1. `STEP-01`: Đưa IP máy quét vào danh sách đen tạm thời (Tarpit 24 giờ).
  2. `STEP-02`: Ghi nhận toàn bộ các URI mà máy quét đã cố gắng tiếp cận để vá chủ động.
  3. `STEP-03`: Cấu hình trả về mã lỗi 404/403 giả lập nhằm đánh lạc hướng kẻ tấn công.

---

### 9. WAF-009: Web Authentication / Brute-force Attack
- **Mục tiêu:** Bảo vệ tài khoản người dùng trước các nỗ lực bẻ khóa mật khẩu, credential stuffing và password spraying.
- **Điều kiện kích hoạt:**
  - Wazuh Rule IDs: `30101`, `100210`.
  - Dấu hiệu: Hơn 5 lần đăng nhập thất bại trong vòng 60 giây đối với cùng một tài khoản hoặc IP.
- **Hành động đề xuất:**
  1. `STEP-01`: Kích hoạt tạm thời cơ chế khóa tài khoản đăng nhập (Account Lockout 15 phút).
  2. `STEP-02`: Yêu cầu xác thực đa yếu tố (MFA Step-up) khi phát hiện IP bất thường.
  3. `STEP-03`: Áp dụng Rate-limit trên API endpoint `/api/auth/login`.

---

### 10. WAF-010: WAF Evasion Technique Response
- **Mục tiêu:** Nhận diện các kỹ thuật biến hóa payload tinh vi nhằm qua mặt quy tắc ModSecurity / WAF.
- **Điều kiện kích hoạt:**
  - Wazuh Rule ID: `100220` (Anomaly Score Exceeded), payload kết hợp nhiều kỹ thuật encoding.
  - Dấu hiệu: Sử dụng SQL inline comments `/**/`, Unicode normalization bypass, HTTP Parameter Pollution (HPP), Chunked Transfer Encoding.
- **Hành động đề xuất:**
  1. `STEP-01`: Tăng Paranoia Level của OWASP CRS lên mức 2 hoặc 3.
  2. `STEP-02`: Giải mã sâu payload qua nhiều lớp (Multi-pass decoding).
  3. `STEP-03`: Kích hoạt cơ chế chặn nghiêm ngặt (Strict Blocking) đối với request dị dạng.
