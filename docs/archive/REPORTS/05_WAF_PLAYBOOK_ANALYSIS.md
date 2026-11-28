# BÁO CÁO KỸ THUẬT: PHÂN TÍCH CHUYÊN SÂU BỘ PLAYBOOK WAF
## 10 KỊCH BẢN TẤN CÔNG WEB VÀ QUY TRÌNH ỨNG PHÓ TỰ ĐỘNG HÓA SOAR (WAF-001 ĐẾN WAF-010)

---

## 1. TỔNG QUAN HỆ THỐNG PLAYBOOK WAF VÀ NGUYÊN TẮC AN TOÀN

Trong kiến trúc **SOC-AIsoar-HybridRAG** (Tên cũ: `SOC-aichat-graphRAG`), thư mục `playbooks/waf/` đóng vai trò là "Bộ quy chuẩn ứng phó sự cố số hóa" (Digital Incident Response Playbooks) nhằm tự động hóa quá trình phân tích, đánh giá và đề xuất hành động ngăn chặn khi nhận cảnh báo từ Web Application Firewall (ModSecurity / OWASP Core Rule Set v3.3+ thông qua Wazuh HIDS).

### 1.1. Chính sách An toàn Vận hành (Safety Policy)
Theo khai báo tại `playbooks/waf/manifest.yaml`:
* **Chế độ thực thi**: `mode: "ADVISORY"` (Khuyến nghị tham mưu).
* **Tự động ngắt chặn mạng**: `allow_auto_blocking: false` (Nghiêm cấm tự động tác động firewall thật khi chưa có phê duyệt).
* **Sự can thiệp của con người**: `require_human_approval: true` (Bắt buộc SOC Analyst xác nhận trước khi dispatch lệnh).
* **Kiểm toán toàn diện**: `audit_logging: true` (Lưu vết mọi đề xuất và hành vi duyệt vào SQLite `recommendations.db` và `soar/audit.py`).

### 1.2. Phân biệt 4 Trạng thái Sự cố Ứng dụng Web
Hệ thống SOAR phân cấp độ nguy hại của cảnh báo web dựa trên 4 trạng thái giám sát:

```mermaid
stateDiagram-v2
    [*] --> WAF_Detected: Phát hiện chữ ký độc hại trong Request
    WAF_Detected --> WAF_Blocked: WAF thực thi Drop/Deny (HTTP 403)
    WAF_Detected --> Request_Allowed: WAF chạy DetectionOnly hoặc bypass (HTTP 200)
    Request_Allowed --> Exploitation_Confirmed: Host/DB telemetry ghi nhận can thiệp trái phép
    
    WAF_Blocked --> Triage_Low_Risk: Mức độ rủi ro kiểm soát được (Severity: MEDIUM)
    Request_Allowed --> Triage_High_Risk: Nguy cơ ứng dụng bị lỗi/phơi nhiễm (Severity: HIGH)
    Exploitation_Confirmed --> Incident_Sev1: Kích hoạt ứng cứu khẩn cấp P1/Sev-1 (Severity: CRITICAL)
```

1. **WAF Detected (Đã phát hiện)**: Request có chuỗi ký tự vi phạm regex của OWASP CRS (ví dụ: phát hiện `' OR 1=1--`).
2. **WAF Blocked (Đã chặn ở biên)**: ModSecurity/WAF thực hiện từ chối kết nối ngay tại Reverse Proxy/Gateway, trả về HTTP `403 Forbidden` hoặc `406 Not Acceptable`. Backend application hoàn toàn an toàn.
3. **Request Allowed (Đã lọt qua biên)**: Do WAF bật chế độ giám sát (`SecRuleEngine DetectionOnly`), luật bị lỏng hoặc kỹ thuật bypass tinh vi, request được chuyển đến Web App và trả về HTTP `200 OK` hoặc `500 Internal Server Error`.
4. **Exploitation Confirmed (Xác nhận xâm nhập)**: Bằng chứng tương quan từ Graph RAG / Sysmon / DB Audit cho thấy kẻ tấn công đã thực thi thành công lệnh OS, tạo web shell, hoặc trích xuất cơ sở dữ liệu.

---

## 2. PHÂN TÍCH CHI TIẾT 10 KỊCH BẢN TẤN CÔNG WEB (WAF-001 -> WAF-010)

### 2.1. WAF-001: SQL Injection Incident Triage & Advisory Defense
* **Bản chất kỹ thuật**: Kẻ tấn công chèn các toán tử và cú pháp SQL độc hại vào input người dùng nhằm thay đổi logic truy vấn của ứng dụng, đọc trộm dữ liệu, thay đổi cơ sở dữ liệu hoặc leo thang đặc quyền OS (xp_cmdshell, INTO OUTFILE).
* **Tín hiệu nhận diện trong Wazuh**:
  - Wazuh Rule IDs: `100201`, `31103`, `942100`, `942110`, `942120`.
  - Từ khóa & Regex: `(?i)(union\s+select|select\s+.*?\s+from|order\s+by\s+\d+|information_schema|benchmark\(|sleep\()`.
* **Trường dữ liệu trọng yếu**: `data.srcip`, `data.dstip`, `data.url`, `data.http_method`, `data.status_code`, `data.modsec_msg`.
* **Phân loại SOAR**: `CRITICAL` (nếu HTTP 200), `HIGH` (nếu HTTP 403 và tấn công có chủ đích).
* **Truy vấn Ngữ cảnh (Graph RAG)**: Tìm liên kết giữa máy chủ web mục tiêu và database server nội bộ (`WebNode -[:CONNECTS_TO]-> DatabaseNode`), kiểm tra có truy vấn bất thường đến cổng `3306`, `1433`, `5432` sau thời điểm alert không.
* **Đánh giá của AI Analyst**:
  - Kiểm tra False Positive: Tìm kiếm các từ khóa kỹ thuật hợp lệ trong form text hoặc dấu nháy đơn trong tên người dùng (`O'Connor`).
  - Đánh giá khả năng rò rỉ dữ liệu thông qua Content-Length và response body.
  - Điểm tin cậy (Confidence): 0.95.
* **Các bước phân tích DAG (Analysis Steps)**:
  - `S1`: Xác thực WAF Rule match.
  - `S2`: Đối chiếu mã phản hồi HTTP (403 vs 200).
  - `S3`: Truy vấn Graph RAG đối chiếu kết nối Database.
  - `S4`: Đánh giá mức độ trích xuất dữ liệu.
* **Hành động phản ứng đề xuất**:
  - `BLOCK_IP`: Đề xuất chặn IP nguồn trong 24h trên Gateway (`requires_approval: true`, `executed: false`).
  - `HARDEN_WAF_RULE`: Bật Paranoia Level 2 cho rule SQLi (`requires_approval: true`).
  - `NOTIFY_DEV_TEAM`: Chuyển endpoint bị lỗ hổng cho Dev team khắc phục bằng Parameterized Queries (`requires_approval: false`).
* **Điều kiện leo thang & Tiêu chí đóng**:
  - Leo thang: HTTP Status = 200, response body chứa MySQL syntax error hoặc IP gửi trên 20 request SQLi/5 phút.
  - Đóng case: IP nguồn đã bị chặn/kiểm soát, không có request SQLi mới trong 2 giờ, hồ sơ case được Analyst ký duyệt.

---

### 2.2. WAF-002: Cross-Site Scripting (XSS) Investigation & Remediation
* **Bản chất kỹ thuật**: Kẻ tấn công tiêm mã kịch bản độc hại (HTML/JavaScript) vào trang web để mã được thực thi trong trình duyệt của người dùng khác, nhằm đánh cắp session cookie, token đăng nhập hoặc chuyển hướng người dùng đến trang lừa đảo (phishing).
* **Tín hiệu nhận diện trong Wazuh**:
  - Wazuh Rule IDs: `100202`, `31102`, `941100`, `941110`, `941120`.
  - Regex: `(?i)(<script.*?>|javascript:|onerror\s*=|onload\s*=|alert\(|document\.cookie)`.
* **Trường dữ liệu trọng yếu**: `data.srcip`, `data.url`, `data.http_method`, `data.status_code`, `data.user_agent`.
* **Phân loại SOAR**: `HIGH` (Reflected/Stored XSS), `MEDIUM` (DOM-based scan probe).
* **Truy vấn Ngữ cảnh (Graph RAG)**: Phân tích xem endpoint bị tấn công có tính năng lưu trữ dữ liệu người dùng (Comment, Profile, Forum) hay chỉ là trường tìm kiếm tạm thời.
* **Đánh giá của AI Analyst**:
  - Phân biệt giữa XSS thăm dò và Stored XSS nguy hiểm.
  - Đánh giá cơ chế bảo vệ của trình duyệt (CSP - Content Security Policy, cờ HttpOnly trên cookie).
* **Các bước phân tích DAG**:
  - `S1`: Phân tích payload (Stored vs Reflected XSS).
  - `S2`: Kiểm tra header phản hồi HTTP (X-XSS-Protection, CSP).
  - `S3`: Đánh giá mức độ phản hồi của WAF (403 vs 200).
* **Hành động phản ứng đề xuất**:
  - `BLOCK_IP`: Chặn IP nguồn 12h (`requires_approval: true`).
  - `ENFORCE_CSP`: Đề xuất dev team cấu hình Content Security Policy chặn inline scripts (`requires_approval: true`).
* **Tiêu chí đóng**: Cấu hình CSP hoàn tất, payload không thể thực thi trong sandbox browser.

---

### 2.3. WAF-003: Remote Code Execution (RCE) Triage & Containment
* **Bản chất kỹ thuật**: Kẻ tấn công khai thác lỗ hổng xử lý tham số không an toàn để tiêm lệnh shell trực tiếp vào hệ điều hành của máy chủ máy chủ web (`bash`, `sh`, `cmd.exe`, `powershell`), giành quyền kiểm soát máy chủ hoàn toàn.
* **Tín hiệu nhận diện trong Wazuh**:
  - Wazuh Rule IDs: `100203`, `31104`, `932100`, `932150`, `932160`.
  - Regex: `(?i)(/bin/(?:ba)?sh|cmd(?:\.exe)?|powershell(?:\.exe)?|\|\s*whoami|;\s*cat\s+/etc/passwd|certutil\s+-urlcache)`.
* **Trường dữ liệu trọng yếu**: `data.srcip`, `data.url`, `data.status_code`, `sysmon.process_name`, `sysmon.parent_process`.
* **Phân loại SOAR**: **`CRITICAL`** (Mức độ đe dọa cao nhất đối với hạ tầng).
* **Truy vấn Ngữ cảnh (Graph RAG)**:
  - Truy vấn Sysmon / OS telemetry: Có tiến trình con nào (`cmd.exe`, `sh`) sinh ra từ Web Server (`w3wp.exe`, `nginx`, `php-fpm`) không?
  - Kiểm tra kết nối mạng ra ngoài (Outbound to C2 ports `4444`, `1337`).
* **Đánh giá của AI Analyst**:
  - Nếu phát hiện tiến trình thực thi lệnh OS hoặc kết nối C2: Xác nhận **Exploitation Confirmed**.
  - Nếu WAF trả về 403 và không có tiến trình lạ: Xác nhận **Blocked Probe**.
* **Các bước phân tích DAG**:
  - `S1`: Đối chiếu Process Telemetry trong Neo4j.
  - `S2`: Kiểm tra Outbound Network Connection.
  - `S3`: Xác minh WAF ngắt kết nối.
  - `S4`: Kiểm tra tệp backdoor mới tạo trong `/tmp` hoặc `C:\Windows\Temp`.
* **Hành động phản ứng đề xuất**:
  - `ISOLATE_HOST`: Kiến nghị cô lập mạng máy chủ web ngay lập tức (`requires_approval: true`, `risk: HIGH`).
  - `TERMINATE_PROCESS`: Kiến nghị kill PID tiến trình shell lạ (`requires_approval: true`).
  - `BLOCK_IP`: Chặn IP tấn công trên toàn bộ tường lửa biên.
* **Điều kiện leo thang**: Bất kỳ tiến trình shell nào được xác nhận sinh ra từ web server -> Lập tức kích hoạt quy trình Sev-1 Incident Response.

---

### 2.4. WAF-004: Local File Inclusion (LFI) & Sensitive File Access
* **Bản chất kỹ thuật**: Ứng dụng web nhận tham số file path từ người dùng mà không lọc sạch, cho phép kẻ tấn công đọc trái phép các file cấu hình, log, mã nguồn, hoặc file hệ thống (`/etc/passwd`, `C:\boot.ini`, `web.config`).
* **Tín hiệu nhận diện trong Wazuh**:
  - Wazuh Rule IDs: `100204`, `31105`, `930100`, `930110`.
  - Regex: `(?i)(\.\./|etc/passwd|win\.ini|windows/system32|web\.config|\.env)`.
* **Trường dữ liệu trọng yếu**: `data.srcip`, `data.url`, `data.status_code`, `data.file_path`.
* **Phân loại SOAR**: `HIGH` (Đe dọa lộ lọt credentials và cấu hình nhạy cảm).
* **Truy vấn Ngữ cảnh (Graph RAG)**: Kiểm tra máy chủ có chứa các file `.env` hoặc file cấu hình database (`config.php`) tại đường dẫn web root hay không.
* **Đánh giá của AI Analyst**:
  - Đánh giá kích thước response: Nếu response có kích thước lớn và status 200, khả năng cao nội dung `/etc/passwd` hoặc `.env` đã bị tải về.
* **Hành động phản ứng đề xuất**:
  - `BLOCK_IP`: Chặn IP nguồn 24h (`requires_approval: true`).
  - `RESTRICT_FILE_PERMISSIONS`: Khuyến nghị thiết lập quyền đọc nghiêm ngặt (chặn truy cập trực tiếp file cấu hình nhạy cảm).
* **Tiêu chí đóng**: Chặn IP thành công, kiểm tra log xác nhận file nhạy cảm không bị lộ lọt.

---

### 2.5. WAF-005: HTTP Flood & Application Layer DoS Defense
* **Bản chất kỹ thuật**: Kẻ tấn công phát tán một lượng lớn HTTP GET/POST requests nhằm vào các API tiêu tốn nhiều tài nguyên xử lý (tìm kiếm, xuất báo cáo, xác thực) làm cạn kiệt CPU, RAM hoặc kết nối database của ứng dụng.
* **Tín hiệu nhận diện trong Wazuh**:
  - Wazuh Rule IDs: `100205`, `31106`, `912100`.
  - Đặc điểm: Tần suất request > 100 req/giây từ cùng một IP hoặc dải IP, mã phản hồi chuyển từ `200` sang `503 Service Unavailable` hoặc `504 Gateway Timeout`.
* **Trường dữ liệu trọng yếu**: `data.srcip`, `data.request_rate`, `data.url`, `data.status_code`.
* **Phân loại SOAR**: `HIGH`.
* **Truy vấn Ngữ cảnh (Graph RAG)**: Phân tích xem tài nguyên bị tấn công có tác động tới các dịch vụ quan trọng nội bộ (Core Banking, Payment Gateway) hay không.
* **Đánh giá của AI Analyst**:
  - Phân biệt giữa tấn công DoS có chủ đích và sự gia tăng lưu lượng đột biến hợp lệ (Flash Crowd / Khuyến mãi).
* **Hành động phản ứng đề xuất**:
  - `RATE_LIMIT`: Kích hoạt chính sách giới hạn tần suất (Rate Limiting) trên WAF/Nginx (`requires_approval: true`).
  - `APPLY_CHALLENGE`: Bật chế độ xác thực Cloudflare / JS Challenge đối với IP/ASN nghi vấn (`requires_approval: true`).
* **Tiêu chí đóng**: Tần suất request trở về ngưỡng an toàn (< 10 req/s), chỉ số CPU/RAM máy chủ hạ nhiệt.

---

### 2.6. WAF-006: Directory Traversal & Path Manipulation Defense
* **Bản chất kỹ thuật**: Kẻ tấn công sử dụng các chuỗi đại diện thư mục mẹ (`../`, `..\`, `%2e%2e%2f`) nhằm thoát khỏi thư mục tài liệu web (Document Root) và truy cập cấu trúc cây thư mục của hệ điều hành.
* **Tín hiệu nhận diện trong Wazuh**:
  - Wazuh Rule IDs: `100206`, `31107`, `930120`.
  - Regex: `(?i)(?:\.{2,}[/\\]+){2,}`.
* **Trường dữ liệu trọng yếu**: `data.srcip`, `data.url`, `data.status_code`.
* **Phân loại SOAR**: `HIGH`.
* **Truy vấn Ngữ cảnh (Graph RAG)**: Đối chiếu với danh mục thư mục được phép chia sẻ tệp tĩnh trên Web Server.
* **Hành động phản ứng đề xuất**:
  - `BLOCK_IP`: Đề xuất chặn IP (`requires_approval: true`).
  - `PATCH_PATH_CANONICALIZATION`: Khuyến nghị đội phát triển sử dụng hàm giải quyết đường dẫn chuẩn (`Path.resolve()` hoặc `realpath()`).
* **Tiêu chí đóng**: Không còn mẫu truy vết traversal từ IP này trong 2 giờ.

---

### 2.7. WAF-007: Malicious File Upload & Web Shell Defense
* **Bản chất kỹ thuật**: Kẻ tấn công lợi dụng tính năng tải file (ảnh đại diện, hóa đơn, đính kèm) để tải lên tệp mã kịch bản thực thi (`.php`, `.aspx`, `.jsp`, `.phtml`, double extension `.jpg.php`) nhằm biến web server thành bàn đạp kiểm soát lâu dài (Web Shell).
* **Tín hiệu nhận diện trong Wazuh**:
  - Wazuh Rule IDs: `100207`, `31108`, `933100`, `933110`, `933120`.
  - Regex: `(?i)filename\s*=\s*["'].*?\.(?:php|phtml|aspx?|jspx?|cgi|pl|sh)["']` hoặc phát hiện magic bytes chứa `<?php`, `eval(`, `passthru(`.
* **Trường dữ liệu trọng yếu**: `data.srcip`, `data.url`, `data.filename`, `data.file_hash`, `data.status_code`.
* **Phân loại SOAR**: **`CRITICAL`**.
* **Truy vấn Ngữ cảnh (Graph RAG)**: Kiểm tra sự kiện tạo tệp (Sysmon Event ID 11) trong thư mục uploads và sự kiện tạo tiến trình thực thi từ file đó.
* **Đánh giá của AI Analyst**:
  - Đánh giá xem file có được lưu vào thư mục có quyền thực thi script không.
  - Phân tích mã hash tệp tin đối chiếu VirusTotal / Yara rules.
* **Hành động phản ứng đề xuất**:
  - `ISOLATE_FILE`: Đề xuất di chuyển hoặc xóa tệp nghi vấn vào thư mục cách ly (`requires_approval: true`, `risk: MEDIUM`).
  - `DISABLE_EXECUTE_PERMISSIONS`: Khuyến nghị vô hiệu hóa quyền thực thi script (NoExec) trên toàn bộ thư mục upload (`requires_approval: true`).
  - `BLOCK_IP`: Chặn IP tải file độc hại.
* **Tiêu chí đóng**: File độc hại đã bị cách ly, thư mục upload được cấu hình chặn thực thi, kiểm tra không còn backdoor nào khác.

---

### 2.8. WAF-008: Web Vulnerability Scanner & Reconnaissance
* **Bản chất kỹ thuật**: Kẻ tấn công hoặc botnet sử dụng các công cụ rà quét tự động (Nikto, Acunetix, SQLMap, Nessus, Nmap, Burp Suite, nuclei) để thăm dò các điểm yếu và phiên bản phần mềm trên web server.
* **Tín hiệu nhận diện trong Wazuh**:
  - Wazuh Rule IDs: `100208`, `31109`, `913100`, `913120`.
  - User-Agent hoặc Headers: `Nikto`, `sqlmap`, `Nessus`, `Acunetix`, `nuclei`, `wpscan`, `dirbuster`.
* **Trường dữ liệu trọng yếu**: `data.srcip`, `data.user_agent`, `data.url_count`, `data.status_code`.
* **Phân loại SOAR**: `MEDIUM` (Thăm dò tiền trạm, chưa xâm phạm thành công).
* **Truy vấn Ngữ cảnh (Graph RAG)**: Kiểm tra xem IP này có lịch sử tấn công hay thuộc danh sách các IP máy quét nghiên cứu bảo mật hợp lệ (Shodan, Censys, Shadowserver).
* **Hành động phản ứng đề xuất**:
  - `MONITOR`: Đưa IP vào danh sách theo dõi tăng cường (Watchlist) trong 48h (`requires_approval: false`).
  - `TEMPORARY_BLOCK`: Đề xuất chặn IP tạm thời 6h nếu tần suất scan gây ảnh hưởng hiệu năng (`requires_approval: true`).
* **Tiêu chí đóng**: Quá trình scan chấm dứt, không phát hiện lỗ hổng nào bị khai thác tiếp nối.

---

### 2.9. WAF-009: Web Authentication Brute-Force & Credential Abuse
* **Bản chất kỹ thuật**: Kẻ tấn công thực hiện kỹ thuật rà quét mật khẩu vét cạn (Brute-force) hoặc nhồi nhét thông tin đăng nhập rò rỉ (Credential Stuffing / Password Spraying) vào form đăng nhập hoặc API authentication.
* **Tín hiệu nhận diện trong Wazuh**:
  - Wazuh Rule IDs: `30101`, `100209`, `31110`.
  - Đặc điểm: Số lần đăng nhập thất bại vượt ngưỡng (ví dụ: > 10 lần sai trong 1 phút) từ một địa chỉ IP, phản hồi HTTP `401 Unauthorized` liên tiếp.
* **Trường dữ liệu trọng yếu**: `data.srcip`, `data.dstip`, `data.url`, `data.failed_attempts`, `data.username`.
* **Phân loại SOAR**: `HIGH`.
* **Truy vấn Ngữ cảnh (Graph RAG)**: Kiểm tra xem danh sách tài khoản bị tấn công có chứa tài khoản quản trị (admin, root) hoặc tài khoản người dùng VIP không.
* **Hành động phản ứng đề xuất**:
  - `BLOCK_IP`: Đề xuất chặn IP nguồn trong 12h (`requires_approval: true`).
  - `TEMPORARY_LOCK_ACCOUNT`: Đề xuất khóa tạm thời tài khoản mục tiêu và yêu cầu xác thực OTP/Reset mật khẩu (`requires_approval: true`).
* **Tiêu chí đóng**: IP nguồn bị chặn, tài khoản bị nhắm tới đã được bảo vệ bằng MFA hoặc đổi mật khẩu.

---

### 2.10. WAF-010: WAF Evasion & Obfuscated Rule Bypass Defense
* **Bản chất kỹ thuật**: Kẻ tấn công sử dụng các kỹ thuật mã hóa, làm rối cú pháp (Obfuscation), chèn ký tự rác (Null byte, URL double encoding, Unicode transformation, SQL comments, Case manipulation) nhằm vượt qua các biểu thức chính quy của WAF mà vẫn được trình diễn dịch phía sau (Database/Interpreter) thực thi chuẩn xác.
* **Tín hiệu nhận diện trong Wazuh**:
  - Wazuh Rule IDs: `100210`, `31111`, `921100`, `921150`.
  - Regex: `(?i)(?:%25[0-9a-f]{2}|%u[0-9a-f]{4}|/\*!\d+.*?\*/|0x[0-9a-f]+)`.
* **Trường dữ liệu trọng yếu**: `data.srcip`, `data.url`, `data.raw_request`, `data.status_code`.
* **Phân loại SOAR**: `HIGH`.
* **Truy vấn Ngữ cảnh (Graph RAG)**: Phân tích payload đã giải mã xem thuộc loại tấn công gốc nào (SQLi, RCE hay XSS).
* **Đánh giá của AI Analyst**:
  - Sử dụng LLM để giải mã đa tầng (Multi-layer decoding) nhằm trích xuất payload thực chất.
* **Hành động phản ứng đề xuất**:
  - `INVESTIGATE`: Yêu cầu SOC L2 phân tích chuyên sâu payload (`requires_approval: false`).
  - `TUNE_DECODING_RULES`: Kiến nghị bật tính năng chuẩn hóa URL/Unicode nhiều lần trên WAF (`requires_approval: true`).
  - `BLOCK_IP`: Chặn IP nguồn có hành vi cố tình làm rối mã để né tránh kiểm soát.
* **Tiêu chí đóng**: Payload được phân loại chính xác, luật giải mã WAF được cập nhật thành công.

---

## 3. BẢNG TỔNG HỢP ĐỐI CHIẾU 10 PLAYBOOKS WAF

| ID | Tên Playbook | Mức độ nghiêm trọng | Kỹ thuật MITRE ATT&CK | Hành động trọng tâm (Target Action) | Yêu cầu phê duyệt | Trạng thái xác thực |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **WAF-001** | SQL Injection Triage | `CRITICAL` | `T1190`, `T1059` | `BLOCK_IP` (24h) | Bắt buộc | `TESTED` |
| **WAF-002** | XSS Investigation | `HIGH` | `T1189`, `T1059.007` | `BLOCK_IP` + CSP Policy | Bắt buộc | `TESTED` |
| **WAF-003** | RCE Containment | `CRITICAL` | `T1190`, `T1059` | `ISOLATE_HOST` + Kill Shell | Bắt buộc | `TESTED` |
| **WAF-004** | Local File Inclusion | `HIGH` | `T1055`, `T1083` | `BLOCK_IP` + Restrict File | Bắt buộc | `TESTED` |
| **WAF-005** | HTTP Flood Defense | `HIGH` | `T1498`, `T1499` | `RATE_LIMIT` + Challenge | Bắt buộc | `TESTED` |
| **WAF-006** | Directory Traversal | `HIGH` | `T1083`, `T1005` | `BLOCK_IP` + Canonicalize | Bắt buộc | `TESTED` |
| **WAF-007** | Malicious File Upload | `CRITICAL` | `T1505.003`, `T1105` | `ISOLATE_FILE` + NoExec | Bắt buộc | `TESTED` |
| **WAF-008** | Scanner Reconnaissance | `MEDIUM` | `T1595`, `T1592` | `MONITOR` (Watchlist 48h) | Tự động ghi | `TESTED` |
| **WAF-009** | Auth Brute-Force | `HIGH` | `T1110`, `T1078` | `BLOCK_IP` + Lock Account | Bắt buộc | `TESTED` |
| **WAF-010** | WAF Evasion Defense | `HIGH` | `T1562.001`, `T1027` | `INVESTIGATE` + Tune WAF | Tùy chọn | `TESTED` |

---

## 4. KẾT LUẬN VÀ GIÁ TRỊ VẬN HÀNH

1. **Chuẩn hóa toàn diện**: 10 kịch bản tấn công web phổ biến nhất theo OWASP Top 10 đã được mô hình hóa thành công dưới dạng mã nguồn khai báo YAML, liên kết trực tiếp với mã phân loại MITRE ATT&CK và Rule ID của Wazuh/ModSecurity.
2. **Khắc phục điểm yếu "Phản ứng mù" (Blind Containment)**: Nhờ có sự kết hợp giữa **HTTP Status Code Check** và **Graph RAG Asset Correlation**, Playbook Engine không bao giờ đưa ra các hành động thái quá làm gián đoạn dịch vụ hợp lệ (ví dụ: không bao giờ cô lập máy chủ web chỉ vì một request thăm dò bị WAF chặn mã 403).
3. **An toàn pháp lý và kiểm toán (Compliance & Auditing)**: Bằng việc duy trì nghiêm ngặt cơ chế `ADVISORY` và `requires_approval: true`, mọi lệnh can thiệp mạng đều có chữ ký xác nhận của SOC Analyst, giảm thiểu 100% rủi ro do AI tự ý thao tác sai trên hạ tầng thực tế.
