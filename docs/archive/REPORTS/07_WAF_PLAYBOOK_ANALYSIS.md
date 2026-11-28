# PHÂN TÍCH CHUYÊN SÂU 10 KỊCH BẢN WAF PLAYBOOKS (WAF PLAYBOOK ANALYSIS)
## DỰ ÁN: SOC-AIsoar-HybridRAG
### Khảo cứu Kỹ thuật Toàn diện: 10 Kịch bản Ứng phó Sự cố WAF Dạng YAML (WAF-001 đến WAF-010)

---

## 1. TỔNG QUAN HỆ THỐNG WAF PLAYBOOKS

Trong hệ thống **SOC-AIsoar-HybridRAG**, toàn bộ quy trình phản ứng sự cố cho các cuộc tấn công Web Application Firewall (WAF) được quản lý dưới dạng **Tri thức mã hóa (Knowledge-as-Code)** đặt tại thư mục `playbooks/waf/`. 

### Nguyên tắc thiết kế:
1. **Chuẩn hóa YAML**: Mỗi playbook được định nghĩa trong một tệp YAML riêng biệt, có cấu trúc chặt chẽ, dễ đọc và dễ bảo trì.
2. **Mô hình Thực thi DAG (Directed Acyclic Graph)**: Quá trình phân tích đi qua 4 bước tuần tự không chu trình:
   - `S1`: Xác thực chữ ký WAF Rule Match
   - `S2`: Đối chiếu mã phản hồi HTTP (HTTP Status Correlation)
   - `S3`: Truy vấn tương quan đồ thị mạng (Graph Correlation)
   - `S4`: Đánh giá mức độ thành công và đề xuất biện pháp ngăn chặn
3. **Chính sách An toàn Tuyệt đối (Safety Policy)**:
   - `safety_policy.mode = "ADVISORY"`
   - `safety_policy.allow_auto_blocking = false`
   - `safety_policy.require_human_approval = true`
   - Mọi hành động can thiệp (Block IP, Kill Process, Isolate Host) chỉ ở mức đề xuất, bắt buộc phải có sự phê duyệt của Chuyên viên SOC L1.

---

## 2. PHÂN TÍCH CHI TIẾT 10 KỊCH BẢN WAF PLAYBOOKS

---

### PLAYBOOK 1: `WAF-001` — SQL INJECTION INCIDENT TRIAGE & ADVISORY DEFENSE

1. **Mục tiêu**: Phân tích, đánh giá mức độ rủi ro và đề xuất biện pháp ứng phó khi hệ thống WAF phát hiện các mẫu tấn công tiêm mã SQL (SQLi).
2. **Loại tấn công**: SQL Injection (Khai thác lỗ hổng tiêm câu lệnh truy vấn dữ liệu trái phép).
3. **Dấu hiệu nhận diện**: Sự xuất hiện của các từ khóa SQL độc hại trong URL parameter, request body hoặc headers: `union select`, `select * from`, `order by`, `information_schema`, `' or '1'='1`, `benchmark()`, `sleep()`.
4. **Alert Input**: Cảnh báo Wazuh WAF chứa trường `rule.id` khớp, trường `data.url` chứa chuỗi tiêm mã, `data.srcip`, `data.status`.
5. **Điều kiện kích hoạt (Trigger Conditions)**:
   - Rule IDs: `["100201", "31103", "942100", "942110", "942120"]`
   - Keywords: `["sqli", "sql injection", "union select", "select * from", "order by", "information_schema"]`
   - Regex patterns: `(?i)(union\s+select|select\s+.*\s+from|order\s+by\s+\d+|information_schema)`
6. **Phân loại Severity**: **`CRITICAL`** (nếu HTTP 200 OK hoặc Time-based injection) hoặc **`HIGH`** (nếu WAF đã chặn HTTP 403).
7. **Cách thức Enrichment**:
   - Truy vấn Neo4j Graph RAG: Kiểm tra IP nguồn có kết nối bất thường nào tới các cổng Database nội bộ (1433, 3306, 5432) không.
   - Đối chiếu ChromaDB: Tra cứu tài liệu kỹ thuật MITRE ATT&CK T1190.
8. **AI Analysis**: Gemini LLM đọc payload, xác định kỹ thuật tiêm mã (In-band, Error-based hay Blind SQLi), đánh giá khả năng rò rỉ dữ liệu bảng người dùng (`users`, `admin`).
9. **Response Recommendation**:
   - `BLOCK_IP`: Kiến nghị chặn IP nguồn trên WAF/Firewall trong thời gian 24 giờ (`requires_approval: True`, `risk: LOW`).
   - `HARDEN_WAF_RULE`: Bật chế độ Paranoia Level 2 cho CRS Rule `REQUEST-942-APPLICATION-ATTACK-SQLI`.
   - `NOTIFY_DEV_TEAM`: Chuyển thông tin endpoint bị tiêm mã cho đội phát triển để áp dụng Parameterized Queries.
10. **Human Approval**: Bắt buộc chuyên viên SOC L1 bấm nút duyệt trên Dashboard trước khi xuất lệnh chặn.
11. **Kết quả Workflow**: Trạng thái chuyển từ `PENDING_APPROVAL` $\rightarrow$ `APPROVED` $\rightarrow$ `RESOLVED`.
12. **Test liên quan**: `tests/test_waf_playbooks.py`, `tests/test_real_wazuh_scenarios.py`.

---

### PLAYBOOK 2: `WAF-002` — CROSS-SITE SCRIPTING (XSS) INVESTIGATION & REMEDIATION

1. **Mục tiêu**: Phát hiện và xử lý các nỗ lực tiêm mã kịch bản độc hại phía máy khách (Client-Side Scripting) nhằm đánh cắp phiên làm việc.
2. **Loại tấn công**: Cross-Site Scripting (Reflected / Stored / DOM-based XSS).
3. **Dấu hiệu nhận diện**: Chuỗi thẻ HTML độc hại hoặc mã JavaScript trong tham số web: `<script>`, `alert(`, `onerror=`, `onload=`, `javascript:`, `<img src=x onerror=...>`.
4. **Alert Input**: Wazuh Alert với `rule.id` 31102 / 100202, URL chứa payload XSS.
5. **Điều kiện kích hoạt**:
   - Rule IDs: `["100202", "31102", "941100", "941110"]`
   - Keywords: `["xss", "cross-site scripting", "<script>", "onerror=", "javascript:"]`
6. **Phân loại Severity**: **`HIGH`** (nếu nghi vấn Stored XSS) hoặc **`MEDIUM`** (Reflected XSS đã bị chặn).
7. **Cách thức Enrichment**: Kiểm tra xem URL đích có chức năng lưu trữ dữ liệu người dùng hay không, đối chiếu kỹ thuật MITRE T1189 (Drive-by Compromise) và T1059.007 (JavaScript).
8. **AI Analysis**: Đánh giá ngữ cảnh thực thi của payload, xác định nguy cơ đánh cắp session cookie (`document.cookie`).
9. **Response Recommendation**:
   - `BLOCK_IP`: Đề xuất chặn IP nguồn nếu thực hiện quét XSS hàng loạt.
   - `ENFORCE_CSP`: Kiến nghị bật tiêu đề HTTP Content Security Policy (`Content-Security-Policy: default-src 'self'`).
10. **Human Approval**: Bắt buộc phê duyệt.
11. **Kết quả Workflow**: Tạo hồ sơ vụ việc, nhiệm vụ kiểm tra header bảo mật.
12. **Test liên quan**: `tests/test_waf_playbooks.py`.

---

### PLAYBOOK 3: `WAF-003` — REMOTE CODE EXECUTION (RCE) TRIAGE & CONTAINMENT

1. **Mục tiêu**: Phát hiện khẩn cấp và cô lập các hành vi tiêm lệnh hệ điều hành hoặc khai thác lỗ hổng thực thi mã từ xa.
2. **Loại tấn công**: Remote Code Execution (RCE) / OS Command Injection.
3. **Dấu hiệu nhận diện**: Chèn ký tự điều khiển lệnh hệ điều hành (`;`, `|`, `&&`, `` ` ``) kết hợp với các lệnh hệ thống: `whoami`, `id`, `cat /etc/passwd`, `powershell -enc`, `wget`, `curl`.
4. **Alert Input**: Wazuh Alert với `rule.id` 100203 / 31104, `data.process = "powershell.exe"` hoặc `"cmd.exe"`.
5. **Điều kiện kích hoạt**:
   - Rule IDs: `["100203", "31104", "932100", "932110"]`
   - Regex: `(?i)(;\s*(cat|ls|id|whoami|ping|curl|wget)\b|powershell.*-enc)`
6. **Phân loại Severity**: **`CRITICAL`** (Nguy cơ kiểm soát máy chủ cao nhất).
7. **Cách thức Enrichment**: Kiểm tra Graph RAG xem tiến trình web (nginx, w3wp) có sinh ra tiến trình con (`cmd.exe`, `sh`, `bash`) hay không.
8. **AI Analysis**: Xác định đây là nỗ lực xâm nhập trực tiếp vào hệ điều hành nền, kiểm tra nguy cơ thiết lập Reverse Shell.
9. **Response Recommendation**:
   - `ISOLATE_HOST`: Kiến nghị cô lập máy chủ web khỏi mạng nội bộ để khoanh vùng (`requires_approval: True`, `risk: HIGH`).
   - `KILL_PROCESS`: Kiến nghị tiêu diệt tiến trình shell con bất thường.
   - `BLOCK_IP`: Chặn ngay lập tức IP nguồn tấn công.
10. **Human Approval**: Cần sự xác nhận khẩn cấp của Trưởng ca trực SOC.
11. **Kết quả Workflow**: Kích hoạt quy trình khẩn nguy cấp P1.
12. **Test liên quan**: `tests/test_waf_playbooks.py`.

---

### PLAYBOOK 4: `WAF-004` — LOCAL FILE INCLUSION (LFI) & SENSITIVE FILE ACCESS

1. **Mục tiêu**: Ngăn chặn kẻ tấn công lợi dụng việc xác thực đầu vào lỏng lẻo để đọc các tệp cấu hình và dữ liệu hệ điều hành nhạy cảm.
2. **Loại tấn công**: Local File Inclusion (LFI) / Arbitrary File Read.
3. **Dấu hiệu nhận diện**: Sử dụng các đường dẫn điều hướng: `../../`, `/etc/passwd`, `/etc/shadow`, `win.ini`, `windows/system32/config/sam`, `php://filter`.
4. **Alert Input**: Wazuh Alert với `rule.id` 31101 / 100204.
5. **Điều kiện kích hoạt**:
   - Rule IDs: `["100204", "100206", "31101", "930100", "930110"]`
   - Keywords: `["/etc/passwd", "win.ini", "path traversal", "lfi", ".."]`
6. **Phân loại Severity**: **`HIGH`**.
7. **Cách thức Enrichment**: Đối chiếu MITRE ATT&CK T1083 (File and Directory Discovery) và T1005 (Data from Local System).
8. **AI Analysis**: Phân tích xem tệp tin bị nhắm tới có chứa thông tin định danh (Credentials) hay cấu hình kết nối database không.
9. **Response Recommendation**:
   - `BLOCK_IP`: Đề xuất chặn IP nguồn trong 24h.
   - `PATCH_CODE`: Chuyển cảnh báo cho Dev Team thay thế việc đọc file động bằng whitelist file path.
10. **Human Approval**: Bắt buộc.
11. **Kết quả Workflow**: Cập nhật hồ sơ vụ việc, đóng sau khi chặn IP.
12. **Test liên quan**: `tests/test_waf_playbooks.py`.

---

### PLAYBOOK 5: `WAF-005` — HTTP FLOOD & APPLICATION LAYER DOS DEFENSE

1. **Mục tiêu**: Bảo vệ tính sẵn sàng của ứng dụng web trước các cuộc tấn công từ chối dịch vụ tầng ứng dụng (Layer 7 DoS / HTTP Flood).
2. **Loại tấn công**: Application Layer Distributed Denial of Service (HTTP Flood / Slowloris).
3. **Dấu hiệu nhận diện**: Tần suất yêu cầu HTTP vượt ngưỡng cho phép từ một hoặc một dải địa chỉ IP (ví dụ: > 100 request/giây vào endpoint tìm kiếm nặng).
4. **Alert Input**: Wazuh Alert với `rule.id` 100205.
5. **Điều kiện kích hoạt**:
   - Rule IDs: `["100205", "912100"]`
   - Keywords: `["http flood", "dos", "rate limit exceeded"]`
6. **Phân loại Severity**: **`HIGH`** (Đe dọa gián đoạn dịch vụ).
7. **Cách thức Enrichment**: Kiểm tra tổng lượng request phân bố trên đồ thị và các IP tham gia vào cụm kết nối.
8. **AI Analysis**: Đánh giá xem lưu lượng có tính phân tán (Botnet) hay xuất phát từ một công cụ kiểm thử tải.
9. **Response Recommendation**:
   - `RATE_LIMIT`: Kích hoạt chính sách giới hạn tần suất (Rate Limiting) trên WAF/Cloudflare.
   - `ENABLE_CAPTCHA`: Bật chế độ thử thách JS Challenge / Turnstile CAPTCHA cho endpoint bị nhắm tới.
10. **Human Approval**: Bắt buộc.
11. **Kết quả Workflow**: Cập nhật trạng thái cấu hình WAF.
12. **Test liên quan**: `tests/test_waf_playbooks.py`.

---

### PLAYBOOK 6: `WAF-006` — DIRECTORY TRAVERSAL & PATH MANIPULATION DEFENSE

1. **Mục tiêu**: Ngăn chặn các hành vi duyệt cấu trúc thư mục trái phép trên máy chủ web.
2. **Loại tấn công**: Directory Traversal / Path Manipulation.
3. **Dấu hiệu nhận diện**: Các chuỗi mã hóa ký tự URL: `%2e%2e%2f`, `%252e%252e%252f`, `..;/`, `..\..\`.
4. **Alert Input**: Wazuh Alert với `rule.id` 100206.
5. **Điều kiện kích hoạt**:
   - Rule IDs: `["100206", "930120"]`
   - Keywords: `["directory traversal", "%2e%2e%2f"]`
6. **Phân loại Severity**: **`HIGH`**.
7. **Cách thức Enrichment**: Đối chiếu MITRE ATT&CK T1083.
8. **AI Analysis**: Phân biệt giữa các kỹ thuật obfuscation mã hóa kép (Double URL Encoding) nhằm bypass bộ lọc WAF.
9. **Response Recommendation**:
   - `BLOCK_IP`: Chặn IP nguồn.
   - `NORMALIZE_URI_CONFIG`: Cấu hình Nginx/Apache chuẩn hóa đường dẫn (URI Normalization) trước khi xử lý.
10. **Human Approval**: Bắt buộc.
11. **Kết quả Workflow**: Đóng sau khi ghi nhận và áp dụng luật chặn.
12. **Test liên quan**: `tests/test_waf_playbooks.py`.

---

### PLAYBOOK 7: `WAF-007` — MALICIOUS FILE UPLOAD & WEB SHELL DEFENSE

1. **Mục tiêu**: Phát hiện và xử lý việc tải lên tệp tin độc hại, tệp thực thi ngụy trang (Webshell, Trojan) lên thư mục lưu trữ của ứng dụng web.
2. **Loại tấn công**: Unrestricted File Upload / Web Shell Deployment.
3. **Dấu hiệu nhận diện**: Tải lên các file có đuôi kép (`shell.php.jpg`, `test.aspx;.png`), nội dung chứa mã thực thi nguy hiểm (`eval($_POST[...])`, `c99`, `wso`).
4. **Alert Input**: Wazuh Alert với `rule.id` 100207 / 31105.
5. **Điều kiện kích hoạt**:
   - Rule IDs: `["100207", "31105", "933100"]`
   - Keywords: `["file upload", "webshell", "multipart/form-data"]`
6. **Phân loại Severity**: **`CRITICAL`**.
7. **Cách thức Enrichment**: Tra cứu Graph RAG xem tệp tải lên có bị tiến trình hệ thống thực thi sau đó hay không.
8. **AI Analysis**: Xác định đây là bước tạo điểm duy trì truy cập (Persistence) của kẻ tấn công, đối chiếu MITRE T1505.003.
9. **Response Recommendation**:
   - `ISOLATE_FILE`: Đổi tên hoặc chuyển tệp độc hại vào vùng cách ly kiểm dịch (Quarantine).
   - `BLOCK_IP`: Chặn IP nguồn tải lên.
   - `REVOKE_EXEC_PERMISSION`: Tắt quyền thực thi script (`noexec`) trên thư mục `/uploads`.
10. **Human Approval**: Cần phê duyệt khẩn cấp.
11. **Kết quả Workflow**: Chuyển trạng thái sang điều tra toàn diện mã độc.
12. **Test liên quan**: `tests/test_waf_playbooks.py`.

---

### PLAYBOOK 8: `WAF-008` — WEB VULNERABILITY SCANNER & RECONNAISSANCE

1. **Mục tiêu**: Phát hiện và giám sát các hoạt động rà quét tự động từ các công cụ kiểm thử bảo mật.
2. **Loại tấn công**: Web Vulnerability Scanning & Active Reconnaissance.
3. **Dấu hiệu nhận diện**: Chuỗi `User-Agent` đặc thù của công cụ scan: `Acunetix`, `Nessus`, `Nikto`, `sqlmap`, `BurpSuite`, `w3af`, hoặc việc gửi hàng loạt request vào các URL nhạy cảm không tồn tại.
4. **Alert Input**: Wazuh Alert với `rule.id` 100208.
5. **Điều kiện kích hoạt**:
   - Rule IDs: `["100208", "913100"]`
   - Keywords: `["nikto", "sqlmap", "acunetix", "scanner", "dirsearch"]`
6. **Phân loại Severity**: **`MEDIUM`** (Chưa phải hành vi xâm nhập thành công).
7. **Cách thức Enrichment**: Kiểm tra xem IP có thuộc danh sách đơn vị kiểm thử được phê duyệt nội bộ không.
8. **AI Analysis**: Nhận diện loại công cụ quét và đánh giá xem đây là quét ngẫu nhiên trên diện rộng hay thám sát có chủ đích.
9. **Response Recommendation**:
   - `MONITOR`: Tiếp tục theo dõi lưu lượng mạng nếu là quét phân tán diện rộng.
   - `RATE_LIMIT_OR_BLOCK`: Đề xuất chặn tạm thời nếu tần suất quét quá lớn gây ảnh hưởng tài nguyên web.
10. **Human Approval**: Không bắt buộc nếu chỉ là hành động giám sát (`MONITOR`).
11. **Kết quả Workflow**: Tự động giải quyết hoặc nâng cấp nếu chuyển sang giai đoạn khai thác.
12. **Test liên quan**: `tests/test_waf_playbooks.py`.

---

### PLAYBOOK 9: `WAF-009` — WEB AUTHENTICATION BRUTE-FORCE & CREDENTIAL ABUSE

1. **Mục tiêu**: Bảo vệ form đăng nhập và API xác thực trước các cuộc tấn công dò mật khẩu tự động hoặc nhồi nhét thông tin đăng nhập (Credential Stuffing).
2. **Loại tấn công**: Authentication Brute-Force / Password Spraying.
3. **Dấu hiệu nhận diện**: Nhiều lần đăng nhập thất bại liên tiếp (HTTP 401 Unauthorized) từ một IP hoặc nhắm vào nhiều tài khoản người dùng khác nhau trong thời gian ngắn.
4. **Alert Input**: Wazuh Alert với `rule.id` 30101 / 100209.
5. **Điều kiện kích hoạt**:
   - Rule IDs: `["100209", "30101", "30102"]`
   - Keywords: `["multiple failed logins", "authentication failed", "brute force"]`
6. **Phân loại Severity**: **`HIGH`**.
7. **Cách thức Enrichment**: Đối chiếu MITRE ATT&CK T1110 (Brute Force: Password Spraying).
8. **AI Analysis**: Đánh giá nguy cơ tài khoản quản trị viên (`admin`, `root`) bị chiếm quyền điều khiển.
9. **Response Recommendation**:
   - `BLOCK_IP`: Đề xuất chặn IP nguồn trong 12 giờ.
   - `LOCK_ACCOUNT_TEMP`: Khóa tạm thời tài khoản bị nhắm tới và kích hoạt xác thực 2 yếu tố (MFA).
10. **Human Approval**: Bắt buộc.
11. **Kết quả Workflow**: Cập nhật trạng thái xử lý hồ sơ vụ việc.
12. **Test liên quan**: `tests/test_waf_playbooks.py`.

---

### PLAYBOOK 10: `WAF-010` — WAF EVASION & OBFUSCATED RULE BYPASS DEFENSE

1. **Mục tiêu**: Phát hiện và ứng phó các nỗ lực vượt qua chữ ký WAF thông qua các kỹ thuật làm rối mã (Obfuscation), biến đổi ký tự hoặc khai thác độ lệch cú pháp giao thức HTTP.
2. **Loại tấn công**: WAF Evasion / Obfuscation Bypass / HTTP Request Smuggling.
3. **Dấu hiệu nhận diện**: Sử dụng kỹ thuật comment lồng ghép: `/*!--+!*/`, chia nhỏ tham số HTTP Parameter Pollution (HPP), hoặc làm rối chuỗi nhị phân/hexadecimal.
4. **Alert Input**: Wazuh Alert với `rule.id` 100210.
5. **Điều kiện kích hoạt**:
   - Rule IDs: `["100210", "920100"]`
   - Keywords: `["waf evasion", "obfuscation", "parameter pollution"]`
6. **Phân loại Severity**: **`HIGH`**.
7. **Cách thức Enrichment**: Đối chiếu MITRE ATT&CK T1562.001 (Impair Defenses: Disable or Modify Tools) và T1027 (Obfuscated Files or Information).
8. **AI Analysis**: Giải mã chuỗi obfuscated để xác định mục đích tấn công thực sự ẩn giấu đằng sau (SQLi, RCE hay XSS).
9. **Response Recommendation**:
   - `INVESTIGATE`: Yêu cầu chuyên viên SOC kiểm tra chuyên sâu bản ghi gói tin mạng (pcap).
   - `UPDATE_WAF_SIGNATURE`: Cập nhật luật ModSecurity CRS tương ứng.
10. **Human Approval**: Bắt buộc.
11. **Kết quả Workflow**: Chuyển giao sang SOC Level 2/3 điều tra chuyên sâu.
12. **Test liên quan**: `tests/test_waf_playbooks.py` (4/4 pass).

---

## 3. BẢNG TỔNG HỢP SO SÁNH 10 WAF PLAYBOOKS

| Mã Playbook | Tên Kịch bản | Severity | Mã Luật Kích hoạt | MITRE Technique | Khuyến nghị Hành động | Yêu cầu Duyệt |
| :---: | :--- | :---: | :---: | :---: | :---: | :---: |
| **WAF-001** | SQL Injection Incident Triage | `CRITICAL` | 31103, 100201 | T1190, T1059 | `BLOCK_IP` (24h) | **Bắt buộc** |
| **WAF-002** | Cross-Site Scripting (XSS) | `HIGH` | 31102, 100202 | T1189, T1059.007 | `BLOCK_IP` / `CSP` | **Bắt buộc** |
| **WAF-003** | Remote Code Execution (RCE) | `CRITICAL` | 31104, 100203 | T1190, T1059 | `ISOLATE_HOST` / `KILL` | **Bắt buộc** |
| **WAF-004** | Local File Inclusion (LFI) | `HIGH` | 31101, 100204 | T1083, T1005 | `BLOCK_IP` (24h) | **Bắt buộc** |
| **WAF-005** | HTTP Flood / Layer 7 DoS | `HIGH` | 100205 | T1498, T1499 | `RATE_LIMIT` / `CAPTCHA` | **Bắt buộc** |
| **WAF-006** | Directory Traversal | `HIGH` | 100206 | T1083, T1005 | `BLOCK_IP` (24h) | **Bắt buộc** |
| **WAF-007** | Malicious File Upload | `CRITICAL` | 31105, 100207 | T1505.003, T1105 | `ISOLATE_FILE` / `BLOCK` | **Bắt buộc** |
| **WAF-008** | Web Vulnerability Scanner | `MEDIUM` | 100208 | T1595, T1592 | `MONITOR` / `RATE_LIMIT` | Tùy chọn |
| **WAF-009** | Authentication Brute-Force | `HIGH` | 30101, 100209 | T1110, T1078 | `BLOCK_IP` (12h) | **Bắt buộc** |
| **WAF-010** | WAF Evasion & Rule Bypass | `HIGH` | 100210 | T1562.001, T1027 | `INVESTIGATE` / `UPDATE` | **Bắt buộc** |
