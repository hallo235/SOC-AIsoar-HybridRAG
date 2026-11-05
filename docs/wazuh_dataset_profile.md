# Báo Cáo Khảo Sát và Đặc Tả Dữ Liệu Wazuh Dataset (`datatest.zip`)

**Ngày thực hiện:** 2026-10-27  
**Vị trí file lưu trữ:** `D:\quang_nguyen_ptit\SOC-aichat-graphRAG-\datatest.zip` (Kích thước: 10,607 bytes ~ 10.4 KB)  
**Tác giả khảo sát:** Senior Python Engineer & SOC/SOAR Architect  

---

## 1. Cấu Trúc và Danh Sách Tệp Bên Trong ZIP

Kiểm tra an toàn đường dẫn (Path Traversal Check):
- Tất cả tệp đều nằm trong tiền tố an toàn `mau/`.
- Không chứa ký tự traversal (`..`), không có ký tự ổ đĩa Windows (`C:`) hoặc dấu phân cách tuyệt đối (`/`).
- Quá trình giải nén hoặc đọc luồng trực tiếp (in-memory streaming) bảo đảm an toàn.

| Đường dẫn trong ZIP | Dung lượng gốc (bytes) | Dung lượng nén (bytes) | Định dạng | Mục đích / Mô tả |
| :--- | :--- | :--- | :--- | :--- |
| `mau/interface-ai-agent.md` | 1,784 | 997 | Markdown | Đặc tả kỹ thuật giao tiếp giữa VigilAI (Wazuh) và AI Agent |
| `mau/samples/README.md` | 2,615 | 1,391 | Markdown | Tài liệu hướng dẫn bộ mẫu dữ liệu lab Kali & DVWA / ModSecurity |
| `mau/samples/alerts/alerts-samples.jsonl` | 17,388 | 3,262 | NDJSON/JSONL | 8 bản ghi alert Wazuh chuẩn (nguồn chính cho SOAR replay) |
| `mau/samples/raw-logs/raw-dvwa-access.log` | 671 | 273 | Plaintext Log | 3 dòng Apache access log (đã khôi phục Client IP qua `mod_remoteip`) |
| `mau/samples/raw-logs/raw-waf-audit.json` | 2,844 | 1,289 | JSON | 1 bản ghi ModSecurity JSON audit log chi tiết |
| `mau/samples/raw-logs/raw-waf-denied.log` | 745 | 492 | Plaintext Log | 1 dòng Nginx/ModSecurity error log (Access denied 403) |
| `mau/samples/raw-logs/raw-waf-warning.log` | 1,721 | 715 | Plaintext Log | 2 dòng ModSecurity warning log (CRS rules matched) |

---

## 2. Đặc Tả Cấu Trúc Schema Alert Wazuh Thực Tế

Phân tích từ 8 bản ghi trong `mau/samples/alerts/alerts-samples.jsonl`:

### 2.1. Các trường dữ liệu cốt lõi
- `timestamp`: Chuỗi ISO 8601 kèm timezone, ví dụ `2026-10-16T01:33:27.011+0700`.
- `id`: Mã định danh sự kiện từ Wazuh manager, ví dụ `"1792089207.3744181"`.
- `rule`:
  - `id`: Mã rule Wazuh (dạng chuỗi), ví dụ `"100201"`, `"100210"`, `"100220"`, `"31106"`.
  - `level`: Mức độ cảnh báo Wazuh từ 1 đến 16 (số nguyên int, trong mẫu gồm `6, 8, 10, 13`).
  - `description`: Mô tả ngắn gọn về sự kiện phát hiện.
  - `groups`: Mảng phân loại sự kiện, ví dụ `["modsec", "web", "attack", "sqli"]` hoặc `["web", "accesslog", "attack"]`.
  - `mitre`: Đối tượng MITRE ATT&CK gồm `id`, `tactic`, `technique` (ví dụ `T1190` - *Exploit Public-Facing Application*, `T1059` - *Execution*, `T1595` - *Active Scanning*).
  - `firedtimes`: Số lần rule kích hoạt (ví dụ 1 đến 193).
  - Compliance (nếu có, ví dụ rule 31106): `pci_dss`, `gdpr`, `nist_800_53`, `tsc`.
- `agent`:
  - `id`: Định danh agent (trong mẫu là `"000"` - wazuh-server nhận syslog trung tâm).
  - `name`: Tên agent (`"wazuh-server"`).
  - `ip`: `null` (do sự kiện thu thập từ syslog server trung gian).
- `manager`:
  - `name`: `"wazuh-server"`.
- `location`: Địa chỉ nguồn tạo log/vị trí dịch vụ, ví dụ `"192.168.100.20"` (Web WAF/DVWA host).
- `decoder`:
  - `name`: Tên decoder xử lý, ví dụ `"modsec"` hoặc `"web-accesslog"`.
- `data`: Các trường trích xuất được từ log:
  - `srcip`: IP của bên gửi request (ví dụ `"192.168.100.10"`).
  - `url`: Đường dẫn URI/truy vấn HTTP mục tiêu (ví dụ `/?id=1%27%20OR%20%271%27=%271`, `/webchat/register.php?...`).
  - `modsec_id`: Rule ID của ModSecurity CRS nếu là WAF log (ví dụ `"942100"`, `"941390"`, `"949110"`).
  - `modsec_msg`: Nội dung thông điệp ModSecurity.
  - `modsec_action`: Hành vi của WAF (ví dụ `"Access denied"` khi engine `On`, hoặc vắng mặt khi `DetectionOnly`).
  - `protocol`, `id` (trong decoder `web-accesslog`): `protocol="GET"`, `id="200"` (HTTP status code 200).
- `full_log`: Chuỗi log gốc thô trước khi chuẩn hóa.
- `previous_output`: (Đặc biệt có trong rule tương quan correlation `100220`): chuỗi log gom nhiều cảnh báo thành phần trong 60 giây.

### 2.2. Đánh giá tính toàn vẹn và trường thiếu/bất thường
1. **Thiếu `dstip` trong đối tượng `data`**: Không có trường `data.dstip` trực tiếp; trường `location` mang giá trị IP máy chủ mục tiêu (`192.168.100.20`). Normalizer cần ánh xạ fallback `destination_ip = data.get("dstip") or location`.
2. **`agent.ip` bị null**: Do log tới Wazuh Manager qua remote syslog, `agent.id="000"`, không có IP agent cục bộ. Normalizer cần xử lý an toàn, không giả định `agent.ip` luôn tồn tại.
3. **Payload không tin cậy (Untrusted Input)**: `data.url` và `full_log` chứa chuỗi SQL Injection (`' OR '1'='1`), XSS `<script>alert(...)`, Directory Traversal `../../../../etc/passwd` và `win.ini`. Tuyệt đối không thực thi các chuỗi này; phải sanitize/redact khi hiển thị hoặc đưa vào query downstream.
4. **Không có thông tin đăng nhập/mật khẩu thực tế**: Dữ liệu là môi trường lab an toàn, IP dải cục bộ `192.168.100.0/24`.

---

## 3. Thống Kê Dữ Liệu Chi Tiết

- **Tổng số bản ghi trong `alerts-samples.jsonl`**: 8 bản ghi.
- **Bản ghi hợp lệ**: 8 / 8 (100% cú pháp JSON hợp lệ).
- **Số bản ghi lỗi parsing**: 0.
- **Tỷ lệ trùng lặp**: 0% (8 ID sự kiện duy nhất, từ `1792088236.97760` đến `1792089207.3744181`).
- **Khoảng thời gian log**: Từ `2026-10-16T01:17:16.514+0700` đến `2026-10-16T01:33:27.017+0700` (~16 phút).
- **Tác nhân nguồn (`srcip`)**: 100% từ `192.168.100.10` (Kali lab attacker).
- **Mục tiêu (`location`)**: 100% tại `192.168.100.20` (WAF / DVWA target).

### Phân bố theo Rule ID & Severity Level
| Rule ID | Level Wazuh | Nhóm sự kiện | Số lượng | Mô tả sự kiện |
| :--- | :---: | :--- | :---: | :--- |
| `100201` | 8 | modsec, web, attack, sqli | 1 | WAF: SQL Injection từ 192.168.100.10 |
| `100202` | 8 | modsec, web, attack, xss | 1 | WAF: XSS từ 192.168.100.10 |
| `100203` | 10 | modsec, web, attack, rce | 1 | WAF: Remote Command Execution từ 192.168.100.10 |
| `100204` | 8 | modsec, web, attack, lfi | 1 | WAF: LFI / Path Traversal từ 192.168.100.10 |
| `100206` | 6 | modsec, web, attack, scanner | 1 | WAF: Scanner/công cụ tấn công từ 192.168.100.10 |
| `100210` | 10 | modsec, web, attack, blocked | 1 | WAF: Vượt ngưỡng điểm bất thường (CRS 949110) - Access denied |
| `100220` | 13 | modsec, web, attack, correlation | 1 | Tương quan: Tấn công dồn dập (>=5 request bị chặn / 60s) |
| `31106` | 6 | web, accesslog, attack | 1 | Dấu hiệu tấn công lọt: Web attack trả mã HTTP 200 (DVWA accesslog) |

---

## 4. Phân Biệt: Dấu Hiệu Phát Hiện, Bằng Chứng và Kết Luận

Hệ thống SOAR phân định rõ 3 khái niệm:

1. **Dấu hiệu phát hiện (Detection Indicator)**:
   - Wazuh `rule.level` là độ nhạy và mức cảnh báo cấu hình tĩnh của hệ thống SIEM (ví dụ rule 100220 level 13 chỉ là số đếm request vượt ngưỡng). Không được suy diễn thẳng level cao = máy chủ đã bị chiếm quyền.
2. **Bằng chứng thực tế (Evidence)**:
   - Các trường cụ thể: `data.srcip`, `data.url`, `data.modsec_action`, `data.id` (HTTP status code), `full_log`.
   - Ví dụ:
     - Rule `100210`: Bằng chứng cho thấy request có chuỗi SQLi nhưng đã nhận `data.modsec_action: Access denied` -> **Bị chặn thành công tại WAF, chưa xâm nhập thành công**.
     - Rule `31106`: Bằng chứng cho thấy request SQLi đi qua DVWA và ứng dụng trả mã HTTP `200` -> **Dấu hiệu nguy cơ cao payload đã được web app xử lý thành công**, cần analyst kiểm tra phản hồi thực tế.
3. **Kết luận và Đề xuất (Conclusion & Action)**:
   - Kết luận được hình thành qua SOAR Pipeline (Rule Engine + Graph Context + AI Analyst).
   - Tự động hóa đề xuất hành động (`BLOCK_IP`, `ISOLATE_HOST`) nhưng giữ cờ an toàn `executed: false`, chờ Analyst SOC1 duyệt.

---

## 5. Giới Hạn Của Bộ Dữ Liệu (Dataset Limitations)

1. **Quy mô tập mẫu**: Bộ dữ liệu gồm 8 alert tiêu biểu cho 8 loại tấn công web khác nhau trong lab. Đây là tập test/replay dùng để kiểm thử tính toàn vẹn của pipeline, không dùng để huấn luyện mô hình học máy.
2. **Audit log chưa được Wazuh decode**: Tệp `raw-waf-audit.json` chứa thông tin rất chi tiết (HTTP headers, request/response body đầy đủ), nhưng trong thực tế Wazuh đưa audit log qua rule 1002 (level 2) nên không tạo alert riêng. SOAR pipeline cần tập trung xử lý `alerts-samples.jsonl`.
3. **Môi trường cục bộ**: Mọi địa chỉ IP đều là dải nội bộ `192.168.100.x` và host `000`. Cần đảm bảo hệ thống SOAR không cố gắng thực hiện reverse DNS công khai hay gửi thông tin ra ngoài.
