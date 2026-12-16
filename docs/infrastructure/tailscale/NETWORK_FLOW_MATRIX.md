# MA TRẬN LUỒNG MẠNG (Mission 4N.39)

Bản máy đọc được (nguồn sự thật): `network_flows.json`. Policy được kiểm chéo với file này bằng
`python scripts/tailscale/validate_policy.py`. Cổng lấy từ code/cấu hình, không phải mặc định giả định.

## 1. Luồng bắt buộc

| ID | Nguồn | Đích | Proto/Cổng | Chiều | Mục đích | Xác thực | Mã hóa | Quyền cần | Lệnh kiểm chứng | Rủi ro |
|---|---|---|---|---|---|---|---|---|---|---|
| F1 | `tag:wazuh` (D3) | `tag:soar` (D2) | TCP 443 | Wazuh → SOAR | integratord đẩy alert tới `POST /api/webhook/wazuh` | token (`Authorization`/`X-SOC-Webhook-Key`) + HMAC-SHA256 (`X-SOC-Signature`) + `X-SOC-Timestamp` | WireGuard + TLS (Nginx) | `SOAR_WEBHOOK_TOKEN`=`SOAR_WEBHOOK_SECRET` (cùng giá trị — sender dùng một khóa cho cả hai) | `python3 scripts/tailscale/soar_net_diag.py --role wazuh --map tag:soar=<soar> --cacert /var/ossec/etc/soar-ca.pem` | khóa webhook lộ → giả mạo alert (giảm: HMAC, timestamp, rate limit, xoay khóa) |
| F2 | `group:soar-admins` | `tag:soar` | TCP 22 | admin → SOAR | VS Code Remote SSH | OpenSSH key | WireGuard + SSH | tài khoản Linux trên D2 | `ssh -o BatchMode=yes <user>@<soar> true` | lộ key → shell (giảm: chỉ key, không password) |
| F3 | `group:soar-admins` | `tag:soar` | TCP 443 | admin → SOAR | console SOC, API | IAM SOAR (RBAC, Four-Eyes) | WireGuard + TLS | tài khoản IAM | `soar_net_diag.ps1 -Role admin -Map @{'tag:soar'='<soar>'}` | — |

## 2. Luồng tùy chọn (TẮT)

| ID | Nguồn → Đích | Cổng | Mục đích | Điều kiện bật |
|---|---|---|---|---|
| O1 | `tag:soar` → `tag:wazuh` | TCP 55000 | Wazuh REST API (probe sức khỏe; **chưa có tính năng pull**) | đối tác đồng ý + tài khoản Wazuh API read-only + `SOAR_INTEGRATION_PROBES_ENABLED=true` + cập nhật `network_flows.json` (`enabled: true`) và bỏ comment grant |
| O2 | `group:infra-partner` → `tag:soar` | TCP 443 | đối tác xem console | chủ SOAR đồng ý + tài khoản IAM với role canonical |

## 3. Luồng phải bị chặn (đã có trong `tests` của policy và trong `soar_net_diag`)

| Nguồn → Đích | Cổng | Lý do |
|---|---|---|
| `tag:wazuh` → `tag:soar` | 22, 5432, 8765, 7687, 8000 | không shell; DB/API/Neo4j/Chroma không bao giờ lộ |
| `tag:soar` → `tag:wazuh` | 22, 55000, 1514 | SOAR không quản trị máy đối tác; O1 tắt; kênh agent thuộc LAN đối tác |
| `tag:soar` → `tag:windows-endpoint` | 3389, 5985 | không RDP/WinRM: containment không bao giờ được thực thi |
| `tag:soar` → `tag:waf` | 443 | không đẩy rule WAF |
| `tag:waf`, `tag:windows-endpoint`, `tag:linux-endpoint` → `tag:soar` | 443 | chỉ đi qua Wazuh |
| `group:infra-partner` → `tag:soar` | 22, 443 | đối tác không có shell; O2 tắt |
| `group:soar-admins` → `tag:wazuh` | 22 | chủ SOAR không quản trị máy đối tác |

## 4. Không bao giờ nằm trên tailnet

PostgreSQL 5432 (cục bộ) · uvicorn 8765 (127.0.0.1) · Neo4j Aura 7687 (cloud, ra Internet) · ChromaDB (file) ·
Gemini API 443 (ra Internet).
