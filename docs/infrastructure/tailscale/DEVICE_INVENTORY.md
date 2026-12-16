# DANH MỤC THIẾT BỊ (Mission 4N.39)

Trạng thái "Đã kiểm chứng" chỉ ghi khi có bằng chứng thật. Hiện **chưa có thiết bị nào được enroll vào Tailscale**.

| # | Thiết bị | Chủ sở hữu | Vai trò | Cần Tailscale? | Tag đề xuất | Thông tin đã biết | Trạng thái |
|---|---|---|---|---|---|---|---|
| D1 | Máy Windows vật lý (dev) | Chủ SOAR | VS Code, chạy VMware chứa VM SOAR | Không bắt buộc (đã tới VM SOAR qua VMnet cục bộ); cần nếu muốn quản trị từ xa | (người dùng, `group:soar-admins`) | Windows 11; Tailscale chưa cài; không có SSH key/config trong `~/.ssh` | ĐÃ KIỂM CHỨNG (máy này) |
| D2 | VM SOAR Ubuntu | Chủ SOAR | API, worker, PostgreSQL, ChromaDB | **Có** | `tag:soar` | `<lab-lan-ip-131>`, `/opt/soc-aisoar`, Nginx 80/443 (ghi chú 2026-11-24) | KHÔNG TRUY CẬP ĐƯỢC 2026-11-25 |
| D3 | VM Wazuh manager | Đối tác | SIEM, integratord gửi webhook | **Có** | `tag:wazuh` | chưa biết (IP, phiên bản Wazuh, OS) | CHƯA CUNG CẤP |
| D4 | VM WAF + web app có lỗ hổng | Đối tác | ModSecurity, mục tiêu tấn công lab | Không (log qua Wazuh agent) | `tag:waf` (chỉ định nghĩa, không cấp quyền) | chưa biết | CHƯA CUNG CẤP |
| D5 | Windows Server | Đối tác | endpoint, Sysmon + Wazuh agent | Không | `tag:windows-endpoint` | chưa biết | CHƯA CUNG CẤP |
| D6 | Windows 10 | Đối tác | endpoint, Sysmon + Wazuh agent | Không | `tag:windows-endpoint` | chưa biết | CHƯA CUNG CẤP |
| D7 | Linux test endpoint | Đối tác | endpoint | Không | `tag:linux-endpoint` | chưa biết | CHƯA CUNG CẤP |
| D8 | Subnet router | — | — | **Không dùng** (Model B không chọn) | `tag:subnet-router` (không có owner) | — | KHÔNG ÁP DỤNG |

## Dịch vụ trên từng thiết bị liên quan tới tích hợp

| Thiết bị | Dịch vụ | Cổng | Bind | Lộ qua tailnet? |
|---|---|---|---|---|
| D2 | Nginx (webhook + console) | 443 (80 → redirect) | tất cả interface | Có: 443 cho `tag:wazuh` và `group:soar-admins` |
| D2 | OpenSSH | 22 | tất cả interface | Có: chỉ `group:soar-admins` |
| D2 | uvicorn (SOAR API) | 8765 | 127.0.0.1 | Không |
| D2 | PostgreSQL | 5432 | cục bộ | Không |
| D2 | ChromaDB | (file) | — | Không |
| D3 | Wazuh API | 55000 | (chưa biết) | Không (luồng O1 tắt) |
| D3 | Wazuh agent enrollment/events | 1515/1514 | LAN đối tác | Không |

Thông tin cần đối tác cung cấp: xem `FRIEND_INFRASTRUCTURE_ONBOARDING.md` §2.
