# KẾ HOẠCH ROLLBACK (Mission 4N.39)

Mọi bước tích hợp đều đảo ngược được, theo thứ tự từ nhanh tới triệt để. Mỗi bên tự rollback trên máy của mình.

| Mức | Hành động | Ai | Lệnh | Tác động |
|---|---|---|---|---|
| R0 | Tạm dừng nhận alert ở SOAR | chủ SOAR | `SOAR_INGRESS_ENABLED=false` trong `.env` → `sudo systemctl restart soar-api` | webhook trả 503; Wazuh spool alert; không mất dữ liệu |
| R1 | Ngắt mạng tạm thời một máy | chủ máy | `sudo tailscale down` | không còn đường tailnet; bật lại `sudo tailscale up` |
| R2 | Tắt gửi từ Wazuh | đối tác | xóa block `<integration>` custom-soar-integration trong `ossec.conf` → restart wazuh-manager | Wazuh ngừng gửi |
| R3 | Rút máy khỏi tailnet | chủ máy | `sudo tailscale logout` (+ xóa máy trong admin console) | danh tính máy bị thu hồi |
| R4 | Thu hồi quyền mạng | admin tailnet | khôi phục policy trước đó (lịch sử policy trong admin console / bản trong repo) | các grant biến mất ngay |
| R5 | Gỡ Tailscale | chủ máy | `sudo apt-get remove tailscale` | trở về trạng thái trước 4N.39 |
| R6 | Thu hồi khóa webhook | chủ SOAR | đổi TOKEN/SECRET trong `.env` → restart | khóa cũ vô hiệu |

## Sau rollback

* Alert đã spool trên Wazuh (`/var/ossec/logs/soar-spool/`) vẫn còn: gửi lại khi khôi phục (`--replay-spool`) hoặc
  đối tác xóa nếu không còn cần (dữ liệu của đối tác).
* Dữ liệu đã nhận trên SOAR (alert, case, audit) **không** bị xóa khi rollback mạng; audit là append-only (4N.38).
* Code 4N.39 (probe adapter, integration health, sender) không cần rollback để tắt: probe mặc định tắt
  (`SOAR_INTEGRATION_PROBES_ENABLED` không đặt), sender chỉ chạy khi được cấu hình trong `ossec.conf`.
