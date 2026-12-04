# THIẾT KẾ SUBNET ROUTER (Model B) — ĐÁNH GIÁ, KHÔNG ĐƯỢC CHỌN

## Kết luận

Model B **không cần** cho kiến trúc hiện tại: luồng duy nhất là Wazuh manager → SOAR 443, và Wazuh manager là VM Linux
chạy được Tailscale (giả định A1). Subnet router sẽ làm lộ cả một dải mạng của đối tác, che danh tính thiết bị (SNAT
mặc định bật) và đòi hỏi thay đổi mạng VMware/IP forwarding — trái nguyên tắc tối thiểu.

## Khi nào xét lại

Chỉ khi **đồng thời**: (1) có thiết bị cần SOAR truy cập trực tiếp nhưng không cài được Tailscale (appliance WAF,
thiết bị mạng), **và** (2) có tính năng SOAR thật sự gọi tới thiết bị đó (hiện không có: adapter chỉ đọc fixture),
**và** (3) chủ hạ tầng đồng ý bằng văn bản.

## Nếu được phê duyệt — thiết kế tối thiểu

| Hạng mục | Yêu cầu |
|---|---|
| Thông tin cần kiểm tra trước | chế độ mạng VMware (NAT/bridged/host-only), subnet, gateway, trùng dải với LAN chủ SOAR, `100.64.0.0/10`, firewall hiện có |
| Router | một VM Linux riêng của đối tác, tag `tag:subnet-router` (tagOwners rỗng → chỉ admin gán) |
| Route | **/32 cho từng thiết bị**, không quảng bá cả /24. Ví dụ: `sudo tailscale set --advertise-routes=192.0.2.10/32` |
| Phê duyệt | admin duyệt route thủ công trong console; **không** dùng `autoApprovers` |
| IP forwarding | `net.ipv4.ip_forward = 1` trong `/etc/sysctl.d/99-tailscale.conf` (chỉ trên router) |
| Policy | grant riêng: `{"src": ["tag:soar"], "dst": ["192.0.2.10/32"], "ip": ["tcp:<cổng cụ thể>"]}` + `tests` deny các cổng khác |
| SNAT | để mặc định (bật); nếu tắt `--snat-subnet-routes=false` phải có route trả về `100.64.0.0/10` |
| Client | SOAR Linux cần `sudo tailscale set --accept-routes` |
| Exit node | **không** |
| Gỡ bỏ | `sudo tailscale set --advertise-routes=` trên router, xóa grant, admin gỡ route |

Validator (`scripts/tailscale/validate_policy.py`) hiện coi `autoApprovers.routes`, `via`, `autogroup:internet` là
lỗi — nếu Model B được duyệt, phải cập nhật validator và `network_flows.json` cùng lúc và ghi ADR mới.
