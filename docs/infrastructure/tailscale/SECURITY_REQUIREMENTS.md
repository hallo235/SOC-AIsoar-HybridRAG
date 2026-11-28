# YÊU CẦU BẢO MẬT (Mission 4N.39)

| ID | Yêu cầu | Cách thực thi | Kiểm chứng | Trạng thái |
|---|---|---|---|---|
| SR-01 | Mặc định từ chối; chỉ grant F1–F3 | policy grants | `validate_policy.py` + `tests` trong policy (Tailscale từ chối lưu nếu test sai) | Offline: ĐẠT. Live: CHỜ |
| SR-02 | Không `*`, không `autogroup:internet`, không exit node, không route tự duyệt, không `via`, không Tailscale SSH | validator | 17 mutation test (`tests/test_mission4n39_tailscale_package.py`) | ĐẠT (offline) |
| SR-03 | Mỗi bên chỉ tag được máy của mình | `tagOwners` | xem lại khi onboarding | Thiết kế |
| SR-04 | Kết nối mạng ≠ quyền ứng dụng | webhook token + HMAC + timestamp; IAM/RBAC; Four-Eyes | test hiện có + `test_mission4n39_integration_health.py` (401 khi sai khóa, không vào hàng đợi) | ĐẠT (loopback) |
| SR-05 | TLS trên đường tailnet, không tắt xác minh chứng chỉ | sender: `ssl.create_default_context(cafile=…)`; từ chối `http://` tới host không loopback (trừ `SOAR_ALLOW_PLAINTEXT_HTTP=1`) | `test_mission4n39_wazuh_sender_transport.py` (server TLS tự ký thật) | ĐẠT (loopback) |
| SR-06 | Không mất sự kiện khi đứt kết nối | retry 3 lần có backoff; spool 0600 giới hạn 5000 file; `--replay-spool`; 400/413/422 không retry | test outage → spool → replay | ĐẠT (loopback; quyền 0600 chỉ test trên POSIX) |
| SR-07 | Không xử lý trùng | fingerprint + `ingress_id` | E2E loopback: gửi lại cùng alert → cùng `ingress_id` | ĐẠT |
| SR-08 | Không hiển thị "connected" khi chưa có bằng chứng | `integration_health`: RECEIVING chỉ khi webhook đã nhận sự kiện xác thực; adapter probe TCP thật, nhãn `verification=tcp`; Tailscale online ≠ connected | `test_mission4n39_adapter_probe.py`, `test_mission4n39_integration_health.py` | ĐẠT |
| SR-09 | Không lộ bí mật | health chỉ lưu loại lỗi; script không in giá trị `.env`; không lưu `PublicKey` Tailscale | test kiểm tra khóa không xuất hiện trong response | ĐẠT |
| SR-10 | DB/API không lộ | uvicorn 127.0.0.1; PG cục bộ; `tests` deny 5432/8765/7687/8000; `ts_readiness_ubuntu.sh` báo BLOCKER nếu bind non-loopback | script + policy tests | Offline: ĐẠT |
| SR-11 | Không thao tác hạ tầng đối tác khi chưa có phép | script read-only; không chạy `tailscale up/set/login` | test quét script | ĐẠT |
| SR-12 | Không containment | không grant RDP/WinRM/SSH từ SOAR tới endpoint; `executed: false` | policy tests | ĐẠT (offline) |
| SR-13 | Đồng hồ đồng bộ (timestamp ±300 s) | NTP/chrony trên D2 và D3 | `timedatectl` khi onboarding | CHỜ |
| SR-14 | Xoay khóa webhook | đổi đồng thời ở `ossec.conf` (api_key) và `.env` (TOKEN, SECRET); alert bị 401 trong lúc đổi được spool rồi replay | quy trình trong `CONNECTIVITY_RUNBOOK.md` | Thiết kế |

## Tăng cường tùy chọn trên VM SOAR (KHÔNG tự áp dụng — chủ SOAR quyết định)

* Chỉ cho phép webhook từ tailnet/loopback trong Nginx (thêm vào server 443, trước `location /`):
  ```nginx
  location = /api/webhook/wazuh {
      allow 100.64.0.0/10;   # tailnet
      allow 127.0.0.1;
      deny all;
      limit_req zone=soar_api_limit burst=30 nodelay;
      proxy_pass http://soar_api;
      # giữ nguyên các proxy_set_header như location /
  }
  ```
* ufw: chỉ mở 443/22 trên `tailscale0` và LAN quản trị: `sudo ufw allow in on tailscale0 to any port 443 proto tcp`.
* Cả hai đều thay đổi exposure của VM → cần chủ SOAR duyệt và kiểm thử lại console từ LAN hiện tại trước khi bật.
