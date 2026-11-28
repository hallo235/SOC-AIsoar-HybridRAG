# ONBOARDING HẠ TẦNG ĐỐI TÁC — checklist cho cả hai chủ hạ tầng (Mission 4N.39)

Hạ tầng Wazuh/WAF/Windows thuộc về đối tác. Không ai được enroll máy, đổi policy, cài phần mềm, đổi firewall,
SSH, mạng VMware hay quảng bá subnet trên máy của người kia. Mỗi bên chỉ thao tác trên máy của mình.

## 1. Đối tác nhận được gì / cho đi gì

| Đối tác **cho** | Đối tác **không** cho |
|---|---|
| 1 VM (Wazuh manager) vào tailnet lab, tag `tag:wazuh` | quyền SSH/RDP vào bất kỳ máy nào |
| VM đó được mở **một** kết nối ra: tới SOAR TCP 443 | bất kỳ kết nối nào **vào** máy của đối tác (policy test chứng minh) |
| alert Wazuh (theo ngưỡng level thỏa thuận) | subnet, exit node, dữ liệu ngoài alert |
| | WAF/Windows/Linux endpoint **không** cần cài Tailscale |

## 2. Thông tin đối tác cần cung cấp (không gửi mật khẩu)

- [ ] OS và phiên bản Wazuh manager; có Python của Wazuh (`/var/ossec/framework/python/bin/python3`)?
- [ ] Chế độ mạng VMware của VM Wazuh (NAT/bridged/host-only), subnet LAN (để kiểm tra trùng `100.64.0.0/10` và LAN chủ SOAR)
- [ ] Wazuh agent trên WAF / Windows Server / Windows 10 đã gửi về manager chưa (giả định A2)
- [ ] Ngưỡng `level` và nhóm rule muốn gửi sang SOAR
- [ ] E-mail tài khoản Tailscale sẽ dùng (thay placeholder `infra-partner@example.com`)
- [ ] Đồng hồ VM đồng bộ NTP (`timedatectl`)

## 3. Chủ SOAR chuẩn bị

- [ ] Bật VM SOAR, `bash scripts/tailscale/ts_readiness_ubuntu.sh --role soar` → 0 BLOCKER
- [ ] Chứng chỉ Nginx có SAN khớp tên sẽ dùng trên tailnet (MagicDNS/100.x)
- [ ] Khóa webhook mới (TOKEN = SECRET), `SOAR_WEBHOOK_REQUIRE_TIMESTAMP=true`, `SOC_ALLOW_REMOTE=true`, `SOC_IAM_STRICT=true`
- [ ] Backup DB và `alembic upgrade head` (Four-Eyes CHECK + audit append-only) — NEXT_ACTIONS A-03
- [ ] Thay placeholder `soar-owner@example.com`; `python scripts/tailscale/validate_policy.py --strict` → VALID

## 4. Đối tác chuẩn bị

- [ ] `bash ts_readiness_ubuntu.sh --role wazuh` trên Wazuh manager → 0 BLOCKER
- [ ] Đọc `TAILSCALE_ACCESS_POLICY.hujson` và `NETWORK_FLOW_MATRIX.md`; đồng ý hoặc yêu cầu sửa
- [ ] Cài `integrations/wazuh/custom-soar-integration*` (đọc script trước khi cài) và đặt `soar-ca.pem`

## 5. Chấp thuận bằng văn bản (cả hai ký/xác nhận trước Stage 3)

| Nội dung | Chủ SOAR | Đối tác |
|---|---|---|
| Phương án tailnet (L1 tailnet lab riêng; ai là admin) | ☐ | ☐ |
| Policy phiên bản (ghi hash: `sha256sum TAILSCALE_ACCESS_POLICY.hujson`) | ☐ | ☐ |
| Danh sách máy enroll: VM SOAR, Wazuh manager (không máy nào khác) | ☐ | ☐ |
| Luồng O1/O2: TẮT | ☐ | ☐ |
| Thời gian thử nghiệm và cách liên lạc khi sự cố | ☐ | ☐ |
| Quyền rollback đơn phương bất cứ lúc nào (`ROLLBACK_PLAN.md`) | ☐ | ☐ |

## 6. Thực hiện

Theo `CONNECTIVITY_RUNBOOK.md` Stage 3 → Stage 4. Kết quả, kể cả thất bại, ghi vào hồ sơ mission tiếp theo.
Chỉ ghi "live integration verified" khi Stage 4 bước 1–5 thành công với bằng chứng.
