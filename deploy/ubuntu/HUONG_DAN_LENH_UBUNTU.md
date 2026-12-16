# Hướng dẫn lệnh trên Ubuntu — SOC-AIsoar Dashboard

Tài liệu gồm hai phần tách riêng:

- **Phần A — Cập nhật dự án trên Ubuntu:** chạy khi có phiên bản mới, cần quyền `sudo`.
- **Phần B — Lệnh CLI vận hành (`soar`):** dùng hằng ngày để thao tác giống dashboard web.

Quy ước:
- Thư mục cài đặt trên máy chủ là `/opt/soc-aisoar`. Các dịch vụ là `soar-api`, `soar-worker`, `soar-wazuh-pull`, `nginx` và `postgresql`.
- `<soar-host>` là địa chỉ máy Ubuntu (tailnet hoặc LAN), `<user>` là tài khoản SSH. Giá trị thật chỉ nằm trong ghi chú
  riêng của chủ dự án, **không ghi vào git**.
- Dòng bắt đầu bằng `#` là giải thích, không phải lệnh.

---

## PHẦN A — CẬP NHẬT DỰ ÁN TRÊN UBUNTU

### A0. Chọn cách cập nhật

| Trường hợp | Dùng | Có đụng `.env`, nginx, TLS, systemd, Tailscale, database? |
|---|---|---|
| Chỉ đổi code hoặc giao diện; không có migration mới, `requirements.txt` không đổi | **Patch code-only** (A1–A4) | **Không.** Luồng kết nối Wazuh được giữ nguyên. |
| Có migration database, đổi thư viện, hoặc đổi file nginx/systemd | Bản release đầy đủ (A6) | Có: render lại nginx, chạy migration |

Không cần đoán: `apply_patch.sh` tự **từ chối** patch nếu cần migration hoặc thư viện đã thay đổi. Khi đó dùng A6.

### A1. Trên máy Windows: build patch từ một commit đã push

```powershell
# Đứng trong thư mục repo, trên nhánh release/2026-11-28-baseline
git pull
git rev-parse --short HEAD                     # lấy mã commit, ví dụ 09fb253
.venv\Scripts\python scripts\release\build_patch.py 09fb253 --out D:\soar-release
# Kết quả: D:\soar-release\soar-patch-<sha12>.tar.gz và file .sha256 đi kèm
```

### A2. Chép patch và script sang Ubuntu

```powershell
scp D:\soar-release\soar-patch-<sha12>.tar.gz D:\soar-release\soar-patch-<sha12>.tar.gz.sha256 <user>@<soar-host>:/tmp/
scp deploy\ubuntu\apply_patch.sh deploy\ubuntu\soar-cli.sh <user>@<soar-host>:/tmp/
```

### A3. Trên Ubuntu: kiểm tra và áp patch

```bash
cd /tmp
sha256sum -c soar-patch-<sha12>.tar.gz.sha256          # phải in "OK"; nếu không thì DỪNG, file bị hỏng hoặc sai
sudo bash /tmp/apply_patch.sh /tmp/soar-patch-<sha12>.tar.gz
```

Script tự làm theo thứ tự:
1. Giải nén vào thư mục tạm và chỉ chấp nhận `soar/`, `soc_dashboard/`, `playbooks/`.
2. So database head và `requirements.txt`. Nếu khác thì in `REFUSED` và không thay đổi gì.
3. Thử import code mới trước khi đụng tới dịch vụ.
4. Backup code hiện tại vào `/opt/soc-aisoar-code-prepatch-<thời gian>.tgz`.
5. Chép code mới, restart `soar-api` và `soar-worker`.
6. Chờ API sẵn sàng tối đa 90 giây. Nếu lỗi thì **tự rollback** về bản backup.

Thành công khi thấy dòng `=== PATCH <sha12> APPLIED (backup …) ===`.

### A4. Kiểm tra sau khi cập nhật

```bash
soar services                      # 4 dịch vụ phải ở trạng thái active (soar-wazuh-pull có thể inactive nếu chưa bật pull)
soar health                        # API ready, exit code 0
soar logs api -n 50 -p warning     # không có lỗi mới sau thời điểm restart
soar logs worker -n 50 -p warning
sudo -u socuser soar queue inspect # hàng đợi không dồn và không có mục DEAD_LETTER mới
# Sau đó mở dashboard trên trình duyệt và nhấn Ctrl+F5 để tải lại JS/CSS mới.
# Chờ một alert thật từ Wazuh hoặc nhờ phía Wazuh gửi một alert thử, rồi kiểm tra bằng: soar alerts list --limit 5
```

### A5. Cài CLI lần đầu (chỉ làm một lần; lặp lại khi `soar-cli.sh` thay đổi)

```bash
# /opt/soc-aisoar có quyền 750 (socuser:socgroup). Tài khoản vận hành phải thuộc nhóm socgroup, nếu không
# "soar" sẽ báo ".venv/bin/python not found". Lưu ý: thành viên socgroup đọc được cả file cấu hình .env (quyền 640),
# nên chỉ thêm tài khoản quản trị máy chủ vào nhóm này.
sudo usermod -aG socgroup "$USER"
newgrp socgroup                                                          # hoặc đăng xuất rồi đăng nhập lại
sudo install -m 0755 /tmp/soar-cli.sh /usr/local/bin/soar                # lệnh "soar" chạy từ mọi thư mục
soar completion bash | sudo tee /etc/bash_completion.d/soar >/dev/null    # bật gợi ý bằng phím Tab
exec bash                                                                # nạp lại shell để Tab hoạt động
```

### A6. Cập nhật bằng bản release đầy đủ (chỉ khi patch bị từ chối)

```powershell
# Windows: build release từ commit đã push
.venv\Scripts\python scripts\release\build_release.py <sha> --out D:\soar-release
scp D:\soar-release\soc-aisoar-<sha12>.tar.gz* <user>@<soar-host>:/tmp/
```
Các bước còn lại trên Ubuntu (backup database, giải nén, `deploy.sh`, migration, kiểm tra) làm đúng theo
`docs/operations/DEPLOYMENT.md`. `deploy.sh` giữ nguyên `.env` và đường dẫn chứng chỉ TLS, nhưng **ghi đè file
nginx** bằng template trong repo. Nếu đã sửa tay nginx trên máy chủ để kết nối Wazuh, hãy backup
`/etc/nginx/sites-available/soar.conf` trước.

### A7. Quay lui patch thủ công (khi đã áp xong nhưng muốn trở lại bản cũ)

```bash
ls -1t /opt/soc-aisoar-code-prepatch-*.tgz | head -3             # các bản backup mới nhất
sudo tar xzf /opt/soc-aisoar-code-prepatch-<thời gian>.tgz -C /opt/soc-aisoar
sudo chown -R socuser:socgroup /opt/soc-aisoar/soar /opt/soc-aisoar/soc_dashboard /opt/soc-aisoar/playbooks
sudo systemctl restart soar-api soar-worker
soar health
```

### A8. Cấu hình webhook liên quan tới bản cập nhật (sửa trong `/opt/soc-aisoar/.env`, rồi `sudo systemctl restart soar-api`)

| Biến | Giá trị nên dùng | Ghi chú |
|---|---|---|
| `SOAR_WEBHOOK_HMAC_V2_REQUIRED` | `false` cho tới khi phía Wazuh cài sender mới | Nếu đặt `true` khi phía Wazuh còn dùng sender cũ, **mọi alert sẽ bị từ chối 401** |
| `SOAR_WEBHOOK_REQUIRE_TIMESTAMP` | `true` | Sender của repo luôn gửi timestamp |

---

## PHẦN B — LỆNH CLI VẬN HÀNH (`soar`)

Có ba nhóm lệnh:

| Nhóm | Chạy bằng | Quyền |
|---|---|---|
| **[console]**: giống dashboard web | `soar …` bằng tài khoản của chính mình (sau `soar login`) | Do server kiểm tra RBAC và Four-Eyes, giống hệt trên web |
| **[ubuntu]**: xem dịch vụ và log | `soar services`, `soar logs …` | Chỉ đọc |
| **Bảo trì**: đọc database trực tiếp | `sudo -u socuser soar …` | Cần môi trường dịch vụ (`.env`) |

Tùy chọn chung: `--json` để in JSON (dùng trong script), `--help` sau mọi lệnh để xem chi tiết.
Exit code: `0` ok · `1` kiểm tra thất bại · `2` sai cú pháp · `3` không kết nối được API · `4` chưa đăng nhập ·
`5` không đủ quyền · `6` không tìm thấy.

### B1. Đăng nhập và phiên làm việc

```bash
soar login -u soc1                 # hỏi mật khẩu; phiên lưu ở ~/.config/soar-cli (quyền 600)
soar whoami                        # tài khoản, vai trò, quyền hiện có
soar logout                        # thu hồi phiên trên server và xoá phiên cục bộ
# Khi gọi API qua HTTPS (từ máy khác): soar login --url https://<soar-host> --ca-file /path/soar-ca.pem -u soc1
```

### B2. Tổng quan và theo dõi (L1, L2)

```bash
soar overview                                  # số alert theo mức độ/trạng thái, approval đang chờ, hàng đợi
soar health                                    # API có sẵn sàng không (exit 1 nếu chưa)
soar watch --min-severity HIGH                 # theo dõi alert mới theo thời gian thực (Ctrl+C để dừng)
soar watch --include-existing --show-updates   # in cả alert mới nhất đang có và các lần đổi trạng thái
```

### B3. Xử lý alert (giống màn hình Alert Investigation)

```bash
soar alerts list --severity HIGH --status NEW --limit 20   # hàng đợi alert, mới nhất trước
soar alerts show <rec-id>                                   # chi tiết: bằng chứng, phân tích AI, playbook, approval
soar alerts ack <rec-id>                                    # nhận xử lý (ACKNOWLEDGED)
soar alerts set-status <rec-id> IN_REVIEW --note "Đang xác minh log web"
soar alerts set-status <rec-id> DISMISSED --note "False positive: quét nội bộ đã báo trước"
soar alerts note <rec-id> "Đã đối chiếu firewall, IP nằm trong blacklist"   # thêm ghi chú hồ sơ
soar alerts task <rec-id> TSK-03                            # đánh dấu task hoàn thành (thêm --undo để bỏ)
soar alerts escalate <rec-id> --reason "Cần L2 duyệt chặn IP"   # chuyển L2 / yêu cầu phê duyệt; bạn là người yêu cầu
```
Quy tắc server áp dụng (WF-01):
- Hồ sơ đã escalate mà approval còn `PENDING` thì **không đổi trạng thái được** (lỗi 409). L2 phải quyết định
  approval trước.
- Các trạng thái nội bộ của pipeline (ANALYZING, FAILED…) không thể đặt bằng tay.

### B4. Phê duyệt Four-Eyes (L2 hoặc SOC Manager)

```bash
soar approvals list                              # mặc định chỉ hiện PENDING
soar approvals list --status ALL --limit 50
soar approvals approve <appr-id> --reason "Đã xác minh độc lập, đồng ý chặn"
soar approvals reject  <appr-id> --reason "Nguồn là máy quét nội bộ"
# Không phê duyệt được yêu cầu do chính mình tạo (Four-Eyes, server trả 403).
# Hệ thống chỉ khuyến nghị: executed luôn là false, không có lệnh nào tự chặn hay cô lập máy.
```

### B5. Điều tra mở rộng

```bash
soar incidents --hours 24 --multi              # nhóm alert thành sự cố hoặc chuỗi tấn công (chỉ sự cố có nhiều alert)
soar incidents --window 30 --limit 10          # cửa sổ tương quan 30 phút
soar graph                                     # đồ thị thực thể dùng chung (IP, host, user) giữa các alert
soar graph <alert-id>                          # đồ thị của một alert
soar audit --limit 50                          # nhật ký thao tác (L2, quản trị viên)
```

### B6. Quản trị (chỉ SUPER_ADMIN)

```bash
soar users list
soar users create nguyenvana --role SOC_ANALYST_L1            # hỏi mật khẩu
soar users update nguyenvana --role SENIOR_SOC_ANALYST        # đổi vai trò
soar users update nguyenvana --status DISABLED                # khoá tài khoản
soar users update nguyenvana --reset-password                 # đặt lại mật khẩu
soar users delete nguyenvana                                  # xoá; nếu đã có lịch sử thì chỉ ngừng hoạt động (retire)
soar playbooks list                                           # trạng thái registry playbook
soar playbooks disable NET-001 --reason "Tạm dừng khi chỉnh rule"
soar playbooks enable  NET-001 --reason "Bật lại sau khi kiểm thử"   # --version X để chọn phiên bản
```
Vai trò hợp lệ: `SOC_ANALYST_L1`, `SENIOR_SOC_ANALYST`, `SOC_MANAGER`, `SUPER_ADMIN`, `SOAR_ADMINISTRATOR`,
`SOAR_DEVELOPER`, `AUDITOR_READONLY`.

### B7. Dịch vụ và log trên Ubuntu (chỉ đọc)

```bash
soar services                                   # trạng thái systemd của soar-api, soar-worker, soar-wazuh-pull, nginx, postgresql
soar logs api -n 100                            # 100 dòng log gần nhất của API
soar logs worker -f                             # theo dõi log worker liên tục
soar logs api --since "1 hour ago" -p warning   # chỉ cảnh báo/lỗi trong 1 giờ qua
soar logs api --grep webhook -p warning         # các webhook bị từ chối (401/413/429/503…) kèm lý do
# "soar logs nginx" chỉ có log khởi động/dừng của nginx. Request webhook nằm trong access log của nginx:
sudo grep "/api/webhook/wazuh" /var/log/nginx/access.log | tail -n 10   # cột mã trạng thái: 202/200 = nhận được
soar logs pull --print-command                  # in lệnh journalctl tương ứng thay vì chạy
```

### B8. Bảo trì và chẩn đoán (đọc database; chạy bằng `sudo -u socuser`)

```bash
sudo -u socuser soar doctor                    # kiểm tra toàn diện: cấu hình, DB, hàng đợi, kết nối
sudo -u socuser soar doctor --check-gemini     # có gọi thử Gemini thật (tốn một ít quota)
sudo -u socuser soar status                    # trạng thái vận hành và số liệu hàng đợi
sudo -u socuser soar db status                 # pool kết nối và số dòng các bảng
sudo -u socuser soar queue inspect             # độ sâu hàng đợi và các mục dead-letter
sudo -u socuser soar cases list                # danh sách hồ sơ
sudo -u socuser soar triage --severity high --status new --limit 20   # bảng triage trên terminal
sudo -u socuser soar version                   # phiên bản và commit đang chạy
sudo -u socuser soar replay --file alerts.jsonl --dry-run              # chỉ kiểm tra file, KHÔNG đưa vào hàng đợi
```
`soar replay` không có `--dry-run` sẽ đưa dữ liệu vào hệ thống với nhãn **không phải live** (replay). Chỉ dùng cho
kiểm thử, không bao giờ để giả làm dữ liệu thật.

### B9. Kịch bản một ca trực mẫu

```bash
soar login -u soc1 && soar overview
soar alerts list --status NEW --severity HIGH
soar alerts show <rec-id>
soar alerts ack <rec-id>
soar alerts note <rec-id> "Kết quả xác minh…"
soar alerts escalate <rec-id> --reason "Đề xuất chặn IP nguồn ngoài"    # hoặc set-status DISMISSED nếu là false positive
# L2 (soc2) đăng nhập trong phiên khác:
soar login -u soc2 && soar approvals list
soar approvals approve <appr-id> --reason "Đồng ý sau khi kiểm tra độc lập"
soar alerts set-status <rec-id> RESOLVED --note "Đã xử lý theo playbook"
```
