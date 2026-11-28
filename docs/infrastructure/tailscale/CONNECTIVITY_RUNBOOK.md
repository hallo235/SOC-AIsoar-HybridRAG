# RUNBOOK KẾT NỐI (Mission 4N.39)

Thứ tự bắt buộc. Không nhảy sang Stage 3 trước khi có chấp thuận bằng văn bản của cả hai bên (onboarding §5).
Ký hiệu: `<soar>` = tên MagicDNS hoặc IP 100.x của VM SOAR; `<wazuh>` tương tự.

## Stage 1 — Kiểm tra tĩnh (đã làm được, không cần mạng)

```bash
python scripts/tailscale/validate_policy.py            # VALID (offline checks) + cảnh báo placeholder
python scripts/tailscale/validate_policy.py --strict   # phải INVALID cho tới khi thay e-mail thật
bash -n scripts/tailscale/ts_readiness_ubuntu.sh
python -m pytest -q tests/test_mission4n39_*.py
```

## Stage 2 — Kiểm tra cục bộ / dry-run

```bash
python scripts/tailscale/soar_net_diag.py --role wazuh --map tag:soar=<soar> --dry-run
pwsh -File scripts/tailscale/soar_net_diag.ps1 -Role admin -Map @{'tag:soar'='<soar>'} -DryRun   # Windows
bash scripts/tailscale/ts_readiness_ubuntu.sh --role soar     # trên VM SOAR (sudo để đọc .env; giá trị không in ra)
```
Trạng thái degraded mong đợi khi chưa có mạng: required flow = FAIL, không có PASS giả; `/api/v1/integrations/health`
cho Wazuh = `NO_EVIDENCE`.

## Stage 3 — Kiểm chứng mạng có phép (sau khi enroll)

1. **Tạo tailnet lab** (phương án L1) và áp policy: dán `TAILSCALE_ACCESS_POLICY.hujson` (đã thay e-mail thật) vào
   Access controls. Tailscale chạy `tests` khi lưu — nếu từ chối, sửa policy, **không** xóa test.
2. **Auth key**: mỗi bên tạo key *một lần dùng, pre-authorized, có tag* cho máy của mình (`tag:soar`, `tag:wazuh`).
   Không gửi key qua kênh công khai; key hết hạn sau khi dùng.
3. **Enroll** (mỗi chủ tự chạy trên máy mình):
   ```bash
   curl -fsSL https://tailscale.com/install.sh | sh
   sudo tailscale up --auth-key=<ONE-TIME-KEY> --advertise-tags=tag:soar     # trên VM SOAR
   sudo tailscale up --auth-key=<ONE-TIME-KEY> --advertise-tags=tag:wazuh    # trên Wazuh manager
   tailscale status; tailscale ip -4
   ```
   Không dùng `--advertise-routes`, `--advertise-exit-node`, `--ssh`, `--accept-routes`.
4. **Chứng chỉ SOAR cho Wazuh**: chủ SOAR gửi file **chứng chỉ công khai** (`/etc/letsencrypt/live/soc/fullchain.pem`,
   KHÔNG gửi `privkey.pem`). Đối tác đặt tại `/var/ossec/etc/soar-ca.pem` (`chown root:wazuh`, `chmod 640`).
   Chứng chỉ tự ký phải có SAN khớp tên dùng trong hook_url (MagicDNS hoặc IP 100.x); nếu không khớp, tạo lại chứng chỉ
   lab với SAN đúng (thay đổi trên VM SOAR → chủ SOAR làm).
5. **Cấu hình SOAR** (`/opt/soc-aisoar/.env`, chủ SOAR): `SOAR_WEBHOOK_TOKEN` và `SOAR_WEBHOOK_SECRET` = cùng một
   giá trị ngẫu nhiên mới (`python3 -c "import secrets;print(secrets.token_urlsafe(32))"`), `SOAR_WEBHOOK_REQUIRE_TIMESTAMP=true`,
   `SOC_ALLOW_REMOTE=true`, `SOC_IAM_STRICT=true`; `sudo systemctl restart soar-api`.
6. **Cấu hình Wazuh** (đối tác): cài script theo `integrations/wazuh/README.md`; trong `ossec.conf`:
   `<hook_url>https://<soar>/api/webhook/wazuh</hook_url>`, `<api_key>` = giá trị ở bước 5 (truyền qua kênh riêng),
   `<level>` ngưỡng thỏa thuận (gợi ý ≥ 7 để giới hạn lưu lượng); `systemctl restart wazuh-manager`.
7. **Kiểm chứng mạng**:
   ```bash
   # trên Wazuh manager
   python3 soar_net_diag.py --role wazuh --map tag:soar=<soar> --cacert /var/ossec/etc/soar-ca.pem
   # trên máy admin
   python scripts/tailscale/soar_net_diag.py --role admin --map tag:soar=<soar> --map tag:wazuh=<wazuh>
   # trên VM SOAR: chứng minh SOAR KHÔNG tới được Wazuh
   python3 scripts/tailscale/soar_net_diag.py --role soar --map tag:wazuh=<wazuh>
   ```
   Tất cả phải `RESULT: OK` (required PASS, denied PASS = cổng đóng).

## Stage 4 — E2E SOC (dữ liệu lab/replay, không containment)

1. Trên Wazuh: kích hoạt một rule lab (ví dụ đăng nhập SSH sai nhiều lần vào máy lab) hoặc replay alert đã thỏa thuận.
2. Theo dõi `/var/ossec/logs/integrations.log`: "Alert successfully delivered … HTTP 202".
3. Trên SOAR: `GET /api/v1/integrations/health` → wazuh `RECEIVING`, `last_peer_is_tailnet: true`;
   console → alert queue có alert mới, `source_mode: live`, case + approval PENDING, `executed: false`.
4. Thử lỗi có chủ đích: đổi tạm `api_key` sai → integrations.log 401, health `AUTH_FAILING`, alert vào spool;
   sửa lại khóa → `custom-soar-integration.py --replay-spool <key> <hook_url>` → spool rỗng, không trùng case.
5. Thử đứt mạng: `sudo tailscale down` trên Wazuh → alert vào spool; `sudo tailscale up` → replay → nhận đủ.
6. Ghi lại bằng chứng (đã che khóa) vào `docs/engineering/missions/mission_4n3x/evidence/`.
   Chỉ khi bước 1–5 thành công mới được ghi "live integration verified".

## Xoay khóa webhook

Đổi `.env` (TOKEN + SECRET) → restart soar-api → đổi `<api_key>` → restart wazuh-manager → chạy `--replay-spool`
với khóa mới để gửi lại alert bị 401 trong khoảng chuyển đổi.

## Lịch replay spool (đối tác, tùy chọn)

`*/10 * * * * root /var/ossec/framework/python/bin/python3 /var/ossec/integrations/custom-soar-integration.py --replay-spool <key> <hook_url>`
— lưu ý khóa nằm trong crontab: dùng file root-only `/etc/cron.d/soar-replay` (chmod 600).
