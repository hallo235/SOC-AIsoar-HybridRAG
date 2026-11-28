# TRIỂN KHAI KẾT NỐI WAZUH TRÊN UBUNTU SOAR (Mission 4N.40)

**Chưa triển khai.** Tài liệu này là kế hoạch cho chủ SOAR thực hiện sau khi phê duyệt. Không lệnh nào ở đây
được chạy trong mission. Máy đích: Ubuntu `<soar-tailnet-ip>` (tag:soar), `/opt/soc-aisoar`, user `socuser`.
Ký hiệu: **[ADMIN]** = cần sudo / phê duyệt quản trị. Không lệnh nào in giá trị secret.

## 1. Biến môi trường (`/opt/soc-aisoar/.env`, `root:socgroup 0640`)

| Biến | Giá trị | Bắt buộc |
|---|---|---|
| `SOAR_WEBHOOK_TOKEN` | chuỗi ngẫu nhiên ≥32 ký tự (`openssl rand -hex 32`) = `api_key` trong `ossec.conf` của Wazuh | Có (Path B) |
| `SOAR_WEBHOOK_SECRET` | **cùng giá trị** với token (sender dùng một khóa) | Có (Path B) |
| `SOAR_WEBHOOK_REQUIRE_AUTH` | `true` | Có |
| `SOAR_WEBHOOK_REQUIRE_TIMESTAMP` | `true` (sender luôn gửi `X-SOC-Timestamp`; cần NTP đồng bộ hai máy) | Khuyến nghị |
| `SOC_ALLOW_REMOTE` | `true` (đã có) | Có |
| `WAZUH_PULL_ENABLED` | `false` cho tới khi có đủ D1–D4 (§7) | — |
| `WAZUH_INDEXER_URL` | `https://<wazuh-tailnet-fqdn>:9200` | Path A |
| `WAZUH_INDEXER_USERNAME` | tài khoản read-only | Path A |
| `WAZUH_INDEXER_PASSWORD_FILE` | `/etc/soc-aisoar/wazuh-indexer.password` (ưu tiên hơn `WAZUH_INDEXER_PASSWORD`) | Path A |
| `WAZUH_INDEXER_CA_CERT` | `/etc/soc-aisoar/wazuh-indexer-root-ca.pem` | Path A |
| `WAZUH_INDEX_PATTERN`, `WAZUH_PULL_*`, `WAZUH_CONNECT_TIMEOUT`, `WAZUH_READ_TIMEOUT` | xem `.env.example` (DERP: `WAZUH_READ_TIMEOUT` ≥ 20) | Tùy chọn |

## 2. File chứng chỉ / mật khẩu

| File | Chủ / quyền | Ghi chú |
|---|---|---|
| `/etc/soc-aisoar/` | `root:socgroup 0750` | thư mục |
| `/etc/soc-aisoar/wazuh-indexer-root-ca.pem` | `root:socgroup 0644` | CA phát hành cert Indexer (công khai, không phải private key) |
| `/etc/soc-aisoar/wazuh-indexer.password` | `root:socgroup 0640` | chỉ mật khẩu, không xuống dòng thừa |
| Cert Nginx SOAR (`ssl_certificate` trong `nginx-soar.conf`) | `root:root 0644` / key `0600` | SAN phải khớp tên/IP mà Wazuh gọi; CA của nó giao cho đối tác đặt ở `/var/ossec/etc/soar-ca.pem` |

## 3. Mạng

- **Outbound** SOAR → `<wazuh-tailnet-fqdn>:9200/tcp` qua `tailscale0` (Path A).
- **Inbound** `tailscale0` → `:443/tcp` (Nginx) cho `tag:wazuh` (Path B). Không mở 8443, 8765, 5432.
- **Tailscale ACL** (chủ tailnet thực hiện, không phải mission này): `tag:wazuh → tag:soar:443`, `tag:soar → tag:wazuh:9200`.
- **DNS**: MagicDNS phải phân giải `<wazuh-tailnet-fqdn>`; nếu không, dùng tên đó trong `/etc/hosts` trỏ
  `<peer-tailnet-ip-1>` (giữ tên để khớp SAN — không đổi URL sang IP nếu không chắc cert có IP SAN).
- **Nginx**: dùng `deploy/ubuntu/nginx-soar.conf` mới (location webhook 256k, `X-Forwarded-For $remote_addr`).
- **systemd**: `soar-api.service` mới có `--proxy-headers --forwarded-allow-ips 127.0.0.1`; unit mới
  `soar-wazuh-pull.service` (chỉ enable khi Path A sẵn sàng).

## 4. Migration

Revision mới `c9e2a4f6b8d1` (bảng `soar_ingest_checkpoints`), sau `b8d4f6a0c2e3`. Chỉ thêm bảng — không đổi dữ
liệu hiện có. Đã kiểm thử upgrade/downgrade trên PostgreSQL 18 cô lập. Live `soar_db` lần cuối được ghi nhận ở
`f4a91b2c3d4e` (theo AGENTS.md): `alembic upgrade head` sẽ chạy cả `a7c3e5d9b1f2` (CHECK Four-Eyes — **thất bại
nếu có approval vi phạm**), `b8d4f6a0c2e3` (trigger append-only) và `c9e2a4f6b8d1`. Backup trước.

## A. Chẩn đoán chỉ đọc (không cần sudo trừ khi ghi chú)

```bash
cd /opt/soc-aisoar && git log --oneline -3 && git status -s | head
systemctl is-active soar-api soar-worker nginx postgresql
ss -ltnp 2>/dev/null | grep -E ':(443|80|8765|5432)\b'      # 8765/5432 PHẢI là 127.0.0.1
tailscale status --self=true --peers=false
tailscale ping --c 3 <peer-tailnet-ip-1>                           # chỉ chứng minh đường WireGuard, KHÔNG phải tích hợp
getent hosts <wazuh-tailnet-fqdn>
timeout 5 bash -c '</dev/tcp/<wazuh-tailnet-fqdn>/9200' && echo tcp-9200-open
openssl s_client -connect <wazuh-tailnet-fqdn>:9200 -servername <wazuh-tailnet-fqdn> \
  -CAfile /etc/soc-aisoar/wazuh-indexer-root-ca.pem -verify_return_error </dev/null 2>/dev/null | grep -E 'Verify return code|subject='
sudo -u socuser bash -c 'set -a; . /opt/soc-aisoar/.env; set +a; /opt/soc-aisoar/.venv/bin/alembic current'   # [ADMIN]
sudo -u socuser bash -c 'set -a; . /opt/soc-aisoar/.env; set +a; cd /opt/soc-aisoar; .venv/bin/python -m soar.wazuh_indexer.health'  # [ADMIN] in JSON không có secret
```

`soar.wazuh_indexer.health` chỉ được coi là tích hợp thành công khi `"integration_verified": true`
(tầng 1–8 HEALTHY). TCP/TLS thành công một mình không đủ.

## B. Thay đổi cấu hình [ADMIN]

```bash
# B1. backup DB + .env (trước mọi thay đổi)
sudo -u socuser bash -c 'set -a; . /opt/soc-aisoar/.env; set +a; /opt/soc-aisoar/deploy/scripts/backup_postgres.sh'
sudo cp -p /opt/soc-aisoar/.env /opt/soc-aisoar/.env.bak.$(date -u +%Y%m%dT%H%M%SZ)

# B2. đồng bộ code từ repo Windows (nhánh đã review) — theo quy trình hiện có, ví dụ:
cd /opt/soc-aisoar && sudo -u socuser git fetch origin && sudo -u socuser git checkout <commit-đã-phê-duyệt>

# B3. secret webhook (nhập bằng editor, không echo ra terminal/history)
sudo install -d -o root -g socgroup -m 0750 /etc/soc-aisoar
sudoedit /opt/soc-aisoar/.env        # đặt SOAR_WEBHOOK_TOKEN/SECRET/REQUIRE_AUTH/REQUIRE_TIMESTAMP

# B4. (Path A, khi có D1–D4) CA + mật khẩu Indexer
sudo install -o root -g socgroup -m 0644 <ca-từ-đối-tác>.pem /etc/soc-aisoar/wazuh-indexer-root-ca.pem
sudo install -o root -g socgroup -m 0640 /dev/null /etc/soc-aisoar/wazuh-indexer.password
sudoedit /etc/soc-aisoar/wazuh-indexer.password
sudoedit /opt/soc-aisoar/.env        # WAZUH_PULL_ENABLED=true + WAZUH_INDEXER_* (xem §1)

# B5. migration
sudo -u socuser bash -c 'set -a; . /opt/soc-aisoar/.env; set +a; cd /opt/soc-aisoar; .venv/bin/alembic upgrade head'

# B6. Nginx + unit systemd
sudo cp /opt/soc-aisoar/deploy/ubuntu/nginx-soar.conf /etc/nginx/sites-available/soar.conf && sudo nginx -t
sudo cp /opt/soc-aisoar/deploy/ubuntu/soar-api.service /opt/soc-aisoar/deploy/ubuntu/soar-wazuh-pull.service /etc/systemd/system/
sudo systemctl daemon-reload

# B7. firewall (chỉ nếu ufw đang bật)
sudo ufw status | head -3
sudo ufw allow in on tailscale0 to any port 443 proto tcp
```

## C. Khởi động lại dịch vụ [ADMIN]

```bash
sudo systemctl restart soar-api && sudo systemctl restart soar-worker && sudo systemctl reload nginx
sudo journalctl -u soar-api -n 50 --no-pager | grep -iE 'error|webhook' | tail
# Path A — chỉ khi health (mục A) cho integration_verified=true:
sudo systemctl enable --now soar-wazuh-pull
sudo journalctl -u soar-wazuh-pull -n 20 --no-pager        # dòng "wazuh indexer pull: {...status: OK...}"
```

Kiểm chứng Path B (cần đối tác gửi một alert thật hoặc chạy sender với alert mẫu đã được phép):
`journalctl -u soar-api | grep 'webhook client='` phải có `status=` ACCEPTED/202, và
`GET /api/v1/integrations/health` (đã đăng nhập) hiển thị `wazuh` ingress `accepted > 0`.

## D. Rollback [ADMIN]

```bash
# D1. tắt pull ngay (không ảnh hưởng push)
sudo systemctl disable --now soar-wazuh-pull
# D2. quay code + unit về bản trước
cd /opt/soc-aisoar && sudo -u socuser git checkout <commit-trước>
sudo cp deploy/ubuntu/soar-api.service /etc/systemd/system/ && sudo cp deploy/ubuntu/nginx-soar.conf /etc/nginx/sites-available/soar.conf
sudo systemctl daemon-reload && sudo nginx -t && sudo systemctl restart soar-api soar-worker && sudo systemctl reload nginx
# D3. (tùy chọn) gỡ bảng checkpoint — chỉ mất vị trí pull; KHÔNG đụng dữ liệu queue/alert
sudo -u socuser bash -c 'set -a; . /opt/soc-aisoar/.env; set +a; cd /opt/soc-aisoar; .venv/bin/alembic downgrade b8d4f6a0c2e3'
# D4. khôi phục .env
sudo cp -p /opt/soc-aisoar/.env.bak.<timestamp> /opt/soc-aisoar/.env
# D5. khôi phục CSDL chỉ khi bắt buộc (mất dữ liệu sau backup) — dùng deploy/ubuntu/rollback.sh với ROLLBACK_RESTORE_DB=1
```

Lưu ý rollback code về trước 4N.40 sẽ mở lại lỗ hổng webhook ẩn danh khi `SOAR_WEBHOOK_TOKEN` trống — giữ token.

## 7. Phụ thuộc chủ hạ tầng (BLOCKED)

| # | Cần | Trạng thái |
|---|---|---|
| D1 | Tài khoản Indexer read-only (`indices:data/read/search`, `read` trên `wazuh-alerts-*`; tùy chọn `indices:monitor` cho `_cat/indices`) | BLOCKED |
| D2 | CA của chứng chỉ Indexer (chứng chỉ phải có SAN `<wazuh-tailnet-fqdn>` và Authority Key Identifier — RFC 5280) | BLOCKED |
| D3 | ACL `tag:soar → tag:wazuh:9200` | BLOCKED |
| D4 | Tên index + mapping thật của `timestamp` (date) và `id` (keyword, sortable) | BLOCKED |
| D5 | integratord trỏ `https://<soar>:443/api/webhook/wazuh` (không phải :8443), `api_key` = token SOAR | BLOCKED |
| D6 | Wazuh tin cậy CA của cert Nginx SOAR (`/var/ossec/etc/soar-ca.pem`) | BLOCKED |
| D7 | Cho phép một alert thử có kiểm soát (vd. SQLi DVWA từ Kali) | BLOCKED |
