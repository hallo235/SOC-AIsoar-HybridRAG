# HƯỚNG DẪN CÀI ĐẶT, TRIỂN KHAI VÀ VẬN HÀNH — SOC-AIsoar-HybridRAG

**Project:** SOC-AIsoar-HybridRAG · **Loại:** hướng dẫn cài đặt/vận hành cho bàn giao ·
**Bản Word:** `docs/final_submission/Huong_Dan_Cai_Dat_Va_Van_Hanh.docx` · **Ngày lập:** 04/12/2026 ·
Tài liệu chuẩn chi tiết: [operations/DEPLOYMENT.md](operations/DEPLOYMENT.md), [operations/RUNBOOK.md](operations/RUNBOOK.md)

> Không có thông tin đăng nhập thật trong tài liệu này. Giá trị thật chỉ nằm trong `.env` của từng máy (không đưa lên Git).
> Định danh mạng được viết dạng giữ chỗ: `<soar-host>`, `<wazuh-manager-fqdn>`.

## 1. Hai vị trí khác nhau

| Vị trí | Mô tả |
|---|---|
| Kho mã nguồn | máy phát triển Windows 11 và GitHub (nhánh `release/2026-11-28-baseline`) |
| Thư mục chạy | `/opt/soc-aisoar` trên máy chủ Ubuntu |

Push lên GitHub **không** cập nhật máy chủ. Máy chủ chỉ thay đổi khi chủ dự án cài bản vá mã hoặc bản phát hành đầy đủ.

## 2. Yêu cầu phần cứng và phần mềm

| Hạng mục | Phát triển cục bộ | Máy chủ Ubuntu |
|---|---|---|
| CPU/RAM | 4 nhân, 8 GB | 2–4 vCPU, 4–8 GB |
| Ổ đĩa | 5 GB | 20 GB (cơ sở dữ liệu, log, bản sao lưu) |
| Hệ điều hành | Windows 11 / Linux | Ubuntu 22.04 (đã kiểm chứng) |
| Python | 3.13 | 3.10 (bản đang chạy trên máy chủ) |
| PostgreSQL | 18 (chỉ cho kiểm thử cô lập) | 14+ |
| Khác | Git, Node.js (tuỳ chọn, cho kiểm thử trình duyệt) | Nginx, systemd, Tailscale |

## 3. Phát triển cục bộ (Local development)

```bash
git clone https://github.com/hallo235/SOC-AIsoar-HybridRAG.git
cd SOC-AIsoar-HybridRAG
git checkout release/2026-11-28-baseline
python -m venv .venv
.venv/Scripts/activate            # Windows   (Linux: source .venv/bin/activate)
pip install -r requirements.txt
copy .env.example .env            # điền giá trị của riêng bạn; không commit .env
python -m pytest -rs -q           # bộ kiểm thử hermetic, không chạm dữ liệu thật
bash scripts/demo/run_demo.sh     # môi trường demo cô lập, tài khoản admin/soc1/soc2
```

Môi trường demo tạo cơ sở dữ liệu `soar_demo_ephemeral_*` riêng, dữ liệu mô phỏng có nhãn, mở `http://127.0.0.1:8765`; mật
khẩu ở `<thư mục demo>/credentials.local.json` (quyền 600, không có trong Git).

### 3.1. Kiểm thử với PostgreSQL thật cô lập

```bash
initdb -D <scratch>/pgdata -U ephemeral_owner --auth=trust -E UTF8
postgres -D <scratch>/pgdata -p 55432 -c listen_addresses=127.0.0.1      # chạy nền
psql -h 127.0.0.1 -p 55432 -U ephemeral_owner -d postgres -c "CREATE DATABASE soar_x_ephemeral;"
IAM_DATABASE_URL=postgresql+psycopg://ephemeral_owner@127.0.0.1:55432/soar_x_ephemeral python -m alembic upgrade head
SOAR_EPHEMERAL_PG_URL=postgresql+psycopg://ephemeral_owner@127.0.0.1:55432/soar_x_ephemeral python -m pytest -rs -q
pg_ctl stop -m fast -D <scratch>/pgdata
```

Tên cơ sở dữ liệu bắt buộc chứa `ephemeral` hoặc `_bench`. Không bao giờ trỏ kiểm thử vào cơ sở dữ liệu thật.

## 4. Cấu hình môi trường (`.env`, chỉ liệt kê tên biến)

| Nhóm | Biến |
|---|---|
| Phiên và IAM | `SESSION_SECRET_KEY`, `SOC_IAM_STRICT=true`, `SOC_ALLOW_REMOTE`, `SOC_COOKIE_SECURE` |
| PostgreSQL | `POSTGRES_HOST`, `POSTGRES_PORT`, `POSTGRES_DB`, `POSTGRES_USER`, `POSTGRES_PASSWORD` (hoặc `IAM_DATABASE_URL`), `SOAR_QUEUE_REQUIRE_DB=1` |
| Gemini | `GOOGLE_API_KEY`; mã mô hình chỉ khai báo trong `soar/gemini_models.py` |
| Neo4j | `NEO4J_URI`, `NEO4J_USERNAME`, `NEO4J_PASSWORD`, `NEO4J_DATABASE` |
| ChromaDB | `CHROMA_DB_DIR`, `CHROMA_COLLECTION` |
| Webhook | `SOAR_WEBHOOK_TOKEN` = `SOAR_WEBHOOK_SECRET` (≥ 32 ký tự ngẫu nhiên, trùng `api_key` phía Wazuh), `SOAR_WEBHOOK_REQUIRE_AUTH=true`, `SOAR_WEBHOOK_REQUIRE_TIMESTAMP=true`, `SOAR_WEBHOOK_HMAC_V2_REQUIRED`, `SOAR_WEBHOOK_RATE_LIMIT`, `SOAR_ASYNC_INGESTION=true` (trả 202 ngay sau commit) |
| Kéo từ Indexer | `WAZUH_PULL_ENABLED`, `WAZUH_INDEXER_URL`, `WAZUH_INDEXER_USERNAME`, `WAZUH_INDEXER_PASSWORD_FILE`, `WAZUH_INDEXER_CA_CERT` |
| Manager API / EDR | `WAZUH_API_ENABLED`, `WAZUH_API_URL`, `WAZUH_API_USER`, `WAZUH_API_PASSWORD`, `WAZUH_API_CA_FILE`, `WAZUH_API_CA_PIN_SHA256`, `SOAR_EDR_LIVE_RESPONSE_ENABLED`, `SOAR_EDR_AGENTS`, `SOAR_EDR_RULE_IDS`, `SOAR_EDR_NEVER_BLOCK`, `SOAR_EDR_BLOCK_TTL_S`, `SOAR_INTERNAL_CIDRS` |
| Phê duyệt | `SOAR_ESCALATION_APPROVAL_TTL_MINUTES` |

Trên Ubuntu: `/opt/soc-aisoar/.env` thuộc `root:socgroup`, quyền `0640`; tệp chứng chỉ trong `/etc/soc-aisoar/`.

## 5. Staging / môi trường demo trình diễn

Dùng `scripts/demo/run_demo.sh` trên máy riêng, hoặc máy chủ staging với tài khoản demo cố định. Không bật
`SOAR_EDR_LIVE_RESPONSE_ENABLED` khi trình diễn trừ khi có buổi diễn tập đã thống nhất với đối tác lab.

## 6. Triển khai Ubuntu

### 6.1. Bản phát hành đầy đủ (có migration hoặc phụ thuộc mới) — cần chủ dự án phê duyệt

```bash
python scripts/release/build_release.py <sha>                    # trên máy phát triển, từ một commit
# trên máy chủ, sau khi sao lưu (mục 8):
cd /opt/soc-aisoar && sudo -u socuser git fetch origin && sudo -u socuser git checkout --detach <sha>
sudo systemctl stop soar-worker
sudo bash deploy/ubuntu/deploy.sh      # venv, alembic upgrade head, IAM, systemd, Nginx, lệnh soar
```

### 6.2. Bản vá chỉ mã (thường dùng) — cần chủ dự án phê duyệt

```bash
python scripts/release/build_patch.py <sha> --out D:/soar-release      # tạo soar-patch-<sha12>.tar.gz + .sha256
scp soar-patch-<sha12>.tar.gz soar-patch-<sha12>.tar.gz.sha256 <user>@<soar-host>:/tmp/
ssh -t <user>@<soar-host> "cd /tmp && sha256sum -c soar-patch-<sha12>.tar.gz.sha256 && sudo bash /tmp/apply_patch.sh /tmp/soar-patch-<sha12>.tar.gz"
```

`apply_patch.sh` từ chối bản vá nếu Alembic head hoặc mã băm `requirements.txt` khác máy chủ, sao lưu mã hiện tại, khởi động
lại `soar-api` và `soar-worker`, và tự khôi phục nếu liveness lỗi. Bản vá không đụng `.env`, TLS, Nginx, systemd hay cơ sở dữ
liệu. Sau khi cài: Ctrl+F5 trên trình duyệt.

### 6.3. Dịch vụ

| Dịch vụ systemd | Vai trò |
|---|---|
| `soar-api` | Uvicorn `127.0.0.1:8765` (API + console) |
| `soar-worker` | worker xử lý hàng đợi |
| `soar-wazuh-pull` | kéo từ Indexer (để tắt cho tới khi kiểm tra sức khoẻ đạt) |
| `nginx` | TLS 443, giới hạn tốc độ, webhook |
| `postgresql` | cơ sở dữ liệu (loopback) |

## 7. Tích hợp Wazuh

1. Đối tác cài bộ gửi `integrations/wazuh/custom-soar-integration.py` trên Wazuh Manager, URL
   `https://<soar-host>:443/api/webhook/wazuh`, `api_key` = token webhook của SOAR, CA của chứng chỉ Nginx.
2. Kiểm tra: `/api/v1/integrations/health` cho thấy `wazuh` có `accepted > 0`; log Nginx có `POST /api/webhook/wazuh` mã 202/200.
3. Manager API (EDR): đặt URL, tài khoản `soar_response`, CA và dấu vân tay ghim trong `.env`; kiểm tra bằng nút "Trạng thái EDR"
   → "Kiểm tra kết nối Wazuh" (chỉ đọc).

## 8. Sức khoẻ, log, xử lý sự cố

```bash
soar health                     # readiness, cơ sở dữ liệu, AI, hàng đợi
soar services                   # trạng thái các dịch vụ
soar logs worker -n 100         # log worker
curl -fsS http://127.0.0.1:8765/api/v1/system/readiness
sudo grep -h /api/webhook/wazuh /var/log/nginx/access.log | tail -5
```

| Triệu chứng | Kiểm tra | Xử lý |
|---|---|---|
| Console báo "WAZUH: STALE" | log Nginx có POST mới không | không có POST: đối tác kiểm tra integratord; có POST 401: sai token/HMAC |
| Webhook 503 "credential not configured" | `.env` có token/secret | đặt cả hai (cùng giá trị `api_key`), khởi động lại `soar-api` |
| Webhook 499 lặp lại | chế độ đồng bộ chậm | `SOAR_ASYNC_INGESTION=true`, khởi động lại |
| Hàng đợi kẹt `PROCESSING` | `soar queue inspect` | chờ lease hết hạn; không sửa tay bản ghi |
| Trợ lý trả `AI_DEGRADED` | khoá Gemini, hạn mức, mạng ra | hành vi an toàn; kiểm tra `GOOGLE_API_KEY` |
| Kiểm tra kết nối Wazuh "không kết nối được" | Tailscale, cổng 55000 | đối tác kiểm tra Manager API; không tắt kiểm tra TLS |

## 9. Sao lưu, phục hồi, rollback

```bash
sudo -u socuser bash -c 'set -a; . /opt/soc-aisoar/.env; set +a; /opt/soc-aisoar/deploy/scripts/backup_postgres.sh'
sudo -u socuser bash -c 'set -a; . /opt/soc-aisoar/.env; set +a; /opt/soc-aisoar/deploy/scripts/restore_postgres.sh <backup> soar_restore_check_<ts>'
sudo cp -p /opt/soc-aisoar/.env /opt/soc-aisoar/.env.bak.$(date -u +%Y%m%dT%H%M%SZ)
```

| Tình huống | Rollback |
|---|---|
| Bản vá lỗi | `apply_patch.sh` tự khôi phục; thủ công: giải nén bản sao lưu `/opt/soc-aisoar-code-prepatch-<ts>.tgz` |
| Đổi `.env` gây lỗi | `sudo cp -p /opt/soc-aisoar/.env.bak.<ts> /opt/soc-aisoar/.env && sudo systemctl restart soar-api soar-worker` |
| Tắt thực thi chặn | đặt `SOAR_EDR_LIVE_RESPONSE_ENABLED=false`, khởi động lại `soar-api soar-worker` |
| Bản phát hành đầy đủ lỗi | xem [operations/DEPLOYMENT.md](operations/DEPLOYMENT.md) §5 |
