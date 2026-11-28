# CONNECTIVITY DISCOVERY — SOC-AIsoar-HybridRAG ↔ Wazuh lab (Phase 0, read-only)

- Ngày: 2026-11-27 · Phạm vi: repo Windows 11 (nguồn sự thật). Không SSH/đổi cấu hình Ubuntu `/opt/soc-aisoar`,
  không kết nối tới máy Wazuh/VMware của đối tác, không đọc `.env`, không in secret.
- **Ảnh chụp Phase 0.** Trạng thái sau triển khai: `CONNECTIVITY_ARCHITECTURE.md`, `CONNECTIVITY_SECURITY_REVIEW.md`,
  `CONNECTIVITY_TEST_REPORT.md`, `UBUNTU_CONNECTIVITY_DEPLOYMENT.md` (cùng thư mục). M1–M4, C1–C6, R1, R2, R5 đã xử lý.
- Nhãn: **VERIFIED** (đọc code/chạy thật) · **PARTIALLY VERIFIED** · **NOT VERIFIED** ·
  **BLOCKED BY EXTERNAL INFRASTRUCTURE** (cần chủ hạ tầng hoặc truy cập máy Ubuntu).
- Lưu ý trạng thái repo: working tree đang có thay đổi CHƯA commit của nhiệm vụ queue/webhook trước (4N.40,
  `soar/durable_queue.py`, `soc_dashboard/server.py`, `soc_dashboard/webhook_guard.py`) chờ chủ repo quyết định
  giữ/hoàn tác. Báo cáo này mô tả code ở trạng thái hiện tại trên đĩa và ghi rõ chỗ nào phụ thuộc thay đổi đó.

---

## 1. Kiến trúc hiện tại

```
                 Tailnet (WireGuard, có thể qua DERP relay)
 ┌───────────────────────────┐                         ┌──────────────────────────────────────┐
 │ Wazuh VM (đối tác)        │  F1 push  TCP 443 ────► │ Ubuntu SOAR <soar-tailnet-ip> tag:soar  │
 │ 10.10.40.10               │  (integratord script)   │  Nginx :80/:443 (TLS)                │
 │ <peer-tailnet-ip-1>            │                         │   └► Uvicorn 127.0.0.1:8765          │
 │ <wazuh-tailnet-fqdn> │ ◄──── Path A pull       │       Starlette soc_dashboard.server │
 │  Indexer :9200 (HTTPS)    │   TCP 9200 (CHƯA CÓ)    │  soar-worker (python -m soar.worker) │
 │  Manager API :55000       │ ◄──── O1 (TẮT)          │  PostgreSQL 127.0.0.1:5432           │
 │  Dashboard :443           │                         │  Neo4j Aura (Internet) · Gemini API  │
 └─────────┬─────────────────┘                         └──────────────────────────────────────┘
           │ LAN lab: OPNsense, Nginx+ModSecurity+DVWA, AD (WS2022), Kali — agent Wazuh 1514 (nội bộ lab)
```

Pipeline trong SOAR (VERIFIED bằng đọc code): webhook `POST /api/webhook/wazuh` (alias `POST /api/alerts`) →
`webhook_guard` (credential, timestamp, rate limit, size, HMAC, schema) → `durable_queue.enqueue` (PostgreSQL
`soar_ingest_queue`, UNIQUE fingerprint) → (a) đồng bộ: `process_sync` → `SOAROrchestrator.process_raw_alert`,
hoặc (b) `X-SOC-Delivery: async` → `soar-worker` claim (`FOR UPDATE SKIP LOCKED` + fencing token) →
orchestrator: normalize → rule engine → Hybrid RAG (Neo4j/Chroma/BM25) → Gemini AI Analyst → recommendation
(`executed: false`) + approval Four-Eyes → SOC L1 Console (`/soc1`, `/api/v1/recommendations`, `/ws/events`).

## 2. Luồng giao tiếp hiện tại

| ID | Nguồn → Đích | Cổng | Trạng thái trong repo | Nhãn |
|---|---|---|---|---|
| F1 / Path B | Wazuh integratord → Nginx SOAR → `/api/webhook/wazuh` | TCP 443 | Có sender (`integrations/wazuh/custom-soar-integration.py`), có Nginx config (`deploy/ubuntu/nginx-soar.conf`), có ACL đề xuất (`docs/infrastructure/tailscale/TAILSCALE_ACCESS_POLICY.hujson:33`) | VERIFIED (code) · NOT VERIFIED (chạy thật) |
| Path A | SOAR → Indexer `https://<wazuh-tailnet-fqdn>:9200` | TCP 9200 | **Không có code**, không có trong ACL/flow matrix | VERIFIED (vắng mặt) |
| O1 / Path C | SOAR → Manager API | TCP 55000 | `soar/edr/wazuh_client.py` (TẮT mặc định), ACL đang comment, flow matrix ghi "TẮT" | VERIFIED (code) |
| F2/F3 | admin → SOAR | 22 / 443 | tài liệu Tailscale 4N.39 | NOT VERIFIED |
| Nội bộ | Uvicorn 127.0.0.1:8765, PostgreSQL 127.0.0.1:5432 | — | `deploy/ubuntu/soar-api.service` bind 127.0.0.1 | VERIFIED (config repo) · NOT VERIFIED (máy Ubuntu) |

**Sự cố đối tác báo (tailscale ping OK, `:8443` connection refused).** Repo không định nghĩa cổng 8443 ở đâu cả:
thiết kế F1 là **TCP 443 qua Nginx**, ACL đề xuất chỉ cho `tag:wazuh → tag:soar:443`. "Connection refused" trên
8443 là đúng như mong đợi khi không có tiến trình nghe cổng đó. Hướng khắc phục ưu tiên: đối tác gửi tới
`https://<SOAR>:443/api/webhook/wazuh` (Nginx), không mở listener mới trên 0.0.0.0. Việc Nginx thật sự chạy trên
Ubuntu với chứng chỉ hợp lệ: **BLOCKED BY EXTERNAL INFRASTRUCTURE** (cần truy cập Ubuntu, xem §9).

## 3. Tích hợp đang có (đã hoạt động ở mức code/test)

1. **Push sender Wazuh** — `integrations/wazuh/custom-soar-integration.py` (VERIFIED, code):
   stdlib `urllib` + `ssl.create_default_context(cafile=SOAR_CA_FILE or /var/ossec/etc/soar-ca.pem)`, không có
   đường tắt tắt verify; từ chối `http://` tới host không phải loopback trừ khi `SOAR_ALLOW_PLAINTEXT_HTTP=1`;
   timeout 10s/lần, 3 lần thử, backoff; spool `/var/ossec/logs/soar-spool` (0600, tối đa 5000) + `--replay-spool`;
   gửi `X-SOC-Delivery: async`, `X-SOC-Timestamp`, `X-SOC-Webhook-Key`/`Authorization: Bearer`, `X-SOC-Signature`
   (HMAC-SHA256 của body, cùng một `api_key`). Test: `tests/test_mission4n39_wazuh_sender_transport.py` (MOCK/local).
2. **Webhook + guard** — `soc_dashboard/server.py` (`_receive_alert_impl`), `soc_dashboard/webhook_guard.py`
   (VERIFIED, code). Biến: `SOAR_WEBHOOK_TOKEN`, `SOAR_WEBHOOK_SECRET` (alias `SOAR_WEBHOOK_KEY`),
   `SOAR_WEBHOOK_REQUIRE_TIMESTAMP`, `SOAR_WEBHOOK_MAX_BYTES` (256 KiB), `SOAR_WEBHOOK_RATE_LIMIT/_WINDOW_S`,
   `SOAR_INGRESS_ENABLED`; thay đổi chưa commit thêm `SOAR_WEBHOOK_REQUIRE_AUTH`.
3. **Durable queue PostgreSQL** — `soar/durable_queue.py`, bảng `soar_ingest_queue`, worker `soar/worker.py`.
   Kiểm chứng trên PostgreSQL 18 cô lập (`queue_ephemeral`, :55432): claim đồng thời 40 item × 8 luồng không trùng,
   12 enqueue đồng thời cùng alert → 1 hàng (VERIFIED, code hiện tại). Lỗi lost-update của code cũ đã tái hiện.
4. **Integration health** — `soar/integration_health.py`, `GET /api/v1/integrations/health`: ghi nhận kết quả
   webhook (không lưu header/payload) + probe TCP tùy chọn (`SOAR_INTEGRATION_PROBES_ENABLED`) + `tailscale status`
   cục bộ (VERIFIED, code). Chỉ số lưu trong RAM (mất khi restart).
5. **Manager API client** — `soar/edr/wazuh_client.py` (`WAZUH_API_ENABLED`, `WAZUH_API_URL`, `WAZUH_API_USER`,
   `WAZUH_API_PASSWORD`, `WAZUH_API_VERIFY_TLS` mặc định true): JWT, list/get agent, `run_active_response`.
   Transport được inject (không có HTTP client mặc định). Active response chỉ đi qua `soar/edr/response_gateway.py`
   (Four-Eyes + `SOAR_EDR_LIVE_RESPONSE_ENABLED`, mặc định `executed=False`) (VERIFIED, code).
6. **Replay cục bộ** — `data/replay/wazuh_demo_20261111/alerts.jsonl` (PUBLIC_DEMONSTRATION_DATASET),
   `scripts/replay_wazuh_alerts.py`, `tests/test_wazuh_dataset_replay.py`, `tests/test_real_wazuh_scenarios.py`
   (dữ liệu thật đã ghi lại — **không** phải test hạ tầng thật).

## 4. Tích hợp còn thiếu

| # | Thiếu | Nhãn |
|---|---|---|
| M1 | Client Wazuh **Indexer** (Path A): search, phân trang `search_after`, checkpoint, poll gia tăng | VERIFIED (không tồn tại; `WazuhAdapter.fetch_events` chỉ trả fixture, `soar/adapters/wazuh_adapter.py:85-91`) |
| M2 | Lưu checkpoint pull bền vững (bảng/hàng PostgreSQL) | VERIFIED (không có) |
| M3 | Chẩn đoán phân tầng: config → DNS → TCP → TLS → auth → API → index pattern → quyền đọc → ingestion → PostgreSQL | PARTIALLY VERIFIED (chỉ có probe TCP + `tailscale status`; `scripts/tailscale/soar_net_diag.py` cho F1) |
| M4 | Bộ test hạ tầng thật có gate riêng cho Indexer | VERIFIED (không có; gate chung `SOAR_LIVE_TESTS=1` + `SOAR_LIVE_TEST_CONFIRM=TEST_ENVIRONMENT_ONLY` trong `tests/conftest.py`) |
| M5 | Khai báo HTTP client: `requirements.txt` không có `requests`/`httpx`; sender dùng stdlib | VERIFIED → thiết kế dùng stdlib `urllib`+`ssl` để không thêm dependency |

## 5. Khoảng trống cấu hình

| # | Khoảng trống | Nhãn |
|---|---|---|
| C1 | Hai tên biến cho cùng Manager API: `WAZUH_API_HOST` (`wazuh_adapter.py:63`, `integration_health.py:44`) vs `WAZUH_API_URL` (`edr/wazuh_client.py:100`) | VERIFIED |
| C2 | `integration_health.KNOWN_INTEGRATIONS` gắn nhãn Wazuh `"mode": "push+pull"` trong khi không có pull | VERIFIED |
| C3 | Chưa có biến Indexer. Đề xuất (tiền tố `WAZUH_INDEXER_*`, tách hẳn khỏi `WAZUH_API_*` của Manager): `WAZUH_PULL_ENABLED` (mặc định false), `WAZUH_INDEXER_URL`, `WAZUH_INDEXER_USERNAME`, `WAZUH_INDEXER_PASSWORD`, `WAZUH_INDEXER_CA_CERT`, `WAZUH_INDEX_PATTERN` (mặc định `wazuh-alerts-*`), `WAZUH_PULL_INTERVAL`, `WAZUH_PULL_LOOKBACK`, `WAZUH_PULL_BATCH_SIZE`, `WAZUH_CONNECT_TIMEOUT`, `WAZUH_READ_TIMEOUT`. **Không** tạo `WAZUH_INDEXER_VERIFY_TLS` có thể tắt (quy tắc: không bao giờ tắt verify trong production) — nếu cần, chỉ chấp nhận giá trị `true`. `WAZUH_ENABLED` dư thừa với `WAZUH_PULL_ENABLED` + `WAZUH_API_ENABLED` → không thêm | NOT VERIFIED (đề xuất) |
| C4 | `.env.example` thiếu `SOAR_WEBHOOK_SECRET`, `SOAR_WEBHOOK_REQUIRE_TIMESTAMP`, `SOAR_WEBHOOK_REQUIRE_AUTH`, `SOAR_CA_FILE`, `WAZUH_API_*` | VERIFIED |
| C5 | Nginx: `client_max_body_size 6M` cho mọi route; webhook giới hạn 256 KiB trong app; comment "aligned with Webhook Guard (6 MiB)" sai | VERIFIED |
| C6 | Nginx dùng `$proxy_add_x_forwarded_for` (nối thêm giá trị client gửi); Uvicorn 0.52 lấy IP phải-nhất không tin cậy nên vẫn đúng, nhưng nên ghi đè bằng `$remote_addr` | VERIFIED |
| C7 | Chứng chỉ Nginx `/etc/letsencrypt/live/soc/*` — Let's Encrypt không cấp cho IP tailnet; sender Wazuh verify bằng `/var/ossec/etc/soar-ca.pem` → cần chứng chỉ có SAN khớp tên/IP mà Wazuh gọi (vd. `tailscale cert <soar>.<tailnet>.ts.net` hoặc CA nội bộ) | NOT VERIFIED |
| C8 | Docker (`docker-entrypoint.sh`) chạy Uvicorn không có `--forwarded-allow-ips` (không dùng cho Ubuntu systemd) | VERIFIED |
| C9 | Thiết kế 4N.39 ghi "Tailscale chưa enroll"; nhiệm vụ này nói SOAR↔Wazuh đã thông qua DERP. Máy dev Windows này nằm trên một tailnet (`tailscale status` cục bộ hiển thị node `<dev-laptop>`, <peer-tailnet-ip-2>) — **không phải** máy SOAR | PARTIALLY VERIFIED |

## 6. Rủi ro bảo mật

| # | Rủi ro | Mức | Nhãn |
|---|---|---|---|
| R1 | Trước thay đổi 4N.40: production (`SOC_ALLOW_REMOTE=true`) + không đặt `SOAR_WEBHOOK_TOKEN` → webhook nhận alert không xác thực. Thay đổi chưa commit đóng lỗ hổng (503 khi cần credential mà chưa cấu hình) | Cao | VERIFIED (code) |
| R2 | Trước 4N.40: lỗi PostgreSQL khi enqueue ở đường đồng bộ vẫn xử lý và trả 202 | Cao | VERIFIED (code) |
| R3 | Timestamp không nằm trong chữ ký HMAC và mặc định không bắt buộc → replay được (giảm nhẹ bởi dedup fingerprint) | Trung bình | VERIFIED |
| R4 | Sender dùng một `api_key` cho cả token và HMAC → `SOAR_WEBHOOK_TOKEN` phải bằng `SOAR_WEBHOOK_SECRET` | Thấp | VERIFIED (README + code) |
| R5 | Alert live bị gắn nhãn `simulation`: sender đặt `source_mode` ở top-level body, server đọc ở alert bên trong (`server.py`, biến `is_mock_flag`/`source_mode`) → vi phạm provenance (live bị coi là mock) | Trung bình | VERIFIED (code) |
| R6 | `login.html:310-327` chứa mật khẩu plaintext cho mọi role (dropdown "STAGING / AUDIT ONLY") | Cao | VERIFIED (code) |
| R7 | `?token=` chấp nhận trên mọi route → lộ token vào access log Nginx | Trung bình | VERIFIED |
| R8 | Rate limiter webhook trong RAM, đặt sau kiểm tra auth | Thấp | VERIFIED |
| R9 | Chưa có tài khoản Indexer read-only; nếu dùng `admin` của Wazuh sẽ vi phạm least privilege | — | BLOCKED BY EXTERNAL INFRASTRUCTURE |

## 7. File cần thay đổi (Phase 2–3, chưa sửa)

| File | Thay đổi | Owner đề xuất |
|---|---|---|
| `soar/integrations/wazuh_indexer.py` (mới) **hoặc** mở rộng `soar/adapters/wazuh_adapter.py` | Client Indexer stdlib (`urllib`+`ssl`, CA bắt buộc, Basic auth, timeout connect/read, `search_after` trên `(timestamp, _id)`, lỗi phân loại). Ưu tiên module mới cạnh `soar/edr/wazuh_client.py` để không trộn Manager/Indexer | Wazuh Integration |
| `soar/wazuh_pull.py` (mới) hoặc `soar/worker.py` | Vòng poll + checkpoint + enqueue qua `durable_queue.enqueue` (fingerprint v2 đã hỗ trợ `_source`) | Wazuh Integration + Backend |
| `soar/persistence/models.py` + migration Alembic mới | Bảng `soar_ingest_checkpoints` (source, cursor JSON, updated_at) — cập nhật có điều kiện | DB |
| `soar/integration_health.py` | Chẩn đoán phân tầng (M3), sửa C1/C2 | Network/TLS |
| `soc_dashboard/server.py` | Sửa R5 (đọc `source_mode`/`is_mock` top-level); giữ hợp đồng webhook | Backend |
| `soar/ingestion.py` | Dùng chung `compute_payload_fingerprint` (bỏ `correlation_id` khỏi fingerprint) | Backend |
| `.env.example`, `deploy/ubuntu/nginx-soar.conf`, `deploy/ubuntu/soar-api.service` | C3–C7 (repo; không đụng máy Ubuntu) | Network/TLS |
| `tests/` | §8 | QA |

## 8. Test cần có

- **Unit:** validate config (thiếu URL/CA/credential → lỗi rõ, không lộ giá trị); TLS context luôn
  `CERT_REQUIRED` + `check_hostname`; phân loại lỗi 401/403/TLS/DNS/refused/timeout; parse/normalize alert
  Indexer (`_source`); timestamp `+0700`; checkpoint tiến đơn điệu; phân trang; retry có giới hạn.
- **MOCK integration** (gắn nhãn MOCK): server HTTPS cục bộ với CA tự tạo trong tmp → client verify thành công;
  CA sai / hostname sai → thất bại đúng loại; luồng đầy đủ pull → enqueue → dedup → orchestrator offline.
- **Real infrastructure** (marker riêng, gate `SOAR_LIVE_TESTS=1` + `SOAR_LIVE_TEST_CONFIRM=TEST_ENVIRONMENT_ONLY`
  + `WAZUH_INDEXER_URL`/CA/credential): DNS, TCP 9200, TLS, auth, đọc index, lấy 1 alert thật, normalize,
  enqueue PostgreSQL cô lập, dedup lần 2. Thiếu điều kiện → `skip` với lý do BLOCKED, không bao giờ pass giả.
- **PostgreSQL:** stress CAS lease (đã có harness tạm `pg_queue_evidence.py` trong scratchpad → chuyển thành test
  gate `SOAR_EPHEMERAL_PG_URL`).

## 9. Phụ thuộc chủ hạ tầng / truy cập máy Ubuntu

| # | Cần | Ai | Ghi chú |
|---|---|---|---|
| D1 | Tài khoản Indexer **read-only** (role chỉ `read` + `indices:data/read/search` trên `wazuh-alerts-*`) | Chủ Wazuh | không dùng `admin` |
| D2 | CA phát hành chứng chỉ Indexer (`root-ca.pem`), giao cho SOAR qua kênh an toàn | Chủ Wazuh | để verify `<wazuh-tailnet-fqdn>` |
| D3 | ACL tailnet: `tag:soar → tag:wazuh:9200` (hiện không có trong policy đề xuất) | Chủ tailnet | DERP: chấp nhận độ trễ cao → timeout đọc ≥ 15s |
| D4 | Xác nhận index pattern/mapping thật (`GET _cat/indices/wazuh-alerts-*`, `_mapping`) | Chủ Wazuh hoặc SOAR khi có D1–D3 | không giả định mapping |
| D5 | Đổi đích integratord từ `:8443` sang `https://<SOAR>:443/api/webhook/wazuh`, `api_key` = token SOAR, đặt CA của chứng chỉ Nginx SOAR tại `/var/ossec/etc/soar-ca.pem` | Chủ Wazuh | |
| D6 | Trên Ubuntu: Nginx đang chạy + chứng chỉ có SAN khớp (C7), `SOAR_WEBHOOK_TOKEN` đặt, `ufw` cho `tailscale0` cổng 443 | Chủ SOAR (cần phê duyệt) | chưa thực hiện |
| D7 | Cho phép tạo một alert thử có kiểm soát (vd. SQLi lên DVWA từ Kali) | Chủ lab | không tấn công khi chưa được phép |

## Kết luận Phase 0

Path B (push) có đủ code nhưng chưa từng được chứng minh end-to-end trên hạ tầng thật, và lỗi `:8443` là do cấu
hình đích sai so với thiết kế (443 qua Nginx). Path A (pull Indexer) chưa tồn tại. Không có kiểm chứng nào từ máy
SOAR thật trong phiên này. Trạng thái: **BLOCKED BY EXTERNAL INFRASTRUCTURE** cho mọi tiêu chí chạy thật;
có thể tiến hành Phase 1–3 (thiết kế, cài đặt, unit/MOCK test) trên repo mà không cần chờ.
