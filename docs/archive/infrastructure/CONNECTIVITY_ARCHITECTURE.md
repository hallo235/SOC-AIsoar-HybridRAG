# KIẾN TRÚC KẾT NỐI SOAR ↔ WAZUH (Mission 4N.40)

Bổ sung cho `docs/infrastructure/CONNECTIVITY_DISCOVERY.md` (Phase 0) và `docs/infrastructure/tailscale/`.
Mô tả code trên nhánh `feature/wazuh-live-integration`. Mọi luồng mạng ở đây là **yêu cầu** cho chủ hạ tầng
xác nhận — chưa có luồng nào được kiểm chứng trên hạ tầng thật (xem `CONNECTIVITY_TEST_REPORT.md`).

## 1. Sơ đồ

```mermaid
flowchart LR
  subgraph LAB["Wazuh lab (đối tác) — 10.10.40.0/24"]
    AG["Agents: DVWA/ModSecurity, AD WS2022, Kali"] -->|1514 nội bộ| WM["Wazuh Manager<br/>integratord"]
    WM --> WI["Wazuh Indexer :9200<br/><wazuh-tailnet-fqdn>"]
  end
  subgraph SOAR["Ubuntu SOAR <soar-tailnet-ip> (tag:soar)"]
    NX["Nginx :443 TLS"] --> API["Uvicorn 127.0.0.1:8765<br/>/api/webhook/wazuh"]
    PULL["soar-wazuh-pull.service<br/>soar.wazuh_indexer.puller"]
    API --> Q[("PostgreSQL 127.0.0.1:5432<br/>soar_ingest_queue<br/>soar_ingest_checkpoints")]
    PULL --> Q
    Q --> WK["soar-worker.service<br/>claim + fencing token"]
    WK --> ORC["Orchestrator: normalize → rules →<br/>Hybrid RAG → Gemini → recommendation<br/>(executed=false, Four-Eyes)"]
    ORC --> UI["SOC L1 Console /soc1"]
  end
  WM -- "Path B push: HTTPS tcp/443<br/>tag:wazuh → tag:soar:443<br/>token + HMAC + timestamp" --> NX
  PULL -- "Path A pull: HTTPS tcp/9200<br/>tag:soar → tag:wazuh:9200<br/>Basic auth read-only, CA verify" --> WI
```

Không dùng TCP 8443. Không mở listener `0.0.0.0` mới. PostgreSQL 5432 và Uvicorn 8765 chỉ nghe loopback.
Path C (Manager API :55000, `soar/edr/wazuh_client.py`) **không** cần cho ingestion và vẫn TẮT.

## 2. Path B — Wazuh đẩy alert (push)

| Bước | Thành phần | Hợp đồng |
|---|---|---|
| 1 | `integrations/wazuh/custom-soar-integration.py` | POST `https://<soar>/api/webhook/wazuh`, body `{"source":"wazuh","source_mode":"live","alert":{...}}`, header `X-SOC-Delivery: async`, `X-SOC-Timestamp`, token + `X-SOC-Signature` (HMAC-SHA256(body)) |
| 2 | Nginx `location = /api/webhook/wazuh` | `client_max_body_size 256k`, `X-Forwarded-For $remote_addr` (ghi đè) |
| 3 | Uvicorn `--proxy-headers --forwarded-allow-ips 127.0.0.1` | `request.client` = IP thật chỉ khi peer là Nginx cục bộ |
| 4 | `webhook_guard.credential_requirement` | qua proxy / `SOC_ALLOW_REMOTE` / `SOAR_WEBHOOK_REQUIRE_AUTH` → bắt buộc credential; chưa cấu hình → **503** |
| 5 | token, timestamp (±300s nếu bắt buộc), rate limit, size (stream), HMAC, schema | 401 / 429 / 413 / 400 |
| 6 | `resolve_source_mode` | `live` chỉ khi khai báo rõ ràng + đã xác thực; còn lại `simulation`/nhãn non-live; ghi `_ingest_provenance` |
| 7 | `durable_queue.enqueue` | commit PostgreSQL → **202** (`durable:true`); trùng → **200 DUPLICATE**; lỗi lưu → **503** (alert không được chấp nhận, sender spool + retry) |

Tương thích ngược: đường dẫn, header, body và mã 202/200 cho alert hợp lệ giữ nguyên; thêm trường `durable`,
`queue_backend`, `queue_finalized`. Thay đổi hành vi có chủ đích: (a) request qua proxy không credential → 503
thay vì được nhận; (b) "live" không xác thực → `simulation`; (c) lỗi lưu ở đường đồng bộ → 503 thay vì 202.

## 3. Path A — SOAR kéo alert (pull)

| Thành phần | Hành vi |
|---|---|
| `soar/wazuh_indexer/config.py` | biến `WAZUH_PULL_*` / `WAZUH_INDEXER_*` (tách khỏi `WAZUH_API_*`); TẮT mặc định; chỉ `https://`; CA bắt buộc; không có cờ tắt TLS (`WAZUH_INDEXER_VERIFY_TLS=false` bị từ chối) |
| `soar/wazuh_indexer/client.py` | stdlib `http.client`+`ssl`; `CERT_REQUIRED`, `check_hostname`, TLS ≥1.2, RFC 5280 strict (Python 3.13); timeout connect/read tách biệt; lỗi phân loại (`DNS`, `CONNECTION_REFUSED`, `TIMEOUT`, `TLS_VERIFY`, `AUTH`, `FORBIDDEN`, `SERVER_ERROR`, `BAD_RESPONSE`…); retry có giới hạn chỉ cho lỗi tạm thời; chỉ API đọc |
| `soar/wazuh_indexer/puller.py` | cửa sổ `[checkpoint − overlap, now]`, sort `(timestamp asc, id asc)`, `search_after`; enqueue `_source` với `source_mode=live` + `_ingest_provenance{channel:indexer_pull,index,doc_id}`; hit hỏng → đếm + bỏ qua |
| `soar/wazuh_indexer/checkpoint.py` + bảng `soar_ingest_checkpoints` | một hàng / (source, index_pattern); lease độc quyền với `lease_token`; advance chỉ sau khi cả trang commit bền vững; không bao giờ lùi |
| `deploy/ubuntu/soar-wazuh-pull.service` | systemd, thoát mã 2 khi tắt/cấu hình sai (không restart vô hạn) |

Ngữ nghĩa giao nhận: **at-least-once + idempotent**. Crash giữa trang → checkpoint giữ trang trước → đọc lại →
trùng bị fingerprint loại. Giới hạn: alert được index muộn hơn `WAZUH_PULL_OVERLAP` so với timestamp của nó sẽ
bị bỏ sót; mật độ > `BATCH_SIZE × MAX_PAGES` alert trong một cửa sổ overlap làm chu kỳ chậm tiến.

## 4. Hợp đồng idempotency (fingerprint)

Thứ tự ưu tiên (`soar/durable_queue.py:compute_payload_fingerprint`):
1. `idempotency_key` tường minh (≤64 ký tự giữ nguyên; dài hơn → SHA-256).
2. **wazuh-alert-v2** khi alert có `id` dạng `<epoch>.<offset>`, `timestamp` và phạm vi `manager.name`/`agent.id`:
   SHA-256 của `{manager (lowercase), agent_id, alert_id, rule_id, timestamp UTC ms}`. `id` của Wazuh chỉ duy nhất
   trong luồng alerts của một manager nên luôn kèm phạm vi. Nhận cả tài liệu Indexer (`_source`).
3. **legacy**: SHA-256 JSON canonical của toàn payload, bỏ `correlation_id`, `trace_id`, `_ingest_provenance` —
   y hệt thuật toán cũ với payload không có `_ingest_provenance`.

Enqueue tra cả fingerprint v2 lẫn legacy → alert lưu trước nâng cấp không bị coi là mới. Hai alert không có
định danh nguồn mà nội dung giống hệt được coi là một (chủ đích). Đồng thời: UNIQUE(fingerprint) quyết định,
bên thua `IntegrityError` → rollback → đọc bản ghi có sẵn → `(item, duplicate=True)`.

## 5. Hợp đồng lease của queue

Claim = `UPDATE … SET status='PROCESSING', attempts+1, fencing_token+1, lease_worker_id, lease_expires_at`
(CAS; PostgreSQL chọn ứng viên bằng `FOR UPDATE SKIP LOCKED`). Mọi chuyển trạng thái sau đó là một
`UPDATE … WHERE status='PROCESSING' AND lease_worker_id=? AND fencing_token=?`; thiếu bằng chứng →
`OWNERSHIP_PROOF_REQUIRED`. `process_sync` (webhook đồng bộ, DLQ replay) dùng đúng hợp đồng này và không chiếm
lease đang hiệu lực của worker khác. Không giữ giao dịch trong khi chạy AI/RAG.
