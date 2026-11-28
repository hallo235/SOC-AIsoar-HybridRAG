# CONNECTIVITY TEST REPORT (Mission 4N.40)

- Ngày: 2026-11-27 · Nhánh `feature/wazuh-live-integration` · Máy: Windows 11 dev, Python 3.13.
- PostgreSQL: cụm **cô lập** PostgreSQL 18 trên `127.0.0.1:55432` (initdb trong scratchpad, DB `soar_4n40_ephemeral`,
  `soar_4n40mig_ephemeral`, `queue_ephemeral`). Không kết nối `soar_db` hay PostgreSQL production.
- Không có kết nối nào tới máy Ubuntu SOAR hay lab Wazuh. **Không có test hạ tầng thật nào được chạy.**

## 1. Bộ test đầy đủ

| Lần chạy | Lệnh | Kết quả |
|---|---|---|
| Baseline trước thay đổi | `pytest -rs -q` | 1092 passed, 1 failed, 18 skipped (1111) |
| Sau commit 1 (queue/webhook/provenance) | `SOAR_EPHEMERAL_PG_URL=…soar_4n40_ephemeral pytest -rs -q` | 1163 passed, 1 failed, 5 skipped |
| Sau commit 2–3 (pull, checkpoint, health) | như trên | **1208 passed, 1 failed, 7 skipped** (1216, 227.9s) |

Lỗi duy nhất là có sẵn và không liên quan: `test_mission4d_live_intelligence_graph.py::test_wazuh_hypervisor_probe_accuracy`
(`vmrun list` trả byte không giải mã được bằng cp1258). Skip: 4 live test có sẵn (cần `SOAR_LIVE_TESTS`), 1 POSIX
file mode, 1 `SOAR_POSTGRES_INTEGRATION_TESTS`, 2 live Wazuh Indexer mới (**BLOCKED BY EXTERNAL INFRASTRUCTURE**).
Với `SOAR_EPHEMERAL_PG_URL` đặt, 13 test trigger audit 4N.38 cũng chạy và pass.

## 2. Test mới (105)

| File | Số test | Loại | Nội dung |
|---|---|---|---|
| `tests/test_mission4n40_queue_contract.py` | 26 | unit (SQLite + in-memory) | lease/fencing, stale complete/renew/fail, thiếu bằng chứng sở hữu, DLQ + replay, `process_sync`, lỗi DB, fingerprint (Push/Pull, transient id, agent khác, legacy, khóa tường minh), enqueue đồng thời |
| `tests/test_mission4n40_webhook_security.py` | 28 | local (TestClient) | thiếu/sai/đúng token, HMAC, fail-closed khi thiếu cấu hình (5 biến thể), timestamp/replay, JSON/schema, 413 (khai báo + chunked), Nginx tin cậy + XFF giả mạo (`ProxyHeadersMiddleware`), 503 khi lưu lỗi, không 202 khi không bền vững, provenance (9), không log token |
| `tests/test_mission4n40_pg_queue_concurrency.py` | 4 | **PostgreSQL thật** (opt-in) | claim đồng thời 60×10, đua hoàn tất stale vs reclaim 40 vòng, `process_sync` vs worker 20 vòng, 16 enqueue trùng đồng thời |
| `tests/test_mission4n40_pg_checkpoints.py` | 3 | **PostgreSQL thật** (opt-in) | migration upgrade → downgrade `b8d4f6a0c2e3` → upgrade; 10 puller giành lease; puller cũ không ghi sau takeover |
| `tests/test_mission4n40_wazuh_indexer.py` | 33 | unit + **MOCK** | config (8 cấu hình sai), TLS strict, CA sai, hostname sai, leaf thiếu AKI, 401 không retry, 5xx retry/giới hạn, read timeout, refused, JSON hỏng, phân trang; puller: gia tăng, overlap + alert muộn, crash giữa chu kỳ, queue không bền vững, lease, hit hỏng, Push+Pull trùng, auth lỗi |
| `tests/test_mission4n40_wazuh_indexer_health.py` | 9 | **MOCK** | 10 tầng HEALTHY trên mock, NOT_CONFIGURED, auth lỗi, TCP OK nhưng CA sai, refused, read 403, DNS lỗi, tích hợp `/api/v1/integrations/health` |
| `tests/test_mission4n40_wazuh_indexer_live.py` | 2 | **REAL** (gate 3 biến + cấu hình) | health `integration_verified`, pull thật vào PostgreSQL cô lập — **SKIPPED: BLOCKED** |

MOCK = server HTTPS cục bộ `127.0.0.1` với CA sinh tạm (`cryptography`), mô phỏng API OpenSearch; TLS, hostname,
Basic auth, retry và `search_after` chạy thật qua socket — nhưng mapping/role/dữ liệu là giả định.

## 3. PostgreSQL / migration

| Kiểm tra | DB | Kết quả |
|---|---|---|
| Toàn chuỗi Alembic từ DB rỗng → `c9e2a4f6b8d1`; 4N.38 downgrade xuyên qua revision mới tới `a7c3e5d9b1f2` rồi upgrade | `soar_4n40mig_ephemeral` | 20 passed (4N.38 + 4N.40 PG) |
| Như trên trên DB đã ở head | `soar_4n40_ephemeral` | 20 passed |
| Ràng buộc sau upgrade | `soar_4n40mig_ephemeral` | `uq_soar_ingest_checkpoints_source_pattern`, 2 CHECK, PK, `alembic_version = c9e2a4f6b8d1` |
| Đối chứng code cũ vs mới (script `pg_queue_evidence.py`, scratchpad) | `queue_ephemeral` | cũ: lost update + `process_sync` chiếm lease (tái hiện); mới: không |

## 4. Kiểm tra khác

- `python scripts/documentation/run_all_checks.py`: 4/4 PASS.
- `ruff check --select E9,F,B` trên file mới/sửa: sạch (bỏ qua F811 — import fixture pytest có chủ đích; B023 —
  closure chạy và join trong cùng vòng lặp).
- `gitleaks git --staged`: 0 leak cho cả 3 commit.
- CLI: `python -m soar.wazuh_indexer.puller --once` (tắt) → `NOT_CONFIGURED`, exit 2; cấu hình `http://` → `CONFIG`
  error, exit 2; `python -m soar.wazuh_indexer.health` (tắt) → tầng mạng `NOT_VERIFIED`, `integration_verified=false`.

## 5. Phân loại bằng chứng

| Nhóm | Nội dung |
|---|---|
| VERIFIED IN LOCAL DEVELOPMENT | hợp đồng lease/fencing (SQLite + RAM), webhook auth/size/replay window/proxy/503, provenance, fingerprint, config & CLI |
| VERIFIED AGAINST ISOLATED POSTGRESQL | claim độc quyền, không lost update khi đua, `process_sync` không chạy trùng, enqueue trùng đồng thời → 1 hàng, migration upgrade/downgrade, lease checkpoint đồng thời |
| VERIFIED WITH MOCK WAZUH | TLS (CA/hostname/RFC 5280), auth, retry/timeout/refused, phân trang `search_after`, checkpoint + crash recovery, dedup Push+Pull, health 10 tầng |
| VERIFIED AGAINST REAL WAZUH | **không có** |
| BLOCKED BY EXTERNAL INFRASTRUCTURE | DNS/TCP/TLS/auth thật tới `<wazuh-tailnet-fqdn>:9200`, mapping/index thật, alert thật, Push thật qua Nginx :443, hiển thị trên SOC L1 từ alert thật (D1–D7 trong `UBUNTU_CONNECTIVITY_DEPLOYMENT.md`) |
