# Webhook Security Report — `POST /api/webhook/wazuh` (và `POST /api/alerts`)

> Ngày: 2026-11-07 (Mission 3, commit `28738a0`). Mã: `soc_dashboard/webhook_guard.py`, `soc_dashboard/server.py: receive_alert`.
> Nguyên tắc: webhook **chỉ tiếp nhận và phân tích** alert. Không có nhánh code nào thực thi block / isolate / kill;
> mọi `proposed_actions` có `executed=false` (store ép buộc).

## 1. Trước và sau

| Kiểm soát | Trước | Sau |
|---|---|---|
| Giới hạn nguồn | localhost-only (peer socket, không tin `X-Forwarded-For`) | giữ nguyên |
| Xác thực | không | **Token tùy chọn** `SOAR_WEBHOOK_TOKEN` (header `X-SOAR-Webhook-Token` hoặc `Authorization: Bearer`, so sánh constant-time); không đặt → `localhost-only`, hiển thị ở `/api/health.webhook_auth` |
| Rate limit | không | sliding window theo client: `SOAR_WEBHOOK_RATE_LIMIT`/`SOAR_WEBHOOK_RATE_WINDOW_S` (mặc định 120/60 s) → 429 + `Retry-After` |
| Kích thước | 6 MiB (chung) | **256 KiB** (`SOAR_WEBHOOK_MAX_BYTES`), kiểm tra cả `Content-Length` và body thật → 413 |
| `Content-Length` sai định dạng | `int()` lỗi → **500** | 400 |
| JSON | object bắt buộc | giữ nguyên, lỗi trả JSON `{"status":"REJECTED",…}` |
| Schema | chỉ "là object" | `rule` là object có `id` ngắn dạng `[A-Za-z0-9_.-]{1,32}`; `rule.level` số nguyên; `data`/`agent` là object; `timestamp` chuỗi ≤ 64; id ≤ 128; độ sâu ≤ 8; ≤ 2000 key/item; chuỗi ≤ 64 KiB |
| Trùng lặp / replay | fingerprint + alert_id (SQLite, bền vững qua restart) → 200 `DUPLICATE` | giữ nguyên; replay không gọi lại Gemini |
| Lỗi nội bộ | exception → 500 mặc định của Starlette | JSON 500 `internal processing error (<ExceptionType>)`, không stack trace/đường dẫn; chi tiết vào log |
| Logging | không | logger `soc_dashboard.webhook`: client, status, event_id, bytes, ms — **không ghi payload** |
| Sanitization | `redact_sensitive_dict` khi normalize; prompt-injection screening evidence | + quét injection trong trường văn bản của alert (cảnh báo analyst/LLM) |

## 2. Kiểm chứng
- Unit/integration (TestClient, DB tạm) — `tests/test_operational_resilience.py`: hợp lệ → 202 + `executed=false`; duplicate → 200 DUPLICATE và 1 bản ghi; 4 KiB limit → 413; JSON lỗi / mảng / thiếu rule / rule.id sai / data không phải object → 400; lồng 12 cấp / 2500 key → 400; `Content-Length: abc` → 400; token sai/thiếu → 401, đúng → 202, token không xuất hiện trong `/api/health`; rate limit 2 → request thứ 3 = 429; client ngoài (203.0.113.9) → 403, không ghi DB; orchestrator ném lỗi → 500 JSON không lộ chi tiết.
- Dịch vụ thật sau restart (không ghi DB): GET → 405; JSON lỗi, mảng, thiếu rule, rule.id sai → 400; 300 KiB → 413; DB thật không đổi (xem `SERVICE_RESTART_REPORT.md`).

## 3. Rủi ro còn lại / khuyến nghị
1. **Đặt `SOAR_WEBHOOK_TOKEN`** khi nối Wazuh integration thật (mặc định localhost-only vẫn tin mọi process trên máy).
2. Payload điều khiển chế độ xử lý: `is_mock` / `source_mode="live"` trong request quyết định có được dùng enrichment live (chỉ khi cờ toàn cục `SOAR_ENABLE_LIVE_ENRICHMENT` bật). Khi bật live, nên chỉ chấp nhận điều này từ request có token hợp lệ.
3. Rate limiter trong bộ nhớ, một process — không thay thế gateway/WAF nếu dịch vụ được mở ra ngoài localhost.
4. Không có kiểm tra độ lệch thời gian (`timestamp`) chống replay vì dataset replay hợp lệ có timestamp cũ; replay chính xác đã bị dedup chặn.
