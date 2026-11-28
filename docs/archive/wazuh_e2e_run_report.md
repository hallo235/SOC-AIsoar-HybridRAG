# Báo Cáo Kiểm Chứng End-to-End Replay Dataset Wazuh Thật (`datatest.zip`)

**Thời điểm thực hiện:** 2026-10-27 05:30:30 (Giờ hệ thống)  
**Tập dữ liệu kiểm thử:** `datatest.zip` (Tệp ZIP thật trong repository, kích thước 10,607 bytes)  
**Môi trường:** Python 3.13.2 / Windows / Uvicorn Server trên `http://127.0.0.1:8765`  
**Quy trình kiểm thử:** Replay thực tế qua HTTP Webhook, đối chiếu độc lập SQLite & REST API, kiểm tra restart server và xác minh idempotency.

---

## 1. Kiểm Tra Trước Khi Chạy (Pre-Run Checks)

| Hạng mục | Kết quả kiểm tra | Bằng chứng thực tế |
| :--- | :---: | :--- |
| Tệp `datatest.zip` | **TỒN TẠI** | `Test-Path datatest.zip` trả về `True` (Kích thước: 10,607 bytes). |
| Trạng thái mã nguồn (`git status`) | **BẢO TOÀN** | Toàn bộ các thay đổi chưa commit được giữ nguyên vẹn. |
| Cổng dịch vụ `8765` | **TRỐNG** | `Get-NetTCPConnection -LocalPort 8765` không có tiến trình nào đang chiếm dụng. |
| Dữ liệu SQLite nền (`Baseline`) | **ĐÃ GHI NHẬN** | Tổng cộng 16 bản ghi có sẵn: 15 bản ghi `simulation` cũ + 1 bản ghi `rec-1792089207.3744181`. Không xóa database. |
| Bảo mật cấu hình `.env` | **TUÂN THỦ** | Không đọc, in hoặc commit secret/key từ `.env`. |
| Tính toàn vẹn Graph DB / Chroma | **TUÂN THỦ** | Không thực hiện thao tác xóa, reset hay chạy script nạp tri thức vào Neo4j/Chroma. |

---

## 2. Kết Quả Chạy Dry-Run Trên ZIP Thật

### Lệnh thực thi:
```powershell
python -m soar.dataset_loader --input datatest.zip --dry-run --stats
```

### Kết quả ghi nhận:
- **Exit Code:** `0`
- **Stderr:** Trống (Không có cảnh báo hay lỗi cú pháp)
- **Tổng số bản ghi đọc được:** 8
- **Bản ghi hợp lệ (Valid):** 8
- **Bản ghi lỗi (Errors):** 0
- **Số IP nguồn duy nhất:** 1 (`192.168.100.10`)
- **Số ID sự kiện duy nhất:** 8
- **Khoảng thời gian log:** `2026-10-16T01:17:16.514+0700` đến `2026-10-16T01:33:27.017+0700`
- **Phân bố Rule ID:**
  - Rule `100201` (Level 8 - SQLi): 1 bản ghi
  - Rule `100202` (Level 8 - XSS): 1 bản ghi
  - Rule `100203` (Level 10 - RCE): 1 bản ghi
  - Rule `100204` (Level 8 - LFI): 1 bản ghi
  - Rule `100206` (Level 6 - Scanner): 1 bản ghi
  - Rule `100210` (Level 10 - WAF Anomaly Exceeded / 403): 1 bản ghi
  - Rule `100220` (Level 13 - Correlation ≥5 requests): 1 bản ghi
  - Rule `31106` (Level 6 - Web Attack with 200 OK): 1 bản ghi
- **Trạng thái lưu trữ:** Database giữ nguyên 16 bản ghi baseline (Dry-run không ghi dữ liệu).

---

## 3. Khởi Động Server Thật và Replay Qua HTTP

### 3.1. Khởi động Server ứng dụng
- **Lệnh thực thi:** `python -m soc_dashboard.server`
- **Tiến trình:** Uvicorn PID 14704, lắng nghe tại `http://127.0.0.1:8765`.
- **Kiểm tra Health Endpoint (`GET /api/health`):**
  - **Mã phản hồi HTTP:** `200 OK`
  - **Body thực tế:**
    ```json
    {
      "status": "ready",
      "repository": "mock",
      "analysis_provider": "mock",
      "soar_orchestrator": "active",
      "thehive": "mock_first",
      "neo4j_writes_enabled": false,
      "live_gemini_enabled": false,
      "security_actions_enabled": false,
      "websocket": "/ws/events"
    }
    ```

### 3.2. Replay qua HTTP với `--limit 1`
- **Lệnh thực thi:**
  ```powershell
  python -m soar.dataset_loader --input datatest.zip --limit 1 --execute-replay --endpoint http://127.0.0.1:8765/api/webhook/wazuh
  ```
- **Kết quả:**
  - Alert ID `1792089207.3744181` đã tồn tại từ trước trong baseline.
  - Phản hồi HTTP: `200 OK`, body chứa `"status": "DUPLICATE"`, `"message": "Duplicate alert detected and ignored (Idempotent)"`.
  - Kết quả tổng kết: `Accepted: 0, Duplicates: 1, Errors: 0`.

### 3.3. Replay qua HTTP toàn bộ 8 Alert
- **Lệnh thực thi:**
  ```powershell
  python -m soar.dataset_loader --input datatest.zip --execute-replay --endpoint http://127.0.0.1:8765/api/webhook/wazuh
  ```
- **Kết quả chi tiết từng Alert:**
  1. `1792089207.3744181` (Rule 100201) → `[DUPLICATE]` (Bỏ qua an toàn do trùng baseline).
  2. `1792088543.3719887` (Rule 100202) → `[OK] Tiếp nhận HTTP 202` → Recommendation: `rec-1792088543.3719887`
  3. `1792088508.3256614` (Rule 100203) → `[OK] Tiếp nhận HTTP 202` → Recommendation: `rec-1792088508.3256614`
  4. `1792088511.3306980` (Rule 100204) → `[OK] Tiếp nhận HTTP 202` → Recommendation: `rec-1792088511.3306980`
  5. `1792088236.97760` (Rule 100206) → `[OK] Tiếp nhận HTTP 202` → Recommendation: `rec-1792088236.97760`
  6. `1792089207.3742524` (Rule 100210) → `[OK] Tiếp nhận HTTP 202` → Recommendation: `rec-1792089207.3742524`
  7. `1792088477.2780155` (Rule 100220) → `[OK] Tiếp nhận HTTP 202` → Recommendation: `rec-1792088477.2780155`
  8. `1792089030.3741856` (Rule 31106) → `[OK] Tiếp nhận HTTP 202` → Recommendation: `rec-1792089030.3741856`
- **Tổng kết đợt 1:** `Processed/Accepted: 7, Duplicates: 1, Errors: 0`.

### 3.4. Replay lại lần thứ 2 (Kiểm chứng Idempotency toàn diện qua HTTP)
- **Lệnh thực thi:**
  ```powershell
  python -m soar.dataset_loader --input datatest.zip --execute-replay --endpoint http://127.0.0.1:8765/api/webhook/wazuh
  ```
- **Kết quả:**
  - 8 / 8 Alert đều nhận phản hồi HTTP `200 OK` với trạng thái `DUPLICATE`.
  - Tổng kết: `Accepted: 0, Duplicates: 8, Errors: 0`.
  - Không có bất kỳ recommendation thừa hay trùng lặp nào được tạo ra.

---

## 4. Xác Minh Độc Lập Từ SQLite và REST API

Truy vấn đối chiếu trực tiếp giữa tệp SQLite `data/recommendations.db` và endpoint REST API `GET /api/v1/recommendations`:

| Tiêu chí xác minh | Giá trị trong SQLite (`data/recommendations.db`) | Giá trị từ REST API (`/api/v1/recommendations`) | Đánh giá |
| :--- | :--- | :--- | :---: |
| Tổng số recommendation | 23 bản ghi (15 baseline + 8 replay) | 23 bản ghi | **KHỚP 100%** |
| Số recommendation từ replay | 8 bản ghi (`source_mode = 'dataset_replay'`) | 8 bản ghi | **KHỚP 100%** |
| Thuộc tính `source_mode` | 8/8 đều là `dataset_replay` | 8/8 đều là `dataset_replay` | **PASS** |
| Thuộc tính `executed` | 100% các action đề xuất đều mang `executed: false` | 100% các action đề xuất đều mang `executed: false` | **PASS** |
| Trạng thái đề xuất | `status: "RECOMMENDED_ONLY"` | `status: "RECOMMENDED_ONLY"` | **PASS** |
| Liên kết ngược Alert ID | Đúng 8 Alert ID gốc từ Wazuh JSONL | Đúng 8 Alert ID gốc từ Wazuh JSONL | **PASS** |
| Tập ID khác biệt (DB vs API) | `set()` (Không có sai lệch) | `set()` (Không có sai lệch) | **PASS** |

### Kiểm chứng Bền vững sau khi Restart Server (Controlled Restart):
1. Dừng tiến trình server PID 14704 (`manage_task kill`).
2. Khởi động lại server process mới PID 17572 trên cùng cổng `8765`.
3. Truy vấn lại ngay lập tức: Cả SQLite và API đều trả về đầy đủ 23 bản ghi (8 replay), chứng minh dữ liệu lưu trữ bền vững trên đĩa, không bị mất khi ứng dụng khởi động lại.

---

## 5. Tình Trạng Giao Diện SOC1

- **Endpoint HTML:** `http://127.0.0.1:8765/soc1` trả về mã `200 OK`, kích thước 32,969 bytes.
- **Badge giao diện:** Trong file HTML có logic hiển thị nhãn:
  - `REPLAY` (xanh lá cây) khi `source_mode === 'dataset_replay'`.
  - `SIMULATION` (xám) khi `source_mode === 'simulation'`.
  - `LIVE` (đỏ) khi `source_mode === 'live'`.
- **Hành động:** Đã chạy lệnh `Start-Process "http://127.0.0.1:8765/soc1"` để mở trình duyệt người dùng.
- **Phân định trung thực:** Trong môi trường console của coding agent không có công cụ điều khiển trình duyệt headless (Puppeteer/Playwright); vì vậy phần hiển thị trực quan pixel trên màn hình là do người dùng quan sát trên trình duyệt, phía agent chỉ xác nhận API backend và mã nguồn frontend đã đồng bộ.

---

## 6. Đánh Giá Trung Thực Về Neo4j và Gemini

1. **Neo4j Graph Database:**
   - **Tình trạng:** `DISCONNECTED` (`HTTP 502 ServiceUnavailable`).
   - Dịch vụ Neo4j cục bộ tại `bolt://localhost:7687` hiện không bật.
   - **Xử lý:** Pipeline SOAR tự động kích hoạt fallback an toàn sang `knowledge_retriever` cục bộ (`local_kb_fallback`).
   - **Context được sử dụng:** Đối chiếu thành công mã MITRE ATT&CK kỹ thuật từ alert Wazuh (ví dụ `T1190` - Initial Access, `T1059` - Execution, `T1083` - Discovery) thành các thực thể `Technique` trong trường `evidence_json`.
   - Không bịa đặt kết quả Cypher; không làm mất alert.

2. **Gemini AI Analyst:**
   - **Tình trạng:** `DISABLED` (hoặc chế độ `MOCK_FIRST`, cờ cấu hình `live_gemini_enabled: false`).
   - Không có API call nào ra ngoài Gemini trong đợt replay này; 0 chi phí phát sinh.
   - **Nguồn gốc Recommendation:** Được sinh bởi **Deterministic Rule Engine thuần + Local Playbook Engine**.
   - Các trường `summary`, `severity`, `risk_score` và `proposed_actions` được phân loại chính xác dựa trên luật đối soát mẫu payload (SQLi, XSS, Path Traversal, Command Injection) và mức độ Rule Level Wazuh.

---

## 7. Bảng Tổng Hợp Tiêu Chí Đánh Giá

| Tiêu chí | Phương thức kiểm tra | Kết quả | Ghi chú |
| :--- | :--- | :---: | :--- |
| Tồn tại ZIP thật `datatest.zip` | Kiểm tra hệ thống tệp | **PASS** | 10,607 bytes |
| Chạy Dry-run không ghi dữ liệu | CLI `--dry-run` | **PASS** | Đọc 8/8 bản ghi, database không đổi |
| Replay qua HTTP Webhook thật | CLI `--execute-replay` tới `http://127.0.0.1:8765` | **PASS** | 7 bản ghi mới tiếp nhận, 1 bản ghi trùng baseline |
| Idempotency qua HTTP | Replay lần 2 qua Webhook | **PASS** | 8/8 bản ghi bị từ chối trùng lặp, không sinh rec thừa |
| Lưu trữ bền vững (Persistence) | Truy vấn trực tiếp SQLite `data/recommendations.db` | **PASS** | 8 bản ghi `dataset_replay` lưu đĩa |
| An toàn can thiệp (Safe Guard) | Kiểm tra `executed` trong DB & API | **PASS** | 100% `executed: false` (Chỉ đề xuất) |
| Bền vững sau Restart | Dừng uvicorn và khởi động lại | **PASS** | Dữ liệu nguyên vẹn sau restart |
| Đồng bộ API và SQLite | So sánh ID tập dữ liệu DB và REST API | **PASS** | Khớp 100%, tập sai lệch là `set()` |
| Nhãn hiển thị SOC1 | Kiểm tra frontend template & API payload | **PASS** | Có trường `source_mode: dataset_replay` & logic badge |
| Fallback an toàn (Neo4j/Gemini) | Endpoint `/api/graph/check-live` | **PASS** | Neo4j DISCONNECTED, kích hoạt local KB fallback |
