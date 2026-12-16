# Hướng dẫn VM Ubuntu: Gemini + Wazuh EDR (bản lịch sử)

> **CẢNH BÁO:** Bản lưu trữ ngày 2026-12-02; các phiên bản và trạng thái trong đây có thể đã cũ. Địa chỉ, đường dẫn và định danh riêng đã được thay bằng placeholder. Không chạy các lệnh trong tài liệu này để triển khai. Hãy dùng [DEPLOYMENT.md](DEPLOYMENT.md), xác minh trạng thái hiện tại và xin phê duyệt rõ ràng trước khi thay đổi VM hoặc lab.

Tài liệu này giữ lại hướng dẫn và kết quả kiểm thử tại thời điểm ghi nhận; không phải bằng chứng về trạng thái máy chủ hiện tại.

## 0. Kết quả kiểm toán lịch sử (2026-12-02)

| Hạng mục | Kết quả |
|---|---|
| Gemini | Tài liệu nguồn ghi nhận một lần gọi thành công và một lần 503 do quá tải. Không lưu khóa hoặc giá trị môi trường trong Git. |
| Gói vá | Tài liệu nguồn ghi nhận checksum và phiên bản khớp với máy chủ tại thời điểm đó; các tệp vá không nằm trong repository này. |
| Bộ test hermetic | kết quả chi tiết không được đính kèm trong bản lưu trữ này |
| Trình duyệt (Edge headless, instance cô lập) | Sign out 3 vai × 7 độ rộng: 38/38 PASS · luồng L1 chuyển L2 → L2 duyệt, đa tab: 24/24 PASS · Trợ lý AI + MTTA: 10/10 PASS · 0 lỗi JS |
| Script VM | mọi biến `.env` và hàm mà `vm_ai_edr_setup.sh` dùng đều tồn tại trong code |

Thứ tự trong bản ghi lịch sử: **A → B → C → D**. Không dùng trình tự này thay cho quy trình phát hành hiện hành.

---

## A. 🪟 WINDOWS (PowerShell): chuyển gói đã được xác minh

```powershell
cd <release-dir>
scp soar-patch-<verified-sha12>.tar.gz soar-patch-<verified-sha12>.tar.gz.sha256 apply_patch.sh vm_ai_edr_setup.sh soar@<soar-tailnet-ip>:/tmp/
ssh soar@<soar-tailnet-ip>
```

Không chuyển tệp bí mật qua lệnh hoặc thư mục tạm theo ví dụ lịch sử; dùng phương thức quản lý bí mật được chủ hệ thống phê duyệt.

## B. 🐧 UBUNTU: áp dụng code-only patch đã được xác minh

```bash
cd /tmp && sha256sum -c soar-patch-<verified-sha12>.tar.gz.sha256
sudo bash /tmp/apply_patch.sh /tmp/soar-patch-<verified-sha12>.tar.gz
soar health
```

Đạt khi thấy `=== PATCH <verified-sha12> APPLIED` và `readiness READY`. Lỗi bất kỳ ở bước 6–7 → script tự quay lại code cũ.
Nếu báo `REFUSED: database is at …` → VM không ở `<expected-alembic-head>`, **dừng lại**, gửi output cho Claude (không tự chạy migration).

Kiểm tra đường Wazuh → SOAR vẫn sống (ràng buộc cứng — không được đứt):
```bash
journalctl -u soar-api --since "10 min ago" --no-pager | grep -E "webhook|202" | tail -5
sudo -u socuser soar queue inspect
```

## C. 🐧 UBUNTU: Gemini + kết nối Wazuh

Không lưu hoặc chuyển khóa bằng lệnh trong tài liệu này. Chủ hệ thống phải cấu hình Gemini và Wazuh qua quy trình quản lý bí mật đã phê duyệt; chỉ bật live response theo quy trình Four-Eyes và sau khi xác minh phạm vi, CA/TLS, allowlist và cơ chế rollback.

Đọc kết quả bước 5:
| Dòng | Nghĩa |
|---|---|
| `GEMINI: models/gemini-3.5-flash-lite -> OK` | AI chạy thật |
| `GEMINI: FAILED … ConnectError/getaddrinfo` | VM chưa ra Internet → mục E1. Hệ thống vẫn chạy ở `AI_DEGRADED` (luật + RAG) |
| `WAZUH API health: {...}` + `WAZUH agents visible: [...]` | EDR nối được tới Manager API; phải thấy id <linux-agent> (S4) và <windows-agent> (S7) |
| `WAZUH API: FAILED … SSL/CERTIFICATE` | sai file CA → mục E3 |

Giá trị `SOAR_EDR_NEVER_BLOCK` nên gồm: IP <wazuh-manager>, IP VM SOAR này, IP quản trị máy VMware, 4 gateway <firewall-gateway>.
**Không** đưa <authorized-test-source> vào (đó là máy tấn công giả lập — phải chặn được). Kiểm tra thêm `SOAR_INTERNAL_CIDRS`:
nếu dải chứa IP <authorized-test-source> thì lệnh chặn sẽ bị từ chối (`internal source`).
```bash
sudo grep -E '^(SOAR_INTERNAL_CIDRS|SOAR_EDR_NEVER_BLOCK|SOAR_EDR_AGENTS|SOAR_EDR_RULE_IDS)=' /opt/soc-aisoar/.env
```

## D. Kiểm thử EDR có kiểm soát — chỉ với phê duyệt và phối hợp của chủ hệ thống/lab

Điều kiện phía lab (không do SOAR sửa): khối `<active-response>` firewall-drop cho <linux-agent> (timeout 900 s), netsh cho <windows-agent>;
integration đẩy cả rule kết quả **651 / 652 / 100150 / 100151 / 100152** về SOAR.

1. Chỉ dùng kịch bản kiểm thử đã được phê duyệt, trên agent cô lập và nguồn kiểm thử trong phạm vi. Console (`soc1`): xác minh alert đến từ nguồn `live`.
2. `soc1` mở điều tra → **Chuyển L2**, lý do ≥ 10 ký tự.
3. `soc2` (tab hoặc máy khác): chuông "Chờ L2" tăng → mở → thấy *Lý do chuyển L2* → **Duyệt ứng phó**.
4. Thẻ "Thực thi ứng phó" hiển thị lần lượt:
   `SUBMITTED` (Wazuh nhận lệnh — chưa phải đã chặn) → `APPLIED_REPORTED` (rule 651 về: đã chặn trên agent)
   → sau ~900 s `UNBLOCKED` (rule 652: tự gỡ). Nếu agent báo lỗi: `FAILED` (100150).
5. Bên lab xác minh trạng thái chặn và tự gỡ theo quy trình được kiểm soát; không ghi IP hoặc hostname thật vào repository.
6. Kiểm thử chống lặp chỉ trong môi trường cô lập, theo cửa sổ TTL đã được xác nhận.

Tắt EDR ngay lập tức nếu có gì bất thường (không ảnh hưởng nhận alert):
```bash
sudo sed -i 's/^SOAR_EDR_LIVE_RESPONSE_ENABLED=.*/SOAR_EDR_LIVE_RESPONSE_ENABLED=false/' /opt/soc-aisoar/.env
sudo systemctl restart soar-api soar-worker
```

---

## E. Cẩm nang sự cố

### E1. Lỗi hạ tầng / backend
| Triệu chứng | Kiểm tra | Xử lý |
|---|---|---|
| Pill Wazuh `NO EVIDENCE`/`STALE`, không có alert mới | `journalctl -u soar-api -n 100 --no-pager \| grep -i webhook`; `ss -ltnp \| grep :443` | 401 → token/HMAC lệch với bên Wazuh: **không đổi** `SOAR_WEBHOOK_TOKEN/SECRET`, hỏi bên lab; không có request → bên lab kiểm tra integratord / mạng; 503 → mục dưới |
| Webhook 503 | `systemctl status postgresql`; `df -h` | sửa PostgreSQL/đĩa; Wazuh tự gửi lại từ spool |
| Alert vào nhưng không có đề xuất | `sudo -u socuser soar queue inspect`; `systemctl is-active soar-worker` | worker tắt → `sudo systemctl restart soar-worker`; mục DEAD_LETTER → admin replay (`/api/v1/ingest/queue/dlq/<id>/replay`) sau khi xem lỗi |
| Hàng đợi kẹt `PROCESSING` | `soar queue inspect` | chờ lease hết hạn (worker tự lấy lại); **không sửa tay bảng** |
| AI luôn `AI_DEGRADED` | dòng `GEMINI:` ở bước C; kiểm tra DNS của endpoint Gemini | DNS/route NAT của VM; chia sẻ chẩn đoán đã khử hostname, IP, token và cấu hình nhạy cảm qua kênh hỗ trợ được phê duyệt trước khi sửa; giữ nguyên card Bridged |
| AI lúc được lúc không, log 429/503 | log `soar-api` | Free Tier giới hạn ~10 yêu cầu/phút và Google quá tải — hệ thống tự hạ `AI_DEGRADED`, đúng thiết kế; nâng gói là quyết định của chủ dự án |
| `soar health` báo NOT READY sau patch | `systemctl status soar-api`; `journalctl -u soar-api -n 50` | patch đã tự rollback nếu lỗi khởi động; nếu không: giải nén file `/opt/soc-aisoar-code-prepatch-<thời gian>.tgz` mà script in ra vào `/opt/soc-aisoar`, restart |
| Muốn bỏ thay đổi `.env` | — | `sudo cp -p /opt/soc-aisoar/.env.bak.<thời gian> /opt/soc-aisoar/.env && sudo systemctl restart soar-api soar-worker` |

### E2. Lỗi giao diện
| Triệu chứng | Nguyên nhân thường gặp | Xử lý |
|---|---|---|
| Giao diện cũ sau khi patch | trình duyệt giữ cache JS/CSS | Ctrl+F5; kiểm tra `grep short /opt/soc-aisoar/PATCH.json` khớp với `<verified-sha12>` |
| Không thấy nút Sign out | đã có guard F-069/TOPBAR-FIT; nếu tái phát là REGRESSION | chụp màn hình + độ rộng cửa sổ gửi Claude |
| Ở tab này đăng xuất làm tab kia mất phiên | không xảy ra với bản này (mỗi tab một phiên, đã test) | nếu gặp: ghi lại thứ tự thao tác |
| Không thấy alert cũ / alert mô phỏng | `SOAR_CONSOLE_LIVE_ONLY=true`: console chỉ hiện dữ liệu live (dữ liệu khác vẫn trong DB) | đúng thiết kế |
| Lời nhắn đỏ khi bấm nút (400/403/409) | backend từ chối có lý do — xem E3 | đọc nội dung thông báo; không phải lỗi giao diện |

### E3. Lỗi nghiệp vụ (backend từ chối có chủ đích)
| Thông báo | Nghĩa | Làm gì |
|---|---|---|
| L1 nhận 403 khi đổi trạng thái ca đã chuyển L2 | L1 chỉ yêu cầu, L2 quyết định (ADR-57) | để `soc2` xử lý |
| "Four-Eyes": người yêu cầu không được tự duyệt | `requested_by` = người duyệt | người thứ hai (L2 khác hoặc admin) duyệt |
| 409 khi đóng ca có đề xuất đang PENDING | WF-01: phải quyết định đề xuất trước | L2 duyệt/từ chối, sau đó mới đóng |
| 409 "already decided" | người khác đã quyết định trước (first decision wins) | tải lại trang |
| Đóng ca yêu cầu lý do ≥ 10 ký tự | lý do lưu thành ghi chú quyết định | nhập lý do đầy đủ |
| Approval `EXPIRED` | quá `expires_at` | không duyệt được nữa; nếu cần, tạo yêu cầu mới |
| EDR `NOT_EXECUTED: agent '…' is not in SOAR_EDR_AGENTS` | agent không thuộc phạm vi | thêm id agent vào `.env` (nếu đúng phạm vi), restart |
| EDR `NOT_EXECUTED: rule '…' is not an executable scenario` | rule không phải S4/S7 | đúng thiết kế: chỉ S4 (100120) / S7 (100301) được thực thi |
| EDR `NOT_EXECUTED: target … is protected` | IP thuộc `SOAR_EDR_NEVER_BLOCK` / `SOAR_INTERNAL_CIDRS` / loopback | kiểm tra lại cấu hình nếu IP đó thật sự là kẻ tấn công |
| EDR `NOT_EXECUTED: no human requester` | đề xuất do orchestrator tạo, chưa có L1 chuyển | L1 phải **Chuyển L2** trước |
| EDR `NOT_EXECUTED: already blocked … within 900 s` | chống chặn lặp | chờ hết TTL |
| EDR `FAILED: WazuhApiError …` | Manager API từ chối / sai tài khoản / sai CA | `WAZUH API` ở bước C; kiểm tra RBAC tài khoản `soar_response` với bên lab |
| EDR `FAILED` (rule 100150) | agent chạy script lỗi | bên lab xem `active-responses.log` trên agent |
| EDR dừng ở `SUBMITTED`, không lên `APPLIED_REPORTED` | lab chưa đẩy rule 651/100151 về SOAR | bên lab thêm các rule kết quả vào integration |
| Thẻ EDR ghi "EDR đang TẮT" | `SOAR_EDR_LIVE_RESPONSE_ENABLED=false` hoặc `WAZUH_API_ENABLED=false` | chạy lại bước C, gõ `BAT EDR` |

## F. Giới hạn của bản ghi lịch sử
- Tài liệu này không xác nhận trạng thái active response hiện tại; xem [STATE.md](../STATE.md) và lấy bằng chứng mới từ chủ hệ thống.
- Gemini là Free Tier: giới hạn tốc độ; dữ liệu gửi đi có thể được Google dùng (đã bật ẩn danh tên tài khoản).
- Nếu khóa Gemini từng xuất hiện trong ảnh/chia sẻ, hãy thu hồi và tạo khóa mới. Không đưa khóa vào Git, tài liệu, log hoặc chat.
- Indexer pull (cổng 9200) vẫn BLOCKED phía bên lab; đường push webhook là đường chính.
