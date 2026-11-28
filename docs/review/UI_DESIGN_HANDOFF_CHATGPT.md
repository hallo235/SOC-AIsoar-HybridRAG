# UI design brief — SOC-AIsoar-HybridRAG console (handoff cho ChatGPT)

> Bạn (ChatGPT) đóng vai **Product Designer cho một SOC console**. Nhiệm vụ: thiết kế lại giao diện để **đẹp, dễ nhận
> diện, ít nhiễu**, và vẽ **ảnh mockup** theo các màn hình ở mục 8. Một kỹ sư (Claude) sẽ dựng lại đúng mockup bằng
> HTML/CSS thuần, nên mọi màu, khoảng cách và trạng thái phải được ghi rõ bằng số (mục 9).

## 1. Sản phẩm là gì
- Console cho **SOC Level 1** (phân tích viên trực ca) xử lý alert bảo mật **theo thời gian thực** từ Wazuh (SIEM).
- Mỗi alert được hệ thống tự phân loại (SQL injection, XSS, quét lỗ hổng…), gắn MITRE ATT&CK, chấm risk, tra cứu tri
  thức (Hybrid RAG) và AI (Gemini) viết **đề xuất xử lý**.
- **Hệ thống chỉ tư vấn, không bao giờ tự thực thi** hành động (chặn IP, cô lập máy…). Mọi hành động cần người duyệt.
- Ngôn ngữ giao diện: **tiếng Anh**. Theme chính: **dark** (có light theme phụ).

## 2. Người dùng (chỉ 3 tài khoản)
| Tài khoản | Vai trò | Việc chính |
|---|---|---|
| `soc_l1` | SOC Analyst L1 (**người dùng chính**) | xem hàng đợi alert, mở điều tra, xác nhận/ghi chú, chuyển L2 |
| `soc_l2` | Senior SOC Analyst | **duyệt** hoặc từ chối đề xuất (Four-Eyes), xem incident |
| `admin` | Super Admin | người dùng, cấu hình, sức khỏe tích hợp, chi phí AI |

Giao diện **SOAR Developer** (playbook, workflow, knowledge ingestion) sẽ là **trang riêng `/dev`**, không nằm trong
console SOC — không cần vẽ trong đợt này.

## 3. Ràng buộc nghiệp vụ — KHÔNG được thiết kế trái các điểm này
1. **Advisory-only:** không có nút nào kiểu "Execute / Block now". Hành động luôn là "Request approval", "Approve",
   "Reject", và luôn hiện nhãn `executed: false`.
2. **Four-Eyes:** người duyệt ≠ người yêu cầu. Màn duyệt phải hiện rõ *ai yêu cầu* và *ai duyệt*.
3. **Provenance (nguồn dữ liệu):** mỗi alert có `source_mode` = `live` (sự kiện thật) hoặc `simulation`/`synthetic`
   (dữ liệu thử). **Không bao giờ được trông như nhau** — dữ liệu thử phải có dấu hiệu rõ (ví dụ chip gạch chéo hoặc
   màu xám tím), dữ liệu live không cần trang trí thêm.
4. **Trạng thái dựa trên bằng chứng:** badge `WAZUH: RECEIVING / STALE / AUTH FAILING / NOT CONNECTED` và
   `REALTIME / RECONNECTING` phản ánh dữ liệu thật — không vẽ chúng như nút bấm.
5. **AI có thể "degraded":** khi Gemini lỗi/hết quota, alert vẫn được xử lý bằng luật (`AI_DEGRADED`). Cần một cách
   hiển thị nhẹ nhàng, không gây hoảng.
6. Dữ liệu trong alert (URL, user-agent, payload) là **dữ liệu của kẻ tấn công** — hiển thị dạng mã (monospace), cắt
   ngắn có tooltip, không bao giờ render như HTML.

## 4. Luồng xử lý một alert (để thiết kế timeline / stepper)
```
Wazuh agent phát hiện ─▶ Wazuh manager tạo alert ─▶ gửi HTTPS + HMAC ─▶ SOAR nhận (202) ─▶ lưu queue PostgreSQL
   ─▶ worker: chuẩn hoá → luật phát hiện → tương quan → Hybrid RAG → AI Analyst → chấm risk → đề xuất
   ─▶ hiện trên console (realtime) ─▶ L1 triage ─▶ (nếu cần hành động) yêu cầu duyệt ─▶ L2 Approve/Reject ─▶ audit
```
Trạng thái alert/đề xuất hiện có (màu trạng thái phải **khác** màu mức độ nghiêm trọng):
`NEW` → `ACKNOWLEDGED` → `IN_REVIEW` → `RESOLVED` | `DISMISSED`; nhánh duyệt: `PENDING_APPROVAL` → `APPROVED` | `REJECTED`.
Độ trễ thực đo: từ lúc SOAR nhận tới lúc có đề xuất < 1 giây; hiện lên console 1–2 giây.

## 5. Một alert gồm những gì (dữ liệu mẫu, không phải dữ liệu thật)
| Trường | Ví dụ | Ghi chú hiển thị |
|---|---|---|
| ID | `rec-1795876264.477200` | dài, giống nhau ở đầu → cần font mono + phân biệt phần đuôi |
| Severity | `CRITICAL / HIGH / MEDIUM / LOW` | hiện gần như mọi alert lab là HIGH → cần phân cấp thêm bằng risk |
| Risk | `65/100`, `85/100` | số + thanh nhỏ |
| Attack type | `sql injection`, `cross-site scripting (xss)`, `web vulnerability scanner & reconnaissance` | nhãn ngắn hơn: SQLi, XSS, Recon |
| MITRE | `T1190`, `T1059`, `T1595` | chip nhỏ, tooltip tên kỹ thuật |
| Target host | `web01` | |
| Attacker IP | `203.0.113.66` | màu nhấn |
| Time (UTC) | `2026-11-28 14:31:07Z` | tương đối + tuyệt đối ("12s ago") |
| Source mode | `live` / `simulation` | xem mục 3.3 |
| Status / Approval | `NEW`, `APPROVAL REQ` | |
| AI mode | `gemini` / `AI_DEGRADED` | |
Khối lượng: vài trăm alert/giờ trong lab, đến theo **đợt** (một kịch bản tạo 10–30 alert trong vài giây).

## 6. Giao diện hiện tại (cần thiết kế lại)
**Khung:** header cao ~56px trên cùng + sidebar trái ~220px + vùng nội dung.

**Header hiện có (quá nhiều thứ, cùng một kiểu viền):** logo + tên sản phẩm · ô tìm kiếm (`Ctrl+K` mở command palette)
· nút `Lab Simulator` · `STAGING · OFFLINE GUARDS` · `WAZUH: RECEIVING` · đồng hồ UTC · chuông thông báo · `REALTIME`
· `ADVISORY (executed: false)` · đổi theme · refresh · chọn workspace · user.

**Sidebar L1:** My SOC Dashboard · Triage Alert Queue (đếm) · Alert Investigation · Incidents & Attack Chains ·
My Incidents & Cases · (nhóm Assisted Intelligence) Hybrid RAG Intelligence · AI Analyst Advisory · Operational Graph View.
**Sidebar L2 thêm:** SOC Overview · Response Approvals · Audit & Activity. **Admin:** Operations Overview · Integration
Health · AI Usage & Cost · User Management & IAM · System Audit Logs.

**Design tokens hiện tại:**
| Token | Hex | Token | Hex |
|---|---|---|---|
| bg-void | `#070a10` | text-main | `#f8fafc` |
| bg-base | `#0b101b` | text-muted | `#94a3b8` |
| bg-surface | `#0f172a` | text-faint | `#64748b` |
| bg-elevated | `#162238` | blue-accent | `#3b82f6` |
| bg-hover | `#1c2b46` | purple-intel (AI/MITRE) | `#a855f7` |
| border-subtle | `#1e293b` | sev-critical | `#ef4444` |
| border-strong | `#2a3a52` | sev-high | `#f97316` |
| status-ok | `#10b981` | sev-medium | `#eab308` |
| status-warn | `#f59e0b` | sev-low | `#10b981` |
Bo góc 2–8px; font hệ thống (Segoe UI/Roboto) + mono (Consolas/SF Mono).

**Vấn đề người dùng đã chỉ ra / quan sát được:**
1. Header nhồi nhét; mọi pill cùng viền mảnh, khó biết cái nào là trạng thái, cái nào là nút.
2. Bảng alert: mọi dòng đều HIGH màu cam + nhãn đỏ `APPROVAL REQ` → cả màn hình cam/đỏ, không thấy gì nổi bật.
3. ID alert gần như giống nhau; IP màu đỏ đậm cạnh nhãn đỏ → nhiễu.
4. `sev-low` và `status-ok` cùng màu xanh lá → nhầm "mức thấp" với "ổn".
5. Màn dashboard L1 trống trải (4 ô số), không cho biết "việc tiếp theo cần làm".
6. Thiếu thể hiện **đợt tấn công** (nhiều alert cùng nguồn trong vài giây nên được gom).

## 7. Mục tiêu thiết kế
- **Nhận diện trong 2 giây:** L1 nhìn hàng đợi biết ngay alert nào cần xử lý trước (risk cao + mới + live).
- **Màu có ý nghĩa, ít màu:** severity dùng 1 thang màu; trạng thái dùng thang khác (trung tính/xanh dương); đỏ chỉ dành
  cho CRITICAL và lỗi thật. Đạt **WCAG AA** (chữ ≥ 4.5:1 trên nền).
- **Gom nhóm:** gom alert cùng attacker IP + target trong cửa sổ ngắn thành một "burst" có thể mở ra.
- **Header gọn:** chia 3 cụm — (trái) điều hướng + tìm kiếm, (giữa) trạng thái hệ thống dạng chấm nhỏ, (phải) user/theme.
- Tham khảo cảm giác của các công cụ quen thuộc với dân kỹ thuật: Linear, GitHub, Grafana, Sentry, Datadog, và CLI
  kiểu `k9s`/`lazygit` (mật độ cao, phím tắt, mono rõ ràng) — **lấy tinh thần, không sao chép thương hiệu/logo/bố cục
  y hệt**.

## 8. Ảnh cần vẽ (1440×900, dark theme; thêm 1 ảnh light theme cho màn 8.2)
1. **Header + sidebar** (L1) — mọi trạng thái của chấm WAZUH (RECEIVING xanh, STALE vàng, AUTH FAILING đỏ, NOT
   CONNECTED xám) và REALTIME/RECONNECTING.
2. **Triage Alert Queue** — 20 dòng, có 2 "burst" đã gom (một đang mở), lọc theo severity/status, cột như mục 5,
   1 dòng `simulation` để thấy khác biệt provenance, 1 dòng `AI_DEGRADED`.
3. **Alert Investigation** (chi tiết 1 alert) — timeline luồng xử lý (mục 4) với thời gian từng bước, bằng chứng
   (evidence) chia: *Observed fact* / *Correlation* / *Authoritative knowledge* / *Inference*, đề xuất của AI, nút
   "Request approval" (không có nút execute).
4. **My SOC Dashboard (L1)** — "việc tiếp theo": số alert NEW, burst đang diễn ra, top attacker, độ trễ pipeline.
5. **Response Approvals (L2)** — một yêu cầu: người yêu cầu, hành động đề xuất, phạm vi, rủi ro, Approve/Reject có ô lý do.
6. **Command palette (`Ctrl+K`)** — kết quả nhóm "Alerts" và "Go to", phần chữ khớp được tô sáng, gợi ý phím tắt.
7. **Trạng thái rỗng / lỗi:** queue trống, mất realtime, AI degraded.

## 9. Định dạng trả lời mong muốn (để Claude dựng đúng)
Với **mỗi ảnh**, kèm phần chữ:
1. **Bảng token** (tên, hex, dùng ở đâu) — ghi rõ token nào thay token hiện tại ở mục 6.
2. **Typography:** font, cỡ (px), độ đậm, line-height cho: tiêu đề trang, tiêu đề bảng, ô bảng, chip, mono.
3. **Spacing & lưới:** padding header/sidebar/card/ô bảng, chiều cao dòng bảng, bo góc.
4. **Component & trạng thái:** chip severity, chip status, chip provenance, burst row (đóng/mở), nút (primary/secondary/
   danger, hover, focus, disabled), badge trạng thái hệ thống.
5. **Icon:** kiểu nét (outline 1.5px, 16/20px) — dùng bộ icon mã nguồn mở dạng outline (kiểu Lucide/Tabler).
6. Không dùng thư viện JS/CSS ngoài, không ảnh nền, không font tải từ Internet (máy chủ chạy offline trong lab).
