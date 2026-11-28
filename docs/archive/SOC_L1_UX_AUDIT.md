# SOC L1 UX Audit — Streamlit Console (`soc_ui.py`)

> Ngày audit: 2026-11-07. Bản được đánh giá: commit `2c50f0d` (UI 6 tab, 973 dòng).
> Phương pháp: đọc toàn bộ code; đối chiếu dữ liệu thật trong `data/recommendations.db` (11 bản ghi, mở `mode=ro`)
> và `datatest.zip` (8 alert lab); đo thời gian render bằng `streamlit.testing.AppTest`.
> Góc nhìn: SOC Level 1 xử lý hàng trăm alert mỗi ca.
> Các thay đổi đã triển khai từ audit này: xem `SOC_L1_WORKFLOW.md` và `SOC_OPERATIONAL_READINESS_REPORT.md`.

## 1. Số liệu nền (đo thật)

| Phép đo | Kết quả | Ghi chú |
|---|---|---|
| Render lần đầu (AppTest) | 7 316 ms | Chủ yếu import langchain/neo4j/chroma |
| **Mỗi lần rerun** (mỗi click/lọc) | **648 ms** | ~632 ms do `check_neo4j_status()` gọi `verify_connectivity()` tới Neo4j cloud ở **mọi** rerun |
| `list_recommendations(200)` | 2.7 ms | Không phải nút cổ chai |
| `run_pipeline_trace` offline | ~15 ms/alert | Đủ rẻ để đánh giá lại theo yêu cầu |

## 2. Đánh giá theo 10 câu hỏi của SOC L1

| # | Câu hỏi | Hiện trạng | Vấn đề |
|---|---|---|---|
| 1 | Chuyện gì vừa xảy ra? | `summary` nằm trong sub-tab "AI Analyst" của tab 3 | Với bản ghi offline, summary là tóm tắt playbook / lý do rule_engine nhưng được trình bày là "kết quả AI Analyst" |
| 2 | Alert nào ưu tiên? | Bảng Alert Management sắp theo `created_at` | Không đưa Critical/High lên đầu, không có hàng đợi "đang chờ" |
| 3 | Mức nghiêm trọng? | Badge severity + `Confidence`, `Risk Score` đặt cạnh phần AI | Confidence (0.7/0.9) đến từ **rule_engine** nhưng nằm cạnh AI nên dễ hiểu là confidence của AI. Risk mặc định `50` khi thiếu |
| 4 | Host/IP/user/process? | Sub-tab "Ngữ cảnh" | Không có user/process. "Destination IP" luôn `N/A` với dữ liệu lab (máy đích nằm ở `location`). `dst_port` mặc định `"443"`, agent mặc định `"localhost"` — **giá trị bịa** |
| 5 | Bình thường hay đáng ngờ? | "FP Assessment" | Khi thiếu dữ liệu, UI in **chuỗi cố định** "Low. Pattern phù hợp với kỹ thuật tấn công đã biết…" — kết luận không có căn cứ |
| 6 | Bằng chứng nào? | "Evidence Citations" đọc `ev.get("type")/("value")` | Evidence lưu dạng `evidence_id/source/description/metadata` → UI in `str(ev)` thô. Không có provenance, không phân loại nguồn |
| 7 | AI tham chiếu tri thức nào? | "Knowledge References" | Danh sách rỗng vẫn in "Dữ liệu tri thức được truy xuất từ Vector Store & Neo4j KB." — tuyên bố truy xuất không xảy ra |
| 8 | Playbook nào phù hợp? | Sub-tab "Playbook DAG" | Thiếu `playbook_id` thì **mặc định `WAF-001`** (bịa). 11 bản ghi lưu từ bộ phân loại cũ (100210 → `PB-WEB-001`, 100203 → LFI) hiển thị không cảnh báo |
| 9 | Bước điều tra tiếp theo? | Danh sách step `step_id: title (Status)` | Không hiển thị `analysis_steps[].action`, `evidence_requirements` từ YAML; 6 bước ở tab 4 là văn bản cố định |
| 10 | Khi nào escalate L2? | Chỉ có nút "Escalate" | Không hiển thị `escalation_conditions` của playbook hay tín hiệu quan sát được (HTTP 200, CRITICAL, rule tương quan, RCE) |

## 3. Điểm gây ma sát

**Quá nhiều click / chuyển tab**
- Queue (tab 2) và điều tra (tab 3) tách rời: đọc ID ở bảng → sang tab khác → chọn lại trong selectbox. **≥ 3 thao tác/alert** và mất ngữ cảnh.
- Điều tra 1 alert trải trên 5 sub-tab (AI / Context / Playbook / Actions / Raw); evidence, MITRE và playbook không bao giờ hiển thị cùng lúc.

**Thông tin ít giá trị**
- Sơ đồ ASCII pipeline cố định ở tab tổng quan.
- Sidebar hiển thị "🟢 Ready" cố định cho ChromaDB, Case Manager, WAF Playbooks — **không phải kiểm tra**, chỉ là chữ.
- Tab 4 đổ toàn bộ YAML; không trích xuất gì cho analyst.

**Analyst phải tự tổng hợp**
- MITRE, rule.groups, modsec id/msg, HTTP status, `full_log` nằm rải rác giữa JSON thô và các tab.
- Không có checklist escalation; analyst phải tự đọc YAML.

**Không phân biệt AI với sự thật**
- Confidence của rule_engine, summary của playbook và giá trị mặc định được trình bày như output AI.
- Không có nhãn *quan sát / truy xuất / suy luận / chưa biết*.
- Bản ghi offline có `ai_status=DISABLED` trong DB nhưng tiêu đề UI ghi "Kết quả Phân tích từ AI Analyst".

**Không thấy trạng thái pipeline**
- Bản ghi lưu không chứa pipeline stages hay audit trail (bị bỏ sau `orchestrate()`), analyst không biết Graph/Vector RAG có chạy không.
- Pipeline Inspector chỉ cho dry-run, không cho alert đã lưu.

**Hành động gây hiểu nhầm**
- Nút "🛡️ Phê duyệt Chặn IP (Simulate Block)" ghi vào case file câu "IP … blocked in WAF advisory table" trong khi không có gì bị chặn — bản ghi **ngụ ý đã thực thi ngăn chặn**.

**Khác**
- Quick Simulator ghi "Sinh cảnh báo Wazuh **thực tế**" cho kịch bản tổng hợp; lựa chọn `"rce"` không tồn tại trong `SCENARIOS` nên bấm không có tác dụng và không báo lỗi.
- CSS nền sáng (metric card trắng) xung đột theme tối; đỏ/cam dùng cho hầu hết badge.
- Cảnh báo deprecation `use_container_width` mỗi lần render.
- `check_neo4j_status()` mặc định password `"password"` khi thiếu biến môi trường.
- Payload log (do attacker kiểm soát) được render bằng `st.markdown` — chuỗi kiểu `![](http://...)` có thể khiến trình duyệt analyst tải tài nguyên ngoài.

## 4. Phát hiện chất lượng dữ liệu liên quan UX

- `schemas.py` và `normalizer.py` lấy `agent.ip` khi thiếu `data.srcip`. Với alert host, agent là máy **bị giám sát** → IP của chính hệ thống bị hiển thị là "attacker" và trở thành mục tiêu đề xuất BLOCK. Dữ liệu lab hiện tại không bị ảnh hưởng (có `srcip`).
- Kết quả AI Analyst không được lưu; ở chế độ offline, phân tích deterministic cũng không được tạo cho alert lưu.
- Bản ghi cũ thiếu `hybrid_rag` / `playbook_recommendation` (tạo trước 2c50f0d).

## 5. Quyết định thiết kế lại (đã triển khai)

1. **Một bề mặt làm việc:** queue sắp theo ưu tiên, chọn dòng → Investigation Workspace mở ngay bên dưới với 15 mục theo thứ tự đọc của L1. Không chuyển tab.
2. **Nhãn nhận thức ở mọi nhận định:** `OBSERVED` (có trong alert), `RETRIEVED` (tri thức có provenance), `INFERENCE` (engine/AI suy luận), `UNKNOWN`. Mỗi khối AI ghi rõ chế độ (Gemini / offline deterministic).
3. **Không bịa giá trị mặc định:** thiếu → `—` / "alert không có …".
4. **Bản ghi cũ:** đánh giá lại bằng engine hiện tại ở chế độ dry-run (không ghi DB) và chỉ ra khác biệt với kết quả đã lưu.
5. **Escalation guidance:** tiêu chí xác định (tấn công có thể thành công, CRITICAL, rule tương quan, RCE/webshell, mâu thuẫn lớp tấn công, thiếu bằng chứng trên HIGH+) + `escalation_conditions` của playbook, mỗi tiêu chí MET / NOT_MET / REVIEW / UNKNOWN.
6. **Hành động trung thực:** "Simulate Block" → "Approve recommendation (not executed)". Ba trạng thái tách biệt: AI recommendation / analyst approved / executed (luôn "No").
7. **System Health được kiểm tra thật:** reachable / authenticated / operational / integration verified, có thời điểm kiểm tra và lỗi gần nhất. Neo4j chỉ probe khi bấm nút.
8. Theme tối qua `.streamlit/config.toml`, màu chỉ dùng cho severity/status; nội dung log luôn được escape.
