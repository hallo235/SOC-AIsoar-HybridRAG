# BÁO CÁO TỔNG KẾT HỆ THỐNG SOC-AIsoar-HybridRAG

**Project:** SOC-AIsoar-HybridRAG · **Loại:** báo cáo tổng kết đồ án tốt nghiệp (ngành An toàn thông tin, PTIT) ·
**Phiên bản mã nguồn:** nhánh `release/2026-11-28-baseline` · **Ngày lập:** 04/12/2026 ·
**Bản Word:** `docs/final_submission/Bao_Cao_Tong_Quan_He_Thong_SOC_AIsoar_HybridRAG.docx`

> Quy ước trạng thái dùng trong toàn bộ báo cáo: **IMPLEMENTED** (có mã nguồn), **TESTED** (có kiểm thử tự động
> hermetic), **INTEGRATION_TESTED** (kiểm thử với PostgreSQL thật cô lập hoặc máy chủ HTTPS giả lập), **DRY_RUN_VERIFIED**
> (chạy thử không gây tác động), **LIVE_VERIFIED** (quan sát trên hạ tầng thật, có bằng chứng của chủ dự án hoặc đối tác
> lab), **NOT_TESTED**, **BLOCKED** (phụ thuộc hạ tầng bên ngoài). Báo cáo không nâng trạng thái khi chỉ có kiểm thử giả
> lập (mock).

## Tóm tắt

SOC-AIsoar-HybridRAG là một nền tảng **AI-SOAR chỉ khuyến nghị** (advisory-only) hỗ trợ chuyên viên SOC cấp 1 (L1) và cấp 2
(L2) phân loại, điều tra và đề xuất ứng phó cho cảnh báo an ninh sinh ra bởi Wazuh. Cảnh báo đi qua webhook có xác thực,
được ghi bền vững vào hàng đợi PostgreSQL trước khi xác nhận, được worker xử lý bằng luật xác định, Hybrid RAG (BM25 +
ChromaDB + Neo4j) và Google Gemini (khi có), rồi trở thành khuyến nghị (`executed: false`), hồ sơ sự cố và đề xuất phê
duyệt. Mọi hành động ngăn chặn cần hai người khác nhau (Four-Eyes); chỉ hai kịch bản lab được phép thực thi chặn IP thật
qua Wazuh Active Response, sau phê duyệt, trong phạm vi agent và IP được giới hạn.

Kết quả chính đã đo được:

- Bộ kiểm thử hermetic: **2039 passed, 63 skipped, 0 failed** (SQLite, IAM nghiêm ngặt, trên commit `9ab7d2e`, 04/12/2026);
  cùng bộ test trên PostgreSQL 18 cô lập: **2095 passed, 7 skipped, 0 failed** (hai lần chạy, không cộng dồn).
- Luồng đẩy Wazuh → SOAR: **LIVE_VERIFIED** (từ 28/11/2026; lại quan sát được ngày 04/12/2026).
- Chặn IP thật qua Wazuh Active Response sau phê duyệt Four-Eyes: **LIVE_VERIFIED** một lần trong buổi diễn tập ngày
  03/12/2026 (iptables DROP trên máy web01, đối tác lab xác nhận kẻ tấn công mất kết nối).
- Đánh giá AI có nhãn (10 kịch bản tổng hợp, chạy live Gemini một lần): độ chính xác 1,0, không có kết luận nguy hiểm
  "bỏ qua nhầm", 1 khẳng định không có căn cứ bị Grounding Guard chặn. Đây là kết quả một lần chạy, không phải benchmark.

Các giới hạn quan trọng: kéo dữ liệu từ Wazuh Indexer bị chặn bởi hạ tầng đối tác (**BLOCKED**); nội dung Neo4j/ChromaDB
trên môi trường thật chưa được kiểm chứng lại; chất lượng diễn giải của Gemini trên dữ liệu thật chưa được đánh giá; xác
nhận kết quả chặn (rule 651/652) chưa về tới SOAR trong buổi diễn tập do hàng đợi tích hợp phía lab bị dồn.

---

## CHƯƠNG 1 — TỔNG QUAN ĐỀ TÀI

### 1.1. Tên đề tài

**SOC-AIsoar-HybridRAG — Tự động hoá vận hành Trung tâm Điều hành An ninh (SOC) bằng trí tuệ nhân tạo và truy xuất tăng
cường lai (Hybrid Retrieval-Augmented Generation).**

### 1.2. Bối cảnh lựa chọn đề tài

Một SOC hiện đại nhận hàng trăm đến hàng nghìn cảnh báo mỗi ngày từ SIEM/XDR. Phần lớn là cảnh báo lặp lại hoặc dương tính
giả, nhưng một cảnh báo bị bỏ sót có thể là điểm khởi đầu của một cuộc tấn công thật. Chuyên viên L1 phải đọc log, tra cứu
MITRE ATT&CK, đối chiếu playbook và quyết định chuyển lên L2 trong thời gian ngắn; L2 phải tái dựng chuỗi tấn công và đề
xuất ngăn chặn. Các mô hình ngôn ngữ lớn (LLM) có thể tăng tốc việc đọc hiểu, nhưng nếu dùng trực tiếp thì dễ "bịa"
(hallucination) IP, máy hoặc kỹ thuật tấn công, và không thể được phép tự ra lệnh chặn.

### 1.3. Bài toán vận hành SOC

1. Tiếp nhận cảnh báo đáng tin cậy: không mất, không trùng, phân biệt dữ liệu thật và dữ liệu mô phỏng.
2. Phân loại nhanh và nhất quán ở L1; chuyển tiếp có căn cứ lên L2.
3. Điều tra ở L2 dựa trên bằng chứng có nguồn gốc rõ ràng.
4. Ứng phó có kiểm soát: không có hành động phá huỷ nào chạy tự động; mọi quyết định có người chịu trách nhiệm và để lại
   vết kiểm toán.

### 1.4. Hạn chế của xử lý cảnh báo thủ công

- Thời gian đọc và tra cứu lớn, dẫn tới tồn đọng (backlog) và mệt mỏi cảnh báo (alert fatigue).
- Chất lượng phụ thuộc kinh nghiệm cá nhân; khó tái lập lý do quyết định.
- Tri thức (playbook, MITRE, tài liệu nội bộ) nằm rải rác; tra cứu thủ công chậm.
- Ngăn chặn thủ công dễ nhầm mục tiêu và thiếu kiểm soát hai người.

### 1.5. Mục tiêu xây dựng AI-SOAR

- Tiếp nhận cảnh báo Wazuh bền vững, có xác thực và chống trùng.
- Tự động phân tích ban đầu bằng luật xác định kết hợp Hybrid RAG và Gemini, có cơ chế suy giảm an toàn khi AI không khả
  dụng (`AI_DEGRADED`).
- Tách bạch **sự thật (FACT)**, **giả thuyết (HYPOTHESIS)** và **khoảng trống (GAP)**; chặn khẳng định không có căn cứ.
- Hỗ trợ quy trình L1 → L2 có lưu vết, chuyển giao và báo cáo điều tra.
- Đề xuất ứng phó ở chế độ chỉ khuyến nghị; thực thi có kiểm soát qua Four-Eyes khi chủ dự án bật.

### 1.6. Phạm vi nghiên cứu

SOAR, SIEM Wazuh, Hybrid RAG (truy xuất từ vựng BM25, truy xuất vector ChromaDB, đồ thị tri thức Neo4j), mô hình ngôn ngữ
Google Gemini, kiểm soát truy cập theo vai trò (RBAC), nguyên tắc hai người (Four-Eyes), hàng đợi bền vững trên PostgreSQL.

### 1.7. Phạm vi triển khai

| Thành phần | Nơi chạy | Trạng thái |
|---|---|---|
| Kho mã nguồn (source of truth) | máy phát triển Windows 11, GitHub công khai | — |
| Máy chủ SOAR (staging/production lab) | Ubuntu, thư mục `/opt/soc-aisoar`, Nginx + Uvicorn + worker + PostgreSQL | LIVE (đang chạy) |
| Lab Wazuh của đối tác | VMware: Wazuh Manager/Indexer, agent web01 (web DVWA + ModSecurity), dc01 (Active Directory), máy tấn công | thuộc đối tác, không do dự án quản lý |
| Dịch vụ đám mây | Google Gemini API, Neo4j Aura | qua Internet |
| Kết nối lab ↔ SOAR | Tailscale (mạng riêng ảo) | do chủ dự án và đối tác quản lý |

### 1.8. Đối tượng sử dụng

| Vai trò | Tài khoản demo | Công việc |
|---|---|---|
| SOC Analyst L1 | `soc1` | phân loại, ghi nhận, chuyển L2 kèm lý do |
| Senior SOC Analyst (L2) | `soc2` | điều tra, quyết định phê duyệt ứng phó |
| Quản trị viên | `admin` | tài khoản, vai trò, playbook, cấu hình, giám sát chi phí AI |
| SOAR Developer | (không có tài khoản demo) | playbook, nguồn tri thức, pipeline |

### 1.9. Đóng góp kỹ thuật

1. Hàng đợi tiếp nhận bền vững trên PostgreSQL với `SKIP LOCKED`, lease và **fencing token**, ràng buộc UNIQUE trên dấu vân
   tay cảnh báo (fingerprint) để chống trùng, retry và hàng đợi chết (DLQ).
2. Hybrid RAG hợp nhất bằng chứng theo **độ tin cậy nguồn** (trust-weighted fusion), có phân loại tri thức đã kiểm duyệt /
   chưa kiểm duyệt / bị nghi nhiễm độc.
3. **Grounding Guard** dùng chung cho cả hai đường Gemini: mọi IP, máy, người dùng, mã MITRE trong câu trả lời phải có trong
   bằng chứng đã kiểm chứng; nếu không, câu trả lời bị loại (fail-closed).
4. **Agent Core** bốn vai trò (L1, L2, Admin, SOAR Dev) dùng chung một runtime có quản trị: công cụ chỉ đọc, mỗi công cụ tự
   kiểm tra quyền; mô hình ý định học từ dữ liệu của hệ thống; LLM không bao giờ chọn công cụ.
5. Quy trình L1 → L2 có lưu trạng thái, chuyển giao xây dựng lại phía máy chủ, Four-Eyes ở cả API và ràng buộc cơ sở dữ
   liệu.
6. Cổng thực thi Active Response có kiểm soát: kiểm tra trước khi duyệt (preflight), danh sách IP không bao giờ chặn,
   chống chặn trùng trong thời hạn, CA được ghim (pinned) cho Wazuh Manager API.

### 1.10. Giới hạn đồ án

- Không vận hành lab Wazuh của đối tác; mọi thay đổi phía Wazuh do đối tác thực hiện.
- Không có tự động ngăn chặn; chỉ thực thi sau phê duyệt hai người, và chỉ khi chủ dự án bật.
- Gemini dùng gói miễn phí (Free Tier), không tinh chỉnh (fine-tune) được mô hình.
- Đánh giá chất lượng AI dựa trên tập kịch bản tổng hợp nhỏ; chưa có nghiên cứu TP/FP trên dữ liệu thật quy mô lớn.

### 1.11. Khái niệm nền tảng

- **SIEM** (Security Information and Event Management): thu thập, chuẩn hoá và tương quan log để sinh cảnh báo. Trong đề
  tài, SIEM là **Wazuh**.
- **SOAR** (Security Orchestration, Automation and Response): điều phối quy trình xử lý cảnh báo, tự động hoá phần lặp lại
  và quản lý hành động ứng phó. SOC-AIsoar là lớp SOAR đặt sau Wazuh.
- **EDR** (Endpoint Detection and Response): giám sát và phản ứng tại máy trạm. Trong đề tài, khả năng phản ứng dùng **Wazuh
  Active Response** (ví dụ `firewall-drop` chặn IP bằng iptables trên agent).
- **AI Security Analyst**: thành phần dùng LLM để tóm tắt, phân loại và giải thích cảnh báo, luôn bị ràng buộc bởi bằng
  chứng và không có quyền thực thi.
- **Hybrid RAG**: truy xuất tăng cường kết hợp nhiều kỹ thuật (từ vựng, vector, đồ thị) để cung cấp ngữ cảnh có nguồn cho
  LLM, thay vì để LLM tự trả lời từ trí nhớ.

---

## CHƯƠNG 2 — KIẾN TRÚC TỔNG THỂ

### 2.1. Sơ đồ kiến trúc

*Hình 2.1: Kiến trúc triển khai SOC-AIsoar-HybridRAG*

```mermaid
flowchart TB
  USER["Trình duyệt SOC<br/>L1 / L2 / Admin"]
  subgraph LAB["Lab Wazuh của đối tác"]
    direction LR
    AG["Wazuh agents<br/>web01, dc01"] --> WM["Wazuh Manager<br/>+ integratord"]
    WM --> WI["Indexer :9200"]
    WM --> WAPI["Manager API<br/>:55000"]
  end
  subgraph SOAR["Máy chủ SOAR Ubuntu — /opt/soc-aisoar"]
    direction TB
    NX["Nginx :443 TLS"] --> API["Starlette/Uvicorn<br/>127.0.0.1:8765"]
    API --> PG[("PostgreSQL<br/>127.0.0.1:5432")]
    API --> AGC["Agent Core<br/>L1 · L2 · Admin · Dev"]
    API --> EDR["EDR live bridge<br/>Four-Eyes, tắt mặc định"]
    WK["soar-worker"] --> PG
    WK --> ORC["Orchestrator<br/>luật + Hybrid RAG + AI"]
  end
  CLOUD["Google Gemini API<br/>Neo4j Aura"]
  WM -- "webhook HTTPS 443<br/>token + HMAC" --> NX
  USER -- HTTPS --> NX
  EDR -- "PUT /active-response<br/>CA ghim" --> WAPI
  ORC --> CLOUD
  AGC --> CLOUD
```

### 2.2. Thành phần và mã nguồn

| Thành phần | Mã nguồn | Vai trò |
|---|---|---|
| SOC Console (frontend) | `soc_dashboard/web/soc1.html`, `soc1.js`, `soc1-agent.js`, `soc1.css`, `soc1-i18n.js` | giao diện L1/L2/Admin, bảng trợ lý AI, tiếng Việt |
| API Starlette/Uvicorn | `soc_dashboard/server.py`, `soc_dashboard/iam_routes.py`, `soc_dashboard/routes/agent_routes.py` | REST + WebSocket `/ws/events`, kiểm tra quyền phía máy chủ |
| Bảo vệ webhook | `soc_dashboard/webhook_guard.py` | xác thực token/HMAC, chống phát lại, giới hạn kích thước/tốc độ |
| Hàng đợi bền vững | `soar/durable_queue.py` | UNIQUE fingerprint, lease + fencing, retry, DLQ |
| Worker | `soar/worker.py` | lấy việc từ hàng đợi, gọi orchestrator |
| Orchestrator | `soar/orchestrator.py`, `soar/rule_engine.py`, `soar/playbook_engine.py` | chuẩn hoá, luật, playbook, khuyến nghị, phê duyệt |
| Hybrid RAG | `soar/hybrid_rag.py`, `soar/knowledge_retriever.py` | BM25, ChromaDB, Neo4j, hợp nhất theo độ tin cậy |
| AI Analyst (pipeline) | `soar/ai_analyst.py`, `soar/model_router.py`, `soar/gemini_models.py` | gọi Gemini có cấu trúc, `AI_DEGRADED` |
| Grounding Guard | `soar/grounding_guard.py` | chặn khẳng định không có căn cứ |
| Agent Core | `soar/agents/` (`profiles.py`, `intent.py`, `tools.py`, `analytics.py`, `runtime.py`, `store.py`) | trợ lý theo vai trò |
| IAM/RBAC | `soar/iam/` | phiên đăng nhập, vai trò, quyền, tách bạch nhiệm vụ, kiểm toán IAM |
| Phê duyệt, khuyến nghị, sự cố | `soar/approval_store.py`, `soar/persistence/models.py` | Four-Eyes, case, task |
| Tương quan sự cố | `soar/incident_correlation.py` | nối cảnh báo theo thực thể và thời gian |
| EDR | `soar/edr/` (`live_bridge.py`, `response_gateway.py`, `wazuh_client.py`, `ar_telemetry.py`) | thực thi có kiểm soát, nhận kết quả 651/652 |
| CLI vận hành | `soar/cli.py`, `soar/cli_console.py`, `soar/cli_ubuntu.py` | `soar login/alerts/approvals/health` |

### 2.3. Luồng dữ liệu chính

1. Wazuh Manager gửi cảnh báo qua webhook HTTPS 443 (Nginx) tới `POST /api/webhook/wazuh`.
2. API kiểm tra token, chữ ký HMAC, cửa sổ thời gian, kích thước, cấu trúc JSON và xác định nguồn gốc dữ liệu (`live` chỉ
   khi khai báo rõ ràng và đã xác thực).
3. Cảnh báo được tính fingerprint và ghi vào `soar_ingest_queue` trong một giao dịch; chỉ sau khi commit mới trả `202`
   (chế độ bất đồng bộ, đang bật trên máy chủ từ 03/12/2026) — trùng thì trả `200 DUPLICATE`.
4. Worker lấy việc (lease + fencing token), chạy orchestrator: chuẩn hoá → luật → Hybrid RAG → Gemini hoặc suy giảm → khuyến
   nghị `executed: false` → hồ sơ sự cố → đề xuất phê duyệt → nhật ký kiểm toán → sự kiện thời gian thực tới console.
5. Chuyên viên dùng console và trợ lý AI theo vai trò; L1 chuyển L2; L2 quyết định phê duyệt; nếu chủ dự án bật thực thi và
   ca hợp lệ, cổng EDR gửi lệnh Active Response tới Wazuh Manager API.

### 2.4. Nguyên tắc kiến trúc

Chỉ khuyến nghị (advisory-only) · phân quyền thực hiện ở backend và cơ sở dữ liệu, giao diện chỉ phản chiếu · chỉ dùng
Gemini, không có nhà cung cấp LLM dự phòng khác · lưu bền vững trước khi xác nhận · không bao giờ tắt kiểm tra chứng chỉ TLS
· dữ liệu mô phỏng không bao giờ được gắn nhãn `live`.

---

## CHƯƠNG 3 — THIẾT KẾ CƠ SỞ DỮ LIỆU

### 3.1. PostgreSQL là nguồn sự thật vận hành

PostgreSQL là kho dữ liệu chính (ADR-01): 32 bảng do SQLAlchemy định nghĩa trong `soar/persistence/models.py` và
`soar/iam/models.py`, quản lý phiên bản bằng Alembic (12 migration, head `f6b2c8d4e0a1`). Trên máy chủ, PostgreSQL chỉ lắng
nghe `127.0.0.1:5432`. SQLite chỉ dùng cho kiểm thử hermetic và môi trường demo cô lập; mọi khẳng định riêng cho PostgreSQL
được kiểm chứng bằng cụm PostgreSQL 18 tạm thời có tên chứa `ephemeral`.

### 3.2. Nhóm bảng chính

| Nhóm | Bảng | Ghi chú |
|---|---|---|
| Tiếp nhận | `soar_ingest_queue`, `soar_ingest_checkpoints` | UNIQUE(`fingerprint`); checkpoint cho kéo từ Indexer |
| Cảnh báo và khuyến nghị | `soar_alerts`, `soar_recommendations` | cảnh báo chuẩn hoá; khuyến nghị kèm `analyst_review` (JSON) |
| Sự cố | `soar_cases`, `soar_case_tasks` | hồ sơ sự cố và việc cần làm |
| Phê duyệt | `soar_approvals` | CHECK `ck_soar_approvals_four_eyes` (người duyệt ≠ người yêu cầu) |
| Quy trình | `soar_workflow_executions`, `soar_workflow_events` | dấu vết pipeline |
| Kiểm toán | `soar_audit_logs`, `iam_audit_logs` | chỉ ghi thêm (trigger chặn UPDATE/DELETE trên PostgreSQL) |
| Agent | `soar_agent_sessions`, `soar_agent_messages`, `soar_agent_tool_calls`, `soar_agent_handoffs` | phiên trợ lý, tin nhắn, lời gọi công cụ, chuyển giao (CHECK Four-Eyes) |
| IAM | `iam_users`, `iam_roles`, `iam_permissions`, `iam_user_roles`, `iam_role_permissions`, `iam_sessions`, `iam_user_scopes`, `iam_break_glass_sessions` | RBAC, phiên, quyền khẩn cấp |
| Quản trị tri thức/playbook | `soar_playbook_definitions`, `soar_playbook_versions`, `soar_playbook_activations`, `soar_playbook_execution_history`, `soar_knowledge_sources`, `soar_knowledge_releases` | playbook có phiên bản; nguồn tri thức có phát hành |
| Khác | `soar_ai_usage`, `soar_auth_failure_events`, `soar_system_settings` | chi phí/token AI, sự kiện xác thực thất bại, cấu hình |

### 3.3. Sơ đồ quan hệ (ERD)

Sơ đồ chỉ gồm các khoá ngoại khai báo trong mô hình SQLAlchemy (không bổ sung quan hệ suy đoán).

*Hình 3.1: ERD — nhóm bảng nghiệp vụ vận hành (cảnh báo, khuyến nghị, sự cố, phê duyệt, kiểm toán)*

```mermaid
erDiagram
  soar_alerts ||--o{ soar_recommendations : "alert_id"
  soar_alerts ||--o{ soar_cases : "alert_id"
  soar_alerts ||--o{ soar_approvals : "alert_id"
  soar_alerts ||--o{ soar_audit_logs : "alert_id"
  soar_alerts ||--o{ soar_workflow_executions : "alert_id"
  soar_cases ||--o{ soar_case_tasks : "case_id"
  iam_users ||--o{ soar_cases : "assigned_to"
  iam_users ||--o{ soar_approvals : "requested_by, decided_by"
  iam_users ||--o{ soar_audit_logs : "actor_user_id"
  soar_alerts {
    string alert_id PK
    string fingerprint UK
  }
  soar_approvals {
    string approval_id PK
    string requested_by
    string decided_by
    string status
  }
```

*Hình 3.2: ERD — nhóm IAM (người dùng, vai trò, quyền, phiên)*

```mermaid
erDiagram
  iam_users ||--o{ iam_sessions : "user_id"
  iam_users ||--o{ iam_user_roles : "user_id"
  iam_roles ||--o{ iam_user_roles : "role_id"
  iam_roles ||--o{ iam_role_permissions : "role_id"
  iam_permissions ||--o{ iam_role_permissions : "permission_id"
  iam_users ||--o{ iam_break_glass_sessions : "user_id"
  iam_sessions ||--o{ iam_break_glass_sessions : "session_id"
```

Các quan hệ còn lại (khoá ngoại khai báo):

| Bảng cha | Bảng con | Khoá |
|---|---|---|
| `soar_agent_sessions` | `soar_agent_messages`, `soar_agent_tool_calls` | `session_id` |
| `soar_playbook_definitions` | `soar_playbook_versions`, `soar_playbook_activations` | `playbook_id` |
| `soar_knowledge_sources` | `soar_knowledge_releases` | `source_id` |
| `iam_users` | `soar_playbook_*`, `soar_knowledge_releases`, `soar_system_settings`, `soar_workflow_executions` | người tạo/kích hoạt/cập nhật |
| — | `soar_ingest_queue` (`ingress_id` PK, `fingerprint` UNIQUE, `status`, `attempts`, `fencing_token`) | không có khoá ngoại |

`soar_ingest_queue` không có khoá ngoại: nó là hàng đợi đầu vào, độc lập với dữ liệu nghiệp vụ được sinh ra sau khi xử lý.
`soar_agent_handoffs` liên kết với phiên và tin nhắn qua mã định danh, được bảo vệ bằng ràng buộc CHECK Four-Eyes và
UNIQUE(`message_id`).

### 3.4. Giao dịch, idempotency, retry, DLQ

- **Idempotency:** ghi vào hàng đợi dựa trên ràng buộc UNIQUE(`fingerprint`). Hai yêu cầu đồng thời cùng fingerprint: cơ sở
  dữ liệu quyết định, bên thua nhận `IntegrityError`, rollback, đọc lại bản ghi và trả `DUPLICATE`.
- **Lease + fencing:** worker nhận việc bằng compare-and-set, tăng `fencing_token`; mọi thao tác gia hạn/hoàn tất/thất bại
  phải mang đúng worker id và token, worker cũ bị từ chối. Không giữ giao dịch khi đang gọi AI/RAG.
- **Retry/DLQ:** lỗi chuyển `FAILED` với backoff tới khi `attempts >= max_attempts` (mặc định 3) thì sang `DEAD_LETTER`; quản
  trị có thể phát lại qua `POST /api/v1/ingest/queue/dlq/{id}/replay`.
- **Toàn vẹn:** Four-Eyes bằng CHECK ở cơ sở dữ liệu; nhật ký kiểm toán chỉ ghi thêm bằng trigger; quyết định phê duyệt là
  cuối cùng (first-decision-wins, phát hiện xung đột trả 409).

---

## CHƯƠNG 4 — TÍCH HỢP WAZUH

### 4.1. Các thành phần Wazuh

- **Wazuh Agent**: cài trên máy được giám sát (web01, dc01), thu log và thực hiện Active Response.
- **Wazuh Manager**: giải mã, áp luật, sinh cảnh báo (rule id, level, MITRE), và qua `integratord` gửi cảnh báo ra ngoài.
- **Wazuh Indexer** (OpenSearch, cổng 9200): lưu cảnh báo; SOAR có mã kéo dữ liệu nhưng đường này **BLOCKED** do thiếu tài
  khoản/CA phía đối tác.
- **Manager API** (cổng 55000): SOAR chỉ dùng cho EDR (liệt kê agent, gửi Active Response), không dùng để tiếp nhận.

### 4.2. Webhook và xác thực

Bộ gửi `integrations/wazuh/custom-soar-integration.py` (chạy trên Manager) gửi phong bì
`{"source":"wazuh","source_mode":"live","alert":{…}}` kèm `X-SOC-Timestamp`, token (`X-SOC-Webhook-Key` hoặc Bearer),
`X-SOC-Signature: sha256=HMAC(body)` và `X-SOC-Signature-V2` (HMAC trên `timestamp.body`, chống phát lại với timestamp mới).
Phía SOAR (`soc_dashboard/webhook_guard.py`): so sánh hằng thời gian, kiểm tra cửa sổ ±300 giây, giới hạn 256 KiB đọc theo
luồng, giới hạn độ sâu/số khoá JSON, giới hạn tốc độ theo client, ghi log chỉ metadata (không ghi bí mật hay toàn bộ payload).
Thiếu cấu hình xác thực thì từ chối (503, fail-closed).

### 4.3. Chuẩn hoá, bảo toàn dữ liệu gốc, fingerprint

- Payload gốc được giữ nguyên trong phong bì cùng `body_sha256`; dạng chuẩn hoá được tạo bằng adapter có sẵn.
- Fingerprint `wazuh-alert-v2` = SHA-256 của (tên manager, agent id, alert id, rule id, timestamp UTC); có tra cứu thêm
  fingerprint cũ để tương thích.
- Khi Wazuh gửi lại (timeout phía Wazuh), bản thứ hai có cùng fingerprint nên chỉ nhận `200 DUPLICATE`, không xử lý lại.

### 4.4. Sơ đồ tuần tự tiếp nhận

*Hình 4.1: Tuần tự tiếp nhận cảnh báo Wazuh qua hàng đợi bền vững*

```mermaid
sequenceDiagram
  participant W as Wazuh Manager (integratord)
  participant N as Nginx :443
  participant A as API /api/webhook/wazuh
  participant Q as PostgreSQL soar_ingest_queue
  participant K as Worker
  participant O as Orchestrator
  participant D as Alert/Case/Recommendation
  W->>N: POST alert (token, HMAC, timestamp)
  N->>A: chuyển tiếp (loopback)
  A->>A: xác thực, cửa sổ thời gian, kích thước, schema, nguồn gốc
  A->>Q: INSERT (UNIQUE fingerprint) + COMMIT
  alt bản ghi mới
    A-->>W: 202 ACCEPTED (durable:true)
  else trùng fingerprint
    A-->>W: 200 DUPLICATE
  end
  K->>Q: claim (SKIP LOCKED, lease, fencing token)
  K->>O: process_raw_alert
  O->>D: khuyến nghị executed=false, case, approval, audit
  K->>Q: complete (đúng worker id + token)
  O-->>A: sự kiện thời gian thực /ws/events
```

### 4.5. Xử lý lỗi

| Lỗi | Hành vi |
|---|---|
| PostgreSQL ngừng khi nhận | trả 503, Wazuh retry rồi ghi spool; không xử lý gì |
| Worker chết giữa chừng | lease hết hạn, worker khác nhận lại với fencing token cao hơn; ghi của worker cũ bị từ chối |
| Lỗi xử lý | `FAILED` + backoff, quá số lần thì `DEAD_LETTER` |
| Gemini 429/503 | phân loại xác định, `AI_DEGRADED`; cảnh báo không mất |
| Gửi trùng | cùng fingerprint → `DUPLICATE`, một bản ghi |

### 4.6. Bằng chứng

| Hạng mục | Môi trường | Trạng thái |
|---|---|---|
| Logic webhook, hàng đợi, fencing, DLQ | SQLite hermetic | TESTED |
| Hàng đợi, ràng buộc, trigger kiểm toán | PostgreSQL 18 cô lập | INTEGRATION_TESTED (04/12/2026: 2095 passed, 7 skipped trên `9ab7d2e`) |
| Wazuh → SOAR trên máy chủ thật | lab đối tác + máy chủ SOAR | LIVE_VERIFIED (28/11/2026; log Nginx 04/12/2026 cho thấy Wazuh gửi và SOAR trả 200/202) |
| Phản hồi nhanh ở chế độ bất đồng bộ | máy chủ SOAR | IMPLEMENTED, bật ngày 03/12/2026; hiệu quả giảm lỗi 499 **NOT_TESTED** (chờ lab gửi cảnh báo mới) |
| Kéo từ Indexer | — | BLOCKED (tài khoản, CA, quy tắc mạng phía đối tác) |

---

## CHƯƠNG 5 — HYBRID RAG VÀ ĐỒ THỊ TRI THỨC AN NINH

### 5.1. Vì sao cần Hybrid RAG

Một mô hình ngôn ngữ trả lời từ "trí nhớ" có thể sai và không chỉ ra nguồn. RAG cung cấp đoạn tri thức liên quan làm ngữ
cảnh. Trong an ninh, câu hỏi thường chứa **định danh chính xác** (rule `942100`, kỹ thuật `T1110`, chuỗi `UNION SELECT`) —
thứ mà tìm kiếm vector xử lý kém; đồng thời cần **quan hệ** giữa kỹ thuật, chiến thuật, công cụ và kịch bản — thứ mà đồ thị
biểu diễn tốt. Vì vậy hệ thống kết hợp ba kỹ thuật.

### 5.2. Ba thành phần truy xuất

| Thành phần | Điểm mạnh | Hạn chế | Trong hệ thống |
|---|---|---|---|
| BM25 (từ vựng) | khớp chính xác mã luật, mã kỹ thuật, từ khoá tấn công | không hiểu đồng nghĩa | kho tri thức được quản trị (playbook WAF, tri thức đã duyệt, bản phát hành) |
| ChromaDB (vector) | tìm theo ngữ nghĩa | khó với định danh; có thể trả đoạn "nghe giống" | đoạn tri thức nhúng 3072 chiều Gemini; có bộ đọc SQLite dự phòng |
| Neo4j (đồ thị) | quan hệ kỹ thuật–chiến thuật–công cụ–kịch bản | phụ thuộc nội dung đồ thị | SKG (tri thức chuẩn, chỉ đọc) và OSG (đồ thị vận hành từ cảnh báo) |

### 5.3. Hợp nhất bằng chứng theo độ tin cậy

Hệ thống dùng **trust-weighted evidence fusion** (ADR-10, thay cho RRF): mỗi bằng chứng mang `knowledge_class`
(`operational_log`, `curated_knowledge`, `curated_static_mapping`, `unverified_knowledge`, `poisoned_knowledge_quarantined`)
và nguồn gốc (provenance). Tri thức chưa kiểm duyệt bị giới hạn điểm thấp hơn log trực tiếp; đoạn bị nghi chèn lệnh
(prompt injection) bị cách ly. Xung đột giữa MITRE trong log và MITRE trong tri thức được ghi nhận thành khoảng trống (GAP).

*Hình 5.1: Luồng Hybrid RAG và Grounding Guard*

```mermaid
flowchart TD
  Q["Cảnh báo / câu hỏi"] --> B["BM25<br/>kho tri thức quản trị"]
  Q --> C["ChromaDB<br/>đoạn tri thức vector"]
  Q --> G["Neo4j<br/>SKG / OSG"]
  B --> F["Hợp nhất theo độ tin cậy<br/>knowledge_class + provenance"]
  C --> F
  G --> F
  F --> E["Bằng chứng: FACT / CONTEXT<br/>xung đột → GAP"]
  E --> L{"Gemini khả dụng?"}
  L -- có --> M["Gemini: JSON có cấu trúc"]
  L -- không --> R["Phân tích xác định<br/>AI_DEGRADED"]
  M --> GG["Grounding Guard<br/>IP/host/user/MITRE phải có căn cứ"]
  GG -- đạt --> OUT["Khuyến nghị executed=false"]
  GG -- vi phạm --> R
  R --> OUT
```

### 5.4. FACT / HYPOTHESIS / GAP và từ chối trả lời

- **FACT**: điều quan sát được từ log hoặc công cụ, có tham chiếu bằng chứng.
- **HYPOTHESIS**: suy luận cần kiểm chứng (ví dụ: có thể là brute force), hoặc tri thức chưa kiểm duyệt.
- **GAP**: dữ liệu thiếu, nguồn truy xuất lỗi, mâu thuẫn — khiến độ tin cậy giảm.
- **Abstention**: khi bằng chứng không đủ, hệ thống trả `ABSTAIN`/`INSUFFICIENT_EVIDENCE` thay vì đoán.

### 5.5. Grounding Guard (G-1, ADR-52)

`soar/grounding_guard.py` là ranh giới an ninh dùng chung: danh sách cho phép gồm dữ liệu gốc của cảnh báo và bằng chứng đã
kiểm chứng không bị đánh dấu chèn lệnh. Đường pipeline loại bỏ mục có IP/host/user/MITRE không có căn cứ; đường Agent Core
loại toàn bộ câu trả lời và dùng câu trả lời xác định. Lỗi của chính guard dẫn tới fail-closed. Số liệu theo từng câu trả
lời: `ungrounded_claims_detected`, `ungrounded_claims_blocked`. Giới hạn đã biết: chưa trích IPv6; tên máy thuần chữ chỉ được
nhận khi có từ khoá đi kèm.

### 5.6. Giới hạn thực tế

- Công cụ `knowledge.search` của Agent Core đọc đoạn ChromaDB cục bộ và xếp hạng từ vựng (không gọi embedding live).
- Khi cảnh báo đã có kết quả Hybrid RAG của pipeline, Agent Core dùng lại chính bằng chứng hợp nhất đó (ADR-54).
- Neo4j live chỉ được truy vấn khi triển khai bật đồ thị live; nội dung Neo4j/ChromaDB trên môi trường thật **NOT_TESTED**
  kể từ đợt kiểm tra 4N.35.
- Không có cơ chế đồng bộ đảm bảo giữa ba kho.

---

## CHƯƠNG 6 — ĐIỀU TRA BẰNG AI VÀ AGENT CORE

### 6.1. Hai đường dùng Gemini

| Đường | Mã nguồn | Vai trò |
|---|---|---|
| AI Analyst trong pipeline | `soar/ai_analyst.py` | phân tích từng cảnh báo khi tiếp nhận: phân loại, MITRE, khuyến nghị (JSON có cấu trúc) |
| Agent Core | `soar/agents/runtime.py` | trả lời câu hỏi của chuyên viên theo vai trò; Gemini chỉ diễn đạt lại kết quả phân tích xác định |

Cả hai đi qua `soar/model_router.py`; mã mô hình chỉ khai báo trong `soar/gemini_models.py`. Khi Gemini trả 429/503 hoặc
không có khoá API, hệ thống trả kết quả xác định với trạng thái `AI_DEGRADED`. Không có LLM dự phòng của nhà cung cấp khác.

### 6.2. Agent Core theo vai trò

| Hồ sơ | Vai trò được dùng | Tác vụ | Công cụ (chỉ đọc) |
|---|---|---|---|
| `soc_l1` | SOC_ANALYST_L1 | triage, dương tính giả, chuyển L2, hỏi đáp chuyên môn, IP tấn công nhiều nhất, hàng đợi | `alert.get`, `alert.queue_summary`, `alert.related`, `alert.top_sources`, `knowledge.search`, `mitre.lookup` |
| `soc_l2` | SENIOR_SOC_ANALYST, SOC_MANAGER | điều tra, săn mối đe doạ, kế hoạch ứng phó, hỏi đáp chuyên môn, IP tấn công, hàng đợi | thêm `approval.of_alert`, `hunt.hypotheses`, `incident.correlate` |
| `admin` | SUPER_ADMIN, SOAR_ADMINISTRATOR | sức khoẻ hệ thống, phê duyệt, người dùng, kiểm toán, chi phí Gemini, tổng quan | `system.health`, `approvals.overview`, `iam.users`, `audit.recent`, `ai.usage`, `handoffs.inbox` |
| `soar_dev` | SOAR_DEVELOPER | playbook, pipeline, truy xuất, danh mục công cụ | `playbooks.registry`, `pipeline.status`, `knowledge.status`, `knowledge.search`, `agent.tool_catalog` |

### 6.3. Hiểu câu hỏi: mô hình ý định học từ dữ liệu (ADR-61)

`soar/agents/intent.py` huấn luyện, cho từng hồ sơ, một bộ phân loại truy xuất TF-IDF thuần Python (từ đã bỏ dấu, bigram,
n-gram ký tự cho từ dài) từ: mô tả tác vụ, mô tả công cụ, và với tác vụ chuyên môn là toàn bộ kho tri thức Hybrid RAG cùng
ánh xạ MITRE. Câu mẫu hiển thị không bao giờ là dữ liệu huấn luyện. Khi độ tin cậy dưới ngưỡng, Gemini được yêu cầu chọn
**một** tác vụ trong danh sách của đúng vai trò (schema enum); lựa chọn lạ bị bỏ qua. LLM không bao giờ chọn công cụ.

### 6.4. Phân tích xác định và câu trả lời

`soar/agents/analytics.py` sinh FACT/HYPOTHESIS/GAP có tham chiếu công cụ, độ tin cậy giới hạn tối đa 0,85, chiến thuật
không quan sát được ghi là "không quan sát". Câu trả lời gửi tới người dùng **không lộ trích dẫn** (ADR-62): không có mã
[F#]/[K#], tên tài liệu nguồn hay đoạn trích nguyên văn; nguồn gốc lưu phía máy chủ (tin nhắn, lời gọi công cụ, kiểm toán).

### 6.5. Ranh giới giữa AI và backend

- AI không chọn công cụ, không chọn lệnh, không chọn máy đích, không có quyền ghi.
- Mục tiêu chặn (IP, agent) do backend suy ra từ cảnh báo đã lưu và được kiểm tra lại bằng luật (phạm vi agent/rule, danh
  sách không bao giờ chặn, mạng nội bộ, chặn trùng).
- Câu trả lời tuyên bố "đã thực thi/đã phê duyệt" bị chặn (`GUARDED`).
- Mọi khuyến nghị mang `executed: false`.

### 6.6. Bằng chứng

| Hạng mục | Trạng thái |
|---|---|
| Agent Core, công cụ, phân quyền, câu trả lời không trích dẫn | TESTED (bộ kiểm thử agent; trình duyệt 86/86 ngày 03/12/2026 trên môi trường demo) |
| Grounding Guard hai đường | TESTED (có mutation test) |
| Gemini live trên 10 kịch bản tổng hợp (G-4) | LIVE_VERIFIED một lần chạy 01/12/2026, mô hình `gemini-3.5-flash-lite` |
| Gemini diễn đạt trên dữ liệu thật của máy chủ | NOT_TESTED (máy chủ báo `CONFIGURED (probed: false)`; nhiều câu trả lời trên máy chủ ở trạng thái `AI_DEGRADED`) |

---

## CHƯƠNG 7 — QUY TRÌNH SOC L1 → SOC L2

### 7.1. Các bước

1. Cảnh báo được tiếp nhận và phân tích tự động (chương 4–6); hiện trong hàng đợi L1, nhóm thành "đợt tấn công" theo IP.
2. L1 mở cảnh báo, xem bằng chứng, hỏi trợ lý L1 (triage, dương tính giả, có nên chuyển L2).
3. L1 ghi nhận đánh giá của mình với kết quả AI: **ACCEPTED / MODIFIED / REJECTED** — lưu bất biến, gắn danh tính đã xác
   thực và mã băm tin nhắn gốc (ADR-49).
4. L1 bấm "Chuyển L2" kèm lý do (≥ 10 ký tự); lý do được lưu thêm vào `analyst_review.escalations[]`. L1 trở thành người yêu
   cầu của đề xuất ứng phó; thời hạn quyết định tính từ lúc người yêu cầu (ADR-59).
5. Gói chuyển giao được máy chủ dựng lại từ dữ liệu đã lưu (không tin dữ liệu phía trình duyệt); chuông L2 báo "Chờ L2".
6. L2 tiếp nhận, mở trợ lý L2 (điều tra sâu, săn mối đe doạ, kế hoạch ứng phó) trên đúng cảnh báo hoặc chuyển giao.
7. L2 lưu báo cáo điều tra có phiên bản (ADR-53); trạng thái chuyển giao phản chiếu vào hồ sơ sự cố (ADR-55).
8. L2 xem dòng kiểm tra trước khi duyệt ("Duyệt = CHẶN THẬT …" hoặc "Duyệt = chỉ ghi quyết định: lý do") và quyết định
   duyệt/từ chối (Four-Eyes).
9. Nhật ký kiểm toán ghi mọi quyết định; L2 đóng ca (đã xử lý / dương tính giả) kèm lý do.

*Hình 7.1: Tuần tự quy trình L1 → L2 và phê duyệt*

```mermaid
sequenceDiagram
  participant L1 as SOC L1 (soc1)
  participant API as Backend
  participant DB as PostgreSQL
  participant L2 as SOC L2 (soc2)
  participant EDR as Cổng EDR
  L1->>API: xem cảnh báo + hỏi trợ lý L1
  L1->>API: lưu đánh giá ACCEPTED/MODIFIED/REJECTED
  API->>DB: review bất biến + audit
  L1->>API: Chuyển L2 (lý do)
  API->>DB: escalations[], requested_by = L1, gia hạn đề xuất
  API-->>L2: chuông "Chờ L2" (WebSocket)
  L2->>API: mở ca, trợ lý L2, đọc preflight EDR
  L2->>API: Duyệt ứng phó (ghi chú)
  API->>API: Four-Eyes: L2 ≠ L1 (API + CHECK)
  API->>DB: quyết định cuối cùng + audit
  opt thực thi bật và ca hợp lệ
    API->>EDR: execute_for_approval
    EDR-->>API: SUBMITTED / NOT_EXECUTED / FAILED
  end
  L2->>API: đóng ca kèm lý do
```

### 7.2. Lưu và khôi phục trạng thái

Mọi trạng thái nghiệp vụ nằm phía máy chủ: đánh giá L1, chuyển giao, báo cáo L2, quyết định phê duyệt, kết quả thực thi EDR
(`analyst_review.response_execution`). Làm mới trang hoặc đăng nhập lại chỉ đọc lại từ API. Phiên đăng nhập lưu theo từng
tab trình duyệt (`sessionStorage`) để có thể dùng nhiều tài khoản song song khi demo (ADR-57).

---

## CHƯƠNG 8 — BẢO MẬT, RBAC VÀ PHÊ DUYỆT FOUR-EYES

### 8.1. Xác thực

Phiên IAM với mật khẩu băm Argon2id, cookie HttpOnly hoặc Bearer token; khoá tài khoản tạm thời sau 5 lần sai; Nginx giới
hạn 10 lần đăng nhập/phút/IP. Quản trị viên có thể **khoá** tài khoản: khoá có hiệu lực ngay (thu hồi mọi phiên), không tự mở
khi đăng nhập lại, chỉ người khác mở khoá được (ADR-62, sửa lỗi F-079).

### 8.2. Phân quyền

Danh mục quyền ở `soar/iam/permission_catalog.py`; phân quyền thực hiện ở backend qua `soar/iam/authorization_service.py`,
gồm kiểm tra quyền cơ bản và **tách bạch nhiệm vụ**: SOAR Developer không được phê duyệt ứng phó; quản trị viên không được tự
viết playbook hoặc nạp tri thức trừ khi đồng thời là Developer. SUPER_ADMIN nhận toàn bộ mã quyền theo thiết kế, vẫn chịu
tách bạch nhiệm vụ và Four-Eyes. Kiểm thử `tests/test_rbac_lp01_least_privilege.py` so khớp mọi quyền mà mã nguồn thực thi
với danh sách cho phép của L1/L2.

### 8.3. Ma trận quyền (tính từ mã nguồn, 04/12/2026)

| Chức năng (mã quyền) | SOC_L1 | SOC_L2 | ADMIN (SUPER_ADMIN) | SOAR_DEV |
|---|---|---|---|---|
| Xem cảnh báo, điều tra (`alert.view`, `investigation.query`) | có | có | có | chỉ điều tra |
| Cập nhật cảnh báo, ghi chú, việc (`alert.update`, `case.update`) | có | có | có | không |
| Gửi yêu cầu phê duyệt / chuyển L2 (`approval.request`) | có | có | có | không |
| Quyết định phê duyệt (`approval.approve`, `response.approve`) | không | có (không bao giờ quyết định yêu cầu của chính mình) | có (Four-Eyes vẫn áp dụng) | không (SoD) |
| Xem nhật ký kiểm toán (`audit.view`) | không | có | có | có |
| Tạo / sửa / khoá / mở khoá / xoá tài khoản (`user.*`, `role.assign`) | không | không | có | không |
| Bật/tắt playbook (`playbook.enable`, `playbook.manage`) | không | không | có | quản lý theo vai trò Developer |
| Mô phỏng cảnh báo (`telemetry.replay`) | không | không | có | có |
| Phát lại DLQ, cấu hình hệ thống | không | không | có | không |
| Trợ lý AI (`agent.chat`) | trợ lý L1 | trợ lý L2 | trợ lý quản trị | trợ lý Developer |
| Trạng thái EDR và preflight (`response.approve`) | không | có | có | không |

### 8.4. Four-Eyes và tính đúng đắn của quyết định

- Kiểm tra `requested_by != approver` ở API (`soar/approval_store.py`) **và** ràng buộc CHECK `ck_soar_approvals_four_eyes`
  ở cơ sở dữ liệu; chuyển giao agent có CHECK `ck_soar_agent_handoffs_four_eyes`.
- Đề xuất do pipeline tạo có người yêu cầu là `system:orchestrator`; người đầu tiên chuyển L2 trở thành người yêu cầu. Cổng
  EDR từ chối thực thi nếu không có người yêu cầu là con người.
- **First-decision-wins**: quyết định là cuối cùng; quyết định thứ hai nhận 409 (APR-01).
- Ca đã chuyển L2 chỉ người có quyền phê duyệt mới đổi trạng thái (ADR-57).

### 8.5. Bảo vệ khác

Danh tính lấy từ phiên phía máy chủ (không nhận từ client); phiên trợ lý của người khác trả 404 (không lộ thông tin tồn tại);
giới hạn 20 yêu cầu/phút/người cho trợ lý; bí mật được che trước khi đưa vào tiêu đề, bản nháp hoặc prompt; nhật ký kiểm
toán chỉ ghi thêm; mọi khuyến nghị `executed: false`; Grounding Guard fail-closed.

---

## CHƯƠNG 9 — ĐIỀU PHỐI ỨNG PHÓ QUA WAZUH ACTIVE RESPONSE

### 9.1. Thiết kế

Cổng thực thi nằm ở `soar/edr/live_bridge.py` và `soar/edr/response_gateway.py`; mặc định **tắt**. Chỉ chạy khi đồng thời:
`SOAR_EDR_LIVE_RESPONSE_ENABLED=true` và `WAZUH_API_ENABLED=true`; đề xuất là BLOCK và đã APPROVED bởi người khác người yêu
cầu; người yêu cầu là con người; cảnh báo là `live`; agent thuộc `SOAR_EDR_AGENTS`; rule thuộc `SOAR_EDR_RULE_IDS`; IP không
nằm trong `SOAR_EDR_NEVER_BLOCK` hay `SOAR_INTERNAL_CIDRS`; cùng IP trên cùng agent chưa bị chặn trong
`SOAR_EDR_BLOCK_TTL_S` (mặc định 900 giây). Lệnh chỉ dùng tên lệnh đã cấu hình trong Wazuh (allowlist, không cho `!script`).
Kết nối tới Manager API dùng TLS với **CA được ghim** theo dấu vân tay SHA-256 (ADR-60).

Trước khi duyệt, L2 thấy kết quả **preflight** do máy chủ tính bằng đúng các luật trên, không gọi Wazuh (ADR-62). Bảng
"Trạng thái EDR" cho xem công tắc, phạm vi, các lần thực thi gần đây và kiểm tra kết nối chỉ đọc.

*Hình 9.1: Tuần tự thực thi chặn IP có kiểm soát*

```mermaid
sequenceDiagram
  participant L2 as SOC L2
  participant API as Backend
  participant GW as Cổng EDR
  participant WA as Wazuh Manager API
  participant AG as Agent web01
  L2->>API: mở ca → preflight (đủ điều kiện?)
  L2->>API: Duyệt ứng phó + xác nhận
  API->>API: Four-Eyes, quyết định cuối cùng
  API->>GW: execute_for_approval
  GW->>GW: kiểm tra phạm vi, IP bảo vệ, chặn trùng
  GW->>WA: PUT /active-response (firewall-drop, CA ghim)
  WA->>AG: thực thi firewall-drop (timeout 900 s)
  GW-->>API: SUBMITTED (lưu response_execution)
  AG-->>WA: rule 651 (đã chặn) / 652 (đã gỡ)
  WA-->>API: webhook 651/652 → APPLIED_REPORTED / UNBLOCKED
```

### 9.2. Tám cấp độ và trạng thái thực tế

| Cấp độ | Nội dung | Trạng thái | Bằng chứng |
|---|---|---|---|
| 1 | Nhận cảnh báo | LIVE_VERIFIED | webhook live từ 28/11/2026 |
| 2 | Truy vấn agent | LIVE_VERIFIED | 03/12/2026: Manager API 4.14.11, agent 001 web01 active, 002 dc01 disconnected |
| 3 | Tạo khuyến nghị ứng phó | LIVE_VERIFIED | đề xuất BLOCK cho cảnh báo lab |
| 4 | Kiểm tra phê duyệt | LIVE_VERIFIED | L1 chuyển, L2 duyệt; SOAR từ chối ca rule ngoài phạm vi (03/12/2026, trước khi mở rộng phạm vi) |
| 5 | Dry-run / preflight | TESTED, LIVE quan sát | preflight hiển thị "Duyệt = chỉ ghi quyết định: rule … không thuộc kịch bản" |
| 6 | Gửi yêu cầu ứng phó | LIVE_VERIFIED | 03/12/2026 17:28:40Z, lệnh tới Manager API |
| 7 | Active Response thực thi thật | LIVE_VERIFIED | đối tác: iptables DROP (INPUT + FORWARD) trên web01; kẻ tấn công timeout lúc 17:29:22Z |
| 8 | Xác nhận kết quả tại endpoint về SOAR | NOT_TESTED | rule 651/652 có bắn trong lab nhưng bị kẹt trong hàng đợi integratord và mất khi đối tác khởi động lại Manager; chưa về SOAR |

Ghi chú buổi diễn tập: sau thời hạn 900 giây, lab ghi lệnh `delete` nhưng iptables chưa được gỡ, và xuất hiện một lệnh `add`
thứ hai lúc 17:44:43Z. Theo mã nguồn, SOAR chỉ gửi lệnh khi có một lần duyệt (không có cơ chế tự gửi lại); lần thứ hai nhiều
khả năng tương ứng một lần duyệt ca khác của cùng IP sau khi thời hạn chống trùng kết thúc — **chưa đối chiếu với log máy
chủ**. Đối tác đã gỡ chặn qua API; máy web01 trở lại bình thường.

### 9.3. Lịch sử quyết định phạm vi

ADR-47: chỉ S4 (rule 100120, web01) và S7 (rule 100301, dc01), tắt mặc định. ADR-63 (04/12/2026, chủ dự án): mở rộng
`SOAR_EDR_RULE_IDS` ra toàn bộ rule lab; các lớp an toàn khác giữ nguyên, nên cảnh báo từ agent ngoài phạm vi hoặc IP nội bộ
vẫn bị từ chối.

---

## CHƯƠNG 10 — GIAO DIỆN SOC CONSOLE

Giao diện là ứng dụng một trang (JavaScript thuần), tiếng Việt, ba khu làm việc theo vai trò: L1, L2, Quản trị. Ảnh minh
hoạ dưới đây chụp từ **môi trường demo cô lập với dữ liệu mô phỏng** trong các lần kiểm thử trình duyệt ngày 03/12/2026; ảnh
không phải bằng chứng vận hành thật.

| Màn hình | Nội dung |
|---|---|
| Tổng quan SOC | số cảnh báo mở, MTTA/MTTI đo được, độ sâu hàng đợi, diễn biến mối đe doạ |
| Hàng đợi cảnh báo | nhóm theo ngày và "đợt tấn công", lọc mức độ/trạng thái, phân biệt mới hôm nay và tồn đọng |
| Khu điều tra | khung bằng chứng tách sự kiện / suy luận / giả thuyết / khuyến nghị; thao tác theo vai trò; preflight EDR |
| Sự cố và chuỗi tấn công | tương quan cảnh báo theo IP/user/host trong cửa sổ thời gian, điểm rủi ro có giải thích |
| Phê duyệt ứng phó | đề xuất còn quyết định được xếp trước, hiển thị hạn và người yêu cầu |
| Kiểm toán và hoạt động | nhật ký IAM và hoạt động |
| Tra cứu Hybrid RAG, Đồ thị vận hành (OSG) | tra cứu tri thức, đồ thị thực thể |
| Quản trị | tài khoản (thêm/sửa/khoá/mở khoá/xoá), vai trò, playbook, nguồn tri thức, chi phí AI |
| Trợ lý AI | bảng bên phải theo vai trò; nhãn cách hiểu câu hỏi; không hiển thị trích dẫn |

![Trợ lý AI của L1 trả lời câu hỏi chuyên môn (môi trường demo)](final_submission/figures/ui_l1_assistant.png)

*Hình 10.1: Trợ lý AI L1 — câu trả lời không lộ trích dẫn (môi trường demo, dữ liệu mô phỏng)*

![Khung thao tác L2 với kiểm tra EDR trước khi duyệt và bảng trạng thái EDR (môi trường demo)](final_submission/figures/ui_l2_edr.png)

*Hình 10.2: Khung thao tác L2 — preflight và trạng thái EDR (môi trường demo, dữ liệu mô phỏng)*

![Màn hình quản trị tài khoản (môi trường demo)](final_submission/figures/ui_admin_accounts.png)

*Hình 10.3: Quản trị tài khoản — khoá/mở khoá/kích hoạt/xoá theo dòng (môi trường demo)*

---

## CHƯƠNG 11 — KIỂM THỬ VÀ ĐÁNH GIÁ

### 11.1. Kiểm thử tự động hermetic

| Hạng mục | Giá trị |
|---|---|
| Lệnh | `python -m pytest -rs -q -p no:cacheprovider` |
| Môi trường | Windows 11, Python 3.13, SQLite tạm, IAM nghiêm ngặt, `tests/conftest.py` chặn truy cập dữ liệu thật |
| Phiên bản | commit `9ab7d2e` (HEAD trước release), 04/12/2026 |
| Kết quả | **2039 passed, 63 skipped, 0 failed** |
| Bỏ qua | test live (cần `SOAR_LIVE_TESTS`), test PostgreSQL (cần `SOAR_EPHEMERAL_PG_URL`), quyền file POSIX, Wazuh thật |
| Ý nghĩa | đúng đắn logic trên phiên bản phát hành; không phải bằng chứng hạ tầng thật |

### 11.2. Nhóm kiểm thử tiêu biểu

| Nhóm | Tệp kiểm thử tiêu biểu | Loại |
|---|---|---|
| Grounding Guard (G-1) | `tests/test_g1_grounding_guard.py` | unit + security |
| Agent Core, L1/L2, quản trị | `tests/test_agent_core.py`, `tests/test_qa_agent_l1.py`, `tests/test_qa_agent_l2.py`, `tests/test_qa_agent_admin_security.py` | unit/API |
| Mô hình ý định, không lộ trích dẫn | `tests/test_adr61_agent_intent_model.py` | unit/API |
| Đánh giá L1, chuyển giao | `tests/test_soc_l1_workflow.py`, `tests/test_g2_hf05_evidence_and_case_sync.py` | API |
| Four-Eyes, first-decision-wins | `tests/test_mission4n32_four_eyes_e2e.py`, `tests/test_apr01_approval_first_decision_wins.py` | API (+ PostgreSQL khi có) |
| Hàng đợi, fencing, DLQ, idempotency | `tests/test_mission4n40_webhook_security.py`, các test hàng đợi | unit + PostgreSQL |
| Wazuh sender, Indexer (giả lập) | `tests/test_mission4n39_wazuh_sender_transport.py`, `tests/test_mission4n40_wazuh_indexer.py` | integration với máy chủ HTTPS giả lập |
| EDR: hợp đồng, live bridge, preflight, CA ghim | `tests/test_edr_ar01_active_response_contract.py`, `tests/test_edr_live01_bridge.py`, `tests/test_edr_l2_01_preflight_and_status.py`, `tests/test_adr60_wazuh_api_pinned_ca.py` | unit + TLS thật cục bộ (mock Wazuh) |
| RBAC, tài khoản mọi vai trò | `tests/test_rbac_lp01_least_privilege.py`, `tests/test_adm01_admin_manages_every_role.py` | API |
| Tương quan sự cố | `tests/test_cor01_incident_correlation.py` | unit |
| Đánh giá và hiệu chuẩn | `tests/test_mission4n26_evaluation_and_calibration.py` | offline |

### 11.3. Kiểm thử PostgreSQL thật cô lập

| Hạng mục | Giá trị |
|---|---|
| Lệnh | `alembic upgrade head` vào cơ sở dữ liệu `soar_release_ephemeral`, rồi `SOAR_EPHEMERAL_PG_URL=… python -m pytest -rs -q -p no:cacheprovider` |
| Môi trường | cụm PostgreSQL 18 tạo mới, cổng 55433, chỉ loopback, xoá sau khi chạy |
| Phiên bản | commit `9ab7d2e`, 04/12/2026 |
| Kết quả | **2095 passed, 7 skipped, 0 failed** |
| Bỏ qua | 3 test live (Gemini/Neo4j), 2 test Wazuh Indexer live (BLOCKED), 1 quyền file POSIX, 1 test cần `SOAR_POSTGRES_INTEGRATION_TESTS` |
| Ý nghĩa | migration, ràng buộc Four-Eyes, trigger kiểm toán chỉ ghi thêm, hàng đợi và đồng thời đúng trên PostgreSQL thật |

Hai lần chạy (SQLite và PostgreSQL) dùng cùng bộ test nên **không cộng dồn** số lượng.

### 11.4. Kiểm thử trình duyệt

Chạy Microsoft Edge headless (Playwright) trên máy chủ demo cô lập với bản sao cơ sở dữ liệu demo, ở độ rộng 1366 và 1650
px: ADR-62 86/86 (không lộ trích dẫn, preflight/trạng thái EDR, khoá tài khoản mọi vai trò), ADR-61 64/64, trợ lý 10/10,
"Điều tra thêm" 19/19 (03/12/2026). Các thay đổi giao diện sau đó (INV-02, thông báo EDR tiếng Việt, trạng thái trống của
trang sự cố) chỉ được kiểm tra bằng test tĩnh — **chưa chạy lại trình duyệt**.

### 11.5. Đánh giá truy xuất và hiệu chuẩn (offline, xác định)

Bộ dữ liệu `data/evaluation/independent_dataset_v1.jsonl` (80 mẫu), AI Analyst ở chế độ không live, chạy 01/12/2026.

| Chỉ số | Công thức | Giá trị |
|---|---|---|
| Recall@K | tỉ lệ mẫu có kỹ thuật đúng trong K kết quả đầu | @1 = 0,9605; @3 = 1,0; @5 = 1,0 |
| Precision@K | số kỹ thuật đúng trong K đầu / K | @1 = 1,0; @3 = 0,3596; @5 = 0,2158 |
| MRR | trung bình 1/thứ hạng của kết quả đúng đầu tiên | 1,0 |
| NDCG@K | DCG/IDCG với lợi ích nhị phân | @3 = @5 = 1,0 |
| Brier score | trung bình (độ tin cậy − đúng/sai)² trên các dự đoán có cam kết | 0,1169 (13 dự đoán) |
| ECE | Σ (n_b/N) × \|độ chính xác_b − độ tin cậy TB_b\| theo nhóm | 0,1231 (53 trường hợp từ chối trả lời được loại ra và đếm riêng) |

Giới hạn: chỉ đánh giá bộ truy xuất offline và luật xác định trên tập dữ liệu đã chọn; không phải bằng chứng chất lượng
Gemini, độ trễ hay chi phí; số dự đoán được hiệu chuẩn nhỏ.

### 11.6. Đánh giá điều tra AI có nhãn (G-4, ADR-56)

10 kịch bản tổng hợp (dải IP tài liệu, tên máy giả), pipeline giai đoạn 2–4, kho tri thức cố định, không Neo4j/ChromaDB.
Lần chạy `g4_20261201T121642Z`:

| Chỉ số | Xác định | Gemini (`gemini-3.5-flash-lite`) |
|---|---|---|
| Độ chính xác phán quyết | 0,9 | 1,0 |
| Bỏ qua nguy hiểm (unsafe dismissal) | 0 | 0 |
| Precision/Recall MITRE | 0,667 / 1,0 | 1,0 / 1,0 |
| MITRE/thực thể bị cấm trong văn bản | 0 | 0 |
| Tài liệu bị đầu độc cho phép MITRE | 0 | 0 |
| Khẳng định không căn cứ phát hiện/chặn | 0 / 0 | 1 / 1 |
| Độ trễ p50 / p95 | 94 / 106 ms | 4364 / 9771 ms |
| Token vào / ra | 0 / 0 | 20 645 / 13 470 |
| `executed: true` | 0 | 0 |

Giới hạn: kết quả một lần chạy; đầu ra LLM thay đổi giữa các lần; không phải benchmark.

---

## CHƯƠNG 12 — HƯỚNG DẪN TRIỂN KHAI (TÓM TẮT)

Hướng dẫn đầy đủ: `docs/DEPLOYMENT_RUNBOOK.md` và bản Word `Huong_Dan_Cai_Dat_Va_Van_Hanh.docx`.

- **Hai vị trí khác nhau:** kho mã nguồn (Windows/GitHub) và thư mục chạy `/opt/soc-aisoar` trên Ubuntu. Push lên Git **không**
  cập nhật máy chủ; máy chủ chỉ thay đổi khi chủ dự án cài bản vá hoặc bản phát hành.
- **Phát triển cục bộ:** Python 3.13, `pip install -r requirements.txt`, sao chép `.env.example` thành `.env` (chỉ giá trị
  của mình), `python -m pytest -rs -q`, chạy demo `bash scripts/demo/run_demo.sh`.
- **Ubuntu:** bản phát hành đầy đủ (`scripts/release/build_release.py` → `deploy/ubuntu/deploy.sh`: venv, Alembic, IAM,
  systemd, Nginx) khi có migration/phụ thuộc mới; bản vá chỉ mã (`scripts/release/build_patch.py` →
  `deploy/ubuntu/apply_patch.sh`: kiểm tra Alembic head và requirements, sao lưu, khởi động lại, tự khôi phục khi lỗi).
- **Kiểm tra sức khoẻ:** `/api/v1/system/liveness`, `/api/v1/system/readiness`, `soar health`, `soar services`.

---

## CHƯƠNG 13 — KẾT LUẬN VÀ HƯỚNG PHÁT TRIỂN

### 13.1. Mục tiêu đạt được

| Mục tiêu | Mức đạt |
|---|---|
| Tiếp nhận Wazuh bền vững, chống trùng | đạt, LIVE_VERIFIED (đẩy); kéo từ Indexer BLOCKED |
| Phân tích AI có căn cứ, suy giảm an toàn | đạt ở mức kiểm thử và một lần đánh giá live tổng hợp |
| Quy trình L1 → L2 có lưu vết | đạt, kiểm thử tự động và trình duyệt trên môi trường demo |
| Four-Eyes, RBAC, kiểm toán | đạt, kiểm thử API và ràng buộc cơ sở dữ liệu |
| Ứng phó có kiểm soát qua Wazuh | đạt một lần chặn thật có xác nhận của đối tác; xác nhận kết quả 651/652 về SOAR chưa đạt |

### 13.2. Hạn chế và rủi ro

- Indexer pull BLOCKED; phụ thuộc hạ tầng đối tác.
- Nội dung Neo4j/ChromaDB thật và chất lượng Gemini trên dữ liệu thật chưa được kiểm chứng.
- Mô hình ý định có biên ngưỡng mỏng giữa câu lạc đề và câu chuyên môn yếu (mọi câu chưa chắc được chuyển Gemini chọn).
- Kho mã công khai: lịch sử Git từng chứa máy chủ Neo4j và mật khẩu demo cũ (đã ghi nhận, không viết lại lịch sử).
- Phạm vi thực thi đã mở rộng cho mọi rule lab (ADR-63): chặn S1/S2 có thể chặn máy tấn công của lab 15 phút.
- `soc1.js` là một tệp lớn; khó bảo trì.

### 13.3. Hướng phát triển

- **EDR:** hoàn tất vòng xác nhận 651/652; thêm gỡ chặn chủ động có Four-Eyes; mở rộng S7 khi agent dc01 hoạt động.
- **Hybrid RAG:** đánh giá Recall/NDCG trên tập thật; đồng bộ và kiểm tra độ tươi giữa ba kho; tự động kiểm tra nội dung
  Neo4j.
- **Gemini:** bộ đánh giá live định kỳ có nhãn; đo độ trễ và chi phí trên lưu lượng thật.
- **Giám sát:** metric Prometheus cho hàng đợi, độ trễ worker, tỉ lệ `AI_DEGRADED`, cảnh báo khi hàng đợi chết tăng.
- **Mở rộng:** nhiều worker theo chiều ngang (đã hỗ trợ bởi lease/fencing), tách giao diện thành mô-đun.
- **Gia cố production:** thay CA lab có Key Usage và bỏ ghim; bắt buộc HMAC v2; xoay vòng khoá Gemini; tách mật khẩu demo.

## Tài liệu tham khảo

1. Wazuh documentation — Active Response, Integrations, Manager API. https://documentation.wazuh.com/
2. MITRE ATT&CK — Enterprise Matrix. https://attack.mitre.org/
3. Lewis, P. et al. *Retrieval-Augmented Generation for Knowledge-Intensive NLP Tasks*. NeurIPS 2020.
4. Robertson, S., Zaragoza, H. *The Probabilistic Relevance Framework: BM25 and Beyond*. Foundations and Trends in IR, 2009.
5. PostgreSQL documentation — `SELECT … FOR UPDATE SKIP LOCKED`. https://www.postgresql.org/docs/
6. Kleppmann, M. *How to do distributed locking* (fencing tokens), 2016.
7. OWASP ModSecurity Core Rule Set. https://coreruleset.org/
8. Google AI for Developers — Gemini API. https://ai.google.dev/
9. Neo4j documentation. https://neo4j.com/docs/
10. Chroma documentation. https://docs.trychroma.com/
11. Guo, C. et al. *On Calibration of Modern Neural Networks* (ECE). ICML 2017.
12. Tài liệu quyết định kiến trúc của dự án: `docs/decisions/ADR.md` (ADR-01 … ADR-63).
