/* soc1-i18n.js — Vietnamese display layer for the SOC console (I18N-01, 2026-11-30).
 *
 * The console source, the API values and the tests stay in English; this layer only changes what is DISPLAYED:
 *   - text nodes whose whole (trimmed) text is a dictionary key, plus a few patterns with numbers;
 *   - placeholder / title attributes that exactly match a key.
 * Never touched: <code>, <pre>, <script>, <style>, form values, IPs (.ip), IDs (.mono), JSON payloads, or anything
 * inside [data-no-i18n]. Technical terms kept on purpose: Wazuh, MITRE ATT&CK, SOC, L1/L2, Four-Eyes, Hybrid RAG,
 * AI DEGRADED, ADVISORY (executed: false), executed: false, rule ids, technique ids.
 * Language: localStorage "soc_lang" ("vi" default, "en"); the VI/EN button in the header switches and reloads.
 */
(function () {
  'use strict';
  var LANG = 'vi';
  try { LANG = localStorage.getItem('soc_lang') || 'vi'; } catch (e) { /* storage blocked: default */ }

  var D = {
    // ── header, bell, generic controls ─────────────────────────────────────────────────────────────
    'Search alerts, IPs, pages…': 'Tìm alert, IP, trang…',
    'Search alerts by ID, IP, host, attack, MITRE… or type a page name': 'Tìm alert theo mã, IP, máy, kiểu tấn công, MITRE… hoặc gõ tên trang',
    'Lab Simulator': 'Giả lập lab',
    'CONNECTING': 'ĐANG KẾT NỐI', 'RECONNECTING': 'ĐANG KẾT NỐI LẠI', 'REALTIME': 'THỜI GIAN THỰC',
    'WAZUH: CHECKING…': 'WAZUH: ĐANG KIỂM TRA…',
    'New alerts (realtime)': 'Alert mới (thời gian thực)', 'Clear': 'Xoá', 'Open triage queue': 'Mở hàng đợi phân loại',
    'No new alert since this console was opened. New alerts appear here in realtime.':
      'Chưa có alert mới từ lúc mở console. Alert mới sẽ hiện ở đây theo thời gian thực.',
    'Cancel': 'Huỷ', 'Confirm': 'Xác nhận', 'Create': 'Tạo', 'Retry': 'Thử lại', 'Refresh': 'Làm mới', 'Open': 'Mở',
    'View': 'Xem', 'Filter': 'Lọc', 'Investigate': 'Điều tra', 'Review': 'Xem xét', 'Open queue': 'Mở hàng đợi',
    'Copy': 'Sao chép', 'Edit': 'Sửa', 'Delete': 'Xoá', 'Unlock': 'Mở khoá', 'Lock': 'Khoá', 'Enable': 'Kích hoạt', 'Disable': 'Tắt', 'Activate': 'Kích hoạt',
    'Rollback': 'Quay lui', 'Decision': 'Quyết định', 'Reason': 'Lý do', '(required, recorded in the audit trail)': '(bắt buộc, được ghi vào nhật ký kiểm toán)',
    'Esc': 'Esc', 'navigate': 'di chuyển', 'open': 'mở', 'toggle': 'bật/tắt', 'or': 'hoặc',
    'NO WORKSPACE': 'KHÔNG CÓ KHU LÀM VIỆC',

    // ── workspaces and navigation ──────────────────────────────────────────────────────────────────
    'SOC Analyst L1': 'Phân tích viên L1', 'Senior SOC Analyst (L2)': 'Phân tích viên cấp cao (L2)',
    'SOAR Administrator': 'Quản trị SOAR', 'SOAR Developer': 'Kỹ sư SOAR', 'Break-Glass Emergency': 'Truy cập khẩn cấp',
    'MY TRIAGE WORKSPACE': 'KHU PHÂN LOẠI CỦA TÔI', 'My SOC Dashboard': 'Bảng điều khiển SOC', 'Triage Alert Queue': 'Hàng đợi phân loại alert',
    'Alert Investigation': 'Điều tra alert', 'Incidents & Attack Chains': 'Sự cố & chuỗi tấn công', 'My Incidents & Cases': 'Sự cố & hồ sơ của tôi',
    'ASSISTED INTELLIGENCE': 'TRÍ TUỆ HỖ TRỢ', 'Hybrid RAG Intelligence': 'Tra cứu Hybrid RAG', 'Operational Graph View': 'Đồ thị vận hành',
    'SOC SENIOR OPERATIONS': 'VẬN HÀNH SOC CẤP CAO', 'SOC Overview': 'Tổng quan SOC', 'Alert Queue': 'Hàng đợi alert',
    'Investigation Workspace': 'Khu điều tra', 'Incident Cases': 'Hồ sơ sự cố', 'INTELLIGENCE & GRAPH': 'TRI THỨC & ĐỒ THỊ',
    'Operational Graph (OSG)': 'Đồ thị vận hành (OSG)', 'RESPONSE & APPROVAL': 'ỨNG PHÓ & PHÊ DUYỆT', 'Response Approvals': 'Phê duyệt ứng phó',
    'Audit & Activity': 'Kiểm toán & hoạt động', 'OPERATIONS GOVERNANCE': 'QUẢN TRỊ VẬN HÀNH', 'Operations Overview': 'Tổng quan vận hành',
    'Playbook Activation & Scope': 'Kích hoạt & phạm vi playbook', 'Integration Health': 'Tình trạng tích hợp', 'AI Usage & Cost': 'Sử dụng & chi phí AI',
    'IDENTITY & GOVERNANCE': 'ĐỊNH DANH & QUẢN TRỊ', 'User Management & IAM': 'Quản lý người dùng & IAM', 'System Audit Logs': 'Nhật ký kiểm toán hệ thống',
    'EMERGENCY RECOVERY CONSOLE': 'BẢNG KHÔI PHỤC KHẨN CẤP', 'Emergency Access State': 'Trạng thái truy cập khẩn cấp',
    'System Health Diagnostics': 'Chẩn đoán hệ thống', 'Privileged Security Audit': 'Kiểm toán đặc quyền',
    'Overview': 'Tổng quan', 'Investigation': 'Điều tra', 'Cases / Incidents': 'Hồ sơ / sự cố', 'Approvals': 'Phê duyệt',
    'SOC OPERATIONS': 'VẬN HÀNH SOC', 'GOVERNANCE & ADMIN': 'QUẢN TRỊ', 'Administration & IAM': 'Quản trị & IAM',

    // ── dashboard ──────────────────────────────────────────────────────────────────────────────────
    'New alerts': 'Alert mới', 'Awaiting triage': 'Chờ phân loại', 'Triage now': 'Phân loại ngay', 'Critical / High risk': 'Nghiêm trọng / rủi ro cao',
    'In review': 'Đang xem xét', 'Pending L2 approval': 'Chờ L2 phê duyệt', 'Four-Eyes decision · executed: false': 'Quyết định Four-Eyes · executed: false',
    'Threat activity timeline': 'Diễn biến mối đe doạ', 'Severity distribution': 'Phân bố mức độ', 'all stored alerts': 'mọi alert đã lưu',
    'loaded alerts · local time': 'alert đã tải · giờ máy', 'loaded alerts': 'alert đã tải', 'Next actions': 'Việc cần làm', 'server counters': 'số liệu máy chủ',
    'Active attack bursts': 'Đợt tấn công đang diễn ra', 'last 15 min': '15 phút gần nhất', 'Top attacker sources': 'Nguồn tấn công nhiều nhất',
    'Critical': 'Nghiêm trọng', 'High': 'Cao', 'Medium': 'Trung bình', 'Low': 'Thấp', 'alerts': 'alert',
    'First-line triage · counters from the server, charts from the most recent loaded alerts.':
      'Phân loại tuyến đầu · số liệu lấy từ máy chủ, biểu đồ từ các alert mới tải gần nhất.',
    'Security Operations Overview': 'Tổng quan vận hành an ninh', 'Active Security Alerts': 'Alert an ninh đang mở',
    'Critical & High Priority Alerts': 'Alert ưu tiên nghiêm trọng & cao', 'View Full Queue': 'Xem toàn bộ hàng đợi',
    'Real-Time Security Event Stream': 'Luồng sự kiện thời gian thực', 'Listening for live WebSocket events...': 'Đang chờ sự kiện thời gian thực...',
    'Durable Queue Depth': 'Độ sâu hàng đợi bền vững',

    // ── queue ──────────────────────────────────────────────────────────────────────────────────────
    'Operational Alert Queue': 'Hàng đợi alert vận hành',
    'Triaged security events across Wazuh sensors, real dataset replays, and honeypot collectors.':
      'Sự kiện an ninh đã phân loại từ cảm biến Wazuh, dữ liệu phát lại và honeypot.',
    'ALL': 'TẤT CẢ', 'All Status': 'Mọi trạng thái', 'New': 'Mới', 'Acknowledged': 'Đã nhận', 'In Review': 'Đang xem xét', 'Resolved': 'Đã xử lý',
    'All Sources': 'Mọi nguồn', 'Simulation': 'Giả lập', 'Live Webhook': 'Webhook thật',
    'Severity': 'Mức độ', 'Alert ID': 'Mã alert', 'Time (local)': 'Thời gian (giờ máy)', 'Timestamp (UTC)': 'Thời gian (UTC)', 'Target Host': 'Máy đích',
    'Attacker IP': 'IP tấn công', 'Attack Type': 'Kiểu tấn công', 'Risk': 'Rủi ro', 'Status': 'Trạng thái', 'Approval': 'Phê duyệt', 'Action': 'Thao tác',
    'Sev': 'Mức', 'Host / Target': 'Máy / đích', 'Source IP': 'IP nguồn',
    'L2 approval': 'Chờ L2 duyệt', 'Advisory': 'Khuyến nghị', 'Loading alert queue...': 'Đang tải hàng đợi...',
    'Loading active alerts...': 'Đang tải alert...', 'Alert data could not be loaded.': 'Không tải được dữ liệu alert.',
    'Alerts could not be loaded': 'Không tải được alert', 'No alerts yet': 'Chưa có alert', 'No alerts match the filters': 'Không có alert khớp bộ lọc',
    'Realtime stream disconnected — reconnecting automatically. New alerts appear after reconnect or Refresh.':
      'Mất kết nối thời gian thực — đang tự kết nối lại. Alert mới sẽ hiện sau khi kết nối lại hoặc khi làm mới.',

    // ── status / severity chips (display only; API values unchanged) ──────────────────────────────
    'NEW': 'MỚI', 'ACKNOWLEDGED': 'ĐÃ NHẬN', 'IN_REVIEW': 'ĐANG XEM XÉT', 'IN_PROGRESS': 'ĐANG XỬ LÝ', 'RESOLVED': 'ĐÃ XỬ LÝ',
    'DISMISSED': 'ĐÃ BỎ QUA', 'ESCALATED': 'ĐÃ CHUYỂN L2', 'PENDING': 'CHỜ DUYỆT', 'APPROVED': 'ĐÃ DUYỆT', 'REJECTED': 'TỪ CHỐI',
    'EXPIRED': 'HẾT HẠN', 'CRITICAL': 'NGHIÊM TRỌNG', 'HIGH': 'CAO', 'MEDIUM': 'TRUNG BÌNH', 'LOW': 'THẤP', 'INFO': 'THÔNG TIN',
    'SIMULATION': 'GIẢ LẬP', 'LIVE': 'THẬT',

    // ── investigation ──────────────────────────────────────────────────────────────────────────────
    'Alert Investigation Workspace': 'Khu điều tra alert',
    'Tri-plane correlation: Normalized telemetry, Hybrid RAG evidence, and Bounded AI reasoning.':
      'Tương quan ba lớp: dữ liệu đã chuẩn hoá, bằng chứng Hybrid RAG và suy luận AI có giới hạn.',
    'SELECT ALERT TO INVESTIGATE': 'CHỌN ALERT ĐỂ ĐIỀU TRA', 'Select an alert from the queue to start investigation.': 'Chọn một alert trong hàng đợi để bắt đầu điều tra.',
    'Epistemological Evidence Framework & AI Reasoning (Separated Facts, Inferences, Hypotheses, Recommendations)':
      'Khung bằng chứng & suy luận AI (tách riêng sự kiện, suy luận, giả thuyết, khuyến nghị)',
    '1. Verified Telemetry Facts (P0 Invariant)': '1. Sự kiện đã xác minh (P0)', '2. Synthesized Knowledge Inferences (P1 Grounded)': '2. Suy luận từ tri thức (P1)',
    '3. AI Working Hypotheses (P2 Bounded)': '3. Giả thuyết của AI (P2)', '4. Advisory Recommendations (Advisory Only · executed: false)': '4. Khuyến nghị (chỉ khuyến nghị · executed: false)',
    'VERIFIED FACT': 'SỰ KIỆN XÁC MINH', 'SYNTHESIZED INFERENCE': 'SUY LUẬN TỔNG HỢP', 'AI WORKING HYPOTHESIS': 'GIẢ THUYẾT AI', 'ADVISORY ONLY': 'CHỈ KHUYẾN NGHỊ',
    'AI recommendation': 'Khuyến nghị của AI', 'AI analysis': 'Phân tích AI', 'AI mode not recorded': 'Chưa ghi chế độ AI',
    'Analyst actions': 'Thao tác của phân tích viên', 'Acknowledge': 'Nhận xử lý', 'Add note': 'Thêm ghi chú', 'Escalate': 'Chuyển L2',
    'Request approval': 'Yêu cầu phê duyệt', 'Evidence provenance': 'Nguồn gốc bằng chứng', 'Observed fact': 'Sự kiện quan sát',
    'Correlation': 'Tương quan', 'Authoritative knowledge': 'Tri thức chính thống', 'Inference': 'Suy luận', 'Unclassified': 'Chưa phân loại',
    'SOP Investigation Tasks Checklist': 'Danh sách việc điều tra (SOP)', 'No SOP tasks recorded for this alert.': 'Alert này chưa có việc SOP.',
    'Investigation Notes & Audit Trail': 'Ghi chú điều tra & nhật ký', 'Add analyst investigation note...': 'Thêm ghi chú điều tra...',
    'Add': 'Thêm', 'No notes recorded.': 'Chưa có ghi chú.', 'View Safe Normalized JSON Payload': 'Xem dữ liệu JSON đã chuẩn hoá',
    'Risk assessment': 'Đánh giá rủi ro', 'No risk score': 'Chưa có điểm rủi ro', 'Processing timeline': 'Tiến trình xử lý',
    'Observables & Indicators of Compromise (IOCs)': 'Dấu hiệu & chỉ báo xâm nhập (IOC)', 'HOST': 'MÁY',
    'Ingestion': 'Tiếp nhận', 'Graph Enrichment': 'Làm giàu đồ thị', 'Rule Evaluation': 'Đánh giá luật', 'Ai Reasoning': 'Suy luận AI',
    'Playbook Execution': 'Chạy playbook', 'Action Dispatch': 'Phát lệnh',

    // ── approvals / incidents / audit ──────────────────────────────────────────────────────────────
    'Response Approval Queue (Human-In-The-Loop)': 'Hàng đợi phê duyệt ứng phó (có con người)',
    'Approving records a decision in SOAR. No action is sent to Wazuh, WAF, EDR or any host.':
      'Phê duyệt chỉ ghi nhận quyết định trong SOAR. Không có lệnh nào gửi tới Wazuh, WAF, EDR hay máy nào.',
    'Approval ID': 'Mã phê duyệt', 'Alert Reference': 'Alert liên quan', 'Proposed Action': 'Hành động đề xuất', 'Target Entity': 'Đối tượng',
    'Reason & Grounding': 'Lý do & căn cứ', 'Requested by': 'Người yêu cầu', 'Decided by': 'Người quyết định', 'Loading approvals...': 'Đang tải phê duyệt...',
    'Approve': 'Duyệt', 'Reject': 'Từ chối', 'Decided': 'Đã quyết định', 'Approvals could not be loaded': 'Không tải được phê duyệt',
    'No containment proposals': 'Không có đề xuất ngăn chặn',
    'Security Audit & Activity Trail': 'Nhật ký kiểm toán & hoạt động', 'Timestamp': 'Thời điểm', 'Actor': 'Người thực hiện', 'Target': 'Đối tượng',
    'Result': 'Kết quả', 'Client IP': 'IP máy khách', 'Loading audit logs...': 'Đang tải nhật ký...',
    'Look back': 'Xem lại', '6 hours': '6 giờ', '24 hours': '24 giờ', '7 days': '7 ngày', 'Link window': 'Cửa sổ liên kết',
    '10 min': '10 phút', '30 min': '30 phút', '2 hours': '2 giờ', 'Data': 'Dữ liệu', 'All sources': 'Mọi nguồn', 'Live only': 'Chỉ dữ liệu thật',
    'Synthetic only': 'Chỉ dữ liệu giả lập', 'multi-alert only': 'chỉ sự cố nhiều alert', 'Incidents': 'Sự cố', 'Alerts': 'Alert', 'Chain': 'Chuỗi',
    'Entities': 'Thực thể', 'First seen': 'Lần đầu thấy', 'Select an incident to see its timeline, links and risk factors.':
      'Chọn một sự cố để xem diễn biến, liên kết và các yếu tố rủi ro.',
    'Risk factors': 'Yếu tố rủi ro', 'Factor': 'Yếu tố', 'Points': 'Điểm', 'Evidence': 'Bằng chứng', 'Shared': 'Dùng chung', 'Value': 'Giá trị',
    'Timeline': 'Diễn biến', 'Time': 'Thời gian', 'Status & time': 'Trạng thái & thời gian', 'Alert': 'Alert', 'Tactics': 'Chiến thuật', 'Detection': 'Phát hiện',
    'Incident Case Management': 'Quản lý hồ sơ sự cố',

    // ── RAG / graph ────────────────────────────────────────────────────────────────────────────────
    'Hybrid RAG Intelligence Explorer': 'Tra cứu tri thức Hybrid RAG', 'Search Knowledge': 'Tìm tri thức', 'Quick Queries:': 'Truy vấn nhanh:',
    'Retrieval Results & Source Provenance': 'Kết quả & nguồn gốc', 'Enter a query above to test live Hybrid RAG fusion.': 'Nhập truy vấn phía trên để tra cứu.',
    'Operational Security Graph (OSG Visualization)': 'Đồ thị an ninh vận hành (OSG)', 'Refresh Graph': 'Làm mới đồ thị',
    'Zoom In': 'Phóng to', 'Zoom Out': 'Thu nhỏ', 'Reset': 'Đặt lại', 'Node Inspection': 'Chi tiết nút',
    'Click any graph node to inspect extracted properties and verified edges.': 'Bấm vào một nút để xem thuộc tính và liên kết.',
    'Overview (last 50 alerts)': 'Tổng quan (50 alert gần nhất)',

    // ── admin (accounts) ───────────────────────────────────────────────────────────────────────────
    'Accounts': 'Tài khoản', '+ New account': '+ Tài khoản mới', 'New account': 'Tài khoản mới', 'Username': 'Tên đăng nhập',
    'Display name': 'Tên hiển thị', 'Display Name': 'Tên hiển thị', 'Role': 'Vai trò', 'Password': 'Mật khẩu', 'Last login': 'Đăng nhập gần nhất',
    'Actions': 'Thao tác', 'Loading users...': 'Đang tải người dùng...', 'ACTIVE': 'HOẠT ĐỘNG', 'DISABLED': 'ĐÃ KHOÁ',
    'System Roles & Permissions': 'Vai trò & quyền hệ thống',

    // ── lower-case pipeline stage names (rendered lower-case, capitalised by CSS) and spaced status chips ──
    'ingestion': 'tiếp nhận', 'normalization': 'chuẩn hoá', 'graph enrichment': 'làm giàu đồ thị', 'rule evaluation': 'đánh giá luật',
    'ai reasoning': 'suy luận AI', 'playbook execution': 'chạy playbook', 'action dispatch': 'phát lệnh', 'case management': 'quản lý hồ sơ',
    'recommendation': 'khuyến nghị', 'approval': 'phê duyệt', 'context enrichment': 'làm giàu ngữ cảnh',
    'IN REVIEW': 'ĐANG XEM XÉT', 'IN PROGRESS': 'ĐANG XỬ LÝ',
    'Escalated case awaiting the L2 approval decision (Four-Eyes). Decide it in Response Approvals first.':
      'Hồ sơ đã chuyển L2 đang chờ quyết định phê duyệt (Four-Eyes). Hãy quyết định ở mục Phê duyệt ứng phó trước.',
    'Hybrid RAG Retrieved Knowledge & Provenance Citations': 'Tri thức Hybrid RAG truy xuất & nguồn trích dẫn',
    'recommendation generation': 'tạo khuyến nghị',

    // second pass (full-console crawl 2026-11-30)
    'BACKLOG': 'TỒN ĐỌNG',
    'New today': 'Mới hôm nay',
    'Backlog': 'Tồn đọng',
    'SUCCESS': 'THÀNH CÔNG',
    'FAILED': 'THẤT BẠI',
    'FAILURE': 'THẤT BẠI',
    'DENIED': 'BỊ TỪ CHỐI',
    'not recorded': 'chưa ghi nhận',
    'STANDARD': 'TIÊU CHUẨN',
    'ENABLED': 'ĐANG BẬT',
    'DRAFT': 'BẢN NHÁP',
    'PUBLISHED': 'ĐÃ PHÁT HÀNH',
    'BLOCK': 'CHẶN',
    'MONITOR': 'GIÁM SÁT',
    'INVESTIGATE': 'ĐIỀU TRA',
    'ESCALATE': 'CHUYỂN CẤP',
    'ALLOW': 'CHO PHÉP',
    '— (pending)': '— (đang chờ)',
    'NO_EVIDENCE': 'CHƯA CÓ BẰNG CHỨNG',
    'NO EVIDENCE': 'CHƯA CÓ BẰNG CHỨNG',
    'no accepted events since API start': 'chưa nhận sự kiện hợp lệ nào từ khi API khởi động',
    'Tokens (in / out)': 'Token (vào / ra)',
    'Sensor Rule:': 'Rule cảm biến:',
    '· Attacker IP:': '· IP tấn công:',
    'Attack Classification:': 'Phân loại tấn công:',
    '· Correlated Evidence Items:': '· Số bằng chứng tương quan:',
    'Advisory Action:': 'Hành động khuyến nghị:',
    'Advisory action:': 'Hành động khuyến nghị:',
    '· Target:': '· Đối tượng:',
    'Target:': 'Đối tượng:',
    'Enforcement Mode:': 'Chế độ thực thi:',
    'HUMAN-IN-THE-LOOP (4-EYES APPROVAL REQUIRED)': 'CON NGƯỜI QUYẾT ĐỊNH (BẮT BUỘC DUYỆT FOUR-EYES)',
    'executed: false (GUARANTEED)': 'executed: false (BẢO ĐẢM)',
    'Approval:': 'Phê duyệt:',
    '. Decisions are made by L2 in Response Approvals (Four-Eyes). Advisory Response Containment Proposal — executed: false.': '. Quyết định do L2 đưa ra tại mục Phê duyệt ứng phó (Four-Eyes). Đây là đề xuất ngăn chặn mang tính khuyến nghị — executed: false.',
    'UNMAPPED': 'CHƯA ÁNH XẠ',
    'simulation': 'giả lập',
    'Attack chain · UNMAPPED': 'Chuỗi tấn công · CHƯA ÁNH XẠ',
    'No ATT&CK tactic reported by the detections.': 'Các phát hiện chưa báo chiến thuật ATT&CK nào.',
    'Why': 'Lý do',
    'deterministic sum of named factors (heuristic triage priority, not a probability)': 'tổng điểm của các yếu tố nêu trên (mức ưu tiên phân loại theo kinh nghiệm, không phải xác suất)',
    'Alerts linked by a shared source IP, user or host inside the time window. Every link and every risk point names its evidence. Advisory only — nothing here triggers a response.': 'Các alert được nối với nhau khi dùng chung IP nguồn, tài khoản hoặc máy trong cửa sổ thời gian. Mỗi liên kết và mỗi điểm rủi ro đều nêu bằng chứng. Chỉ khuyến nghị — không có gì ở đây kích hoạt ứng phó.',
    'SOC security incident cases with TLP/PAP governance, SOP task trees, and resolution notes.': 'Hồ sơ sự cố SOC có phân loại TLP/PAP, danh sách việc SOP và ghi chú kết luận.',
    'Test fused retrieval across BM25 lexical, ChromaDB vector, and Neo4j graph knowledge bases.': 'Thử truy xuất kết hợp: từ khoá BM25, vector ChromaDB và đồ thị tri thức Neo4j.',
    'Interactive telemetry canvas: Evidence-grounded relationships across Alerts, Hosts, IPs, Processes, and Hashes.': 'Đồ thị tương tác: quan hệ có bằng chứng giữa alert, máy, IP, tiến trình và mã hash.',
    'Immutable audit log of analyst decisions, status changes, webhook arrivals, and authentication events.': 'Nhật ký kiểm toán không thể sửa: quyết định của phân tích viên, đổi trạng thái, webhook đến và sự kiện đăng nhập.',
    'Query threat intelligence (e.g. SQL Injection UNION SELECT or T1190)...': 'Tra cứu tri thức (vd. SQL Injection UNION SELECT hoặc T1190)...',
    'Model calls': 'Số lần gọi model',
    'Latency': 'Độ trễ',
    'Cache hits': 'Trúng cache',
    'Est. cost (USD)': 'Chi phí ước tính (USD)',
    'No AI calls recorded in this window.': 'Không có lần gọi AI nào trong khoảng này.',
    'Administrator (all workspaces)': 'Quản trị viên (mọi khu làm việc)',
    'new alerts awaiting triage': 'alert mới chờ phân loại',
    'Attack type distribution': 'Phân bố kiểu tấn công',
    'Other': 'Khác',
    'Pipeline latency': 'Độ trễ xử lý',
    'live alerts': 'alert thật',
    'Not available': 'Không có dữ liệu',
    'No live Wazuh alerts with a timestamped ID in the loaded set.': 'Chưa có alert Wazuh thật nào kèm mốc thời gian trong dữ liệu đã tải.',
    'AI investigation health': 'Tình trạng phân tích AI',
    'analysed by AI': 'do AI phân tích',
    'rule-based': 'theo luật',
    'AI analysis (Gemini)': 'Phân tích AI (Gemini)',
    'AI DEGRADED · rule-based triage': 'AI DEGRADED · phân loại theo luật',
    'Mode not recorded': 'Chưa ghi chế độ',
    'AI DEGRADED is not an outage: deterministic triage still produced each recommendation.': 'AI DEGRADED không phải sự cố: mỗi khuyến nghị vẫn được tạo bằng phân loại theo luật.',
    'Recent security events': 'Sự kiện an ninh gần đây',
    'newest first · click to investigate': 'mới nhất trước · bấm để điều tra',
    'Real-time threat monitoring, alert triage distributions, and durable event processing telemetry.': 'Theo dõi mối đe doạ thời gian thực, phân bố phân loại alert và tình trạng xử lý sự kiện.',
    'MTTA (Mean Time To Ack)': 'MTTA (thời gian nhận xử lý trung bình)',
    'MTTI (Mean Time To Investigate)': 'MTTI (thời gian điều tra trung bình)',
    'Autonomous Grounded Correlation': 'Tương quan tự động có căn cứ',
    'SOAR Operational Governance Workspace': 'Khu quản trị vận hành SOAR',
    'Operational oversight, playbook version activation, allowlisted runtime configuration & IAM governance.': 'Giám sát vận hành, kích hoạt phiên bản playbook, cấu hình được phép và quản trị IAM.',
    'Active Playbooks': 'Playbook đang hoạt động',
    'Published & Approved': 'Đã phát hành & duyệt',
    'Provisioned Users': 'Người dùng đã cấp',
    'Role-Based Access Control': 'Phân quyền theo vai trò',
    'Wazuh ingest': 'Tiếp nhận Wazuh',
    'Evidence: authenticated webhook deliveries (integrations/health)': 'Căn cứ: các lần webhook đã xác thực (integrations/health)',
    'Audit Trail Records': 'Bản ghi kiểm toán',
    'Immutable Security Events': 'Sự kiện an ninh không thể sửa',
    'Playbook Activation & Version Governance': 'Kích hoạt & quản lý phiên bản playbook',
    'Review eligible published playbooks, configure approved scope, enable/disable or rollback versions.': 'Xem playbook đã phát hành, cấu hình phạm vi, bật/tắt hoặc quay lui phiên bản.',
    'ADMINISTRATOR GOVERNANCE · SoD ENFORCED': 'QUẢN TRỊ VIÊN · TÁCH BIỆT NHIỆM VỤ',
    'TOTAL:': 'TỔNG:',
    'ENABLED:': 'ĐANG BẬT:',
    'ELIGIBLE:': 'ĐỦ ĐIỀU KIỆN:',
    'DRAFT:': 'BẢN NHÁP:',
    'Authoring logic restricted to SOAR Developers · Activation governed by SOAR Administrators': 'Chỉ Kỹ sư SOAR được soạn logic · Quản trị SOAR quyết định kích hoạt',
    'Playbook ID': 'Mã playbook',
    'Name & Description': 'Tên & mô tả',
    'Version': 'Phiên bản',
    'SHA-256 Integrity': 'Toàn vẹn SHA-256',
    'Lifecycle Status': 'Trạng thái vòng đời',
    'Classification': 'Phân loại',
    'Governance Actions': 'Thao tác quản trị',
    'Subsystem Integration Health': 'Tình trạng tích hợp hệ thống',
    'Live health telemetry across SIEM sensors, PostgreSQL, Neo4j Aura cloud, vector stores, and workers.': 'Tình trạng của cảm biến SIEM, PostgreSQL, Neo4j, kho vector và worker.',
    'Run Diagnostic Probe': 'Chạy kiểm tra',
    'Running': 'Đang chạy',
    'Device status only — it never marks an integration as connected.': 'Chỉ là trạng thái thiết bị — không dùng để coi tích hợp là đã kết nối.',
    'NOT VERIFIED': 'CHƯA XÁC MINH',
    'OPERATIONAL': 'HOẠT ĐỘNG',
    'NOT_CONFIGURED': 'CHƯA CẤU HÌNH',
    'AI investigation': 'Phân tích AI',
    'Google Gemini AI Investigation Engine': 'Bộ phân tích AI Google Gemini',
    'Asynchronous SOAR Worker Pool': 'Worker SOAR bất đồng bộ',
    'Wazuh Security Telemetry Manager': 'Wazuh (nguồn dữ liệu an ninh)',
    'Window': 'Khoảng thời gian',
    'Cache hit rate': 'Tỷ lệ trúng cache',
    'Tokens': 'Token',
    'input / output': 'vào / ra',
    'Estimated cost': 'Chi phí ước tính',
    'estimate, not billing': 'ước tính, không phải hoá đơn',
    'Daily usage': 'Sử dụng theo ngày',
    'Date': 'Ngày',
    'Failed': 'Lỗi',
    'By model': 'Theo model',
    'Calls': 'Số lần gọi',
    'Recent calls': 'Lần gọi gần đây',
    'Retries': 'Thử lại',
    'System Administration & Identity Management': 'Quản trị hệ thống & định danh',
    'IAM user management, system roles, granular permissions catalog, and SOAR runtime settings.': 'Quản lý người dùng IAM, vai trò hệ thống, danh mục quyền và cấu hình SOAR.',
    '(you)': '(bạn)',
    'Administrator': 'Quản trị viên',
    'SOC Manager': 'Quản lý SOC',
    'Senior SOC Analyst L2': 'Phân tích viên cấp cao L2',
    'Auditor (read-only)': 'Kiểm toán viên (chỉ đọc)',
    'Provide explicit incident reason e.g. Major outage incident response drill or recovery...': 'Nêu rõ lý do, vd. diễn tập ứng phó sự cố hoặc khôi phục hệ thống...',
    'Tailscale (this SOAR host)': 'Tailscale (máy SOAR này)', 'Windows EDR / endpoint': 'EDR Windows / máy trạm',
    'Linux telemetry': 'Dữ liệu Linux', 'Wazuh manager': 'Wazuh manager',
    'Bounded read-only investigations, zero OpenAI fallback; deterministic rules when degraded': 'Phân tích chỉ đọc có giới hạn, không dùng OpenAI; dùng luật cố định khi AI suy giảm',
    'unhandled alerts (new today + backlog)': 'alert chưa xử lý (mới hôm nay + tồn đọng)',
    'No burst (≥3 alerts from one source within 2 min) in the last 15 minutes.': 'Không có đợt tấn công (≥3 alert từ một nguồn trong 2 phút) trong 15 phút qua.',
    'Gemini calls, tokens, cache hits and latency recorded by the API and worker processes. Costs are estimates.': 'Số lần gọi Gemini, token, lần trúng cache và độ trễ do API và worker ghi lại. Chi phí là ước tính.'
  };

  var PATTERNS = [
    [/^Good morning, (.+)$/, 'Chào buổi sáng, $1'], [/^Good afternoon, (.+)$/, 'Chào buổi chiều, $1'],
    [/^Good evening, (.+)$/, 'Chào buổi tối, $1'],
    [/^(\d+) of (\d+) alerts$/, '$1 / $2 alert'], [/^(\d+) alerts$/, '$1 alert'], [/^(\d+) alerts in the last 24 h$/, '$1 alert trong 24 giờ qua'],
    [/^Charts: (\d+) most recent of (\d+) alerts$/, 'Biểu đồ: $1 alert mới nhất / $2'],
    [/^Burst · (\d+) alerts$/, 'Đợt tấn công · $1 alert'], [/^(\d+) new alerts awaiting triage$/, '$1 alert mới chờ phân loại'],
    [/^Acknowledged (\d+) · $/, 'Đã nhận $1 · '], [/^(\d+) shown · (\d+) most recent of (\d+)$/, 'Hiện $1 · $2 mới nhất / $3'],
    [/^No burst \(≥3 alerts from one source within 2 min/, 'Không có đợt tấn công (≥3 alert từ một nguồn trong 2 phút'],
    [/^Tasks: (\d+)\/(\d+)$/, 'Việc: $1/$2'], [/^\(level (\d+)\) · Attacker$/, '(mức $1) · Kẻ tấn công'],
    [/^\(Level: (\d+)\) · Host:$/, '(Mức: $1) · Máy:'], [/^(\d+) verified graph links$/, '$1 liên kết đồ thị đã xác minh'],
    [/^· (BLOCK|MONITOR|INVESTIGATE|ESCALATE|ALLOW) →$/, function (m, a) { return '· ' + {BLOCK: 'CHẶN', MONITOR: 'GIÁM SÁT', INVESTIGATE: 'ĐIỀU TRA', ESCALATE: 'CHUYỂN CẤP', ALLOW: 'CHO PHÉP'}[a] + ' →'; }],
    [/^(\d+) alert\(s\) → (\d+) incident\(s\), (\d+) with correlated activity$/, '$1 alert → $2 sự cố, $3 có hoạt động tương quan'],
    [/^(\d+) (CRITICAL|HIGH|MEDIUM|LOW)$/, function (m, n, v) { return n + ' ' + {CRITICAL: 'NGHIÊM TRỌNG', HIGH: 'CAO', MEDIUM: 'TRUNG BÌNH', LOW: 'THẤP'}[v]; }],
    [/^⚠ (\d+) alert\(s\) carry no MITRE tactic from the detection$/, '⚠ $1 alert chưa có chiến thuật MITRE từ phát hiện'],
    [/^highest alert severity (\w+)$/, 'mức độ alert cao nhất $1'], [/^(\d+) correlated alert\(s\)$/, '$1 alert tương quan'],
    [/^(\d+) distinct host\(s\)$/, '$1 máy khác nhau'], [/^(\d+) distinct ATT&CK tactic\(s\) reported$/, '$1 chiến thuật ATT&CK khác nhau'],
    [/^progression (\w+)$/, 'tiến triển $1'], [/^Links \((\d+)\)$/, 'Liên kết ($1)'], [/^(.+) · risk (\d+)$/, '$1 · rủi ro $2'],
    [/^(\d+) alert\(s\) · (\d+) nodes · (\d+) edges · (\d+) shared entities — source: persisted extracted entities$/,
      '$1 alert · $2 nút · $3 cạnh · $4 thực thể dùng chung — nguồn: thực thể đã trích xuất'],
    [/^Permissions: (\d+) assigned$/, 'Quyền: $1'], [/^CRITICAL (\d+) · HIGH (\d+) · all stored$/, 'NGHIÊM TRỌNG $1 · CAO $2 · mọi alert đã lưu'],
    [/^(\d+) alerts in the last 24 h · (\d+) are simulation, not live$/, '$1 alert trong 24 giờ qua · $2 là giả lập, không phải dữ liệu thật'],
    [/^UPDATED: (.+)$/, 'CẬP NHẬT: $1'], [/^(\d+) CRIT$/, '$1 NGHIÊM TRỌNG'], [/^Target SLA: < (.+)$/, 'SLA mục tiêu: < $1'],
    [/^(\d+) failed · (\d+) retries$/, '$1 lỗi · $2 lần thử lại'], [/^(\d+) hits · (\d+) tokens saved$/, '$1 lần trúng · tiết kiệm $2 token'],
    [/^p95 (.+) \(successful calls\)$/, 'p95 $1 (lần gọi thành công)'],
    [/^Source: (\w+) · window (\d+) day\(s\) · generated (.+)$/, 'Nguồn: $1 · $2 ngày · tạo lúc $3'],
    [/^endpoint probe: NOT_PROBED — (\S+) not set$/, 'chưa kiểm tra kết nối — chưa đặt $1'],
    [/^No recent authenticated events \(evidence: NO_EVIDENCE\); a reachable host or online Tailscale peer is not counted as connected$/,
      'Chưa có sự kiện đã xác thực gần đây (căn cứ: NO_EVIDENCE); máy kết nối được hoặc peer Tailscale online không được tính là đã kết nối'],
    [/^Authoritative knowledge ×(\d+)$/, 'Tri thức chính thống ×$1'], [/^Observed fact ×(\d+)$/, 'Sự kiện quan sát ×$1'],
    [/^Correlation ×(\d+)$/, 'Tương quan ×$1'], [/^Inference ×(\d+)$/, 'Suy luận ×$1'], [/^Unclassified ×(\d+)$/, 'Chưa phân loại ×$1']
  ];

  function tr(s) {
    if (LANG !== 'vi' || !s) return null;
    var t = s.trim(); if (!t) return null;
    if (Object.prototype.hasOwnProperty.call(D, t)) return s.replace(t, D[t]);
    for (var i = 0; i < PATTERNS.length; i++) { if (PATTERNS[i][0].test(t)) return s.replace(t, t.replace(PATTERNS[i][0], PATTERNS[i][1])); }
    return null;
  }

  var SKIP = 'code, pre, script, style, textarea, select option[value=""], .ip, .mono, [data-no-i18n], .no-i18n';
  function translateNode(root) {
    if (LANG !== 'vi' || !root) return;
    if (root.nodeType === 3) { var p = root.parentElement; if (p && !p.closest(SKIP)) { var v = tr(root.nodeValue); if (v !== null && v !== root.nodeValue) root.nodeValue = v; } return; }
    if (root.nodeType !== 1 || root.closest(SKIP)) return;
    var w = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, null), n, todo = [];
    while ((n = w.nextNode())) todo.push(n);
    todo.forEach(function (t) { var pe = t.parentElement; if (pe && pe.closest(SKIP)) return; var v = tr(t.nodeValue); if (v !== null && v !== t.nodeValue) t.nodeValue = v; });
    var els = [root].concat(Array.prototype.slice.call(root.querySelectorAll('[placeholder],[title]')));
    els.forEach(function (el) {
      ['placeholder', 'title'].forEach(function (a) { var cur = el.getAttribute && el.getAttribute(a); if (!cur) return; var v = tr(cur); if (v !== null && v !== cur) el.setAttribute(a, v); });
    });
  }

  var pending = new Set(), scheduled = false;
  function flush() { scheduled = false; var items = Array.from(pending); pending.clear(); items.forEach(translateNode); }
  function queue(node) { pending.add(node); if (!scheduled) { scheduled = true; requestAnimationFrame(flush); } }

  function addToggle() {
    var right = document.querySelector('.topbar-right'); if (!right || document.getElementById('btn-lang')) return;
    var b = document.createElement('button');
    b.type = 'button'; b.id = 'btn-lang'; b.className = 'btn-top'; b.setAttribute('data-no-i18n', '');
    b.title = LANG === 'vi' ? 'Switch to English' : 'Chuyển sang tiếng Việt';
    b.textContent = LANG === 'vi' ? 'EN' : 'VI';
    b.style.fontWeight = '700'; b.style.fontSize = '11px';
    b.addEventListener('click', function () { try { localStorage.setItem('soc_lang', LANG === 'vi' ? 'en' : 'vi'); } catch (e) {} location.reload(); });
    var theme = document.getElementById('btn-theme-toggle');
    right.insertBefore(b, theme || right.firstChild);
  }

  window.SOC_I18N = { lang: LANG, t: function (s) { var v = tr(s); return v === null ? s : v; } };

  function start() {
    document.documentElement.lang = LANG;
    addToggle();
    if (LANG !== 'vi') return;
    translateNode(document.body);
    new MutationObserver(function (muts) {
      muts.forEach(function (m) {
        if (m.type === 'characterData') queue(m.target);
        else if (m.type === 'attributes') queue(m.target);
        else m.addedNodes.forEach(queue);
      });
    }).observe(document.body, { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: ['placeholder', 'title'] });
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start); else start();
})();
