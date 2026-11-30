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
    'Copy': 'Sao chép', 'Edit': 'Sửa', 'Delete': 'Xoá', 'Unlock': 'Mở khoá', 'Disable': 'Tắt', 'Activate': 'Kích hoạt',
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
    'loaded alerts · UTC': 'alert đã tải · UTC', 'loaded alerts': 'alert đã tải', 'Next actions': 'Việc cần làm', 'server counters': 'số liệu máy chủ',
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
    'Timeline': 'Diễn biến', 'Time': 'Thời gian', 'Alert': 'Alert', 'Tactics': 'Chiến thuật', 'Detection': 'Phát hiện',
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
    'recommendation generation': 'tạo khuyến nghị'
  };

  var PATTERNS = [
    [/^Good morning, (.+)$/, 'Chào buổi sáng, $1'], [/^Good afternoon, (.+)$/, 'Chào buổi chiều, $1'],
    [/^Good evening, (.+)$/, 'Chào buổi tối, $1'],
    [/^(\d+) of (\d+) alerts$/, '$1 / $2 alert'], [/^(\d+) alerts$/, '$1 alert'], [/^(\d+) alerts in the last 24 h$/, '$1 alert trong 24 giờ qua'],
    [/^Charts: (\d+) most recent of (\d+) alerts$/, 'Biểu đồ: $1 alert mới nhất / $2'],
    [/^Burst · (\d+) alerts$/, 'Đợt tấn công · $1 alert'], [/^(\d+) new alerts awaiting triage$/, '$1 alert mới chờ phân loại'],
    [/^Acknowledged (\d+) · $/, 'Đã nhận $1 · '], [/^(\d+) shown · (\d+) most recent of (\d+)$/, 'Hiện $1 · $2 mới nhất / $3'],
    [/^No burst \(≥3 alerts from one source within 2 min/, 'Không có đợt tấn công (≥3 alert từ một nguồn trong 2 phút']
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
