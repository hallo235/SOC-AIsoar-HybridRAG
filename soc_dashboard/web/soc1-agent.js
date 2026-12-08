/* soc_dashboard/web/soc1-agent.js — role-aware AI assistant panel (ADR-48).
   The console only mirrors the backend: the panel exists when GET /api/v1/agent/profile grants an agent; the agent,
   its tools and every permission are decided server-side. Everything rendered from the API is escaped. */
(function () {
  'use strict';
  const C = window.SOC_CONSOLE;
  if (!C) return;
  const esc = C.esc;
  const WS_TO_AGENT = { soc_l1: 'soc_l1', soc_l2: 'soc_l2', admin: 'admin', developer: 'soar_dev' };
  const KIND_LABEL = { FACT: 'Sự thật', HYPOTHESIS: 'Giả thuyết', GAP: 'Thiếu dữ liệu' };
  const STATUS_LABEL = { SUCCESS: 'ok', DENIED: 'bị từ chối', ERROR: 'lỗi', UNAVAILABLE: 'không khả dụng' };
  const CLASS_LABEL = { TRUE_POSITIVE_LIKELY: 'Nhiều khả năng tấn công thật', FALSE_POSITIVE_LIKELY: 'Nhiều khả năng dương tính giả',
    NEEDS_INVESTIGATION: 'Cần điều tra thêm', LOW_PRIORITY: 'Ưu tiên thấp', INSUFFICIENT_DATA: 'Thiếu dữ liệu' };
  const HANDOFF_LABEL = { escalation_package: 'Gửi gói chuyển L2', response_review: 'Gửi quản trị xem xét ứng phó',
    change_proposal: 'Gửi đề xuất thay đổi cho quản trị' };
  const st = { profile: null, sessionId: null, sessionAlertId: null, busy: false, tab: 'chat', useContext: true,
    pendingHandoff: null,  // G-3: an ACCEPTED handoff the next L2 question continues
    lastPicked: undefined, savedFrom: null };  // AGENT-CTX-01: alert picked last, alert of the conversation just put away
  const CONCLUSION_LABEL = { CONFIRMED_INCIDENT: 'Xác nhận sự cố', FALSE_POSITIVE: 'Dương tính giả',
    BENIGN_TRUE_POSITIVE: 'Đúng nhưng vô hại', INCONCLUSIVE: 'Chưa kết luận được' };
  // UI-QA-9: API errors in Vietnamese, by status
  const HTTP_VI = { 400: 'Yêu cầu không hợp lệ', 401: 'Phiên đăng nhập đã hết hạn', 403: 'Tài khoản không có quyền dùng chức năng này',
    404: 'Không tìm thấy', 409: 'Xung đột trạng thái (đã được xử lý trước đó)', 413: 'Nội dung quá dài',
    429: 'Quá 20 yêu cầu mỗi phút — đợi vài giây rồi thử lại', 500: 'Lỗi máy chủ', 503: 'Dịch vụ tạm thời không khả dụng' };
  function errText(res, body) {
    const base = HTTP_VI[res.status] || ('HTTP ' + res.status);
    const d = body && body.detail ? String(body.detail) : '';
    return /[à-ỹ]/i.test(d) ? d : base + (d && res.status !== 429 ? ' (' + d + ')' : '');
  }
  const chatBox = () => document.getElementById('agent-chat');
  const auxBox = () => document.getElementById('agent-aux');

  function wantedAgent() { return WS_TO_AGENT[C.workspace()] || null; }

  async function loadProfile() {
    // ask only for an agent the backend already listed as available (no 403 noise for other workspaces)
    const want = wantedAgent();
    const avail = st.profile ? (st.profile.available_profiles || []).map(p => p.profile) : [];
    const ask = want && avail.includes(want) ? want : null;
    const res = await C.apiFetch('/api/v1/agent/profile' + (ask ? '?agent=' + encodeURIComponent(ask) : ''));
    if (!res || !res.ok) { st.profile = null; render(); return; }
    const p = await res.json();
    if (!st.profile || st.profile.profile !== p.profile) {
      st.sessionId = null;
      st.sessionAlertId = null;  // another agent = new conversation
    }
    st.profile = p;
    render();
  }

  function mount() {
    if (document.getElementById('agent-toggle')) return;
    const anchor = document.getElementById('workspace-switcher-wrapper');
    const btn = document.createElement('button');
    btn.type = 'button'; btn.id = 'agent-toggle'; btn.className = 'btn-top agent-toggle'; btn.hidden = true;
    btn.title = 'Trợ lý AI — hỏi đáp theo vai trò (vd. IP nào tấn công nhiều nhất?)'; btn.setAttribute('aria-label', 'Trợ lý AI');
    btn.setAttribute('aria-controls', 'agent-panel'); btn.setAttribute('aria-expanded', 'false');
    btn.innerHTML = '<svg class="soc-icon" viewBox="0 0 24 24"><path d="M12 8V4H8"/><rect width="16" height="12" x="4" y="8" rx="2"/><path d="M2 14h2"/><path d="M20 14h2"/><path d="M15 13v2"/><path d="M9 13v2"/></svg><span>Trợ lý AI</span>';
    btn.onclick = () => toggle();
    if (anchor && anchor.parentNode) anchor.parentNode.insertBefore(btn, anchor); else document.body.appendChild(btn);
    if (window.socFitTopbar) setTimeout(window.socFitTopbar, 50);  // F-069: re-check Sign out after adding a topbar item
    const panel = document.createElement('aside');
    panel.id = 'agent-panel'; panel.className = 'agent-panel'; panel.hidden = true;
    panel.setAttribute('role', 'dialog'); panel.setAttribute('aria-modal', 'false');
    panel.setAttribute('aria-label', 'Trợ lý AI'); panel.setAttribute('data-no-i18n', '');
    panel.innerHTML = `
      <header class="agent-head">
        <div><div class="agent-name" id="agent-name">Trợ lý AI</div><div class="agent-mission" id="agent-mission"></div></div>
        <button type="button" class="btn btn-sm" id="agent-close" aria-label="Đóng">✕</button>
      </header>
      <nav class="agent-tabs" role="tablist">
        <button type="button" role="tab" data-tab="chat" class="active">Trò chuyện</button>
        <button type="button" role="tab" data-tab="handoffs">Bàn giao <span id="agent-inbox-count" class="agent-count"></span></button>
        <button type="button" role="tab" data-tab="history">Lịch sử</button>
      </nav>
      <div class="agent-ctx" id="agent-ctx"></div>
      <div class="agent-body" id="agent-body">
        <div id="agent-chat" class="agent-pane" aria-live="polite"></div>
        <div id="agent-aux" class="agent-pane" hidden></div>
      </div>
      <form class="agent-form" id="agent-form">
        <textarea id="agent-input" rows="2" maxlength="2000" placeholder="Hỏi trợ lý… (Enter để gửi, Shift+Enter xuống dòng)"></textarea>
        <div class="agent-send-col"><button type="submit" class="btn btn-primary btn-sm" id="agent-send">Gửi</button>
          <span class="agent-counter" id="agent-counter">0/2000</span></div>
      </form>
      <div class="agent-foot">Chỉ khuyến nghị · executed: false · quyết định thuộc về con người (Four-Eyes)</div>`;
    document.body.appendChild(panel);
    panel.querySelector('#agent-close').onclick = () => toggle(false);
    panel.querySelectorAll('.agent-tabs button').forEach(b => b.onclick = () => { st.tab = b.dataset.tab; render(); });
    panel.querySelector('#agent-form').onsubmit = (e) => { e.preventDefault(); send(); };
    const input = panel.querySelector('#agent-input');
    input.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); send(); }
    });
    input.addEventListener('input', () => {
      const n = input.value.length, c = document.getElementById('agent-counter');
      c.textContent = n + '/2000'; c.classList.toggle('full', n >= 2000);
    });
    // UI-QA-8: capture phase, so the notification panel's state is read BEFORE the console's own Escape handler
    // closes it — one Escape closes only the top-most layer.
    window.addEventListener('keydown', (e) => {
      if (e.key !== 'Escape' || panel.hidden) return;
      const notif = document.getElementById('notif-panel');
      if (notif && !notif.hidden) return;
      toggle(false);
    }, { capture: true });
  }

  function placePanel() {  // UI-QA-8: start exactly below the topbar, whatever its height
    const bar = document.querySelector('.soc-topbar') || document.querySelector('header');
    const panel = document.getElementById('agent-panel');
    if (bar && panel) panel.style.top = Math.round(bar.getBoundingClientRect().bottom) + 'px';
  }

  function toggle(force) {
    const panel = document.getElementById('agent-panel');
    const btn = document.getElementById('agent-toggle');
    const open = force === undefined ? panel.hidden : force;
    const wasOpen = !panel.hidden;
    panel.hidden = !open;
    btn.setAttribute('aria-expanded', String(open));
    document.body.classList.toggle('agent-open', open);
    if (open) { placePanel(); renderCtx(); if (st.tab !== 'chat') render(); document.getElementById('agent-input').focus(); }
    else if (wasOpen && !btn.hidden) btn.focus();  // UI-QA-8: focus returns to the opener
  }

  function render() {
    const btn = document.getElementById('agent-toggle');
    if (!btn) return;
    btn.hidden = !st.profile;
    if (window.socFitTopbar) setTimeout(window.socFitTopbar, 50);  // F-069: the button just appeared
    if (!st.profile) { toggle(false); return; }
    document.getElementById('agent-name').textContent = st.profile.name;
    document.getElementById('agent-mission').textContent = st.profile.mission;
    document.querySelectorAll('#agent-panel .agent-tabs button').forEach(b => b.classList.toggle('active', b.dataset.tab === st.tab));
    document.getElementById('agent-form').hidden = st.tab !== 'chat';
    // UI-QA-3: the conversation lives in its own pane and is never cleared by visiting another tab
    chatBox().hidden = st.tab !== 'chat';
    auxBox().hidden = st.tab === 'chat';
    renderCtx();
    if (st.tab === 'chat' && !chatBox().dataset.session) renderWelcome();
    if (st.tab === 'handoffs') loadHandoffs();
    if (st.tab === 'history') loadHistory();
  }

  function renderCtx() {
    const box = document.getElementById('agent-ctx');
    if (!box || !st.profile) return;
    const ctx = C.getContext();
    const alertsAllowed = st.profile.context_policy && st.profile.context_policy.alerts;
    if (st.tab !== 'chat') { box.hidden = true; return; }
    box.hidden = false;
    if (st.pendingHandoff) {
      box.innerHTML = `<span>Tiếp nối bàn giao <b class="mono">${esc(st.pendingHandoff)}</b> — câu hỏi tiếp theo dùng alert/case của bàn giao.</span>
        <button type="button" class="btn btn-sm" id="agent-ho-off">Huỷ</button>`;
      box.querySelector('#agent-ho-off').onclick = () => { st.pendingHandoff = null; renderCtx(); };
      return;
    }
    if (st.sessionId && st.sessionAlertId) {
      box.innerHTML = `<span>Cuộc trò chuyện gắn với alert <b class="mono">${esc(st.sessionAlertId)}</b></span>`;
      return;
    }
    const saved = st.savedFrom ? `<div class="agent-ws-note">Cuộc trò chuyện về alert <b class="mono">${esc(st.savedFrom)}</b> đã lưu ở tab Lịch sử.</div>` : '';
    const want = wantedAgent();
    const note = want && want !== st.profile.profile
      ? `<div class="agent-ws-note">Workspace này không có trợ lý riêng cho vai trò của bạn — đang dùng ${esc(st.profile.name)}.</div>` : '';  // UI-QA-2
    if (alertsAllowed && ctx.alert_id && st.useContext) {
      box.innerHTML = `<span>Ngữ cảnh: alert <b class="mono">${esc(ctx.alert_label || ctx.alert_id)}</b></span>
        <button type="button" class="btn btn-sm" id="agent-ctx-off">Bỏ ngữ cảnh</button>${saved}`;
      box.querySelector('#agent-ctx-off').onclick = () => { st.useContext = false; renderCtx(); };
    } else if (alertsAllowed && ctx.alert_id) {
      box.innerHTML = `<span>Không gửi alert đang chọn.</span><button type="button" class="btn btn-sm" id="agent-ctx-on">Dùng alert đang chọn</button>`;
      box.querySelector('#agent-ctx-on').onclick = () => { st.useContext = true; renderCtx(); };
    } else if (alertsAllowed) {
      box.innerHTML = `<span>Chưa chọn alert — bấm một alert trong Hàng đợi/Khu điều tra để hỏi về nó.</span>`;  // UI-QA-4
    } else {
      box.innerHTML = `<span>Màn hình: ${esc(ctx.view_label || ctx.view)}</span>`;
    }
    if (note) box.insertAdjacentHTML('afterbegin', note);
  }

  function renderWelcome() {
    const body = chatBox();
    const ex = (st.profile.examples || []).map(x => `<button type="button" class="agent-chip" data-q="${esc(x)}">${esc(x)}</button>`).join('');
    const tools = (st.profile.usable_tools || []).map(t => `<code>${esc(t)}</code>`).join(' ');
    body.innerHTML = `<div class="agent-welcome"><p>${esc(st.profile.mission)}</p>
      <div class="agent-examples">${ex}</div>
      <div class="agent-tools">Công cụ được phép: ${tools || '—'}</div></div>`;
    body.querySelectorAll('.agent-chip').forEach(b => b.onclick = () => { document.getElementById('agent-input').value = b.dataset.q; send(); });
  }

  function mdLite(text) {
    // CITE-01: no citation markers are shown, even if one reaches the browser
    return esc(String(text || '').replace(/\s*[\[(]\s*[FKE]\d+(?:\s*[,;]\s*[FKE]?\d+)*\s*[\])]/g, ''))
      .replace(/\*\*([^*]+)\*\*/g, '<b>$1</b>').replace(/\n/g, '<br>');
  }

  function bubble(role, html) {
    const body = chatBox();
    if (!body.dataset.session) body.innerHTML = '';
    body.dataset.session = st.sessionId || 'pending';
    const div = document.createElement('div');
    div.className = 'agent-msg ' + role;
    div.innerHTML = html;
    body.appendChild(div);
    const scroller = document.getElementById('agent-body');
    scroller.scrollTop = scroller.scrollHeight;
    return div;
  }

  function resultHtml(out) {
    const a = out.analysis || {};
    const conf = a.confidence || {};
    const chips = [];
    if (a.classification) chips.push(`<span class="chip agent-class" data-c="${esc(a.classification)}">${esc(CLASS_LABEL[a.classification] || a.classification)}</span>`);
    if (conf.level) chips.push(`<span class="chip chip-wf plain" title="${esc(conf.calibration || '')}">Độ tin cậy ${esc(conf.level)} (${esc(conf.score)})</span>`);
    if (a.escalation) chips.push(`<span class="chip ${a.escalation.recommended ? 'chip-approval' : 'chip-wf plain'}">${a.escalation.recommended ? 'Nên chuyển L2' : 'Chưa cần chuyển L2'}</span>`);
    chips.push(`<span class="chip chip-wf plain" title="${esc(out.ai && out.ai.guard || '')}">${out.ai && out.ai.mode === 'gemini' ? 'AI diễn giải' : 'Phân tích quy tắc'}${out.ai && out.ai.status !== 'OK' ? ' · ' + esc(out.ai.status) : ''}</span>`);
    const route = (out.task || {}).route || {};  // ADR-61: how the question was understood
    if (route.method) chips.push(`<span class="chip chip-wf plain" data-route="${esc(route.method)}" title="${esc((out.task || {}).reason || '')}">${route.confidence === 'NONE' ? 'Chưa nhận ra câu hỏi' : (route.method === 'gemini' ? 'Gemini hiểu câu hỏi' : 'Mô hình ý định') + (route.confidence === 'LOW' ? ' (chưa chắc)' : '')}</span>`);  // INV-02: never 'understood' when it was not
    const ks = a.knowledge_summary;  // CITE-01: how much governed knowledge was used — never which documents
    if (ks && ks.passages) chips.push(`<span class="chip chip-wf plain" data-knowledge-used>Dựa trên ${esc(ks.passages)} nội dung tri thức${ks.verified ? ` (${esc(ks.verified)} đã kiểm duyệt)` : ' (chưa kiểm duyệt)'}</span>`);
    const guards = (out.guards || []).map(g => `<div class="agent-guard">${esc(g)}</div>`).join('');
    // AGENT-02: facts and hypotheses first; data gaps in their own collapsed list, not repeated under uncertainty
    const fItem = f => `<li class="agent-f" data-k="${esc(f.kind)}"><span class="agent-k">${esc(KIND_LABEL[f.kind] || f.kind)}</span>
        ${mdLite(f.text)}</li>`;
    const order = { FACT: 0, HYPOTHESIS: 1 };
    const main = (a.findings || []).filter(f => f.kind !== 'GAP').sort((x, y) => (order[x.kind] ?? 2) - (order[y.kind] ?? 2));
    const gapItems = (a.findings || []).filter(f => f.kind === 'GAP');
    const findings = main.map(fItem).join('');
    const gapsHtml = gapItems.map(fItem).join('');
    const gapTexts = new Set(gapItems.map(g => g.text));
    const recs = (a.recommendations || []).map(r => `<li>${esc(r.action)}${r.requires_approval ? ' <span class="chip chip-approval">cần phê duyệt</span>' : ''}</li>`).join('');
    const unc = (a.uncertainty || []).filter(u => !gapTexts.has(u)).slice(0, 5).map(u => `<li>${esc(u)}</li>`).join('');
    const tl = (a.timeline || []).slice(0, 12).map(t => `<li><span class="mono">${esc(t.timestamp ? C.relTime(Date.parse(t.timestamp)) : '—')}</span> ${esc(t.severity)} · rule ${esc(t.rule_id)} — ${esc(t.description)}</li>`).join('');
    const hunt = (a.hunting || []).map(h => `<li>${esc(h.hypothesis)}<code class="agent-q">${esc(h.query)}</code></li>`).join('');
    const rp = a.response_plan ? ['containment', 'eradication', 'recovery', 'validation', 'rollback'].map(k =>
      `<li><b>${esc({ containment: 'Ngăn chặn', eradication: 'Loại bỏ', recovery: 'Khôi phục', validation: 'Kiểm chứng', rollback: 'Rollback' }[k])}:</b> ${(a.response_plan[k] || []).map(esc).join(' ')}</li>`).join('') : '';
    const trace = traceHtml(a.trace);  // TRACE-01: multi-hop pivots, tactic chain, affected hosts
    const inv = investigationHtml(a.investigation_plan);  // AGENT-03: standard deep-investigation procedure
    const tools = (out.tool_calls || []).map(t => `<li><code>${esc(t.tool)}</code> <span class="agent-ts" data-s="${esc(t.status)}">${esc(STATUS_LABEL[t.status] || t.status)}</span> ${esc(t.duration_ms)} ms${t.error ? ' — ' + esc(t.error) : ''}</li>`).join('');
    const handoff = out.handoff_draft ? `<div class="agent-handoff"><button type="button" class="btn btn-sm btn-primary" data-handoff="1">${esc(HANDOFF_LABEL[out.handoff_draft.kind] || 'Gửi bàn giao')}</button>
        <span class="action-note">Lưu quyết định L1 trước khi gửi; người nhận quyết định, bạn không thể tự duyệt bàn giao.</span></div>` : '';
    return `${guards}<div class="agent-answer">${mdLite(out.answer || '')}</div>
      <div class="agent-chips">${chips.join(' ')}</div>
      ${findings ? `<details open><summary>Phát hiện (${main.length})</summary><ul class="agent-list">${findings}</ul></details>` : ''}
      ${gapsHtml ? `<details data-gaps><summary>Thiếu dữ liệu (${gapItems.length})</summary><ul class="agent-list">${gapsHtml}</ul></details>` : ''}
      ${inv}
      ${trace}
      ${tl ? `<details><summary>Dòng thời gian</summary><ul class="agent-list">${tl}</ul></details>` : ''}
      ${hunt ? `<details open><summary>Giả thuyết săn</summary><ul class="agent-list">${hunt}</ul></details>` : ''}
      ${rp ? `<details open><summary>Kế hoạch ứng phó (khuyến nghị)</summary><ul class="agent-list">${rp}</ul></details>` : ''}
      ${recs ? `<details open><summary>Đề xuất (executed: false)</summary><ul class="agent-list">${recs}</ul></details>` : ''}
      ${unc ? `<details><summary>Điều chưa chắc chắn</summary><ul class="agent-list">${unc}</ul></details>` : ''}
      ${tools ? `<details><summary>Hoạt động công cụ (${(out.tool_calls || []).length})</summary><ul class="agent-list">${tools}</ul></details>` : ''}
      ${l1HandoffHtml(a.l1_handoff)}
      ${triageReviewHtml(out)}
      ${l2ReportHtml(out)}
      ${followUpHtml(out)}
      ${handoff}`;
  }

  // AGENT-03: one step = what to check, the pre-filled Wazuh query (copyable), its time window and the decision rule
  function investigationHtml(p) {
    if (!p || !(p.steps || []).length) return '';
    const steps = p.steps.map(s => `<li data-inv-step="${esc(s.step)}"><b>${esc(s.step)}. ${esc(s.title)}</b> — ${esc(s.purpose)}
        <code class="agent-q">${esc(s.query || 'không có trường để lọc')}</code>
        <span class="action-note">Khung giờ: ${esc(s.window)} · Thu thập: ${esc(s.evidence)}</span>
        <div class="agent-decide">Kết luận: ${esc(s.decide)}</div></li>`).join('');
    const cont = p.containment ? `<li><b>Ứng phó nếu xác nhận:</b> ${esc(p.containment.action)} <span class="chip chip-approval">cần phê duyệt Four-Eyes</span></li>` : '';
    const miss = (p.missing_inputs || []).length ? `<li class="action-note">Alert thiếu ${esc(p.missing_inputs.join(', '))}: truy vấn không lọc theo các trường này.</li>` : '';
    return `<details open data-investigation-plan="${esc(p.class)}"><summary>Quy trình điều tra sâu — ${esc(p.title)} (${p.steps.length} bước)</summary>
      <ol class="agent-list agent-inv">${steps}${cont}${miss}</ol></details>`;
  }

  const ENTITY_LABEL = { src_ip: 'IP', host: 'host', user: 'tài khoản' };
  function traceHtml(t) {
    if (!t) return '';
    const ent = (e) => e ? `${esc(ENTITY_LABEL[e.type] || e.type)} <span class="mono">${esc(e.value)}</span>` : '—';
    const pivots = (t.pivots || []).map(p => `<li data-hop="${esc(p.hop)}">Bước ${esc(p.hop)}: qua ${ent(p.via)} → alert <span class="mono">${esc(p.alert_id)}</span>
        → ${(p.new_entities || []).slice(0, 3).map(ent).join(', ')}${p.link_strength === 'weak' ? ' <span class="chip chip-wf plain">liên kết yếu</span>' : ''}</li>`).join('');
    const chain = (t.kill_chain || []).map(s => `<li>${esc(s.tactic)} <span class="mono">${esc(s.first_seen ? C.relTime(Date.parse(s.first_seen)) : '—')}</span>
        · ${esc((s.hosts || []).join(', ') || '—')}</li>`).join('');
    const hosts = (t.hosts || []).map(h => `<li><span class="mono">${esc(h.host)}</span> · ${esc(h.alerts)} alert · cao nhất ${esc(h.max_severity)}
        · từ bước ${esc(h.first_hop)}${(h.tactics || []).length ? ' · ' + esc(h.tactics.join(', ')) : ''}</li>`).join('');
    return `<details open data-trace><summary>Truy vết sâu (${esc(t.alerts_traced)} alert, ${esc(t.max_hop_reached)} bước)</summary>
      ${pivots ? `<b>Đường truy vết</b><ul class="agent-list">${pivots}</ul>` : '<div class="action-note">Không có liên kết mới ngoài alert ban đầu.</div>'}
      ${chain ? `<b>Chuỗi tactic do detection báo</b><ul class="agent-list">${chain}</ul>` : ''}
      ${hosts ? `<b>Host trong chuỗi</b><ul class="agent-list">${hosts}</ul>` : ''}</details>`;
  }

  function l1HandoffHtml(h) {
    if (!h) return '';
    const list = (xs) => (xs || []).slice(0, 8).map(x => `<li>${esc(typeof x === 'string' ? x : (x.text || JSON.stringify(x)))}</li>`).join('');
    const review = h.analyst_review || {};
    return `<details><summary>Gói bàn giao L1 (đã lưu, không phải kết quả L2)</summary>
      <div class="action-note">Bàn giao ${esc(h.handoff_id)} · gửi bởi ${esc(h.created_by)} · nhận bởi ${esc(h.decided_by)} · case ${esc(h.case_id || '—')}
        · quyết định L1: ${esc(review.decision || '—')}</div>
      ${h.facts ? `<b>Sự thật L1</b><ul class="agent-list">${list(h.facts)}</ul>` : ''}
      ${h.gaps ? `<b>Thiếu dữ liệu</b><ul class="agent-list">${list(h.gaps)}</ul>` : ''}
      ${h.questions_for_l2 ? `<b>Câu hỏi cho L2</b><ul class="agent-list">${list(h.questions_for_l2)}</ul>` : ''}</details>`;
  }

  /* INV-01: the agent panel covers the Actions panel, so the next investigative step is offered inside the answer. */
  const FOLLOW_UPS = { investigate: ['trace', 'hunt', 'response_plan'], trace: ['hunt', 'response_plan'],
    hunt: ['investigate', 'trace', 'response_plan'], response_plan: ['investigate', 'trace', 'hunt'] };
  const FOLLOW_Q = { investigate: ['Điều tra sâu', 'Điều tra sự cố của alert này: dòng thời gian, tương quan host/IP/user, chuỗi tấn công'],
    trace: ['Truy vết sâu', 'Truy vết sâu alert này: pivot IP/host/tài khoản qua các alert, chuỗi tactic và host bị ảnh hưởng'],
    hunt: ['Săn mối đe doạ', 'Đề xuất giả thuyết săn mối đe doạ và truy vấn cho alert này'],
    response_plan: ['Kế hoạch ứng phó', 'Kế hoạch ứng phó cho alert này (ngăn chặn, loại bỏ, khôi phục, rollback)'] };
  function followUpHtml(out) {
    const task = (out.task || {}).id, aid = (out.task || {}).alert_id;
    if (!st.profile || st.profile.profile !== 'soc_l2' || !aid || !FOLLOW_UPS[task]) return '';
    return `<div class="agent-followups" data-followups><span class="action-note">Hỏi tiếp:</span>${FOLLOW_UPS[task].map(t =>
      `<button type="button" class="agent-chip" data-q="${esc(FOLLOW_Q[t][1])}">${esc(FOLLOW_Q[t][0])}</button>`).join('')}</div>`;
  }

  function l2ReportHtml(out) {
    if (!st.profile || st.profile.profile !== 'soc_l2' || !(out.analysis || {}).alert_id || !out.message_id) return '';
    if (out.l2_report) {
      const r = out.l2_report;
      return `<section class="agent-triage-review" data-l2-report><b>Báo cáo điều tra L2 đã lưu</b>
        <div>${esc(CONCLUSION_LABEL[r.conclusion] || r.conclusion)} · phiên bản ${esc(r.version)} · ${esc((r.author || {}).username)} · ${esc(r.created_at)}</div>
        <small class="mono">${esc(r.report_id)}</small></section>`;
    }
    const opts = Object.keys(CONCLUSION_LABEL).map(k => `<option value="${k}">${esc(CONCLUSION_LABEL[k])}</option>`).join('');
    return `<section class="agent-triage-review" data-l2-report><b>Lưu báo cáo điều tra L2</b>
      <small>Nội dung báo cáo (sự thật, giả thuyết, khoảng trống, bằng chứng) do máy chủ lấy từ kết quả này; bạn chỉ chọn kết luận.</small>
      <label>Kết luận <select data-l2-conclusion>${opts}</select></label>
      <textarea data-l2-note rows="2" maxlength="4000" placeholder="Nhận định của L2 (ít nhất 10 ký tự)"></textarea>
      <div><button type="button" class="btn btn-sm btn-primary" data-l2-save>Lưu báo cáo</button> <span class="action-note" data-l2-status></span></div>
    </section>`;
  }

  function wireL2Report(node, out) {
    const box = node.querySelector('[data-l2-report]');
    const btn = box && box.querySelector('[data-l2-save]');
    if (!btn) return;
    btn.onclick = async () => {
      const note = box.querySelector('[data-l2-note]').value.trim();
      const status = box.querySelector('[data-l2-status]');
      if (note.length < 10) { status.textContent = 'Nhận định cần ít nhất 10 ký tự.'; return; }
      const payload = { session_id: out.session_id, message_id: out.message_id, note,
        conclusion: box.querySelector('[data-l2-conclusion]').value };
      const hid = out.task && out.task.handoff_id;
      if (hid) payload.handoff_id = hid;
      btn.disabled = true; status.textContent = 'Đang lưu…';
      const res = await C.apiFetch('/api/v1/agent/investigation-reports', { method: 'POST',
        headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
      const body = res ? await res.json().catch(() => ({})) : {};
      if (res && res.ok) { out.l2_report = body.report; box.outerHTML = l2ReportHtml(out); return; }
      btn.disabled = false;
      status.textContent = 'Không lưu được: ' + (res ? errText(res, body) : 'mất phiên');
    };
  }

  function triageReviewHtml(out) {
    if (!st.profile || st.profile.profile !== 'soc_l1' || !(out.analysis || {}).alert_id || !out.message_id) return '';
    const review = out.triage_review;
    if (review) {
      return `<section class="agent-triage-review" data-triage-review>
        <b>Quyết định L1 đã lưu</b>
        <div>${esc(review.decision)} · ${esc((review.analyst || {}).username)} · ${esc(review.reviewed_at)}</div>
        <div>${esc(review.note || '')}</div>
        ${review.revised ? `<div>Điều chỉnh: ${esc(review.revised.classification)} · ${esc(review.revised.severity)} · confidence ${esc(review.revised.confidence)}</div>` : ''}
        <small>Kết quả AI gốc được giữ riêng.</small></section>`;
    }
    const classes = ['TRUE_POSITIVE_LIKELY', 'FALSE_POSITIVE_LIKELY', 'NEEDS_INVESTIGATION', 'LOW_PRIORITY', 'INSUFFICIENT_DATA'];
    const severities = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', 'UNKNOWN'];
    const selected = (value, current) => value === current ? ' selected' : '';
    return `<section class="agent-triage-review" data-triage-review>
      <b>Quyết định của analyst L1</b>
      <small>Độc lập với kết quả AI; ghi chú bắt buộc. “Sửa” lưu phân loại, severity và confidence có giới hạn.</small>
      <label>Phân loại sửa đổi
        <select data-review-class>${classes.map(v => `<option value="${v}"${selected(v, out.analysis.classification)}>${esc(CLASS_LABEL[v] || v)}</option>`).join('')}</select>
      </label>
      <label>Severity sửa đổi
        <select data-review-severity>${severities.map(v => `<option value="${v}"${selected(v, out.analysis.severity)}>${v}</option>`).join('')}</select>
      </label>
      <label>Confidence sửa đổi
        <input data-review-confidence type="number" min="0" max="1" step="0.01" value="${esc((out.analysis.confidence || {}).score ?? 0)}">
      </label>
      <textarea data-review-note maxlength="2000" rows="2" placeholder="Ghi chú của analyst (bắt buộc)"></textarea>
      <div class="agent-triage-actions">
        <button type="button" class="btn btn-sm btn-primary" data-review-decision="ACCEPTED">Chấp nhận</button>
        <button type="button" class="btn btn-sm" data-review-decision="MODIFIED">Lưu sửa đổi</button>
        <button type="button" class="btn btn-sm" data-review-decision="REJECTED">Từ chối</button>
      </div><span class="action-note" data-review-status></span></section>`;
  }

  function wireTriageReview(node, out) {
    const box = node.querySelector('[data-triage-review]');
    if (!box || out.triage_review) return;
    box.querySelectorAll('[data-review-decision]').forEach(button => button.onclick = async () => {
      const note = box.querySelector('[data-review-note]').value.trim();
      const status = box.querySelector('[data-review-status]');
      if (!note) { status.textContent = 'Cần ghi chú trước khi lưu.'; return; }
      const decision = button.dataset.reviewDecision;
      const payload = { session_id: out.session_id, message_id: out.message_id, decision, note };
      if (decision === 'MODIFIED') {
        payload.revised = {
          classification: box.querySelector('[data-review-class]').value,
          severity: box.querySelector('[data-review-severity]').value,
          confidence: Number(box.querySelector('[data-review-confidence]').value)
        };
      }
      box.querySelectorAll('button, input, select, textarea').forEach(control => { control.disabled = true; });
      status.textContent = 'Đang lưu quyết định…';
      try {
        const res = await C.apiFetch('/api/v1/agent/triage-review', { method: 'POST',
          headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
        const body = res ? await res.json().catch(() => ({})) : {};
        if (!res || !res.ok) throw new Error(res ? errText(res, body) : 'mất phiên');
        out.triage_review = body.review;
        box.outerHTML = triageReviewHtml(out);
      } catch (err) {
        box.querySelectorAll('button, input, select, textarea').forEach(control => { control.disabled = false; });
        status.textContent = 'Không lưu được: ' + err.message;
      }
    });
  }

  function wireFollowUps(node) {
    node.querySelectorAll('[data-followups] .agent-chip').forEach(b => b.onclick = () => {
      if (st.busy) return;
      document.getElementById('agent-input').value = b.dataset.q; send();
    });
  }

  async function send() {
    const input = document.getElementById('agent-input');
    const text = input.value.trim();
    if (!text || st.busy || !st.profile) return;
    st.busy = true; document.getElementById('agent-send').disabled = true;
    input.value = '';
    document.getElementById('agent-counter').textContent = '0/2000';
    bubble('user', esc(text));
    const wait = bubble('assistant pending', '<span class="agent-spin"></span> Đang phân tích bằng công cụ được phép…');
    const ctx = C.getContext();
    const context = { view: ctx.view };
    if (st.pendingHandoff) context.handoff_id = st.pendingHandoff;  // the server supplies alert/case from the handoff
    else if (st.sessionAlertId) context.alert_id = st.sessionAlertId;
    else if (st.useContext && ctx.alert_id) context.alert_id = ctx.alert_id;
    try {
      const res = await C.apiFetch('/api/v1/agent/chat', { method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ message: text, session_id: st.sessionId, context, agent: st.profile.profile }) });
      if (!res) throw new Error('mất phiên đăng nhập');
      const body = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(errText(res, body));
      st.sessionId = body.session_id;
      st.pendingHandoff = null; st.savedFrom = null;
      st.sessionAlertId = (body.task && body.task.alert_id) || (body.analysis && body.analysis.alert_id) || st.sessionAlertId || null;
      chatBox().dataset.session = st.sessionId;
      renderCtx();
      wait.className = 'agent-msg assistant';
      wait.innerHTML = resultHtml(body);
      const hb = wait.querySelector('[data-handoff]');
      if (hb) hb.onclick = () => sendHandoff(body, hb);
      wireTriageReview(wait, body);
      wireL2Report(wait, body);
      wireFollowUps(wait);
    } catch (err) {
      wait.className = 'agent-msg assistant error';
      wait.innerHTML = 'Không trả lời được: ' + esc(err.message);
    } finally {
      st.busy = false; document.getElementById('agent-send').disabled = false;
      document.getElementById('agent-body').scrollTop = 1e9;
    }
  }

  async function sendHandoff(out, btn) {
    const note = window.prompt('Ghi chú cho người nhận (tuỳ chọn):', '');
    if (note === null) return;
    btn.disabled = true;
    const res = await C.apiFetch('/api/v1/agent/handoffs', { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ session_id: out.session_id, message_id: out.message_id, note }) });
    const body = res ? await res.json().catch(() => ({})) : {};
    if (res && res.status === 201) { btn.textContent = 'Đã gửi bàn giao'; }
    // only the duplicate-message 409 means "already sent"; every other 409 is a refusal the analyst must see
    else if (res && res.status === 409 && String(body.detail || '').includes('đã được gửi bàn giao')) { btn.textContent = 'Đã gửi trước đó'; }
    else { btn.disabled = false; alert('Không gửi được bàn giao: ' + (res ? errText(res, body) : 'mất phiên')); }
  }

  async function loadHandoffs() {
    const body = auxBox();
    body.innerHTML = '<div class="agent-empty">Đang tải…</div>';
    const res = await C.apiFetch('/api/v1/agent/handoffs');
    if (!res || !res.ok) { body.innerHTML = '<div class="agent-empty">Không tải được bàn giao.</div>'; return; }
    const data = await res.json();
    const open = (data.inbox || []).filter(h => h.status === 'OPEN').length;
    const cnt = document.getElementById('agent-inbox-count'); if (cnt) cnt.textContent = open ? String(open) : '';
    const row = (h, inbox) => `<div class="agent-ho" data-s="${esc(h.status)}"><div><b>${esc(h.title)}</b></div>
      <div class="action-note">${esc(h.kind)} · từ ${esc(h.created_by)} (${esc(h.from_profile)}) → ${esc(h.to_profile)} · ${esc(C.relTime(Date.parse(h.created_at)))} · <b>${esc(h.status)}</b>${h.decided_by ? ' bởi ' + esc(h.decided_by) : ''}</div>
      <details><summary>Nội dung</summary><pre class="agent-pre">${esc(JSON.stringify(h.payload, null, 2))}</pre></details>
      ${inbox && h.status === 'OPEN' ? `<div class="agent-ho-act"><button type="button" class="btn btn-sm btn-primary" data-d="ACCEPTED" data-id="${esc(h.id)}">Nhận xử lý</button>
        <button type="button" class="btn btn-sm" data-d="RETURNED" data-id="${esc(h.id)}">Trả lại</button></div>` : ''}
      ${inbox && h.status === 'ACCEPTED' && h.to_profile === 'soc_l2' && h.alert_id ? `<div class="agent-ho-act"><button type="button" class="btn btn-sm btn-primary" data-continue="${esc(h.id)}">Tiếp tục điều tra</button></div>` : ''}</div>`;
    body.innerHTML = `<h4 class="agent-h">Gửi đến tôi (${(data.inbox || []).length})</h4>${(data.inbox || []).map(h => row(h, true)).join('') || '<div class="agent-empty">Không có.</div>'}
      <h4 class="agent-h">Tôi đã gửi (${(data.sent || []).length})</h4>${(data.sent || []).map(h => row(h, false)).join('') || '<div class="agent-empty">Không có.</div>'}`;
    body.querySelectorAll('[data-continue]').forEach(b => b.onclick = () => {
      st.pendingHandoff = b.dataset.continue;
      st.sessionId = null; st.sessionAlertId = null;
      const chat = chatBox(); chat.innerHTML = ''; delete chat.dataset.session;
      st.tab = 'chat';
      render();
      document.getElementById('agent-input').focus();
    });
    body.querySelectorAll('[data-d]').forEach(b => b.onclick = async () => {
      const note = window.prompt(b.dataset.d === 'ACCEPTED' ? 'Ghi chú nhận xử lý (ít nhất 10 ký tự):' : 'Lý do trả lại (ít nhất 10 ký tự):', '');
      if (note === null) return;
      if (note.trim().length < 10) { alert('Ghi chú quá ngắn.'); return; }
      const r = await C.apiFetch(`/api/v1/agent/handoffs/${encodeURIComponent(b.dataset.id)}/decision`, { method: 'POST',
        headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ decision: b.dataset.d, note }) });
      const rb = r ? await r.json().catch(() => ({})) : {};
      if (!r || !r.ok) alert('Không ghi được quyết định: ' + (r ? errText(r, rb) : 'mất phiên'));
      loadHandoffs();
    });
  }

  async function loadHistory() {
    const body = auxBox();
    const res = await C.apiFetch('/api/v1/agent/sessions');
    if (!res || !res.ok) { body.innerHTML = '<div class="agent-empty">Không tải được lịch sử.</div>'; return; }
    const data = await res.json();
    const items = (data.sessions || []).filter(s => s.profile === st.profile.profile);
    body.innerHTML = `<button type="button" class="btn btn-sm" id="agent-new">+ Cuộc trò chuyện mới</button>` + (items.map(s => `
      <button type="button" class="agent-sess" data-id="${esc(s.session_id)}"><b>${esc(s.title || '(không tiêu đề)')}</b>
      <span class="action-note">${esc(C.relTime(Date.parse(s.updated_at)))}${s.alert_id ? ' · alert ' + esc(s.alert_id) : ''}</span></button>`).join('')
      || '<div class="agent-empty">Chưa có cuộc trò chuyện.</div>');
    body.querySelector('#agent-new').onclick = () => {
      st.sessionId = null;
      st.sessionAlertId = null;
      st.tab = 'chat';
      chatBox().innerHTML = '';
      delete chatBox().dataset.session;
      render();
    };
    body.querySelectorAll('.agent-sess').forEach(b => b.onclick = () => openSession(b.dataset.id));
  }

  async function openSession(id) {
    const res = await C.apiFetch('/api/v1/agent/sessions/' + encodeURIComponent(id));
    if (!res || !res.ok) return;
    const s = await res.json();
    st.sessionId = s.session_id;
    st.sessionAlertId = s.alert_id || null;
    st.tab = 'chat';
    // G-3: a reopened L2 session shows the reports already saved for its results (refresh / re-login)
    const saved = {};
    if (st.profile && st.profile.profile === 'soc_l2' && s.alert_id) {
      const rr = await C.apiFetch('/api/v1/agent/investigation-reports?alert_id=' + encodeURIComponent(s.alert_id));
      const rb = rr && rr.ok ? await rr.json().catch(() => ({})) : {};
      (rb.reports || []).forEach(r => { if (r.source && r.source.message_id) saved[r.source.message_id] = r; });
    }
    const body = chatBox();
    body.innerHTML = ''; body.dataset.session = s.session_id;
    render();
    (s.messages || []).forEach(m => {
      if (m.role === 'user') { bubble('user', esc(m.content)); return; }
      const r = m.result || {};
      const out = { answer: m.content, analysis: r.analysis, tool_calls: r.tool_calls, guards: r.guards,
        ai: r.ai, evidence: r.evidence || {}, handoff_draft: r.handoff_draft || null, triage_review: m.triage_review,
        task: r.task || {}, l2_report: saved[m.message_id] || null,
        session_id: s.session_id, message_id: m.message_id };
      const node = bubble('assistant', resultHtml(out));
      const hb = node.querySelector('[data-handoff]');
      if (hb) hb.onclick = () => sendHandoff(out, hb);
      wireTriageReview(node, out);
      wireL2Report(node, out);
    });
  }

  /* INV-01 (owner 2026-12-02: "L2 only has Approve and Add note — how do I investigate further?"). The investigation
     tools live in the role agent (read-only, permission-checked by the server); the Actions panel starts them on the
     alert being investigated. A different alert starts a new conversation bound to it. */
  window.socAgentAsk = function(question, alertId, needProfile) {
    if (!st.profile || !question || st.busy) return false;
    // INV-02: an L2 investigation button never falls through to another role's agent (admin in the L2 workspace)
    if (needProfile && st.profile.profile !== needProfile) return 'WRONG_PROFILE';
    if (alertId && st.sessionAlertId !== alertId) {
      st.sessionId = null; st.pendingHandoff = null;
      const chat = chatBox(); chat.innerHTML = ''; delete chat.dataset.session;
    }
    if (alertId) st.sessionAlertId = alertId;
    st.useContext = true; st.tab = 'chat';
    render(); toggle(true);
    document.getElementById('agent-input').value = String(question).slice(0, 2000);
    send();
    return true;
  };

  mount();
  loadProfile();
  C.onWorkspaceChange(() => loadProfile());
  /* AGENT-CTX-01 (owner 2026-12-08): after one question the panel stayed bound to the first alert, so picking another
     alert in the queue/investigation list still asked (and handed off) about the old one. Picking a different alert
     now puts the current conversation away (it stays in Lịch sử) and starts a new one for the picked alert. Not while
     an answer is pending, a handoff is being continued, or the analyst turned the alert context off. */
  function followPickedAlert() {
    if (!st.profile) return;
    const alertsAllowed = st.profile.context_policy && st.profile.context_policy.alerts;
    const picked = (alertsAllowed && C.getContext().alert_id) || null;
    if (picked === st.lastPicked) return;
    st.lastPicked = picked;
    if (!picked || !st.sessionId || st.busy || st.pendingHandoff || !st.useContext) return;
    if (st.sessionAlertId === picked) return;
    st.savedFrom = st.sessionAlertId;
    st.sessionId = null; st.sessionAlertId = null;
    const chat = chatBox(); chat.innerHTML = ''; delete chat.dataset.session;
    if (st.tab === 'chat') renderWelcome();
  }
  window.socAgentFollowAlert = () => { followPickedAlert(); renderCtx(); };

  /* ASK-AGENT-01 (ADR-73): "Hỏi trợ lý về alert này" opens the panel bound to that alert and waits for the analyst's
     own question. A conversation about another alert is put away (kept in Lịch sử); one about this alert continues. */
  window.socAgentFocus = function(alertId) {
    if (!st.profile) return 'NO_AGENT';
    if (!(st.profile.context_policy && st.profile.context_policy.alerts)) return 'NO_ALERT_CONTEXT';
    if (st.busy) return 'BUSY';
    if (st.pendingHandoff || (st.sessionId && st.sessionAlertId !== alertId)) {
      if (st.sessionId) st.savedFrom = st.sessionAlertId;
      st.sessionId = null; st.sessionAlertId = null; st.pendingHandoff = null;
      const chat = chatBox(); chat.innerHTML = ''; delete chat.dataset.session;
    }
    st.lastPicked = alertId; st.useContext = true; st.tab = 'chat';
    render(); toggle(true);
    const input = document.getElementById('agent-input');
    if (input) input.focus();  // the context line above the input names the alert
    return true;
  };

  C.onViewChange(() => { followPickedAlert(); renderCtx(); });
})();
