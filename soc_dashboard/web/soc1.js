/* soc_dashboard/web/soc1.js — SOC console logic (split from soc1.html, MAINT-01). */
(function() {
  'use strict';

  /* STATE MANAGEMENT */
  const appState = {
    currentView: 'soc-overview',
    theme: localStorage.getItem('soc_theme') || 'dark',
    recommendations: [],
    selectedRecId: null,
    sevFilter: 'ALL',
    statusFilter: 'ALL',
    modeFilter: 'ALL',
    searchQuery: '',
    integrations: [],
    users: [],
    roles: [],
    ws: null,
  };

  const $ = (id) => document.getElementById(id);
  const esc = (s) => (s == null ? '' : String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;'));
  // Mission 4N.32: đối số cho handler inline on*="...". esc() KHÔNG đủ vì trình duyệt giải mã entity của thuộc tính
  // trước khi chạy JS ('&#39;' -> "'"), cho phép phá chuỗi. jsArg tạo literal JSON rồi mới HTML-escape.
  const jsArg = (s) => esc(JSON.stringify(s == null ? '' : String(s)));
  // TIME-03 (F-075): one time zone per screen. Displayed times are in the analyst's local zone (UTC+7 for the SOC);
  // UTC is only shown in tooltips (fmtUtc / tsSpan).
  const fmtUtc = (ts) => {
    if (!ts) return '–';
    try {
      const d = new Date(ts);
      return isNaN(d.getTime()) ? ts : d.toISOString().replace('T', ' ').substring(0, 19) + 'Z';
    } catch(e) { return ts; }
  };
  const fmtTs = (ts) => {
    if (!ts) return '–';
    try {
      const d = new Date(ts);
      if (isNaN(d.getTime())) return ts;
      const p = (n) => String(n).padStart(2, '0');
      return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
    } catch(e) { return ts; }
  };
  const tsSpan = (ts) => ts ? `<span title="UTC ${esc(fmtUtc(ts))}">${esc(fmtTs(ts))}</span>` : '–';

  /* SIMULATOR DRAWER TOGGLE */
  window.toggleSimDrawer = function() {
    const el = $('sim-drawer');
    if (el) el.classList.toggle('open');
  };

  /* TAB-01: one session per browser tab. A tab without its own sign-in goes to the login form (fresh=1 skips the
     automatic redirect that a valid shared cookie would trigger), so admin / L1 / L2 can work side by side. */
  if (!sessionStorage.getItem('soc_token') && !new URLSearchParams(window.location.search).get('token')) {
    window.location.replace('/login?fresh=1&next=' + encodeURIComponent(window.location.pathname + window.location.hash));
    return;
  }
  window.socTabLogout = async function(ev) {
    if (ev) ev.preventDefault();
    try {
      await fetch('/api/v1/auth/logout', { method: 'POST', credentials: 'same-origin',
        headers: { 'Authorization': 'Bearer ' + (sessionStorage.getItem('soc_token') || '') } });
    } catch (_) {}
    ['soc_token', 'soc_user', 'soc_roles', 'soc_permissions', 'soc_active_workspace'].forEach(k => sessionStorage.removeItem(k));
    window.location.href = '/login?fresh=1';
  };

  /* AUTHENTICATION HELPERS */
  function getToken() {
    const params = new URLSearchParams(window.location.search);
    const urlToken = params.get('token');
    if (urlToken) {
      // Token trên URL lộ qua history/log/Referer: đổi ngay thành cookie HttpOnly phía server và quay về URL sạch,
      // không lưu vào localStorage (Mission 4N.32).
      params.delete('token');
      const cleanNext = window.location.pathname + (params.toString() ? '?' + params.toString() : '') + window.location.hash;
      window.location.replace('/api/v1/auth/sso-exchange?token=' + encodeURIComponent(urlToken) +
        '&next=' + encodeURIComponent(cleanNext));
      return null;
    }
    // TAB-01: the identity of THIS tab (sessionStorage). Never fall back to the shared cookie: another tab may have
    // signed in as a different account since, and this tab would silently act with that identity.
    return sessionStorage.getItem('soc_token') || '';
  }

  async function apiFetch(path, opts = {}) {
    const token = getToken();
    opts.headers = opts.headers || {};
    if (token && !opts.headers['Authorization']) {
      opts.headers['Authorization'] = `Bearer ${token}`;
    }
    opts.credentials = 'same-origin';
    const res = await fetch(path, opts);
    if (res.status === 401) {
      sessionStorage.removeItem('soc_token');
      window.location.href = `/login?fresh=1&next=${encodeURIComponent(window.location.pathname)}`;
      return null;
    }
    return res;
  }

  /* ======================================================================
     MISSION 4N.6: ENTERPRISE ROLE WORKSPACE ARCHITECTURE
     ====================================================================== */
  const WORKSPACE_DEFINITIONS = {
    developer: {
      name: "SOAR Developer",
      roleCode: "SOAR_DEVELOPER",
      badgeClass: "developer",
      defaultView: "dev-overview",
      sections: [
        {
          title: "ENGINEERING OVERVIEW",
          items: [
            { id: "dev-overview", label: "Engineering Overview", icon: `<rect width="7" height="9" x="3" y="3" rx="1"/><rect width="7" height="5" x="14" y="3" rx="1"/><rect width="7" height="9" x="14" y="12" rx="1"/><rect width="7" height="5" x="3" y="16" rx="1"/>` },
            { id: "workflow-designer", label: "Workflow Designer & Registry", icon: `<path d="m22 2-7 20-4-9-9-4Z"/>` },
          ]
        },
        {
          title: "AI & RETRIEVAL ENGINEERING",
          items: [
            { id: "hybrid-rag-intel", label: "Hybrid RAG Configuration", icon: `<path d="M12 2v4"/><path d="m4.93 4.93 2.83 2.83"/><path d="M2 12h4"/><path d="m4.93 19.07 2.83-2.83"/><circle cx="12" cy="12" r="3"/>` },
            { id: "ai-analyst", label: "AI Analyst Architecture", icon: `<rect width="18" height="18" x="3" y="3" rx="2"/><path d="M9 3v18"/><path d="m14 9 3 3-3 3"/>` },
          ]
        },
        {
          title: "KNOWLEDGE ENGINEERING",
          items: [
            { id: "knowledge-ingest", label: "Knowledge Ingestion & Sources", icon: `<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" x2="12" y1="3" y2="15"/>` },
            { id: "skg-browser", label: "Curated SKG (Neo4j)", icon: `<circle cx="18" cy="5" r="3"/><circle cx="6" cy="12" r="3"/><circle cx="18" cy="19" r="3"/><line x1="8.59" x2="15.42" y1="13.51" y2="17.49"/><line x1="15.41" x2="8.59" y1="6.51" y2="10.49"/>` },
          ]
        },
        {
          title: "PLAYBOOK ENGINEERING",
          items: [
            { id: "playbook-dev", label: "Playbook Development & Release", icon: `<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/>` },
            { id: "audit-activity", label: "Engineering Audit", icon: `<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" x2="8" y1="13" y2="13"/>` },
          ]
        }
      ]
    },
    admin: {
      name: "SOAR Administrator",
      roleCode: "SOAR_ADMINISTRATOR",
      badgeClass: "admin",
      defaultView: "admin-overview",
      sections: [
        {
          title: "OPERATIONS GOVERNANCE",
          items: [
            { id: "admin-overview", label: "Operations Overview", icon: `<rect width="7" height="9" x="3" y="3" rx="1"/><rect width="7" height="5" x="14" y="3" rx="1"/><rect width="7" height="9" x="14" y="12" rx="1"/><rect width="7" height="5" x="3" y="16" rx="1"/>` },
            { id: "playbook-governance", label: "Playbook Activation & Scope", icon: `<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/>` },
            { id: "integration-health", label: "Integration Health", icon: `<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>` },
            { id: "ai-usage", label: "AI Usage & Cost", icon: `<path d="M3 3v18h18"/><path d="M7 15l4-4 3 3 5-6"/>` },
          ]
        },
        {
          title: "IDENTITY & GOVERNANCE",
          items: [
            { id: "system-admin", label: "User Management & IAM", icon: `<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>` },
            { id: "audit-activity", label: "System Audit Logs", icon: `<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" x2="8" y1="13" y2="13"/>` },
          ]
        }
      ]
    },
    soc_l2: {
      name: "Senior SOC Analyst (L2)",
      roleCode: "SENIOR_SOC_ANALYST",
      badgeClass: "soc-l2",
      defaultView: "soc-overview",
      sections: [
        {
          title: "SOC SENIOR OPERATIONS",
          items: [
            { id: "soc-overview", label: "SOC Overview", icon: `<rect width="7" height="9" x="3" y="3" rx="1"/><rect width="7" height="5" x="14" y="3" rx="1"/><rect width="7" height="9" x="14" y="12" rx="1"/><rect width="7" height="5" x="3" y="16" rx="1"/>` },
            { id: "alert-queue", label: "Alert Queue", icon: `<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><line x1="12" x2="12" y1="9" y2="13"/><line x1="12" x2="12.01" y1="17" y2="17"/>`, countId: "nav-count-alerts" },
            { id: "alert-investigation", label: "Investigation Workspace", icon: `<circle cx="11" cy="11" r="8"/><line x1="21" x2="16.65" y1="21" y2="16.65"/><path d="m11 8-3 3 3 3"/>` },
            { id: "incidents", label: "Incidents & Attack Chains", icon: `<path d="M12 2 2 7l10 5 10-5-10-5z"/><path d="m2 17 10 5 10-5"/><path d="m2 12 10 5 10-5"/>` },
            { id: "case-management", label: "Incident Cases", icon: `<rect width="20" height="14" x="2" y="7" rx="2" ry="2"/><path d="M16 21V5a2 2 0 0 0-2-2h-4a2 2 0 0 0-2 2v16"/>`, countId: "nav-count-cases" },
          ]
        },
        {
          title: "INTELLIGENCE & GRAPH",
          items: [
            { id: "hybrid-rag-intel", label: "Hybrid RAG Intelligence", icon: `<path d="M12 2v4"/><path d="m4.93 4.93 2.83 2.83"/><path d="M2 12h4"/><path d="m4.93 19.07 2.83-2.83"/><circle cx="12" cy="12" r="3"/>` },
            { id: "osg-graph", label: "Operational Graph (OSG)", icon: `<circle cx="12" cy="12" r="10"/><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"/><path d="M2 12h20"/>` },
          ]
        },
        {
          title: "RESPONSE & APPROVAL",
          items: [
            { id: "response-approval", label: "Response Approvals", icon: `<path d="m9 11 3 3L22 4"/><path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"/>`, countId: "nav-count-approvals" },
            { id: "audit-activity", label: "Audit & Activity", icon: `<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" x2="8" y1="13" y2="13"/>` },
          ]
        }
      ]
    },
    soc_l1: {
      name: "SOC Analyst L1",
      roleCode: "SOC_ANALYST_L1",
      badgeClass: "soc-l1",
      defaultView: "my-dashboard",
      sections: [
        {
          title: "MY TRIAGE WORKSPACE",
          items: [
            { id: "my-dashboard", label: "My SOC Dashboard", icon: `<rect width="7" height="9" x="3" y="3" rx="1"/><rect width="7" height="5" x="14" y="3" rx="1"/><rect width="7" height="9" x="14" y="12" rx="1"/><rect width="7" height="5" x="3" y="16" rx="1"/>` },
            { id: "alert-queue", label: "Triage Alert Queue", icon: `<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><line x1="12" x2="12" y1="9" y2="13"/><line x1="12" x2="12.01" y1="17" y2="17"/>`, countId: "nav-count-alerts" },
            { id: "alert-investigation", label: "Alert Investigation", icon: `<circle cx="11" cy="11" r="8"/><line x1="21" x2="16.65" y1="21" y2="16.65"/><path d="m11 8-3 3 3 3"/>` },
            { id: "incidents", label: "Incidents & Attack Chains", icon: `<path d="M12 2 2 7l10 5 10-5-10-5z"/><path d="m2 17 10 5 10-5"/><path d="m2 12 10 5 10-5"/>` },
            { id: "case-management", label: "My Incidents & Cases", icon: `<rect width="20" height="14" x="2" y="7" rx="2" ry="2"/><path d="M16 21V5a2 2 0 0 0-2-2h-4a2 2 0 0 0-2 2v16"/>`, countId: "nav-count-cases" },
          ]
        },
        {
          title: "ASSISTED INTELLIGENCE",
          items: [
            { id: "hybrid-rag-intel", label: "Hybrid RAG Intelligence", icon: `<path d="M12 2v4"/><circle cx="12" cy="12" r="3"/>` },
            { id: "osg-graph", label: "Operational Graph View", icon: `<circle cx="12" cy="12" r="10"/><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"/>` },
          ]
        }
      ]
    },
    break_glass: {
      name: "Break-Glass Emergency",
      roleCode: "BREAK_GLASS_SUPERUSER",
      badgeClass: "break-glass",
      defaultView: "break-glass",
      sections: [
        {
          title: "EMERGENCY RECOVERY CONSOLE",
          items: [
            { id: "break-glass", label: "Emergency Access State", icon: `<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>` },
            { id: "integration-health", label: "System Health Diagnostics", icon: `<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>` },
            { id: "ai-usage", label: "AI Usage & Cost", icon: `<path d="M3 3v18h18"/><path d="M7 15l4-4 3 3 5-6"/>` },
            { id: "audit-activity", label: "Privileged Security Audit", icon: `<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/>` },
          ]
        }
      ]
    }
  };

  appState.activeWorkspace = 'soc_l1';
  // ROLE-WS-01: the workspaces an account may open come only from its roles (as returned by /api/v1/auth/me).
  // SUPER_ADMIN (the admin account) may open every workspace; any other account gets exactly its own. The server
  // still authorises every API call independently — hiding a workspace is navigation, not security.
  const ROLE_WORKSPACES = {
    SUPER_ADMIN: ['admin', 'soc_l2', 'soc_l1', 'developer', 'break_glass'],
    SOAR_ADMINISTRATOR: ['admin'], SOAR_DEVELOPER: ['developer'], BREAK_GLASS_SUPERUSER: ['break_glass'],
    SENIOR_SOC_ANALYST: ['soc_l2'], TIER2_SENIOR_ANALYST: ['soc_l2'],
    SOC_ANALYST_L1: ['soc_l1'], TIER1_ANALYST: ['soc_l1'],
  };
  // Least privilege: a role without a mapped workspace (or no answer from the server) opens NO workspace.
  function workspacesForRoles(roles) {
    const out = [];
    (roles || []).forEach(r => (ROLE_WORKSPACES[r] || []).forEach(w => { if (!out.includes(w)) out.push(w); }));
    return out;
  }
  appState.allowedWorkspaces = [];
  function showNoWorkspace(reason) {
    const sidebar = $('main-soc-sidebar');
    if (sidebar) sidebar.innerHTML = `<div class="nav-section-title">NO WORKSPACE</div><p style="padding:0 14px;font-size:12px;color:var(--text-muted);line-height:1.5;">${esc(reason)}</p>`;
    document.querySelectorAll('.view-container').forEach(el => el.classList.remove('active'));
    const select = $('role-workspace-select'); if (select) { select.innerHTML = '<option>No workspace</option>'; select.disabled = true; }
  }
  function allowedViews() {
    const v = new Set(['alert-investigation']);
    appState.allowedWorkspaces.forEach(k => {
      const ws = WORKSPACE_DEFINITIONS[k]; if (!ws) return;
      v.add(ws.defaultView); ws.sections.forEach(sec => sec.items.forEach(it => v.add(it.id)));
    });
    return v;
  }
  function renderWorkspaceSelect() {
    const select = $('role-workspace-select'); if (!select) return;
    select.innerHTML = appState.allowedWorkspaces.map(k => `<option value="${esc(k)}">${esc(WORKSPACE_DEFINITIONS[k].name)}</option>`).join('');
    const single = appState.allowedWorkspaces.length <= 1;
    select.disabled = single;
    select.title = single ? 'Workspace fixed by your role' : 'Switch workspace (administrator)';
  }

  window.renderSidebarForWorkspace = function(wsKey) {
    const ws = WORKSPACE_DEFINITIONS[wsKey] || WORKSPACE_DEFINITIONS['soc_l2'];
    const sidebar = $('main-soc-sidebar');
    if (!sidebar) return;

    let html = '';
    ws.sections.forEach(sec => {
      html += `<div class="nav-section-title">${esc(sec.title)}</div>`;
      sec.items.forEach(item => {
        const countSpan = item.countId ? `<span class="nav-count" id="${item.countId}">0</span>` : '';
        html += `
          <a class="nav-item ${item.id === appState.currentView ? 'active' : ''}" data-view="${item.id}">
            <svg class="soc-icon" viewBox="0 0 24 24">${item.icon}</svg>
            <span>${esc(item.label)}</span>
            ${countSpan}
          </a>
        `;
      });
    });
    sidebar.innerHTML = html;

    sidebar.querySelectorAll('.nav-item').forEach(item => {
      item.addEventListener('click', () => switchView(item.dataset.view));
    });
  };

  window.switchRoleWorkspace = function(wsKey) {
    if (!appState.allowedWorkspaces.length) { showNoWorkspace('Your account has no role with a console workspace. Ask the administrator to assign one.'); return; }
    if (!WORKSPACE_DEFINITIONS[wsKey] || !appState.allowedWorkspaces.includes(wsKey)) wsKey = appState.allowedWorkspaces[0];
    appState.activeWorkspace = wsKey;
    try { sessionStorage.setItem('soc_active_workspace', wsKey); } catch(e){}
    document.dispatchEvent(new CustomEvent('soc:workspace', { detail: wsKey }));  // ADR-48 agent panel
    const select = $('role-workspace-select');
    if (select && select.value !== wsKey) select.value = wsKey;

    renderSidebarForWorkspace(wsKey);
    const defView = WORKSPACE_DEFINITIONS[wsKey].defaultView;
    switchView(defView);

    if (wsKey === 'developer') loadDeveloperEngineeringData();
    else if (wsKey === 'admin') loadAdminGovernanceData();
    else if (wsKey === 'break_glass') loadBreakGlassStatus();
    else loadAllData();
  };

  window.initWorkspaceNavigation = async function() {
    let activeWs = 'soc_l1';
    let resolvedRoles = null;
    try {
      const res = await apiFetch('/api/v1/auth/me');
      if (res && res.ok) {
        const data = await res.json();
        if (data.user) {
          sessionStorage.setItem('soc_user', JSON.stringify(data.user));
          const roles = (data.user.roles || []).map(r => typeof r === 'string' ? r : (r.name || ''));
          sessionStorage.setItem('soc_roles', JSON.stringify(roles));
          sessionStorage.setItem('soc_permissions', JSON.stringify(data.permissions || []));
          initUserBadge();
          resolvedRoles = roles;
        }
      }
    } catch(e) {
      console.warn('Unable to resolve /api/v1/auth/me:', e);
    }
    // Without a server answer there is no workspace at all (least privilege); the API still decides every call.
    appState.allowedWorkspaces = resolvedRoles ? workspacesForRoles(resolvedRoles) : [];
    if (!appState.allowedWorkspaces.length) {
      showNoWorkspace(resolvedRoles ? 'Your account has no role with a console workspace. Ask the administrator to assign one.'
                                    : 'Could not verify your session with the server. Reload or sign in again.');
      return;
    }
    activeWs = appState.allowedWorkspaces[0];
    renderWorkspaceSelect();
    const perms = (() => { try { return JSON.parse(sessionStorage.getItem('soc_permissions') || '[]'); } catch (_) { return []; } })();
    const simBtn = $('btn-toggle-sim'); if (simBtn) simBtn.hidden = !perms.includes('telemetry.replay');  // POST /alerts/simulate

    try {
      const urlParams = new URLSearchParams(window.location.search);
      const qWs = urlParams.get('workspace');
      const savedWs = sessionStorage.getItem('soc_active_workspace');
      if (qWs && appState.allowedWorkspaces.includes(qWs)) activeWs = qWs;
      else if (savedWs && appState.allowedWorkspaces.includes(savedWs)) activeWs = savedWs;
    } catch(e){}

    switchRoleWorkspace(activeWs);

    try {
      const urlParams = new URLSearchParams(window.location.search);
      const qView = urlParams.get('view');
      if (qView) {
        switchView(qView);
      }
    } catch(e){}
  };

  /* VIEW SWITCHING */
  window.switchView = function(viewId) {
    if (!appState.allowedWorkspaces.length) return;
    if (!allowedViews().has(viewId)) {                 // not part of any workspace this account may open
      const ws = WORKSPACE_DEFINITIONS[appState.activeWorkspace];
      if (!ws || viewId === ws.defaultView) return;
      viewId = ws.defaultView;
    }
    document.querySelectorAll('.soc-sidebar .nav-item').forEach(el => {
      el.classList.toggle('active', el.dataset.view === viewId);
    });
    document.querySelectorAll('.view-container').forEach(el => {
      el.classList.toggle('active', el.id === `view-${viewId}`);
    });
    appState.currentView = viewId;
    document.dispatchEvent(new CustomEvent('soc:view', { detail: viewId }));  // ADR-48 agent panel

    if (viewId === 'alert-queue') renderQueueTable();
    else if (viewId === 'alert-investigation') renderInvestigationWorkspace();
    else if (viewId === 'case-management') renderCasesView();
    else if (viewId === 'osg-graph') loadAndRenderOsg();
    else if (viewId === 'response-approval') loadApprovals();
    else if (viewId === 'audit-activity') loadAuditLogs();
    else if (viewId === 'integration-health') loadIntegrations();
    else if (viewId === 'ai-usage') loadAiUsage();
    else if (viewId === 'incidents') loadIncidents();
    else if (viewId === 'system-admin') loadAdminData();
    else if (viewId === 'skg-browser') renderSkgView();
    else if (viewId === 'playbook-dev' || viewId === 'playbook-governance') loadGovernancePlaybooks();
    else if (viewId === 'knowledge-ingest') loadKnowledgeSources();
    else if (viewId === 'break-glass') loadBreakGlassStatus();
    else if (viewId === 'my-dashboard') renderMyDashboard();
  };

  /* GOVERNANCE HANDLERS */
  window.loadGovernancePlaybooks = async function() {
    const tbody = $('admin-playbooks-tbody');
    try {
      const res = await apiFetch('/api/v1/governance/playbooks');
      if (!res) {
        if (tbody) tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;color:var(--sev-critical);padding:14px;">Network Error: Failed to reach Playbook Governance API. <button class="btn-top" onclick="loadGovernancePlaybooks()" style="margin-left:8px;">Retry</button></td></tr>';
        return;
      }
      if (res.status === 403) {
        if (tbody) tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;color:var(--sev-critical);padding:14px;">Access Denied: Missing <code>playbook.read</code> permission under Separation of Duties.</td></tr>';
        return;
      }
      if (res.status === 401) {
        if (tbody) tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;color:var(--status-warn);padding:14px;">Session Expired: Please re-authenticate to load governance data.</td></tr>';
        return;
      }
      if (!res.ok) {
        if (tbody) tbody.innerHTML = `<tr><td colspan="7" style="text-align:center;color:var(--sev-critical);padding:14px;">API Error (${res.status}): Failed to query playbook registry. <button class="btn-top" onclick="loadGovernancePlaybooks()" style="margin-left:8px;">Retry</button></td></tr>`;
        return;
      }

      const data = await res.json();
      const pbs = data.playbooks || [];
      if ($('dev-kpi-playbooks')) $('dev-kpi-playbooks').textContent = pbs.length;
      if ($('admin-kpi-active-pb')) $('admin-kpi-active-pb').textContent = pbs.filter(p => p.status === 'ENABLED').length;
      if ($('admin-pb-count-total')) $('admin-pb-count-total').textContent = pbs.length;
      if ($('admin-pb-count-enabled')) $('admin-pb-count-enabled').textContent = pbs.filter(p => p.status === 'ENABLED').length;
      if ($('admin-pb-count-eligible')) $('admin-pb-count-eligible').textContent = pbs.filter(p => p.status === 'ELIGIBLE_FOR_ACTIVATION' || p.status === 'TEST_PASSED').length;
      if ($('admin-pb-count-draft')) $('admin-pb-count-draft').textContent = pbs.filter(p => p.status === 'DRAFT').length;

      // Render Dev catalog
      const devList = $('playbook-dev-catalog-list');
      if (devList) {
        devList.innerHTML = pbs.map(p => `
          <div style="padding:10px;border:1px solid var(--border-subtle);border-radius:4px;background:var(--bg-elevated);">
            <div style="display:flex;justify-content:space-between;align-items:center;">
              <strong>${esc(p.playbook_id)} — ${esc(p.name)}</strong>
              <span class="badge-status" style="color:#38bdf8;">${esc(p.status)}</span>
            </div>
            <div style="margin-top:4px;color:var(--text-muted);font-size:10px;">${esc(p.description)}</div>
            <div style="margin-top:6px;font-family:var(--font-mono);font-size:10px;color:var(--text-faint);">
              Current Ver: ${esc(p.current_version || 'None')} · Total Releases: ${(p.versions || []).length}
            </div>
          </div>
        `).join('') || '<div style="color:var(--text-muted);">No playbooks found.</div>';
      }

      // Render Admin table with full governance columns
      if (tbody) {
        if (!pbs.length) {
          tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;color:var(--text-muted);padding:18px;">No playbooks provisioned in governance registry.</td></tr>';
          return;
        }

        tbody.innerHTML = pbs.map(p => {
          const isEnabled = p.status === 'ENABLED';
          const isEligible = p.status === 'ELIGIBLE_FOR_ACTIVATION' || p.status === 'TEST_PASSED';
          const isDraft = p.status === 'DRAFT';
          const activeVer = p.active_version || p.current_version || 'unknown';  // never invent a version
          // Never display a placeholder digest as if it were the manifest hash.
          const fullHash = p.active_sha256 || p.current_sha256 || '';
          const hashShort = fullHash ? fullHash.substring(0, 10) + '...' : 'not recorded';
          const statusColor = isEnabled ? 'var(--status-ok)' : (isEligible ? 'var(--status-warn)' : '#38bdf8');

          return `
            <tr>
              <td><code>${esc(p.playbook_id)}</code></td>
              <td>
                <strong>${esc(p.name)}</strong>
                <div style="font-size:10px;color:var(--text-muted);margin-top:2px;">${esc(p.description || '')}</div>
              </td>
              <td><code>v${esc(activeVer)}</code></td>
              <td>
                <span style="font-family:var(--font-mono);font-size:10px;color:var(--text-secondary);cursor:pointer;" title="Click to copy SHA-256 digest" onclick="copyToClipboard(${jsArg(fullHash)})">
                  ${esc(hashShort)}
                </span>
              </td>
              <td><span class="badge-status" style="color:${statusColor};border:1px solid currentColor;padding:2px 6px;border-radius:3px;">${esc(p.status)}</span></td>
              <td><span class="badge-status" style="color:${p.security_classification === 'RESTRICTED' ? 'var(--sev-high)' : 'var(--status-ok)'}">${esc(p.security_classification || 'STANDARD')}</span></td>
              <td>
                <div style="display:flex;gap:6px;">
                  ${isEnabled
                    ? `<button class="btn-top" style="color:var(--sev-critical);border-color:var(--sev-critical);font-size:10px;padding:2px 8px;" onclick="handleDisablePlaybook(${jsArg(p.playbook_id)})">Disable</button>`
                    : `<button class="btn-top btn-primary-soc" style="font-size:10px;padding:2px 8px;" onclick="handleActivatePlaybook(${jsArg(p.playbook_id)}, ${jsArg(p.current_version || '')})">Activate</button>`
                  }
                  ${(p.versions && p.versions.length > 1) ? `<button class="btn-top" style="font-size:10px;padding:2px 8px;color:var(--text-muted);" onclick="handleRollbackPlaybook(${jsArg(p.playbook_id)})">Rollback</button>` : ''}
                </div>
              </td>
            </tr>
          `;
        }).join('');
      }
    } catch(err) {
      console.error("Error loading governance playbooks:", err);
      if (tbody) tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;color:var(--sev-critical);padding:14px;">Internal Error: Failed to render playbooks table.</td></tr>';
    }
  };

  window.handlePlaybookDraft = async function(e) {
    e.preventDefault();
    const pid = $('pb-input-id').value.trim();
    const pver = $('pb-input-ver').value.trim();
    const pname = $('pb-input-name').value.trim();
    const pyaml = $('pb-input-yaml').value;
    const statusEl = $('pb-dev-status');

    statusEl.textContent = 'Saving draft...';
    const res = await apiFetch('/api/v1/governance/playbooks/draft', {
      method: 'POST',
      body: JSON.stringify({ playbook_id: pid, version: pver, name: pname, content_yaml: pyaml })
    });
    if (res && res.ok) {
      statusEl.textContent = `Draft ${pid}:${pver} saved successfully.`;
      loadGovernancePlaybooks();
    } else {
      const err = res ? (await res.json()).detail : 'Failed to save draft.';
      statusEl.textContent = `Error: ${err}`;
    }
  };

  window.handleTestPlaybook = async function() {
    const pid = $('pb-input-id').value.trim();
    const pver = $('pb-input-ver').value.trim();
    const statusEl = $('pb-dev-status');
    statusEl.textContent = 'Running test in sandbox...';
    const res = await apiFetch(`/api/v1/governance/playbooks/${encodeURIComponent(pid)}/test`, {
      method: 'POST',
      body: JSON.stringify({ version: pver })
    });
    if (res && res.ok) {
      statusEl.textContent = `Test PASSED for ${pid}:${pver}. Eligible for publish.`;
      loadGovernancePlaybooks();
    } else {
      statusEl.textContent = 'Test execution failed.';
    }
  };

  window.handlePublishPlaybook = async function() {
    const pid = $('pb-input-id').value.trim();
    const pver = $('pb-input-ver').value.trim();
    const statusEl = $('pb-dev-status');
    statusEl.textContent = 'Publishing immutable version...';
    const res = await apiFetch(`/api/v1/governance/playbooks/${encodeURIComponent(pid)}/publish`, {
      method: 'POST',
      body: JSON.stringify({ version: pver })
    });
    if (res && res.ok) {
      statusEl.textContent = `Version ${pid}:${pver} PUBLISHED. Hash generated and locked.`;
      loadGovernancePlaybooks();
    } else {
      const err = res ? (await res.json()).detail : 'Publish failed.';
      statusEl.textContent = `Error: ${err}`;
    }
  };

  window.handleActivatePlaybook = async function(pid, pver) {
    if (!pver) { alert('Activation unavailable: no recorded version for this playbook.'); return; }
    const res = await apiFetch(`/api/v1/governance/playbooks/${encodeURIComponent(pid)}/activate`, {
      method: 'POST',
      body: JSON.stringify({ version: pver, reason: 'Administrator UI activation' })
    });
    if (res && res.ok) {
      loadGovernancePlaybooks();
    } else {
      let err = 'Activation failed (no response).';
      if (res) { try { err = (await res.json()).detail || `HTTP ${res.status}`; } catch (_) { err = `HTTP ${res.status}`; } }
      alert(`Activation denied: ${err}`);
    }
  };

  window.handleDisablePlaybook = async function(pid) {
    const res = await apiFetch(`/api/v1/governance/playbooks/${encodeURIComponent(pid)}/disable`, {
      method: 'POST',
      body: JSON.stringify({ reason: 'Administrator UI deactivation' })
    });
    if (res && res.ok) {
      loadGovernancePlaybooks();
    }
  };

  window.loadKnowledgeSources = async function() {
    try {
      const res = await apiFetch('/api/v1/governance/knowledge/sources');
      if (!res || !res.ok) return;
      const data = await res.json();
      const sources = data.sources || [];
      $('dev-kpi-sources').textContent = sources.length;

      const list = $('knowledge-releases-list');
      if (list) {
        list.innerHTML = sources.map(s => `
          <div style="padding:10px;border:1px solid var(--border-subtle);border-radius:4px;background:var(--bg-elevated);">
            <div style="display:flex;justify-content:space-between;align-items:center;">
              <strong>${esc(s.name)}</strong>
              <span class="badge-status" style="color:#10b981;">${esc(s.status)}</span>
            </div>
            <div style="margin-top:4px;color:var(--text-muted);">${esc(s.source_type)} · ${esc(s.url_or_path)}</div>
            <div style="margin-top:6px;font-family:var(--font-mono);font-size:10px;color:#38bdf8;">
              Active Hash: ${esc(s.active_hash || s.last_hash || 'SHA-256 Verified')}
            </div>
          </div>
        `).join('') || '<div style="color:var(--text-muted);">No knowledge sources registered.</div>';
      }
    } catch(err) {
      console.error("Error loading knowledge sources:", err);
    }
  };

  window.handleImportKnowledge = async function(e) {
    e.preventDefault();
    const name = $('kng-source-name').value.trim();
    const type = $('kng-source-type').value;
    const path = $('kng-source-path').value.trim();
    const statusEl = $('kng-import-status');
    statusEl.textContent = 'Registering & calculating SHA-256...';

    const res = await apiFetch('/api/v1/governance/knowledge/sources', {
      method: 'POST',
      body: JSON.stringify({ name: name, source_type: type, url_or_path: path })
    });
    if (res && res.ok) {
      statusEl.textContent = `Source '${name}' registered and verified.`;
      loadKnowledgeSources();
    } else {
      const err = res ? (await res.json()).detail : 'Failed to register source.';
      statusEl.textContent = `Error: ${err}`;
    }
  };

  window.loadBreakGlassStatus = async function() {
    try {
      const res = await apiFetch('/api/v1/auth/break-glass/status');
      if (!res || !res.ok) return;
      const data = await res.json();
      const banner = $('bg-active-banner');
      const panel = $('bg-activation-panel');
      if (data.active && data.session) {
        banner.style.display = 'flex';
        panel.style.display = 'none';
        $('bg-reason-display').textContent = `Active Emergency Reason: ${data.session.reason}`;
      } else {
        banner.style.display = 'none';
        panel.style.display = 'block';
      }
    } catch(err) {
      console.error("Error loading break glass status:", err);
    }
  };

  window.handleActivateBreakGlass = async function(e) {
    e.preventDefault();
    const reason = $('bg-input-reason').value.trim();
    const ticket = $('bg-input-ticket').value.trim();
    const msg = $('bg-status-msg');
    msg.textContent = 'Activating emergency privileged session...';

    const res = await apiFetch('/api/v1/auth/break-glass/activate', {
      method: 'POST',
      body: JSON.stringify({ reason: reason, ticket_ref: ticket, duration_minutes: 15 })
    });
    if (res && res.ok) {
      msg.textContent = 'Emergency privileges activated.';
      loadBreakGlassStatus();
    } else {
      const err = res ? (await res.json()).detail : 'Failed to activate break glass.';
      msg.textContent = `Error: ${err}`;
    }
  };

  window.handleRevokeBreakGlass = async function() {
    const res = await apiFetch('/api/v1/auth/break-glass/revoke', {
      method: 'POST',
      body: JSON.stringify({ reason: 'Emergency session terminated by operator.' })
    });
    if (res && res.ok) {
      loadBreakGlassStatus();
    }
  };

  function renderMyDashboard() {
    // UI-07: whole-table counts from /api/v1/overview/metrics (SQL GROUP BY), not the loaded page.
    const m = appState.metrics || {};
    const sc = m.status_counts || {};
    const sv = m.severity_counts || null;
    const set = (id, v) => { const el = $(id); if (el) el.textContent = (v == null ? '—' : Number(v).toLocaleString('en-US')); };
    set('l1-kpi-assigned', sc.ACKNOWLEDGED);
    // NEW-01: "new" = NEW alerts of today (local day, from the loaded newest page); the rest of NEW is backlog
    const newToday = (appState.recommendations || []).filter(r => effStatus(r) === 'NEW').length;
    const backlog = Math.max(0, Number(sc.NEW || 0) - newToday);
    set('l1-kpi-unassigned', sc.NEW == null ? null : newToday);
    if ($('l1-kpi-backlog')) $('l1-kpi-backlog').textContent = Number(backlog).toLocaleString('en-US');
    set('l1-kpi-cases', sc.IN_REVIEW);
    set('l1-kpi-escalations', m.pending_approvals);
    set('l1-kpi-crithigh', sv ? (Number(sv.CRITICAL || 0) + Number(sv.HIGH || 0)) : null);
    if ($('l1-kpi-crithigh-sub')) $('l1-kpi-crithigh-sub').textContent = sv ? `CRITICAL ${Number(sv.CRITICAL || 0).toLocaleString('en-US')} · HIGH ${Number(sv.HIGH || 0).toLocaleString('en-US')} · all stored` : 'Metrics unavailable';
    renderL1Panels();
  }
  /* ---- Chart primitives (inline SVG, no library; every label escaped; no data → explicit "No data") ---- */
  const SEV_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
  const SEV_FILL = { CRITICAL: 'var(--sev-critical-solid)', HIGH: 'var(--sev-high-solid)', MEDIUM: 'var(--sev-medium-solid)', LOW: 'var(--sev-low-solid)', INFO: 'var(--sev-info)' };
  const CAT_FILL = ['var(--accent-cyan)', 'var(--accent-blue)', 'var(--accent-purple)', 'var(--accent-pink)', '#14B8A6', '#94A3B8'];
  function noData(title, why) { return `<div class="no-data"><b>${esc(title)}</b><span>${esc(why)}</span></div>`; }
  function sevKey(r) { const v = String(r.severity || 'LOW').toUpperCase(); return SEV_ORDER.includes(v) ? v : 'LOW'; }
  function niceMax(v) { if (v <= 5) return 5; const p = Math.pow(10, Math.floor(Math.log10(v))); for (const k of [1, 2, 2.5, 5, 10]) if (k * p >= v) return k * p; return v; }
  function sparkline(values, color) {
    if (!values.length || values.every(v => !v)) return '';
    const w = 96, h = 28, mx = Math.max(...values, 1);
    const pts = values.map((v, i) => `${(i / Math.max(1, values.length - 1) * w).toFixed(1)},${(h - 2 - v / mx * (h - 4)).toFixed(1)}`).join(' ');
    return `<svg width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" aria-hidden="true"><polyline points="${pts}" fill="none" stroke="${color}" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/></svg>`;
  }
  function stackedBars(buckets, labels, ariaLabel) {
    const W = 720, H = 210, L = 36, B = 24, T = 8, R = 6;
    const tot = buckets.map(b => SEV_ORDER.reduce((a, k) => a + (b[k] || 0), 0));
    const mx = niceMax(Math.max(...tot, 1));
    const bw = (W - L - R) / buckets.length;
    let g = '';
    for (let i = 0; i <= 4; i++) { const y = T + (H - T - B) * i / 4; g += `<line class="grid" x1="${L}" x2="${W - R}" y1="${y}" y2="${y}"/><text x="${L - 6}" y="${y + 4}" text-anchor="end">${Math.round(mx * (1 - i / 4))}</text>`; }
    buckets.forEach((b, i) => {
      let y = H - B; const x = L + i * bw + bw * 0.16;
      SEV_ORDER.slice().reverse().forEach(k => { const v = b[k] || 0; if (!v) return; const hh = v / mx * (H - T - B); y -= hh;
        g += `<rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${(bw * 0.68).toFixed(1)}" height="${Math.max(1, hh).toFixed(1)}" rx="2" fill="${SEV_FILL[k]}"><title>${esc(labels[i])} · ${esc(k)} ${v}</title></rect>`; });
      if (i % Math.ceil(buckets.length / 8) === 0) g += `<text x="${(L + i * bw + bw / 2).toFixed(1)}" y="${H - 6}" text-anchor="middle">${esc(labels[i])}</text>`;
    });
    return `<svg class="chart-svg" viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(ariaLabel)}">${g}</svg>`;
  }
  function donut(parts, centerText, centerSub, ariaLabel) {
    const total = parts.reduce((a, p) => a + p.v, 0); const r = 52, c = 2 * Math.PI * r; let off = 0;
    const segs = parts.filter(p => p.v > 0).map(p => { const len = p.v / total * c; const el = `<circle cx="66" cy="66" r="${r}" fill="none" stroke="${p.color}" stroke-width="16" stroke-dasharray="${len.toFixed(2)} ${(c - len).toFixed(2)}" stroke-dashoffset="${(-off).toFixed(2)}" transform="rotate(-90 66 66)"><title>${esc(p.label)} ${p.v}</title></circle>`; off += len; return el; }).join('');
    return `<svg viewBox="0 0 132 132" role="img" aria-label="${esc(ariaLabel)}"><circle cx="66" cy="66" r="${r}" fill="none" stroke="var(--bg-raised)" stroke-width="16"/>${segs}<text class="donut-center" x="66" y="68" text-anchor="middle">${esc(centerText)}</text><text class="donut-center-sub" x="66" y="86" text-anchor="middle">${esc(centerSub)}</text></svg>`;
  }
  function distList(rows, total) {
    return `<ul class="dist-list">${rows.map(r => `<li><span class="lbl"><i style="display:inline-block;width:9px;height:9px;border-radius:3px;margin-right:7px;background:${r.color}"></i>${esc(r.label)}</span><b>${esc(r.v.toLocaleString('en-US'))}${total ? ` <span style="color:var(--text-faint);font-weight:500">${esc(Math.round(r.v / total * 100))}%</span>` : ''}</b><span class="bar"><span style="width:${total ? (r.v / total * 100).toFixed(1) : 0}%;background:${r.color}"></span></span></li>`).join('')}</ul>`;
  }
  function aiClass(r) {
    const m = String(r.ai_mode || r.ai_status || '').toUpperCase();
    if (!m) return 'unknown';
    if (/RULE_BASED|DEGRADED|OFFLINE|DETERMINISTIC|FAILED/.test(m)) return 'rules';
    if (/REAL_AI|GEMINI|CACHED/.test(m)) return 'ai';
    return 'unknown';
  }
  function renderL1Panels() {
    const recs = appState.recommendations || [];
    const m = appState.metrics || {}; const sc = m.status_counts || {};
    const li = (html, cls = '', style = '') => `<li class="${cls}" style="${style}">${html}</li>`;
    const me = (JSON.parse(sessionStorage.getItem('soc_user') || '{}') || {});
    const hr = new Date().getHours();
    if ($('l1-greeting')) $('l1-greeting').textContent = `${hr < 12 ? 'Good morning' : hr < 18 ? 'Good afternoon' : 'Good evening'}${me.display_name || me.username ? ', ' + (me.display_name || me.username) : ''}`;
    const err = $('l1-error'); if (err) { err.classList.toggle('on', !!appState.loadError); if (appState.loadError && $('l1-error-text')) $('l1-error-text').textContent = appState.loadError; }
    const total = appState.totalAvailable || recs.length;
    if ($('l1-window')) $('l1-window').textContent = recs.length ? `Charts: ${recs.length.toLocaleString('en-US')} most recent of ${Number(total).toLocaleString('en-US')} alerts` : 'No alerts loaded';
    /* Next actions (server counters) */
    const next = [];
    if (sc.NEW != null) next.push(li(`<span class="l1-stat">${esc(Number(sc.NEW).toLocaleString('en-US'))}</span><span class="grow">unhandled alerts (new today + backlog)</span><button data-go="alert-queue" data-st="ALL">Open queue</button>`, 'na-item', '--na:var(--wf-new)'));
    if (sc.IN_REVIEW) next.push(li(`<span class="l1-stat">${esc(sc.IN_REVIEW)}</span><span class="grow">alerts in review</span><button data-go="alert-queue" data-st="IN_REVIEW">Review</button>`, 'na-item', '--na:var(--wf-review)'));
    if (m.pending_approvals) next.push(li(`<span class="l1-stat">${esc(m.pending_approvals)}</span><span class="grow">proposals waiting for L2 approval</span>`, 'na-item', '--na:var(--wf-pending)'));
    if (sc.ACKNOWLEDGED) next.push(li(`<span class="l1-stat">${esc(sc.ACKNOWLEDGED)}</span><span class="grow">acknowledged, not yet in review</span><button data-go="alert-queue" data-st="ACKNOWLEDGED">Open</button>`, 'na-item', '--na:var(--wf-ack)'));
    if ($('l1-next')) $('l1-next').innerHTML = next.join('') || li(appState.metrics ? '<span class="grow">Nothing waiting — the queue is clear.</span>' : '<span class="grow">Metrics unavailable — the overview endpoint did not answer.</span>');
    /* Bursts */
    const now = Date.now();
    const bursts = buildBursts(recs.filter(r => now - tsOf(r) <= 15 * 60000)).filter(x => x.burst).slice(0, 5);
    if ($('l1-bursts')) $('l1-bursts').innerHTML = bursts.length ? bursts.map(g => li(`${sevChip(g.items[0].severity)}<span class="grow"><span class="ip">${esc(g.items[0].source_ip || '–')}</span> → ${esc(g.items[0].host || '?')} · <b>${esc(g.items.length)}</b> alerts · ${esc(relTime(g.newest))}</span><button data-go="alert-queue" data-q="${esc(g.items[0].source_ip || '')}">View</button>`)).join('')
      : li('<span class="grow">No burst (≥3 alerts from one source within 2 min) in the last 15 minutes.</span>');
    /* Top attackers */
    const cnt = {}; recs.forEach(r => { const ip = r.source_ip; if (ip && ip !== 'unknown') cnt[ip] = (cnt[ip] || 0) + 1; });
    const top = Object.entries(cnt).sort((a, b) => b[1] - a[1]).slice(0, 6); const topMax = top.length ? top[0][1] : 1;
    if ($('l1-attackers')) $('l1-attackers').innerHTML = top.length ? top.map(([ip, n]) => li(`<span class="grow" style="display:flex;flex-direction:column;gap:4px"><span class="ip">${esc(ip)}</span><span class="risk-bar" style="width:100%"><span style="width:${(n / topMax * 100).toFixed(1)}%;background:var(--accent-cyan)"></span></span></span><span class="mono" style="color:var(--text-primary);font-weight:700">${esc(n)}</span><button data-go="alert-queue" data-q="${esc(ip)}">Filter</button>`)).join('')
      : li('<span class="grow">No attacker IPs in the loaded alerts.</span>');
    /* Threat activity timeline: 24 hourly buckets from loaded alerts, local hours (TIME-03) */
    if ($('l1-timeline')) {
      const H0 = Math.floor(now / 3600000) * 3600000; const start = H0 - 23 * 3600000;
      const buckets = Array.from({ length: 24 }, () => ({})); const labels = buckets.map((_, i) => `${String(new Date(start + i * 3600000).getHours()).padStart(2, '0')}:00`);
      let inWin = 0, sim = 0;
      recs.forEach(r => { const t = tsOf(r); if (t < start) return; const i = Math.min(23, Math.floor((t - start) / 3600000)); const k = sevKey(r); buckets[i][k] = (buckets[i][k] || 0) + 1; inWin++; if (!isLive(r)) sim++; });
      const oldest = recs.length ? Math.min(...recs.map(tsOf).filter(Boolean)) : 0;
      const truncated = total > recs.length && oldest > start;
      $('l1-timeline').innerHTML = inWin
        ? stackedBars(buckets, labels, `Alerts per hour, last 24 hours: ${inWin} alerts`) + `<div class="legend">${SEV_ORDER.map(k => `<span><i style="background:${SEV_FILL[k]}"></i>${k[0] + k.slice(1).toLowerCase()}</span>`).join('')}</div>`
          + `<div class="cp-note">${esc(inWin)} alerts in the last 24 h${sim ? ` · ${esc(sim)} are simulation, not live` : ''}${truncated ? ` · only alerts since ${esc(fmtTs(new Date(oldest).toISOString()).slice(11, 16))} are loaded (${esc(recs.length)} most recent of ${esc(total)})` : ''}</div>`
        : noData('No alerts in the last 24 hours', recs.length ? 'Loaded alerts are older than 24 h.' : 'No alerts loaded.');
      const sp = Array.from({ length: 12 }, (_, i) => recs.filter(r => { const t = tsOf(r); return t >= now - (12 - i) * 3600000 && t < now - (11 - i) * 3600000 && String(r.status || 'NEW').toUpperCase() === 'NEW'; }).length);
      if ($('l1-spark-new')) $('l1-spark-new').innerHTML = sparkline(sp, 'var(--accent-blue)');
    }
    /* Severity distribution (server counts) */
    if ($('l1-sevdist')) {
      const sv = m.severity_counts;
      if (sv) {
        const parts = SEV_ORDER.map(k => ({ label: k[0] + k.slice(1).toLowerCase(), v: Number(sv[k] || 0), color: SEV_FILL[k] }));
        const tot = parts.reduce((a, p) => a + p.v, 0);
        $('l1-sevdist').innerHTML = tot ? `<div class="donut-wrap">${donut(parts, tot.toLocaleString('en-US'), 'alerts', `Severity distribution of ${tot} stored alerts`)}${distList(parts, tot)}</div>` : noData('No data', 'No stored alerts yet.');
      } else $('l1-sevdist').innerHTML = noData('Not available', 'The overview metrics endpoint did not answer.');
    }
    /* Attack types (loaded) */
    if ($('l1-attacktypes')) {
      const at = {}; recs.forEach(r => { const l = shortAttack(r.attack_type); at[l] = (at[l] || 0) + 1; });
      const rows = Object.entries(at).sort((a, b) => b[1] - a[1]); const head = rows.slice(0, 5); const rest = rows.slice(5).reduce((a, x) => a + x[1], 0);
      if (rest) head.push(['Other', rest]);
      $('l1-attacktypes').innerHTML = head.length ? distList(head.map(([l, v], i) => ({ label: l, v, color: CAT_FILL[i % CAT_FILL.length] })), recs.length) : noData('No data', 'No alerts loaded.');
    }
    /* Latency (live alerts only) */
    const lat = recs.map(r => { const w = wazuhEpoch(r); const c = Date.parse(r.created_at || ''); return (w && Number.isFinite(c) && isLive(r)) ? (c - w) / 1000 : null; })
      .filter(v => v != null && v >= 0 && v < 3600).sort((a, b) => a - b);
    const q = (p) => lat[Math.min(lat.length - 1, Math.floor(p * (lat.length - 1)))];
    if ($('l1-latency')) {
      if (lat.length) {
        const bins = [['≤ 1 s', 0, 1.5], ['2–5 s', 1.5, 5.5], ['6–30 s', 5.5, 30.5], ['> 30 s', 30.5, 1e9]].map(([l, a, b], i) => ({ label: l, v: lat.filter(x => x >= a && x < b).length, color: ['var(--health-ok)', 'var(--accent-cyan)', 'var(--health-warn)', 'var(--sev-critical-solid)'][i] }));
        $('l1-latency').innerHTML = `<div class="stat-row"><div><div class="stat-big">${esc(q(0.5).toFixed(0))}<small>s</small></div><div class="stat-lbl">median</div></div><div><div class="stat-big">${esc(q(0.95).toFixed(0))}<small>s</small></div><div class="stat-lbl">p95</div></div><div><div class="stat-big" style="font-size:20px">${esc(lat.length)}</div><div class="stat-lbl">samples</div></div></div>`
          + `<div class="seg-bar">${bins.filter(b => b.v).map(b => `<span title="${esc(b.label)}: ${b.v}" style="width:${(b.v / lat.length * 100).toFixed(1)}%;background:${b.color}"></span>`).join('')}</div>`
          + `<div class="legend">${bins.map(b => `<span><i style="background:${b.color}"></i>${esc(b.label)} · ${esc(b.v)}</span>`).join('')}</div>`
          + `<div class="cp-note">Wazuh alert time (from the Wazuh alert ID, 1 s precision) → recommendation stored.</div>`;
      } else $('l1-latency').innerHTML = noData('Not available', 'No live Wazuh alerts with a timestamped ID in the loaded set.');
    }
    /* AI investigation health (loaded) */
    if ($('l1-aihealth')) {
      const c = { ai: 0, rules: 0, unknown: 0 }; recs.forEach(r => { c[aiClass(r)]++; });
      const n = recs.length;
      if (n) {
        const rows = [{ label: 'AI analysis (Gemini)', v: c.ai, color: 'var(--ai-solid)' }, { label: 'AI DEGRADED · rule-based triage', v: c.rules, color: 'var(--health-warn)' }, { label: 'Mode not recorded', v: c.unknown, color: 'var(--health-unknown)' }];
        $('l1-aihealth').innerHTML = `<div class="stat-row"><div><div class="stat-big">${esc(Math.round(c.ai / n * 100))}<small>%</small></div><div class="stat-lbl">analysed by AI</div></div><div><div class="stat-big" style="font-size:20px">${esc(c.rules)}</div><div class="stat-lbl">rule-based</div></div></div>`
          + `<div class="seg-bar">${rows.filter(r => r.v).map(r => `<span title="${esc(r.label)}: ${r.v}" style="width:${(r.v / n * 100).toFixed(1)}%;background:${r.color}"></span>`).join('')}</div>`
          + distList(rows, n).replace('class="dist-list"', 'class="dist-list" style="margin-top:12px"')
          + `<div class="cp-note">AI DEGRADED is not an outage: deterministic triage still produced each recommendation.</div>`;
      } else $('l1-aihealth').innerHTML = noData('No data', 'No alerts loaded.');
    }
    /* Recent security events */
    if ($('l1-recent')) {
      const recent = recs.slice().sort((a, b) => tsOf(b) - tsOf(a)).slice(0, 8);
      $('l1-recent').innerHTML = recent.length ? recent.map(r => `<li class="ev-row" tabindex="0" data-rec="${esc(r.recommendation_id)}"><span class="ev-time">${esc(relTime(tsOf(r)))}</span>${sevChip(r.severity)}<span class="grow"><b style="color:var(--text-primary)">${esc(shortAttack(r.attack_type))}</b> · <span class="ip">${esc(r.source_ip || '–')}</span> → ${esc(r.host || '?')} ${srcChip(r)} ${aiChip(r)}</span>${wfChip(effStatus(r))}<span class="mono" style="color:var(--text-faint)">${esc(String(r.recommendation_id || '').slice(-10))}</span></li>`).join('')
        : li(`<span class="grow">${appState.loadError ? 'Alerts could not be loaded.' : 'No alerts yet — new Wazuh alerts appear here automatically.'}</span>`);
    }
  }
  document.addEventListener('click', (e) => {
    const ev = e.target.closest('#l1-recent .ev-row'); if (ev) { selectAndInvestigate(ev.dataset.rec); return; }
  });
  document.addEventListener('keydown', (e) => {
    const ev = e.target.closest && e.target.closest('#l1-recent .ev-row'); if (ev && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); selectAndInvestigate(ev.dataset.rec); }
  });
  document.addEventListener('click', (e) => {
    const b = e.target.closest('[data-go]'); if (!b || !b.closest('#view-my-dashboard')) return;
    if (b.dataset.st) { appState.statusFilter = b.dataset.st; document.querySelectorAll('[data-st-filter]').forEach(x => x.classList.toggle('active', x.dataset.stFilter === b.dataset.st)); }
    if (b.dataset.q != null) { appState.searchQuery = b.dataset.q; const gs = $('global-search'); if (gs) gs.value = b.dataset.q; }
    switchView(b.dataset.go);
  });

  /* THEME TOGGLE */
  function applyTheme(t) {
    document.documentElement.setAttribute('data-theme', t);
    localStorage.setItem('soc_theme', t);
    const btn = $('btn-theme-toggle');
    if (btn) {
      btn.innerHTML = t === 'dark' 
        ? '<svg class="soc-icon" viewBox="0 0 24 24"><path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/></svg>'
        : '<svg class="soc-icon" viewBox="0 0 24 24"><circle cx="12" cy="12" r="5"/><line x1="12" y1="1" x2="12" y2="3"/><line x1="12" y1="21" x2="12" y2="23"/><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/><line x1="1" y1="12" x2="3" y2="12"/><line x1="21" y1="12" x2="23" y2="12"/><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"/><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"/></svg>';
    }
  }
  $('btn-theme-toggle').addEventListener('click', () => {
    appState.theme = appState.theme === 'dark' ? 'light' : 'dark';
    applyTheme(appState.theme);
  });
  applyTheme(appState.theme);

  /* USER BADGE */
  function initUserBadge() {
    const user = JSON.parse(sessionStorage.getItem('soc_user') || '{}');
    const roles = JSON.parse(sessionStorage.getItem('soc_roles') || '[]');
    const badge = $('user-profile-badge');
    if (badge && user.username) {
      badge.innerHTML = `
        <span class="pulse-pill" style="color:var(--text-main);" title="${esc(user.display_name || user.username)} · Roles: ${esc(roles.join(', ') || 'Analyst')}">
          <svg class="soc-icon" viewBox="0 0 24 24"><path d="M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>
          <strong>${esc(user.display_name || user.username)}</strong>
          <small style="color:var(--blue-accent);">[${roles.join(', ') || 'Analyst'}]</small>
        </span>
        <a href="/login?fresh=1" onclick="socTabLogout(event)" class="btn-top" style="color:var(--sev-critical);text-decoration:none;" title="Sign out">
          <svg class="soc-icon" viewBox="0 0 24 24"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" x2="9" y1="12" y2="12"/></svg>
        </a>
      `;
    }
  }

  /* FETCH DATA */
  async function loadAllData() {
    const roles = JSON.parse(sessionStorage.getItem('soc_roles') || '[]');
    const isDev = roles.includes('SOAR_DEVELOPER') || appState.activeWorkspace === 'developer';
    const isAdmin = roles.includes('SOAR_ADMINISTRATOR') || appState.activeWorkspace === 'admin';
    const isBreakGlass = roles.includes('BREAK_GLASS_SUPERUSER') || appState.activeWorkspace === 'break_glass';

    if (isDev) {
      await loadDeveloperEngineeringData();
      return;
    }
    if (isAdmin) {
      await loadAdminGovernanceData();
      return;
    }
    if (isBreakGlass) {
      await loadBreakGlassStatus();
      return;
    }

    try {
      // 4N.32: bản summary (~vài KB/bản ghi thay vì ~78 KB); chi tiết tải lười khi mở hồ sơ.
      const res = await apiFetch('/api/v1/recommendations?view=summary&limit=500');
      if (!res || !res.ok) {
        appState.loadError = res ? `Alert data could not be loaded (HTTP ${res.status}).` : 'Alert data could not be loaded (no response).';
        appState.loaded = true; renderQueueTable(); renderL1Panels(); return;
      }
      const data = await res.json();
      appState.loadError = null; appState.loaded = true;
      const prevSel = (appState.recommendations || []).find(r => r.recommendation_id === appState.selectedRecId);
      appState.recommendations = data.recommendations || [];
      ensureRecListed(prevSel);  // NOTIF-GO-01: a reload never swaps the opened (older) alert for the newest one
      if (!appState.selectedRecId && appState.recommendations.length) {
        appState.selectedRecId = appState.recommendations[0].recommendation_id;
      }
      // Bộ đếm dùng tổng thật từ server (trước đây = độ dài trang, bị chặn ở 100).
      const totalAvail = (data.total_available != null) ? data.total_available : appState.recommendations.length;
      appState.totalAvailable = totalAvail;
      if ($('nav-count-alerts')) $('nav-count-alerts').textContent = totalAvail;
      if ($('nav-count-cases')) $('nav-count-cases').textContent = totalAvail;

      await loadOverviewMetrics();
      renderQueueTable();
      renderInvestigationWorkspace();
      renderCasesView();
      renderMyDashboard();
      refreshL2Inbox();
    } catch(err) {
      console.error("Error loading recommendations:", err);
      appState.loadError = 'Alert data could not be loaded (network error).'; appState.loaded = true;
      try { renderQueueTable(); renderL1Panels(); } catch (_) {}
    }
  }

  async function loadDeveloperEngineeringData() {
    try {
      await loadGovernancePlaybooks();
      await loadKnowledgeSources();
      // 4N.32: bỏ KPI hard-code ('4', '420+') — chưa có API nguồn -> hiển thị '—' thay vì số bịa.
      if ($('dev-kpi-workflows')) $('dev-kpi-workflows').textContent = '—';
      if ($('dev-kpi-embeddings')) $('dev-kpi-embeddings').textContent = '—';
    } catch(e) {
      console.warn("Error loading developer engineering data:", e);
    }
  }

  async function loadAdminGovernanceData() {
    try {
      await loadGovernancePlaybooks();
      await loadIntegrations();
      // 4N.32: bỏ KPI hard-code ('12', '100+').
      // Real counts (only for roles the server lets read them; otherwise the tile keeps "—").
      const [u, a] = await Promise.all([apiFetch('/api/v1/iam/users'), apiFetch('/api/v1/iam/audit-logs?limit=1')]);
      if (u && u.ok && $('admin-kpi-users')) $('admin-kpi-users').textContent = ((await u.json()).users || []).filter(x => x.status === 'ACTIVE').length;
      if (a && a.ok && $('admin-kpi-audit')) { const d = await a.json(); $('admin-kpi-audit').textContent = d.total_records != null ? d.total_records : '—'; }
    } catch(e) {
      console.warn("Error loading admin governance data:", e);
    }
  }

  /* LIVE-01: on the operational host only live data exists in the console; the simulator and the source filter go. */
  function applyLiveOnly(on) {
    appState.liveOnly = on;
    ['btn-toggle-sim', 'sim-drawer'].forEach(id => { const el = $(id); if (el && on) { el.hidden = true; el.classList.remove('open'); } });
    const sel = $('queue-mode-select'); if (sel) { sel.hidden = on; if (on) { sel.value = 'ALL'; appState.modeFilter = 'ALL'; } }
  }
  /* KPI-01: measured MTTA / MTTI (server: soar/soc_metrics.py). With no sample yet, show what IS measurable — how
     many alerts wait for a first action and for how long — instead of a large "not measured" placeholder. */
  function fmtDur(sec) {
    if (sec == null) return null;
    let s = Math.round(sec); const d = Math.floor(s / 86400); s -= d * 86400; const h = Math.floor(s / 3600); s -= h * 3600;
    const mi = Math.floor(s / 60); s -= mi * 60;
    return d ? `${d}d ${h}h` : h ? `${h}h ${mi}m` : mi ? `${mi}m ${s}s` : `${s}s`;
  }
  function renderResponseKpis(m) {
    const vi = isVi(), r = m.response_metrics || {};
    const ttaEl = $('kpi-mtta'), ttiEl = $('kpi-mtti'), bar = $('kpi-mtta-bar');
    const waitTxt = r.waiting_new ? (vi ? `${r.waiting_new} alert chờ nhận · lâu nhất ${fmtDur(r.oldest_waiting_seconds)}`
      : `${r.waiting_new} alerts waiting · oldest ${fmtDur(r.oldest_waiting_seconds)}`) : (vi ? 'Không có alert chờ nhận' : 'No alert waiting');
    if (ttaEl) {
      const has = r.mtta_seconds != null;
      ttaEl.textContent = has ? fmtDur(r.mtta_seconds) : (vi ? 'Chưa có mẫu' : 'No sample yet');
      ttaEl.classList.toggle('kpi-val-empty', !has);
      if (bar) {
        bar.hidden = !has;
        if (has) {
          const ratio = Math.min(1, r.mtta_seconds / (r.sla_ack_seconds || 900));
          const sp = bar.querySelector('span'); sp.style.width = `${Math.max(4, Math.round(ratio * 100))}%`;
          bar.dataset.level = r.mtta_seconds <= (r.sla_ack_seconds || 900) ? 'ok' : (r.mtta_seconds <= 2 * (r.sla_ack_seconds || 900) ? 'warn' : 'bad');
        }
      }
      const sub = $('kpi-mtta-sub');
      if (sub) sub.textContent = has
        ? (vi ? `SLA < 15m: ${r.sla_ack_met}/${r.mtta_samples} alert đạt · trung vị ${fmtDur(r.mtta_median_seconds)}${r.mtta_approximate_samples ? ` · ${r.mtta_approximate_samples} ước lượng` : ''} · ${waitTxt}`
              : `SLA < 15m: ${r.sla_ack_met}/${r.mtta_samples} met · median ${fmtDur(r.mtta_median_seconds)}${r.mtta_approximate_samples ? ` · ${r.mtta_approximate_samples} approximate` : ''} · ${waitTxt}`)
        : (vi ? `SLA < 15m · ${waitTxt}` : `SLA < 15m · ${waitTxt}`);
    }
    if (ttiEl) {
      const has = r.mtti_seconds != null;
      ttiEl.textContent = has ? fmtDur(r.mtti_seconds) : (vi ? 'Chưa có case đóng' : 'No closed case yet');
      ttiEl.classList.toggle('kpi-val-empty', !has);
      const sub = $('kpi-mtti-sub');
      if (sub) sub.textContent = has ? (vi ? `Từ lúc nhận xử lý tới lúc đóng · ${r.mtti_samples} case` : `Acknowledgement to closure · ${r.mtti_samples} cases`)
        : (vi ? 'Đo từ lúc nhận xử lý tới lúc đóng case' : 'Measured from acknowledgement to closure');
    }
  }

  async function loadOverviewMetrics() {
    try {
      const res = await apiFetch('/api/v1/overview/metrics');
      if (!res || !res.ok) return;
      const m = await res.json();
      applyLiveOnly(!!m.live_only);
      $('kpi-active-alerts').textContent = m.active_alerts;
      appState.metrics = m;
      $('kpi-crit-count').textContent = `${m.severity_counts.CRITICAL || 0} CRIT`;
      $('kpi-high-count').textContent = `${m.severity_counts.HIGH || 0} HIGH`;
      renderResponseKpis(m);
      $('kpi-queue-depth').textContent = m.queue_metrics ? m.queue_metrics.queued_count : 0;
      $('overview-ts-label').textContent = 'UPDATED: ' + new Date().toLocaleTimeString();
      if ($('nav-count-approvals')) $('nav-count-approvals').textContent = m.pending_approvals || 0;  // absent in the L1 rail

      // Render Overview Priority Table
      const critHigh = appState.recommendations.filter(r => ['CRITICAL', 'HIGH'].includes((r.severity || '').toUpperCase())).slice(0, 8);
      const tbody = $('overview-priority-tbody');
      if (!critHigh.length) {
        tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;color:var(--text-muted);padding:20px;">No critical or high alerts active.</td></tr>';
      } else {
        tbody.innerHTML = critHigh.map(r => `
          <tr onclick="selectAndInvestigate(${jsArg(r.recommendation_id)})">
            <td><span class="badge-sev ${r.severity}">${esc(r.severity)}</span></td>
            <td><code class="alert-id-cell" title="${esc(r.recommendation_id)}">${esc(r.recommendation_id)}</code></td>
            <td>${esc(r.host || '–')}</td>
            <td><span class="ip">${esc(r.source_ip || r.target || '–')}</span></td>
            <td>${esc(r.attack_type || 'generic')}</td>
            <td><strong>${Number.isFinite(Number(r.risk_score)) ? esc(r.risk_score) : '–'}/100</strong></td>
            <td>
              <button class="btn-top btn-sm">
                <svg class="soc-icon" viewBox="0 0 24 24"><circle cx="11" cy="11" r="8"/><line x1="21" x2="16.65" y1="21" y2="16.65"/></svg>
                <span>Investigate</span>
              </button>
            </td>
          </tr>
        `).join('');
      }
    } catch(err) {
      console.error("Error fetching overview metrics:", err);
    }
  }

  /* QUEUE RENDERING */
  /* Design v2 helpers (all values escaped; nothing fabricated) */
  const SHORT_ATTACK = [[/sql\s*injection/i, 'SQLi'], [/cross-site scripting|\bxss\b/i, 'XSS'], [/scanner|reconnaissance|recon/i, 'Recon'],
    [/brute|password guess|credential/i, 'Brute force'], [/command injection|\brce\b/i, 'Cmd injection'], [/path traversal|lfi/i, 'Traversal']];
  function shortAttack(t) { const s = String(t || ''); for (const [re, l] of SHORT_ATTACK) if (re.test(s)) return l; return s ? s.split(/[&(]/)[0].trim().slice(0, 28) : 'Alert'; }
  function sevChip(sev) { const v = String(sev || 'INFO').toUpperCase(); return `<span class="chip chip-sev-${esc(v)}">${esc(v)}</span>`; }
  /* NEW-01 (2026-11-30): "new" means new TODAY. A stored NEW alert from an earlier local day that nobody has handled
     is BACKLOG (displayed and filtered as such); the stored status stays NEW, so every workflow action is unchanged. */
  /* EDR-UI-01 (ADR-47): the governed execution of an approved S4/S7 block, as persisted by the backend. */
  const EXEC_LABEL = {
    SUBMITTED: ['Đã gửi lệnh tới Wazuh, chờ agent báo', 'Sent to Wazuh, waiting for the agent'],
    APPLIED_REPORTED: ['Agent báo đã chặn (rule 651)', 'Agent reported the block (rule 651)'],
    FAILED: ['Chặn thất bại', 'Block failed'], UNBLOCKED: ['Đã tự gỡ khi hết thời hạn (rule 652)', 'Removed at timeout (rule 652)'],
    NOT_EXECUTED: ['Không thực thi', 'Not executed'], DRY_RUN_NOT_EXECUTED: ['Chạy thử, không gửi', 'Dry run, nothing sent'],
    TIMED_OUT: ['Hết thời gian chờ, chưa rõ kết quả', 'Timed out, outcome unknown'] };
  /* L2-ACT (ADR-57): one workflow — L1 sends the request (escalate with a reason, the containment proposal goes with
     it), L2 decides and, when the EDR bridge is live, approving sends the Wazuh active response. The server enforces
     it (escalated cases: only approval.approve may change status; Four-Eyes on every decision); this mirrors it. */
  /* APR-02 / ADR-59: a stored PENDING approval past expires_at is EXPIRED — the server refuses to decide it, so the
     console must neither offer Approve/Reject nor lock the case on it (owner, VM 2026-12-02: HTTP 400 "EXPIRED"). */
  function aprEff(apr) {
    const s = String((apr || {}).status || '').toUpperCase();
    if (s !== 'PENDING' || !apr.expires_at) return s;
    const t = Date.parse(String(apr.expires_at));
    return Number.isFinite(t) && Date.now() > t ? 'EXPIRED' : s;
  }
  window.aprEff = aprEff;
  function aprExpiryText(apr) {
    const t = Date.parse(String((apr || {}).expires_at || ''));
    return Number.isFinite(t) ? new Date(t).toLocaleString(isVi() ? 'vi-VN' : 'en-GB', { hour12: false }) : '—';
  }
  /* INV-01: L2 investigation entry points next to the decision (read-only; the server checks every tool). */
  const INV_ACTIONS = [
    ['Điều tra sâu', 'Deep investigation', 'Điều tra sự cố của alert này: dòng thời gian, tương quan host/IP/user, chuỗi tấn công'],
    ['Săn mối đe doạ', 'Threat hunt', 'Đề xuất giả thuyết săn mối đe doạ và truy vấn cho alert này'],
    ['Kế hoạch ứng phó', 'Response plan', 'Kế hoạch ứng phó cho alert này (ngăn chặn, loại bỏ, khôi phục, rollback)'],
  ];
  function investigateBarHtml(rec) {
    const vi = isVi(), aid = rec.alert_id || '';
    const ask = INV_ACTIONS.map(([v, e, q]) => `<button class="btn btn-sm" data-inv-ask onclick="invAsk(${jsArg(q)}, ${jsArg(aid)})">${vi ? v : e}</button>`).join('');
    return `<div class="inv-tools" data-no-i18n><span class="action-note">${vi ? 'Điều tra thêm' : 'Investigate further'}:</span>
      ${ask}<button class="btn btn-sm" onclick="switchView('incidents')">${vi ? 'Chuỗi tấn công' : 'Attack chain'}</button></div>`;
  }
  window.invAsk = function(question, alertId) {
    const r = window.socAgentAsk && window.socAgentAsk(question, alertId, 'soc_l2');
    if (r === 'WRONG_PROFILE') {  // INV-02: e.g. the administrator viewing the L2 workspace has no L2 agent (ADR-38)
      alert(isVi() ? 'Điều tra sâu / săn mối đe doạ / kế hoạch ứng phó là việc của trợ lý SOC L2. Tài khoản này không có trợ lý L2 (quyền tối thiểu) — hãy đăng nhập bằng tài khoản L2 (ví dụ soc2).'
        : 'Deep investigation / hunting / response planning belong to the SOC L2 assistant. This account has no L2 assistant (least privilege) — sign in with an L2 account (e.g. soc2).');
      return;
    }
    if (!r) {
      alert(isVi() ? 'Trợ lý AI chưa sẵn sàng cho vai trò này (hoặc đang trả lời câu trước).' : 'The assistant is not available for this role (or still answering).');
    }
  };
  /* ASK-AGENT-01 (owner 2026-12-08, ADR-73): every role can open its assistant with THIS alert as the context and type
     its own question (nothing is sent automatically). Shown only when /auth/me grants agent.chat and alert.view. */
  function askAgentBtnHtml(rec) {
    const p = myPerms();
    if (!rec.alert_id || !p.includes('agent.chat') || !p.includes('alert.view')) return '';
    return `<button class="btn btn-sm" data-ask-agent onclick="askAgentAbout(${jsArg(rec.alert_id)})">${isVi() ? 'Hỏi trợ lý về alert này' : 'Ask the assistant about this alert'}</button>`;
  }
  window.askAgentAbout = function(alertId) {
    const r = window.socAgentFocus ? window.socAgentFocus(alertId) : 'NO_AGENT';
    if (r === true) return;
    const vi = isVi();
    alert(r === 'BUSY' ? (vi ? 'Trợ lý đang trả lời câu trước — đợi xong rồi bấm lại.' : 'The assistant is still answering — try again when it is done.')
      : r === 'NO_ALERT_CONTEXT' ? (vi ? 'Trợ lý của vai trò này không dùng alert làm ngữ cảnh.' : 'The assistant of this role does not use alert context.')
      : (vi ? 'Trợ lý AI chưa sẵn sàng cho tài khoản này.' : 'The assistant is not available for this account.'));
  };
  function analystActionsHtml(rec, curStatus) {
    const vi = isVi(), id = rec.recommendation_id;
    const apr = ((rec.analyst_review || {}).approval || {}).approval_id ? rec.analyst_review.approval : (rec.approval || {});  // the persisted approval carries the current requester
    const aprStatus = aprEff(apr);
    const pending = aprStatus === 'PENDING';
    const expired = aprStatus === 'EXPIRED';
    const expiredNote = expired ? `<div class="action-note wf-lock" data-apr-expired>${vi
      ? `Đề xuất đã HẾT HẠN lúc ${esc(aprExpiryText(apr))} nên không duyệt được nữa. Nếu vẫn cần chặn, L1 bấm "Gửi lại yêu cầu cho L2" để mở thời hạn mới; L2 vẫn có thể nhận xử lý hoặc đóng ca.`
      : `The proposal EXPIRED at ${esc(aprExpiryText(apr))} and can no longer be decided. If the block is still needed, L1 clicks "Re-send request to L2"; L2 can still take or close the case.`}</div>` : '';
    const me = (JSON.parse(sessionStorage.getItem('soc_user') || '{}') || {}).username || '';
    const escalated = curStatus === 'ESCALATED';
    const closed = curStatus === 'RESOLVED' || curStatus === 'DISMISSED';
    const note = `<button class="btn btn-sm" onclick="(document.getElementById('inv-new-note')||{}).focus && document.getElementById('inv-new-note').focus()">${vi ? 'Thêm ghi chú' : 'Add note'}</button>`;
    const proposal = apr.action ? `${esc(apr.action)} → <code>${esc(apr.target || '—')}</code>` : (vi ? 'không có đề xuất ngăn chặn' : 'no containment proposal');
    if (appState.activeWorkspace === 'soc_l2') {
      const self = pending && me && apr.requested_by === me;
      const live = rec.edr_live_response === true;
      const decide = pending
        ? (self
          ? `<button class="btn btn-sm" disabled title="Four-Eyes">${vi ? 'Duyệt ứng phó' : 'Approve response'}</button><button class="btn btn-sm" disabled title="Four-Eyes">${vi ? 'Từ chối' : 'Reject'}</button>`
          : `<button class="btn btn-primary btn-sm" onclick="decideFromInvestigation(${jsArg(id)}, 'APPROVED')">${vi ? 'Duyệt ứng phó' : 'Approve response'}</button><button class="btn btn-sm wf-dismiss" onclick="decideFromInvestigation(${jsArg(id)}, 'REJECTED')">${vi ? 'Từ chối' : 'Reject'}</button>`)
        : '';
      const take = escalated && !pending ? `<button class="btn btn-sm" onclick="changeRecStatus(${jsArg(id)}, 'IN_REVIEW')">${vi ? 'Nhận xử lý (L2)' : 'Take case (L2)'}</button>` : '';
      return `<div class="action-bar" data-no-i18n>${decide}${take}${note}${askAgentBtnHtml(rec)}</div>${expiredNote}${investigateBarHtml(rec)}
        <div class="action-note" data-no-i18n>${vi ? 'Đề xuất' : 'Proposal'}: <b>${esc(aprStatus || '—')}</b> · ${proposal}${apr.requested_by ? ` · ${vi ? 'yêu cầu bởi' : 'requested by'} <b>${esc(apr.requested_by)}</b>` : ''}.
        ${self ? (vi ? 'Bạn là người yêu cầu: người khác phải quyết định (Four-Eyes).' : 'You requested it: another person must decide (Four-Eyes).') : ''}
        ${pending && String(apr.action || '').toUpperCase() !== 'BLOCK' ? `<b data-not-block>${vi ? 'Đề xuất điều tra, không phải CHẶN:' : 'Investigation proposal, not a BLOCK:'}</b> ${vi ? 'duyệt chỉ ghi quyết định, KHÔNG gửi lệnh chặn.' : 'approving records the decision only and sends NO block.'}`
          : pending && !rec.edr_preflight ? (live ? `<b>${vi ? 'EDR thực thi thật:' : 'EDR live:'}</b> ${vi ? 'duyệt sẽ gửi lệnh Wazuh active response tới agent (qua cổng kiểm soát).' : 'approving sends the Wazuh active response to the agent (governed gateway).'}`
          : `${vi ? 'EDR đang TẮT: duyệt chỉ ghi quyết định (executed: false).' : 'EDR is OFF: approving records the decision only (executed: false).'}`) : ''}</div>
        ${pending ? edrPreflightHtml(rec.edr_preflight) : ''}
        <div class="edr-tools" data-no-i18n><button class="btn btn-sm" data-edr-status-btn onclick="toggleEdrStatus(this)">${vi ? 'Trạng thái EDR' : 'EDR status'}</button></div>
        <div class="edr-status" data-edr-status data-no-i18n hidden></div>`;
    }
    // SOC L1 (and any other workspace): send the request, never decide
    const esc2 = escalated
      ? (expired
        ? `<button class="btn btn-primary btn-sm" onclick="escalateRec(${jsArg(id)}, true)">${vi ? 'Gửi lại yêu cầu cho L2' : 'Re-send request to L2'}</button>`
        : `<span class="action-note" data-no-i18n>${vi ? 'Đã chuyển L2 — chờ L2 quyết định. Có thể thêm ghi chú bổ sung.' : 'Escalated — waiting for the L2 decision. You can still add notes.'}</span>`)
      : closed ? '' : `<button class="btn btn-primary btn-sm" onclick="escalateRec(${jsArg(id)}, ${pending || expired ? 'true' : 'false'})">${vi ? 'Chuyển L2' : 'Escalate to L2'}</button>`;
    const ack = !escalated && !closed ? `<button class="btn btn-sm" ${curStatus === 'ACKNOWLEDGED' ? 'disabled' : ''} onclick="changeRecStatus(${jsArg(id)}, 'ACKNOWLEDGED')">${vi ? 'Nhận xử lý' : 'Acknowledge'}</button>` : '';
    return `<div class="action-bar" data-no-i18n>${ack}${note}${esc2}${askAgentBtnHtml(rec)}</div>${expiredNote}
      <div class="action-note" data-no-i18n>${vi ? 'Đề xuất' : 'Proposal'}: <b>${esc(aprStatus || '—')}</b> · ${proposal}. ${pending && !escalated
        ? (vi ? 'Chuyển L2 sẽ gửi đề xuất này cho L2 quyết định (bạn là người yêu cầu, không tự duyệt được).' : 'Escalating sends this proposal to L2 for a decision (you become the requester and cannot approve it).')
        : (vi ? 'L2 là người quyết định và thao tác ứng phó.' : 'L2 decides and operates the response.')} <span class="adv-line">Advisory Response Containment Proposal — executed: false</span></div>`;
  }
  /* EDR-L2-01: before deciding, L2 sees exactly what approving THIS case does — computed by the server with the same
     rules as the execution (scope agent/rule, protected target, block already in force, live switch). */
  const EDR_REASON_VI = [
    [/^EDR live response is OFF/, 'EDR đang TẮT trên máy chủ'],
    [/^alert is not a live record/, 'alert không phải dữ liệu live'],
    [/^no human requester/, 'chưa có người yêu cầu (L1 phải chuyển L2 trước — Four-Eyes cần hai người)'],
    [/^agent '(.*)' is not in SOAR_EDR_AGENTS/, "agent '$1' không nằm trong phạm vi EDR"],
    [/^rule '(.*)' is not an executable scenario/, "rule '$1' không thuộc kịch bản được phép thực thi (S4/S7)"],
    [/^target (\S+) is protected: listed in SOAR_EDR_NEVER_BLOCK.*/, 'IP $1 là hạ tầng được bảo vệ (không bao giờ chặn)'],
    [/^target (\S+) is protected: internal source.*/, 'IP $1 là địa chỉ nội bộ'],
    [/^target (\S+) is protected: (.*)/, 'IP $1 không hợp lệ để chặn ($2)'],
    [/^already blocked on this agent by (\S+) within (\d+) s/, 'IP này đang bị chặn trên agent bởi ca $1 (trong $2 giây)'],
  ];
  function edrReason(r) {
    if (!isVi()) return r || '';
    for (const [re, vi] of EDR_REASON_VI) if (re.test(r || '')) return String(r).replace(re, vi);
    return r || '';
  }
  function edrPreflightHtml(pf) {
    if (!pf) return '';
    const vi = isVi(), mins = Math.round((pf.ttl_s || 0) / 60);
    const where = `<span class="ip">${esc(pf.ip || '–')}</span>` + (pf.agent_id || pf.agent_name
      ? ` ${vi ? 'trên agent' : 'on agent'} <b>${esc(pf.agent_name || pf.agent_id)}</b> (id ${esc(pf.agent_id || '–')}${pf.rule_id ? `, rule ${esc(pf.rule_id)}` : ''})` : '');
    if (pf.would_execute) {
      return `<div class="edr-preflight" data-edr-preflight="execute" data-no-i18n><span class="chip chip-approval">${vi ? 'Duyệt = CHẶN THẬT' : 'Approve = REAL BLOCK'}</span>
        ${vi ? 'Duyệt sẽ gửi Wazuh active response chặn' : 'Approving sends a Wazuh active response blocking'} ${where}; ${vi ? `tự gỡ sau ${mins} phút. Kết quả agent báo về sẽ hiện ở mục Thực thi EDR.` : `removed automatically after ${mins} min. The agent's result appears under EDR execution.`}</div>`;
    }
    return `<div class="edr-preflight" data-edr-preflight="advisory" data-no-i18n><span class="chip chip-wf plain">${vi ? 'Duyệt = chỉ ghi quyết định' : 'Approve = decision only'}</span>
      ${vi ? 'Không gửi lệnh chặn' : 'No block is sent'}${pf.ip ? ` (${where})` : ''}: ${esc(edrReason(pf.reason))}.</div>`;
  }
  const PROBE_LABEL = { DISABLED: ['chưa bật (WAZUH_API_ENABLED=false)', 'not enabled (WAZUH_API_ENABLED=false)'],
    DOWN: ['không kết nối được', 'unreachable'], UNREACHABLE: ['không kết nối được', 'unreachable'] };
  window.toggleEdrStatus = async function(btn, probe) {
    const box = btn.closest('.edr-tools').nextElementSibling;
    if (!box) return;
    if (!probe && !box.hidden) { box.hidden = true; return; }
    box.hidden = false;
    const vi = isVi();
    box.innerHTML = `<span class="action-note">${vi ? 'Đang tải…' : 'Loading…'}</span>`;
    const res = await apiFetch('/api/v1/edr/status' + (probe ? '?probe=1' : ''));
    const d = res && res.ok ? await res.json().catch(() => null) : null;
    if (!d) { box.innerHTML = `<span class="action-note">${vi ? 'Không đọc được trạng thái EDR' : 'Could not read the EDR status'} (HTTP ${res ? res.status : '—'}).</span>`; return; }
    const onoff = (b) => b ? `<span class="chip chip-live">${vi ? 'BẬT' : 'ON'}</span>` : `<span class="chip chip-wf plain">${vi ? 'TẮT' : 'OFF'}</span>`;
    const pr = d.probe;
    const probeHtml = !pr ? '' : pr.status === 'OK'
      ? `<div>${vi ? 'Kết nối Wazuh Manager API' : 'Wazuh Manager API'}: <span class="chip chip-live">OK</span> ${pr.api_version ? 'v' + esc(pr.api_version) : ''} · ${(pr.agents || []).map(a => `<b>${esc(a.name)}</b> (${esc(a.id)}) <span class="chip ${a.status === 'active' ? 'chip-live' : 'chip-approval'}">${esc(a.status)}</span>`).join(' ') || (vi ? 'không thấy agent trong phạm vi' : 'no in-scope agent visible')}${(pr.missing || []).length ? ` · ${vi ? 'thiếu' : 'missing'}: ${esc(pr.missing.join(', '))}` : ''}</div>`
      : `<div>${vi ? 'Kết nối Wazuh Manager API' : 'Wazuh Manager API'}: <span class="chip chip-approval">${esc((PROBE_LABEL[pr.status] || [pr.status, pr.status])[vi ? 0 : 1])}</span> ${esc(pr.error || '')}</div>`;
    const rows = (d.executions || []).slice(0, 10).map(x => {
      const st = String(x.state || '').toUpperCase(), lab = (EXEC_LABEL[st] || [st, st])[vi ? 0 : 1];
      return `<li><span class="chip ${st === 'APPLIED_REPORTED' || st === 'UNBLOCKED' ? 'chip-live' : (st === 'FAILED' || st === 'NOT_EXECUTED' ? 'chip-approval' : 'chip-wf plain')}">${esc(lab)}</span>
        <span class="ip">${esc(x.ip || '–')}</span> · agent ${esc(x.agent_name || x.agent_id || '?')} · ${esc(x.decided_by || '?')} · ${esc(relTime(Date.parse(x.at || x.submitted_at)))}${x.in_force ? ` · <b>${vi ? 'đang chặn' : 'in force'}</b>` : ''}${x.reason ? `<div class="edr-why">${esc(edrReason(x.reason))}</div>` : ''}</li>`;
    }).join('');
    box.innerHTML = `<div data-no-i18n><b>${vi ? 'Trạng thái EDR' : 'EDR status'}</b> · ${vi ? 'thực thi thật' : 'live execution'} ${onoff(d.live)}
      · Manager API ${onoff(d.api_enabled)} · ${vi ? 'CA ghim' : 'pinned CA'} ${onoff(d.ca_pinned)}</div>
      <div class="action-note">${vi ? 'Phạm vi' : 'Scope'}: agent ${esc((d.agents_in_scope || []).join(', ') || '—')} · rule ${esc((d.rule_ids || []).join(', ') || '—')} · ${vi ? `${esc(d.protected_networks)} dải hạ tầng không bao giờ chặn · tự gỡ sau ${Math.round(d.ttl_s / 60)} phút · đang chặn: ${esc(d.in_force)}` : `${esc(d.protected_networks)} never-block ranges · auto-removed after ${Math.round(d.ttl_s / 60)} min · in force: ${esc(d.in_force)}`}</div>
      ${probeHtml}
      <div><button class="btn btn-sm" data-edr-probe onclick="toggleEdrStatus(this.closest('.edr-status').previousElementSibling.querySelector('[data-edr-status-btn]'), true)">${vi ? 'Kiểm tra kết nối Wazuh' : 'Check Wazuh connection'}</button>
        <span class="action-note">${vi ? 'chỉ đọc, không gửi lệnh' : 'read-only, sends nothing'}</span></div>
      ${rows ? `<ul class="agent-list">${rows}</ul>` : `<div class="action-note">${vi ? 'Chưa có lần thực thi EDR nào.' : 'No EDR execution yet.'}</div>`}`;
  };
  window.decideFromInvestigation = async function(recId, decision) {
    let rec = (appState.recommendations || []).find(r => r.recommendation_id === recId) || {};
    try {  // the requester shown in the dialog must be the current one (the escalating L1), not a stale copy
      const res = await apiFetch(`/api/v1/recommendations/${encodeURIComponent(recId)}`);
      if (res && res.ok) rec = await res.json();
    } catch (_) {}
    const pf = rec.edr_preflight;  // EDR-L2-01: a real block is confirmed explicitly, with its exact target
    if (decision === 'APPROVED' && pf && pf.would_execute && !confirm(isVi()
      ? `Duyệt sẽ CHẶN THẬT IP ${pf.ip} trên agent ${pf.agent_name || pf.agent_id} (rule ${pf.rule_id}) qua Wazuh active response, tự gỡ sau ${Math.round(pf.ttl_s / 60)} phút.\n\nTiếp tục?`
      : `Approving REALLY BLOCKS ${pf.ip} on agent ${pf.agent_name || pf.agent_id} (rule ${pf.rule_id}) via Wazuh active response, removed after ${Math.round(pf.ttl_s / 60)} min.\n\nContinue?`)) return;
    const apr = ((rec.analyst_review || {}).approval || {}).approval_id ? rec.analyst_review.approval : (rec.approval || {});  // the persisted approval carries the current requester
    if (!apr.approval_id) { alert('No approval proposal for this case.'); return; }
    appState.approvals = (appState.approvals || []).filter(a => a.approval_id !== apr.approval_id);
    appState.approvals.push(apr);
    await window.triggerApprovalDecision(apr.approval_id, decision);
    if (appState.selectedRecId === recId && typeof window.selectAndInvestigate === 'function') window.selectAndInvestigate(recId);
  };

  function edrExecHtml(rec) {
    const ex = ((rec && rec.analyst_review) || {}).response_execution;
    if (!ex || typeof ex !== 'object') return '';
    const vi = isVi(), st = String(ex.state || '').toUpperCase(), lab = (EXEC_LABEL[st] || [st, st])[vi ? 0 : 1];
    const cls = st === 'APPLIED_REPORTED' || st === 'UNBLOCKED' ? 'chip-live' : (st === 'FAILED' || st === 'NOT_EXECUTED' ? 'chip-approval' : 'chip-wf plain');
    const why = ex.reason || ex.error || '';
    const when = ex.submitted_at || ex.at;
    return `<div class="edr-exec" data-no-i18n><b>${vi ? 'Thực thi EDR' : 'EDR execution'}:</b> <span class="chip ${cls}">${esc(lab)}</span>`
      + ` <span class="mono">agent ${esc(ex.agent_id || '?')} · <span class="ip">${esc(ex.ip || '–')}</span></span>`
      + (when ? ` · ${esc(relTime(Date.parse(when)))}` : '')
      + (why ? `<div class="edr-why">${esc(why)}</div>` : '') + '</div>';
  }
  /* WF-02 (owner review 2026-12-01): the header row looked like a filter but set the status of the open alert in one
     click, with no reason, and allowed going back to NEW. It now shows the current status and only the next steps that
     make sense; closing (RESOLVED / DISMISSED) asks for a reason, which is stored as the decision note. */
  const WF_STATUS = { NEW: ['Mới', 'New'], BACKLOG: ['Tồn đọng', 'Backlog'], ACKNOWLEDGED: ['Đã nhận', 'Acknowledged'],
    IN_REVIEW: ['Đang xem xét', 'In review'], ESCALATED: ['Đã chuyển L2', 'Escalated'], RESOLVED: ['Đã xử lý', 'Resolved'],
    DISMISSED: ['Đã bỏ qua', 'Dismissed'] };
  const WF_ACTION = { ACKNOWLEDGED: ['Nhận xử lý', 'Acknowledge'], IN_REVIEW: ['Bắt đầu xem xét', 'Start review'],
    RESOLVED: ['Đóng: đã xử lý', 'Close: resolved'], DISMISSED: ['Đóng: bỏ qua (dương tính giả)', 'Close: dismiss (false positive)'],
    REOPEN: ['Mở lại', 'Reopen'] };
  const WF_NEXT = { NEW: ['ACKNOWLEDGED', 'DISMISSED'], BACKLOG: ['ACKNOWLEDGED', 'DISMISSED'],
    ACKNOWLEDGED: ['IN_REVIEW', 'RESOLVED', 'DISMISSED'], IN_REVIEW: ['RESOLVED', 'DISMISSED'],
    ESCALATED: ['IN_REVIEW', 'RESOLVED'], RESOLVED: ['REOPEN'], DISMISSED: ['REOPEN'] };
  function wfBarHtml(rec, curStatus, locked, lockTitle) {
    const vi = isVi(), id = rec.recommendation_id;
    const st = curStatus === 'NEW' && effStatus(rec) === 'BACKLOG' ? 'BACKLOG' : curStatus;
    const label = (WF_STATUS[st] || [st, st])[vi ? 0 : 1];
    const l2 = appState.activeWorkspace === 'soc_l2';
    const nexts = st === 'ESCALATED' && !l2 ? [] : (WF_NEXT[st] || []);  // L2-ACT: an escalated case is L2's
    const btns = nexts.map(a => {
      const target = a === 'REOPEN' ? 'IN_REVIEW' : a;
      const cls = a === 'RESOLVED' ? 'btn btn-primary btn-sm' : (a === 'DISMISSED' ? 'btn btn-sm wf-dismiss' : 'btn btn-sm');
      return `<button class="${cls}" ${locked ? `disabled title="${esc(lockTitle)}"` : ''} onclick="changeRecStatus(${jsArg(id)}, ${jsArg(target)})">${esc(WF_ACTION[a][vi ? 0 : 1])}</button>`;
    }).join('');
    return `<div class="wf-bar" data-no-i18n><span class="wf-label">${vi ? 'Trạng thái' : 'Status'}:</span>`
      + `<span class="chip wf-cur" data-st="${esc(st)}">${esc(label)}</span>`
      + (btns ? `<span class="wf-sep">${vi ? 'Bước tiếp theo' : 'Next step'}:</span>${btns}` : '')
      + (locked ? `<span class="action-note wf-lock">${l2 ? (vi ? 'Quyết định đề xuất ứng phó trước (khung "Thao tác" bên phải, Four-Eyes).' : 'Decide the response proposal first (Actions panel, Four-Eyes).')
        : (vi ? 'Đã chuyển L2 — đang chờ L2 quyết định (Four-Eyes).' : 'Escalated — waiting for the L2 decision (Four-Eyes).')}</span>`
        : (st === 'ESCALATED' && !l2 ? `<span class="action-note wf-lock">${vi ? 'Đã chuyển L2 — L2 xử lý tiếp.' : 'Escalated — L2 takes it from here.'}</span>` : ''))
      + '</div>';
  }
  function effStatus(r) {
    const st = String(r.status || r.processing_status || 'NEW').toUpperCase();
    const t = tsOf(r);
    return (st === 'NEW' && t && dayKey(t) !== dayKey(Date.now())) ? 'BACKLOG' : st;
  }
  function wfChip(st) { const v = String(st || 'NEW').toUpperCase(); return `<span class="chip chip-wf chip-wf-${esc(v)}">${esc(v.replace(/_/g, ' '))}</span>`; }
  function isLive(r) { return String(r.source_mode || '').toLowerCase() === 'live'; }
  function srcChip(r) { return isLive(r) ? '' : `<span class="chip chip-sim" title="Not live data (${esc(r.source_mode || 'unknown')})">${esc(String(r.source_mode || 'unknown').toUpperCase())}</span>`; }
  function aiChip(r) { const m = String(r.ai_mode || r.ai_status || ''); return /rule_based|degraded|offline|deterministic|failed/i.test(m) ? `<span class="chip chip-ai-degraded" title="AI unavailable (${esc(m)}): deterministic rule-based triage produced this recommendation">AI DEGRADED</span>` : ''; }
  function riskCell(r) {
    const n = Number(r.risk_score);
    if (!Number.isFinite(n)) return '<span class="risk" title="No risk score recorded">–</span>';
    const c = n >= 80 ? 'var(--sev-critical)' : n >= 60 ? 'var(--sev-high)' : n >= 40 ? 'var(--sev-medium)' : 'var(--sev-low)';
    return `<span class="risk"><span class="risk-bar"><span style="width:${Math.max(0, Math.min(100, n))}%;background:${c}"></span></span>${esc(n)}</span>`;
  }
  function idCell(id) { const s = String(id || ''); const k = Math.max(0, s.length - 6); const pre = s.startsWith('rec-') ? 4 : 0; return `<code class="alert-id-cell" title="${esc(s)}"><span class="id-head"><span class="id-pre">${esc(s.slice(0, pre))}</span>${esc(s.slice(pre, k))}</span><span class="id-tail">${esc(s.slice(k))}</span></code>`; }
  function tsOf(r) { const t = Date.parse(r.timestamp || r.created_at || ''); return Number.isFinite(t) ? t : 0; }
  /* TIME-01 (2026-11-30): exact local time everywhere (was "16m ago"). Today => HH:MM:SS; other days => DD/MM HH:MM:SS.
     agoText() keeps the relative hint for tooltips and the secondary line; dayLabel() heads each day in the queue. */
  const pad2 = (n) => String(n).padStart(2, '0');
  const isVi = () => !window.SOC_I18N || window.SOC_I18N.lang === 'vi';
  function clockOf(ms) { const d = new Date(ms); return `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`; }
  function dayKey(ms) { const d = new Date(ms); return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}`; }
  function dateOf(ms) { const d = new Date(ms); return `${pad2(d.getDate())}/${pad2(d.getMonth() + 1)}/${d.getFullYear()}`; }
  function relTime(ms) {
    if (!ms) return '–';
    if (dayKey(ms) === dayKey(Date.now())) return clockOf(ms);
    const d = new Date(ms); return `${pad2(d.getDate())}/${pad2(d.getMonth() + 1)} ${clockOf(ms)}`;
  }
  function agoText(ms) {
    if (!ms) return '';
    const s = Math.max(0, (Date.now() - ms) / 1000), vi = isVi();
    if (s < 60) return vi ? `${Math.round(s)} giây trước` : `${Math.round(s)}s ago`;
    if (s < 3600) return vi ? `${Math.round(s / 60)} phút trước` : `${Math.round(s / 60)}m ago`;
    if (s < 86400) return vi ? `${Math.round(s / 3600)} giờ trước` : `${Math.round(s / 3600)}h ago`;
    return vi ? `${Math.round(s / 86400)} ngày trước` : `${Math.round(s / 86400)}d ago`;
  }
  function dayLabel(ms) {
    const vi = isVi(), d = new Date(ms), k = dayKey(ms), now = Date.now();
    const wd = vi ? ['Chủ nhật', 'Thứ Hai', 'Thứ Ba', 'Thứ Tư', 'Thứ Năm', 'Thứ Sáu', 'Thứ Bảy'][d.getDay()]
                  : ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'][d.getDay()];
    const rel = k === dayKey(now) ? (vi ? 'Hôm nay' : 'Today') : (k === dayKey(now - 86400000) ? (vi ? 'Hôm qua' : 'Yesterday') : '');
    return `${rel ? rel + ' · ' : ''}${wd}, ${dateOf(ms)}`;
  }
  function wazuhEpoch(r) { const m = /^(\d{10})\.\d+$/.exec(String(r.alert_id || '')); return m ? Number(m[1]) * 1000 : null; }
  function buildBursts(list, gapMs = 120000, minSize = 3) {
    const sorted = list.slice().sort((a, b) => tsOf(b) - tsOf(a));
    const groups = []; const open = new Map();
    for (const r of sorted) {
      const key = `${r.source_ip || '?'}|${r.host || '?'}|${isLive(r) ? 'live' : 'other'}`;
      const g = open.get(key);
      if (g && g.oldest - tsOf(r) <= gapMs) { g.items.push(r); g.oldest = tsOf(r); }
      else { const ng = { key, items: [r], newest: tsOf(r), oldest: tsOf(r) }; groups.push(ng); open.set(key, ng); }
    }
    return groups.map(g => g.items.length >= minSize ? { burst: true, ...g } : g.items.map(r => ({ burst: false, rec: r }))).flat()
      .sort((a, b) => (b.burst ? b.newest : tsOf(b.rec)) - (a.burst ? a.newest : tsOf(a.rec)));
  }
  /* UI-BURST-01 (2026-12-07, owner): the open state was keyed on key + newest timestamp, so every new alert joining a
     burst changed the key and collapsed the group the analyst had opened. It is now remembered per member alert: a burst
     stays open while it contains any alert that was in it when it was opened. */
  appState.openBursts = appState.openBursts || new Set();   // entries: `${g.key}#${recommendation_id}`
  appState.burstMembers = {};                                // data-burst id -> member keys (rebuilt each render)
  function burstMemberKeys(g) { return g.items.map(r => `${g.key}#${r.recommendation_id}`); }
  function burstIsOpen(g) { return burstMemberKeys(g).some(k => appState.openBursts.has(k)); }
  function toggleBurst(id) {
    const keys = appState.burstMembers[id] || [];
    const isOpen = keys.some(k => appState.openBursts.has(k));
    keys.forEach(k => isOpen ? appState.openBursts.delete(k) : appState.openBursts.add(k));
    if (isOpen) {  // also forget members that left the group, so closing really closes it
      const prefix = id.split('#')[0] + '#';
      Array.from(appState.openBursts).forEach(k => { if (k.startsWith(prefix)) appState.openBursts.delete(k); });
    }
  }
  function rowHtml(r, inBurst) {
    const st = (r.status || r.processing_status || 'NEW').toUpperCase();
    const tech = (r.mitre_techniques && r.mitre_techniques.length) ? r.mitre_techniques[0] : '';
    const ts = tsOf(r);
    const appr = r.requires_approval ? '<span class="chip chip-approval" title="A containment proposal needs a Four-Eyes L2 decision">L2 approval</span>' : '<span class="chip chip-advisory">Advisory</span>';
    return `<tr class="q-row${inBurst ? ' in-burst' : ''}${isLive(r) ? '' : ' is-sim'}${r.recommendation_id === appState.selectedRecId ? ' selected' : ''}" tabindex="0" data-sev="${esc(sevKey(r))}" data-rec="${esc(r.recommendation_id)}">
      <td>${sevChip(r.severity)}</td>
      <td>${idCell(r.recommendation_id)}</td>
      <td title="UTC ${esc(fmtUtc(r.timestamp))}"><div class="rel-time">${esc(ts ? clockOf(ts) : '–')}</div><div class="abs-time">${esc(ts ? dateOf(ts) + ' · ' + agoText(ts) : '')}</div></td>
      <td title="${esc(r.host || '')}">${esc(r.host || 'unknown')}</td>
      <td title="${esc(r.source_ip || r.target || '')}"><span class="ip">${esc(r.source_ip || r.target || '–')}</span></td>
      <td title="${esc(r.attack_type || '')}">${esc(shortAttack(r.attack_type))} ${srcChip(r)} ${aiChip(r)}</td>
      <td>${tech ? `<span class="chip chip-mitre">${esc(tech)}</span>` : '<span class="abs-time">–</span>'}</td>
      <td>${riskCell(r)}</td>
      <td>${wfChip(effStatus(r))}</td>
      <td>${appr}</td>
      <td><button class="btn-top btn-sm" tabindex="-1" aria-label="Inspect ${esc(r.recommendation_id)}"><svg class="soc-icon" viewBox="0 0 24 24"><circle cx="11" cy="11" r="8"/><line x1="21" x2="16.65" y1="21" y2="16.65"/></svg></button></td>
    </tr>`;
  }
  function burstHtml(g) {
    const open = burstIsOpen(g);
    const burstId = `${g.key}#${g.items[g.items.length - 1].recommendation_id}`;  // oldest member: stable as new alerts join
    appState.burstMembers[burstId] = burstMemberKeys(g);
    const mix = {}; let maxRisk = -1; let maxSev = 'LOW'; const order = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
    let fresh = 0;
    g.items.forEach(r => { const l = shortAttack(r.attack_type); mix[l] = (mix[l] || 0) + 1; maxRisk = Math.max(maxRisk, Number(r.risk_score) || 0);
      const sv = String(r.severity || 'LOW').toUpperCase(); if (order.indexOf(sv) > order.indexOf(maxSev)) maxSev = sv;
      if (String(r.status || 'NEW').toUpperCase() === 'NEW') fresh++; });
    const span = Math.max(1, Math.round((g.newest - g.oldest) / 1000));
    const r0 = g.items[0];
    const head = `<tr class="q-burst" tabindex="0" role="button" aria-expanded="${open}" data-burst="${esc(burstId)}">
      <td>${sevChip(maxSev)}</td>
      <td colspan="10"><span class="burst-chev">▸</span> <span class="burst-title">Burst · ${g.items.length} alerts</span>
        <span class="burst-meta"><span class="ip">${esc(r0.source_ip || '–')}</span> → ${esc(r0.host || '?')} · ${esc(span)}s · ${esc(relTime(g.newest))} · ${esc(fresh)} ${isVi() ? 'mới · rủi ro cao nhất' : 'new · max risk'} ${esc(maxRisk)}</span>
        <span class="burst-mix">${Object.entries(mix).sort((a, b) => b[1] - a[1]).map(([l, n]) => `<span class="chip chip-wf">${esc(l)} ×${esc(n)}</span>`).join('')}</span>
        ${srcChip(r0)}</td></tr>`;
    return head + (open ? g.items.map(r => rowHtml(r, true)).join('') : '');
  }
  function queueMatches(r, skip) {
    if (skip !== 'sev' && appState.sevFilter !== 'ALL' && (r.severity || '').toUpperCase() !== appState.sevFilter) return false;
    if (skip !== 'status' && appState.statusFilter !== 'ALL' && effStatus(r) !== appState.statusFilter) return false;  // NEW-01
    if (appState.modeFilter !== 'ALL' && (r.source_mode || 'simulation') !== appState.modeFilter) return false;
    if (appState.searchQuery) {
      const q = appState.searchQuery.toLowerCase();
      if (![r.recommendation_id, r.alert_id, r.host, r.source_ip, r.attack_type, r.description,
        (r.mitre_techniques || []).join(' ')].some(v => String(v || '').toLowerCase().includes(q))) return false;
    }
    return true;
  }
  /* QCOUNT-01 (owner 2026-12-02): every status tab and severity pill shows how many loaded alerts it would list, given
     the other active filters (severity / source / search). */
  function setPillCount(btn, n, title) {
    let c = btn.querySelector('.pill-count');
    if (!c) { c = document.createElement('span'); c.className = 'pill-count'; c.setAttribute('data-no-i18n', ''); btn.appendChild(c); }
    c.textContent = n > 999 ? '999+' : String(n);
    c.title = title;
  }
  function updateFilterCounts() {
    const recs = appState.recommendations || [];
    const partial = (appState.totalAvailable || recs.length) > recs.length;
    const title = partial ? `${isVi() ? 'Trong' : 'Within'} ${recs.length} ${isVi() ? 'alert mới nhất đã tải' : 'most recent loaded alerts'}` : '';
    const byStatus = {}, bySev = {};
    let stAll = 0, sevAll = 0;
    recs.forEach(r => {
      if (queueMatches(r, 'status')) { stAll++; const s = effStatus(r); byStatus[s] = (byStatus[s] || 0) + 1; }
      if (queueMatches(r, 'sev')) { sevAll++; const v = (r.severity || '').toUpperCase(); bySev[v] = (bySev[v] || 0) + 1; }
    });
    document.querySelectorAll('[data-st-filter]').forEach(b => setPillCount(b, b.dataset.stFilter === 'ALL' ? stAll : (byStatus[b.dataset.stFilter] || 0), title));
    document.querySelectorAll('[data-sev-filter]').forEach(b => setPillCount(b, b.dataset.sevFilter === 'ALL' ? sevAll : (bySev[b.dataset.sevFilter] || 0), title));
  }
  window.updateFilterCounts = updateFilterCounts;
  function renderQueueTable() {
    const list = (appState.recommendations || []).filter(r => queueMatches(r));
    updateFilterCounts();
    const total = appState.totalAvailable || appState.recommendations.length;
    $('queue-count-label').textContent = total > appState.recommendations.length
      ? `${list.length} shown · ${appState.recommendations.length} most recent of ${total}`
      : `${list.length} of ${total} alerts`;
    const tbody = $('queue-tbody');
    const qerr = $('queue-error'); if (qerr) { qerr.classList.toggle('on', !!appState.loadError); if (appState.loadError && $('queue-error-text')) $('queue-error-text').textContent = appState.loadError; }
    if (!appState.loaded) {
      tbody.innerHTML = Array.from({ length: 8 }, () => `<tr class="q-skel">${'<td><span></span></td>'.repeat(11)}</tr>`).join('');
      return;
    }
    if (appState.loadError && !appState.recommendations.length) {
      tbody.innerHTML = `<tr><td colspan="11" class="q-empty"><strong>Alerts could not be loaded</strong>${esc(appState.loadError)} Use Retry above or the refresh button.</td></tr>`;
      return;
    }
    if (!appState.recommendations.length) {
      tbody.innerHTML = `<tr><td colspan="11" class="q-empty"><strong>No alerts yet</strong>New Wazuh alerts appear here automatically while the realtime stream is connected.</td></tr>`;
      return;
    }
    if (!list.length) {
      tbody.innerHTML = `<tr><td colspan="11" class="q-empty"><strong>No alerts match the filters</strong>Clear the severity, status or source filter to see all ${esc(appState.recommendations.length)} loaded alerts.</td></tr>`;
      return;
    }
    // TIME-01: one heading row per local day (bursts are placed by their newest alert)
    const parts = buildBursts(list), perDay = new Map();
    appState.burstMembers = {};
    parts.forEach(x => { const k = dayKey(x.burst ? x.newest : tsOf(x.rec)); perDay.set(k, (perDay.get(k) || 0) + (x.burst ? x.items.length : 1)); });
    let lastDay = null;
    tbody.innerHTML = parts.map(x => {
      const ms = x.burst ? x.newest : tsOf(x.rec), k = dayKey(ms);
      const head = k !== lastDay ? `<tr class="q-day" data-no-i18n><td colspan="11">${esc(ms ? dayLabel(ms) : '–')} <span>${esc(perDay.get(k))} ${isVi() ? 'alert' : 'alerts'}</span></td></tr>` : '';
      lastDay = k;
      return head + (x.burst ? burstHtml(x) : rowHtml(x.rec, false));
    }).join('');
  }
  (function wireQueue() {
    const tb = $('queue-tbody');
    if (!tb || tb._v2) return; tb._v2 = true;
    const act = (el) => {
      const b = el.closest('tr.q-burst');
      if (b) { toggleBurst(b.dataset.burst); renderQueueTable(); return; }
      const r = el.closest('tr.q-row'); if (r) selectAndInvestigate(r.dataset.rec);
    };
    tb.addEventListener('click', (e) => act(e.target));
    tb.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); act(e.target); } });
  })();

  function renderInvestigationTimeline() {
    const panel = document.querySelector('#view-alert-investigation .inv-detail-panel');
    if (!panel) return;
    const rec = (appState.recommendations || []).find(r => r.recommendation_id === appState.selectedRecId);
    let box = $('inv-timeline'); if (box) box.remove();
    if (!rec) return;
    box = document.createElement('section'); box.id = 'inv-timeline'; box.className = 'inv-timeline';
    const stages = Array.isArray(rec.pipeline_stages) ? rec.pipeline_stages : [];
    const w = wazuhEpoch(rec); const c = Date.parse(rec.created_at || '');
    const ingress = (w && Number.isFinite(c)) ? `<div class="tl-step ok"><b>Wazuh → stored</b><span>${esc(((c - w) / 1000).toFixed(0))} s</span></div><span class="tl-arrow">›</span>` : '';
    const steps = stages.map(st => { const ok = /DONE|COMPLETE|SUCCESS|OK/i.test(st.status || ''); const fail = /FAIL|ERROR/i.test(st.status || ''); const warn = /DEGRADED|SKIPPED|NOT_RUN|IN_PROGRESS/i.test(st.status || '');
      return `<div class="tl-step ${fail ? 'fail' : warn ? 'warn' : ok ? 'ok' : ''}" title="${esc(st.label || st.stage)} · ${esc(st.status || '')}"><b>${esc(String(st.stage || '').replace(/_/g, ' ').toLowerCase())}</b><span>${st.duration_ms != null ? esc(Number(st.duration_ms).toFixed(1)) + ' ms' : esc(st.status || '')}</span></div>`; });
    const cats = {}; (Array.isArray(rec.evidence) ? rec.evidence : []).forEach(ev => { const md = (ev && ev.metadata) || {}; const k = md.evidence_category || ev.evidence_category || 'UNCLASSIFIED'; cats[k] = (cats[k] || 0) + 1; });
    const catLabel = { OBSERVED_FACT: 'Observed fact', CORRELATION: 'Correlation', AUTHORITATIVE_KNOWLEDGE: 'Authoritative knowledge', INFERENCE: 'Inference' };
    box.innerHTML = `<h4>Processing timeline ${srcChip(rec)} ${aiChip(rec)} <span class="chip chip-wf plain" style="margin-left:auto">executed: false</span></h4>`
      + (stages.length || ingress ? `<div class="tl-steps">${ingress}${steps.join('<span class="tl-arrow">›</span>')}</div>` : `<div class="l1-note">${rec.detail_loaded === false ? 'Loading pipeline stages…' : 'No pipeline stages recorded for this alert.'}</div>`)
      + (Object.keys(cats).length ? `<div class="ev-counts">${Object.entries(cats).map(([k, n]) => `<span class="chip chip-ev" data-cat="${esc(k)}" title="${esc(k)}">${esc(catLabel[k] || k)} ×${esc(n)}</span>`).join('')}</div>` : '');
    panel.prepend(box);
  }
  async function ensureRecDetail(recId) {
    const rec = appState.recommendations.find(r => r.recommendation_id === recId);
    if (!rec || rec.detail_loaded !== false || rec._detailLoading) return false;
    rec._detailLoading = true;
    try {
      const res = await apiFetch(`/api/v1/recommendations/${encodeURIComponent(recId)}`);
      if (!res || !res.ok) return false;
      const full = await res.json();
      // Giữ các trường đã được server làm phẳng trong bản summary; bổ sung trường chi tiết còn thiếu.
      for (const [k, v] of Object.entries(full)) { if (!(k in rec)) rec[k] = v; }
      // ESC-REASON / L2-ACT: workflow fields change while the console is open (escalation reason, approval requester,
      // EDR mode) — always take them from the fresh detail, never from the summary loaded earlier.
      ['analyst_review', 'approval', 'status', 'edr_live_response', 'case_file'].forEach(k => { if (k in full) rec[k] = full[k]; });
      rec.detail_loaded = true;
      return true;
    } catch (e) {
      console.warn('Không tải được chi tiết hồ sơ', recId, e);
      return false;
    } finally {
      rec._detailLoading = false;
    }
  }

  window.selectAndInvestigate = function(recId) {
    appState.selectedRecId = recId;
    appState.revealSelected = true;  // NOTIF-GO-01: an explicit pick scrolls its card into view (realtime renders do not)
    appState.agentRecId = recId;  // UI-QA-4: the AI assistant only uses an alert the analyst picked explicitly
    switchView('alert-investigation');
  };

  /* INVESTIGATION WORKSPACE RENDERING */
  /* UI-STEADY-01 (owner 2026-12-07, live S4): new alerts are inserted at the top and every render rebuilt the list and
     the detail, so the card and the section being read jumped away. The list keeps the card in view (the selected one,
     else the first visible one) at the same height; the detail keeps its scroll and open sections for the same alert. */
  function invListAnchor(box, list) {
    if (!box || !list) return null;
    const items = [...list.querySelectorAll('.inv-list-item[data-rec-id]')];
    const visible = (el) => el.offsetTop + el.offsetHeight > box.scrollTop && el.offsetTop < box.scrollTop + box.clientHeight;
    const el = items.find(i => i.classList.contains('active') && visible(i)) || items.find(visible);
    return el ? { id: el.dataset.recId, offset: el.offsetTop - box.scrollTop, top: box.scrollTop } : { id: null, top: box.scrollTop };
  }
  function restoreInvListAnchor(box, list, anchor) {
    if (!box || !list || !anchor) return;
    const el = anchor.id ? [...list.querySelectorAll('.inv-list-item[data-rec-id]')].find(i => i.dataset.recId === anchor.id) : null;
    box.scrollTop = el ? Math.max(0, el.offsetTop - anchor.offset) : anchor.top;
  }

  /* NOTIF-GO-01 (owner 2026-12-08): opening an alert from the bell showed its detail but left the list where it was,
     so the analyst could not see which card was opened. Only an explicit pick moves the list (UI-STEADY-01 intact). */
  function revealInvCard(box, list) {
    const el = list.querySelector('.inv-list-item.active');
    if (!box || !el) return;
    const fullyVisible = el.offsetTop >= box.scrollTop && el.offsetTop + el.offsetHeight <= box.scrollTop + box.clientHeight;
    if (!fullyVisible) box.scrollTop = Math.max(0, el.offsetTop - Math.round((box.clientHeight - el.offsetHeight) / 2));
  }
  /* An alert opened from the bell may be older than the loaded page: add its row so the detail shows that alert
     instead of falling back to the newest one. */
  function ensureRecListed(row) {
    const recs = appState.recommendations = appState.recommendations || [];
    if (!row || !row.recommendation_id || recs.some(r => r.recommendation_id === row.recommendation_id)) return;
    recs.push(Object.assign({ detail_loaded: false }, row));
  }

  function renderInvestigationWorkspace() {
    const jump = appState.jumpToHead === true; appState.jumpToHead = false;  // one-shot, consumed by this render
    const listContainer = $('inv-switcher-items');
    if (listContainer) {
      const listBox = listContainer.parentElement;
      const anchor = invListAnchor(listBox, listContainer);
      listContainer.innerHTML = appState.recommendations.map(r => `
        <div class="inv-list-item ${r.recommendation_id === appState.selectedRecId ? 'active' : ''}" data-rec-id="${esc(r.recommendation_id)}" onclick="selectAndInvestigate(${jsArg(r.recommendation_id)})">
          <div style="display:flex;justify-content:space-between;align-items:center;">
            ${sevChip(r.severity)}
            <span style="font-size:11px;font-family:var(--font-mono);color:var(--text-faint);">${esc(relTime(tsOf(r)))}</span>
          </div>
          <strong style="font-size:12.5px;color:var(--text-primary);">${esc(shortAttack(r.attack_type))} ${srcChip(r)}</strong>
          <div style="font-size:11.5px;color:var(--text-muted);"><span class="ip">${esc(r.source_ip || r.target || '–')}</span> → ${esc(r.host || '?')}</div>
        </div>
      `).join('');
      restoreInvListAnchor(listBox, listContainer, anchor);
      if (appState.revealSelected) revealInvCard(listBox, listContainer);
    }
    appState.revealSelected = false;

    const rec = appState.recommendations.find(r => r.recommendation_id === appState.selectedRecId) || appState.recommendations[0];
    const ws = $('inv-detail-workspace');
    if (!rec) {
      ws.innerHTML = '<div style="text-align:center;padding:60px 0;color:var(--text-muted);">No alert selected.</div>';
      renderInvestigationTimeline();
      return;
    }
    // 4N.32: danh sách tải bản summary; chi tiết (phân tích AI, playbook, bằng chứng) được tải lười rồi render lại.
    if (rec.detail_loaded === false) {
      ensureRecDetail(rec.recommendation_id).then((ok) => { if (ok) renderInvestigationWorkspace(); });
    }

    const srcAlert = rec.source_alert || {};
    const cf = rec.case_file || {};
    const observables = cf.observables || rec.observables || [];
    const tasks = cf.tasks || rec.tasks || [];
    const notes = cf.notes || rec.notes || [];
    const evList = rec.evidence || [];
    const pb = rec.recommended_playbook || {};
    const curStatus = (rec.status || rec.processing_status || 'NEW').toUpperCase();

    // Render Status Pills at top. WF-01: the backend refuses status changes on an escalated case whose approval is
    // still PENDING (409) — mirror it here so the analyst sees why instead of a failed click.
    const apr = ((rec.analyst_review || {}).approval || {}).approval_id ? rec.analyst_review.approval : (rec.approval || {});  // the persisted approval carries the current requester
    const awaitingDecision = curStatus === 'ESCALATED' && aprEff(apr) === 'PENDING'  // ADR-59: an expired one never locks
      && apr.requested_by && apr.requested_by !== 'system:orchestrator';
    const lockTitle = 'Escalated case awaiting the L2 approval decision (Four-Eyes). Decide it in Response Approvals first.';
    $('inv-status-pills').innerHTML = wfBarHtml(rec, curStatus, awaitingDecision, lockTitle) + escalationReasonHtml(rec);

    // Observables list
    let obsHtml = observables.map(o => `
      <div class="obs-tag">
        <span class="obs-type">${esc(o.type)}</span>
        <span class="obs-val">${esc(o.value)}</span>
        <button class="btn-copy" onclick="copyToClipboard(${jsArg(o.value)})">Copy</button>
      </div>
    `).join('');
    if (!obsHtml) {
      obsHtml = `
        <div class="obs-tag"><span class="obs-type">IP</span><span class="obs-val">${esc(rec.source_ip || '—')}</span><button class="btn-copy" onclick="copyToClipboard(${jsArg(rec.source_ip || '')});">Copy</button></div>
        <div class="obs-tag"><span class="obs-type">HOST</span><span class="obs-val">${esc(rec.host || 'unknown')}</span><button class="btn-copy" onclick="copyToClipboard(${jsArg(rec.host || '')});">Copy</button></div>
      `;
    }

    // Hybrid RAG list
    let ragHtml = evList.map(ev => `
      <div class="rag-item">
        <div class="rag-item-head">
          <span>${esc(ev.entity_type || 'Technique')} [${esc(ev.entity_value || '–')}] &rarr; ${esc(ev.relationship || 'RELATES_TO')} &rarr; ${esc(ev.target_value || '–')}</span>
          <span class="rag-provenance-tag">${esc(ev.origin || ev.source || 'graph_live')}</span>
        </div>
        <div class="rag-desc">${esc(ev.description || '')}</div>
      </div>
    `).join('');
    if (!ragHtml) {
      ragHtml = '<p style="color:var(--text-muted);font-size:11px;margin:0;">No external graph evidence found beyond baseline mappings.</p>';
    }

    // SOP Tasks
    let taskHtml = tasks.map(t => {
      const isDone = t.status === 'COMPLETED';
      return `
        <div class="task-item ${isDone ? 'completed' : ''}">
          <input type="checkbox" ${isDone ? 'checked' : ''} onchange="toggleTaskState(${jsArg(rec.recommendation_id)}, ${jsArg(t.task_id)}, this.checked)">
          <span><strong>${esc(t.title)}</strong> &middot; <small style="color:var(--text-muted);">${esc(t.task_id)}</small></span>
        </div>
      `;
    }).join('');
    if (!taskHtml) {
      taskHtml = '<div style="color:var(--text-muted);font-size:12px;">No SOP tasks recorded for this alert.</div>';
    }

    // Notes timeline
    let notesHtml = notes.map(n => `
      <div class="note-entry">
        <strong>${tsSpan(n.timestamp)} &middot; ${esc(n.author || 'Analyst')}:</strong> ${esc(n.text)}
      </div>
    `).join('');

    const ICON_BRAIN = '<svg class="soc-icon" viewBox="0 0 24 24"><path d="M12 5a3 3 0 1 0-5.997.125 4 4 0 0 0-2.526 5.77 4 4 0 0 0 .556 6.588A4 4 0 1 0 12 18Z"/><path d="M12 5a3 3 0 1 1 5.997.125 4 4 0 0 1 2.526 5.77 4 4 0 0 1-.556 6.588A4 4 0 1 1 12 18Z"/></svg>';
    // UI-STEADY-01: same alert re-rendered (new alert arrived, status changed) → keep scroll and open/closed sections
    // NOTIF-GO-01: opening from the bell always lands on the alert header, even when that alert is already open
    const sameRec = ws.dataset.recId === rec.recommendation_id && !jump;
    const keepTop = sameRec ? ws.scrollTop : 0;
    const keepWin = sameRec ? window.scrollY : null;
    const keepOpen = sameRec ? [...ws.querySelectorAll('details')].map(d => d.open) : null;
    ws.innerHTML = `
      <!-- Header Block -->
      <div class="inv-head">
        <div style="min-width:0">
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
            ${sevChip(rec.severity)} ${wfChip(effStatus(rec))} ${isLive(rec) ? '<span class="chip chip-live">LIVE</span>' : srcChip(rec)} ${aiChip(rec)}
            <code class="alert-id-cell">${idCell(rec.recommendation_id)}</code>
          </div>
          <h3>${esc(rec.description || rec.summary || shortAttack(rec.attack_type))}</h3>
          <div class="meta">Rule <code>${esc(rec.rule_id || '–')}</code> (level ${esc(rec.rule_level != null ? rec.rule_level : '–')}) · Attacker <span class="ip">${esc(rec.source_ip || '–')}</span> → <code>${esc(rec.host || '–')}</code> · ${tsSpan(rec.timestamp)}</div>
        </div>
        <div class="inv-risk">
          ${(() => { const n = Number(rec.risk_score); if (!Number.isFinite(n)) return '<div class="v" style="color:var(--text-faint)">–</div><div class="l">No risk score</div>';
            const c = n >= 80 ? 'var(--sev-critical)' : n >= 60 ? 'var(--sev-high)' : n >= 40 ? 'var(--sev-medium)' : 'var(--sev-low)';
            return `<div class="v" style="color:${c}">${esc(n)}<span style="font-size:15px;color:var(--text-faint)">/100</span></div><div class="l">Risk assessment</div>`; })()}
        </div>
      </div>

      <div class="inv-grid">
      <div class="inv-main">
      <!-- Section: Observables Hub -->
      <div class="detail-card-section">
        <div class="detail-section-title">
          <svg class="soc-icon" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><circle cx="12" cy="12" r="3"/></svg>
          <span>Observables &amp; Indicators of Compromise (IOCs)</span>
        </div>
        <div class="obs-grid">${obsHtml}</div>
      </div>

      <!-- Section: Hybrid RAG Knowledge Fusion -->
      <div class="detail-card-section">
        <div class="detail-section-title">
          <svg class="soc-icon" viewBox="0 0 24 24"><path d="M12 2v4"/><path d="m4.93 4.93 2.83 2.83"/><circle cx="12" cy="12" r="3"/></svg>
          <span>Hybrid RAG Retrieved Knowledge &amp; Provenance Citations</span>
        </div>
        <div style="display:flex;flex-direction:column;gap:6px;">${ragHtml}</div>
      </div>

      <!-- Section: Epistemological Evidence & AI Analyst Structured Report -->
      <div class="detail-card-section">
        <div class="detail-section-title">
          <svg class="soc-icon" viewBox="0 0 24 24"><path d="m9 12 2 2 4-4"/><circle cx="12" cy="12" r="10"/></svg>
          <span>Epistemological Evidence Framework &amp; AI Reasoning (Separated Facts, Inferences, Hypotheses, Recommendations)</span>
        </div>
        
        <!-- Tier 1: Verified Telemetry Facts -->
        <div class="epistemic-card epistemic-fact">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">
            <strong style="color:var(--status-ok);font-size:12px;">1. Verified Telemetry Facts (P0 Invariant)</strong>
            <span class="badge-epistemic fact">VERIFIED FACT</span>
          </div>
          <div style="font-size:11px;color:var(--text-muted);line-height:1.5;">
            ${(rec.analysis && rec.analysis.facts && rec.analysis.facts.length) 
              ? `<ul style="margin:0;padding-left:16px;">${rec.analysis.facts.map(f => `<li>${esc(f)}</li>`).join('')}</ul>`
              : `<p style="margin:0;">Sensor Rule: <code>${esc(rec.rule_id || '—')}</code> (Level: ${esc(rec.rule_level || '—')}) &middot; Host: <code>${esc(rec.host || 'unknown')}</code> &middot; Attacker IP: <code>${esc(rec.source_ip || rec.target || '—')}</code></p>`
            }
          </div>
        </div>

        <!-- Tier 2: Synthesized Knowledge Inferences -->
        <div class="epistemic-card epistemic-inference">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">
            <strong style="color:var(--blue-accent);font-size:12px;">2. Synthesized Knowledge Inferences (P1 Grounded)</strong>
            <span class="badge-epistemic inference">SYNTHESIZED INFERENCE</span>
          </div>
          <div style="font-size:11px;color:var(--text-muted);line-height:1.5;">
            ${(rec.analysis && rec.analysis.inferences && rec.analysis.inferences.length)
              ? `<ul style="margin:0;padding-left:16px;">${rec.analysis.inferences.map(inf => `<li>${esc(inf)}</li>`).join('')}</ul>`
              : `<p style="margin:0;">Attack Classification: <strong>${esc(rec.attack_type || '—')}</strong> &middot; Correlated Evidence Items: <strong>${evList.length} verified graph links</strong></p>`
            }
          </div>
        </div>

        <!-- Tier 3: AI Working Hypotheses -->
        <div class="epistemic-card epistemic-hypothesis">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">
            <strong style="color:var(--status-warn);font-size:12px;">3. AI Working Hypotheses (P2 Bounded)</strong>
            <span class="badge-epistemic hypothesis">AI WORKING HYPOTHESIS</span>
          </div>
          <div style="font-size:11px;color:var(--text-main);line-height:1.5;">
            ${(rec.analysis && rec.analysis.hypotheses && rec.analysis.hypotheses.length)
              ? `<ul style="margin:0;padding-left:16px;">${rec.analysis.hypotheses.map(h => `<li>${esc(h)}</li>`).join('')}</ul>`
              : `<p style="margin:0;">${esc(rec.ai_summary || rec.summary || 'AI Analyst concluded investigation with grounded rule-engine evidence.')}</p>`
            }
          </div>
        </div>

        <!-- Tier 4: Advisory Recommendations & Containment Actions -->
        <div class="epistemic-card" style="border-left:3px solid var(--purple-intel);background:rgba(168,85,247,0.06);margin-top:6px;">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">
            <strong style="color:var(--purple-intel);font-size:12px;">4. Advisory Recommendations (Advisory Only &middot; executed: false)</strong>
            <span class="chip chip-wf plain">ADVISORY ONLY</span>
          </div>
          <div style="font-size:11px;color:var(--text-muted);line-height:1.5;">
            ${(rec.analysis && rec.analysis.recommendations && rec.analysis.recommendations.length)
              ? `<ul style="margin:0;padding-left:16px;">${rec.analysis.recommendations.map(r => `<li>${esc(r)}</li>`).join('')}</ul>`
              : `<p style="margin:0;">Advisory Action: <strong style="color:var(--purple-intel);">${esc(rec.recommended_action || '—')}</strong> &middot; Target: <code>${esc(rec.source_ip || rec.target || '—')}</code></p>`
            }
          </div>
          <div style="margin-top:8px;padding-top:6px;border-top:1px solid var(--border-subtle);display:flex;justify-content:space-between;font-size:10px;font-family:var(--font-mono);">
            <span>Enforcement Mode: <strong style="color:var(--status-ok);">HUMAN-IN-THE-LOOP (4-EYES APPROVAL REQUIRED)</strong></span>
            <span style="color:var(--text-secondary);">executed: false (GUARANTEED)</span>
          </div>
        </div>
      </div>

      <!-- Section: SOP Task Checklist & Case Notes -->
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px;">
        <div class="detail-card-section">
          <div class="detail-section-title">
            <svg class="soc-icon" viewBox="0 0 24 24"><path d="m9 11 3 3L22 4"/><path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"/></svg>
            <span>SOP Investigation Tasks Checklist</span>
          </div>
          <div style="display:flex;flex-direction:column;gap:4px;">${taskHtml}</div>
        </div>

        <div class="detail-card-section">
          <div class="detail-section-title">
            <svg class="soc-icon" viewBox="0 0 24 24"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/></svg>
            <span>Investigation Notes &amp; Audit Trail</span>
          </div>
          <div class="note-row-add">
            <input type="text" id="inv-new-note" placeholder="Add analyst investigation note...">
            <button class="btn-top btn-primary-soc" onclick="submitNote(${jsArg(rec.recommendation_id)})">Add</button>
          </div>
          <div class="note-timeline" id="inv-notes-timeline">${notesHtml || '<div style="color:var(--text-muted);font-size:11px;">No notes recorded.</div>'}</div>
        </div>
      </div>

      <!-- Section: Safe Raw Event Collapsible (text only, never rendered as HTML) -->
      <details style="margin-top:8px;">
        <summary style="cursor:pointer;color:var(--text-muted);font-size:11px;font-weight:700;">View Safe Normalized JSON Payload</summary>
        <div class="code-box" style="margin-top:6px;">${esc(JSON.stringify(srcAlert, null, 2))}</div>
      </details>
      </div>
      <aside class="inv-side">
        <section class="ai-panel" aria-label="AI recommendation">
          <h4>${ICON_BRAIN}AI recommendation</h4>
          <div class="ai-meta">
            ${(() => { const md = (rec.analysis && rec.analysis.result && rec.analysis.result.model_metadata) || {}; const out = [];
              out.push(aiClass(rec) === 'ai' ? '<span class="chip chip-ai">AI analysis</span>' : aiClass(rec) === 'rules' ? aiChip(rec) : '<span class="chip chip-wf plain">AI mode not recorded</span>');
              if (md.cached) out.push('<span class="chip chip-wf plain">cache hit</span>');
              return out.join(' '); })()}
          </div>
          ${(rec.analysis && rec.analysis.recommendations && rec.analysis.recommendations.length)
            ? `<ul>${rec.analysis.recommendations.map(x => `<li>${esc(x)}</li>`).join('')}</ul>`
            : `<ul><li>Advisory action: <b>${esc(rec.recommended_action || '—')}</b></li><li>Target: <code>${esc(rec.source_ip || rec.target || '—')}</code></li></ul>`}
          <div class="adv"><span>ADVISORY ONLY</span><span>executed: false</span></div>
        </section>

        <section class="detail-card-section" aria-label="Analyst actions">
          <div class="detail-section-title"><span>Analyst actions</span></div>
          ${analystActionsHtml(rec, curStatus)}
          ${edrExecHtml(rec)}
        </section>

        <section class="detail-card-section" aria-label="Evidence provenance">
          <div class="detail-section-title"><span>Evidence provenance</span></div>
          ${(() => { const cats = {}; (rec.evidence || []).forEach(ev => { const md = (ev && ev.metadata) || {}; const k = md.evidence_category || ev.evidence_category || 'UNCLASSIFIED'; cats[k] = (cats[k] || 0) + 1; });
            const lab = { OBSERVED_FACT: 'Observed fact', CORRELATION: 'Correlation', AUTHORITATIVE_KNOWLEDGE: 'Authoritative knowledge', INFERENCE: 'Inference', UNCLASSIFIED: 'Unclassified' };
            return Object.keys(cats).length ? `<div class="ev-counts">${Object.entries(cats).map(([k, n]) => `<span class="chip chip-ev" data-cat="${esc(k)}">${esc(lab[k] || k)} ×${esc(n)}</span>`).join('')}</div>`
              : `<div style="color:var(--text-muted);font-size:12px">${rec.detail_loaded === false ? 'Loading evidence…' : 'No evidence items recorded.'}</div>`; })()}
        </section>
      </aside>
      </div>
    `;
    ws.dataset.recId = rec.recommendation_id;
    renderInvestigationTimeline();  // UI-STEADY-01: before the scroll is restored (it used to be inserted later, above)
    if (sameRec) {
      const det = [...ws.querySelectorAll('details')];
      if (keepOpen && keepOpen.length === det.length) det.forEach((d, i) => { d.open = keepOpen[i]; });
      ws.scrollTop = keepTop;
      if (keepWin != null) window.scrollTo(window.scrollX, keepWin);
    } else {
      ws.scrollTop = 0;  // another alert opens at its header
      if (jump) {        // narrow screens scroll the page itself: bring the header on screen
        const top = ws.getBoundingClientRect().top;
        if (top < 0 || top > window.innerHeight - 120) window.scrollTo(window.scrollX, Math.max(0, window.scrollY + top - 80));
      }
    }
  }

  /* CASES VIEW RENDERING */
  function renderCasesView() {
    const grid = $('cases-grid');
    if (!grid) return;
    grid.innerHTML = appState.recommendations.map(r => {
      // OPT-03: the summary list carries case_meta/task_progress; full case_file only after the detail is loaded.
      const cf = r.case_file || r.case_meta || {};
      const caseId = cf.case_id || (`CASE-${(r.alert_id || 'UNKNOWN').substring(0, 8)}`);
      const tlp = cf.tlp || '';
      const pap = cf.pap || '';
      const prio = cf.priority || '';
      const fullTasks = (r.case_file && r.case_file.tasks) || r.tasks;
      const tp = Array.isArray(fullTasks)
        ? { done: fullTasks.filter(t => t.status === 'COMPLETED').length, total: fullTasks.length }
        : (r.task_progress || { done: 0, total: 0 });
      const completed = tp.done;
      const pct = tp.total ? Math.round((completed / tp.total) * 100) : 0;

      return `
        <div class="kpi-card" style="cursor:pointer;" onclick="selectAndInvestigate(${jsArg(r.recommendation_id)})">
          <div style="display:flex;justify-content:space-between;align-items:center;">
            <strong style="color:var(--blue-accent);font-family:var(--font-mono);">${esc(caseId)}</strong>
            <span class="badge-sev ${r.severity}">${esc(r.severity)}</span>
          </div>
          <strong style="font-size:13px;color:var(--text-main);margin:4px 0;">${esc(r.attack_type || 'Security Incident')}</strong>
          <p style="font-size:11px;color:var(--text-muted);margin:0 0 8px;line-height:1.4;">${esc(r.summary || r.description || '').substring(0, 100)}...</p>
          <div style="display:flex;gap:4px;margin-bottom:8px;">
            ${tlp ? `<span class="badge-status">${esc(tlp)}</span>` : ''}
            ${pap ? `<span class="badge-status">${esc(pap)}</span>` : ''}
            ${prio ? `<span class="badge-status">${esc(prio)}</span>` : ''}
          </div>
          <div style="font-size:10px;color:var(--text-muted);margin-bottom:4px;display:flex;justify-content:space-between;">
            <span>Tasks: ${completed}/${tp.total}</span>
            <span>${pct}%</span>
          </div>
          <div style="height:4px;background:var(--border-subtle);border-radius:2px;overflow:hidden;">
            <div style="height:100%;width:${pct}%;background:var(--blue-accent);"></div>
          </div>
        </div>
      `;
    }).join('');
  }

  /* MITRE ATT&CK SKG VIEW */
  function renderSkgView() {
    const grid = $('skg-tactics-grid');
    if (!grid) return;
    const tactics = [
      { name: "Initial Access (TA0001)", techniques: ["T1190 - Exploit Public-Facing Application", "T1078 - Valid Accounts"] },
      { name: "Execution (TA0002)", techniques: ["T1059.001 - PowerShell", "T1059.003 - Windows Command Shell"] },
      { name: "Persistence (TA0003)", techniques: ["T1078.003 - Local Accounts", "T1136.001 - Create Local Account"] },
      { name: "Defense Evasion (TA0005)", techniques: ["T1070.001 - Clear Event Logs", "T1027 - Obfuscated Files/Info"] },
      { name: "Credential Access (TA0006)", techniques: ["T1110.003 - Password Spraying", "T1003 - OS Credential Dumping"] },
      { name: "Discovery (TA0007)", techniques: ["T1083 - File and Directory Discovery", "T1082 - System Information Discovery"] },
      { name: "Lateral Movement (TA0008)", techniques: ["T1021.002 - SMB/Windows Admin Shares", "T1021.001 - Remote Desktop Protocol"] },
      { name: "Command and Control (TA0011)", techniques: ["T1071.001 - Web Protocols (HTTP/S)", "T1095 - Non-Application Layer Protocol"] },
      { name: "Impact (TA0040)", techniques: ["T1498 - Network Denial of Service", "T1486 - Data Encrypted for Impact"] }
    ];

    grid.innerHTML = tactics.map(tac => `
      <div style="background:var(--bg-elevated);border:1px solid var(--border-subtle);border-radius:var(--radius-md);padding:12px;">
        <strong style="color:var(--purple-intel);font-size:12px;display:block;margin-bottom:8px;">${tac.name}</strong>
        <ul style="list-style:none;padding:0;margin:0;display:flex;flex-direction:column;gap:4px;">
          ${tac.techniques.map(t => `<li style="font-size:11px;font-family:var(--font-mono);color:var(--text-muted);"><span style="color:#60a5fa;">▸</span> ${t}</li>`).join('')}
        </ul>
      </div>
    `).join('');
  }

  /* OSG GRAPH CANVAS (SVG RENDERING) */
  let osgZoom = 1.0;
  window.zoomOsg = function(factor) {
    osgZoom *= factor;
    applyOsgTransform();
  };
  window.resetOsgZoom = function() {
    osgZoom = 1.0;
    applyOsgTransform();
  };
  function applyOsgTransform() {
    const g = $('osg-canvas-group');
    if (g) g.setAttribute('transform', `scale(${osgZoom})`);
  }

  function fillOsgAlertFilter() {
    const sel = $('osg-alert-filter');
    if (!sel) return;
    const current = sel.value;
    const recs = (appState.recommendations || []).slice(0, 50);
    sel.innerHTML = '<option value="">Overview (last 50 alerts)</option>' + recs.map(r => {
      const id = r.alert_id || r.recommendation_id;
      return `<option value="${esc(id)}">${esc(id)} · ${esc(r.severity || '')} · ${esc((r.source_ip || '').slice(0, 18))}</option>`;
    }).join('');
    if (current && recs.some(r => (r.alert_id || r.recommendation_id) === current)) sel.value = current;
  }

  async function loadAndRenderOsg() {
    fillOsgAlertFilter();
    const alertId = $('osg-alert-filter').value;
    const path = alertId ? `/api/v1/graph/osg/${encodeURIComponent(alertId)}` : '/api/v1/graph/osg?limit=50';
    const summary = $('osg-summary');
    try {
      const res = await apiFetch(path);
      if (!res || !res.ok) {
        if (summary) summary.textContent = `Graph unavailable (${res ? 'HTTP ' + res.status : 'no response'}).`;
        renderOsgSvg({ nodes: [], edges: [] });
        return;
      }
      const data = await res.json();
      if (summary) {
        summary.textContent = data.total_nodes
          ? `${data.alerts_in_graph} alert(s) · ${data.total_nodes} nodes · ${data.total_edges} edges · ${data.shared_entities} shared entit${data.shared_entities === 1 ? 'y' : 'ies'}`
            + (data.alerts_without_entities ? ` · ${data.alerts_without_entities} alert(s) without extracted entities` : '')
            + (data.truncated ? ' · truncated' : '') + ' — source: persisted extracted entities'
          : '';
      }
      renderOsgSvg(data);
    } catch(err) {
      console.error("Error fetching OSG graph:", err);
      if (summary) summary.textContent = 'Graph unavailable (network error).';
    }
  }

  function renderOsgSvg(graphData) {
    const svg = $('osg-svg-canvas');
    if (!svg) return;
    svg.innerHTML = '';

    const width = svg.clientWidth || 900;
    const height = svg.clientHeight || 600;
    svg.setAttribute('viewBox', `0 0 ${width} ${height}`);

    const nodes = graphData.nodes || [];
    const edges = graphData.edges || [];

    if (!nodes.length) {
      const msg = (graphData.alerts_without_entities || 0) > 0
        ? 'No entities were extracted from these alerts.'
        : 'No alerts with extracted entities yet.';
      svg.innerHTML = `<text x="${width/2}" y="${height/2}" fill="#64748b" text-anchor="middle" font-size="14">${esc(msg)}</text>`;
      return;
    }

    const g = document.createElementNS('http://www.w3.org/2000/svg', 'g');
    g.id = 'osg-canvas-group';
    svg.appendChild(g);

    // Layout calculation: circular / star layout
    const cx = width / 2;
    const cy = height / 2;
    const nodePos = {};

    const alertNodes = nodes.filter(n => n.type === 'Alert');
    const entityNodes = nodes.filter(n => n.type !== 'Alert');
    const ring = (list, radius, phase) => list.forEach((n, i) => {
      const angle = phase + (i / (list.length || 1)) * 2 * Math.PI;
      nodePos[n.id] = { x: cx + radius * Math.cos(angle), y: cy + radius * Math.sin(angle) };
    });
    const minSide = Math.min(width, height);
    if (alertNodes.length === 1) nodePos[alertNodes[0].id] = { x: cx, y: cy };
    else ring(alertNodes, minSide * 0.18, -Math.PI / 2);
    ring(entityNodes, minSide * 0.40, -Math.PI / 2 + Math.PI / Math.max(entityNodes.length, 1));

    // Draw Edges
    edges.forEach(e => {
      const p1 = nodePos[e.source];
      const p2 = nodePos[e.target];
      if (p1 && p2) {
        const line = document.createElementNS('http://www.w3.org/2000/svg', 'line');
        line.setAttribute('x1', p1.x);
        line.setAttribute('y1', p1.y);
        line.setAttribute('x2', p2.x);
        line.setAttribute('y2', p2.y);
        line.setAttribute('stroke', '#334155');
        line.setAttribute('stroke-width', '1.5');
        line.setAttribute('stroke-dasharray', e.type === 'INDICATES' ? '4,4' : 'none');
        g.appendChild(line);

        // Edge label
        const text = document.createElementNS('http://www.w3.org/2000/svg', 'text');
        text.setAttribute('x', (p1.x + p2.x) / 2);
        text.setAttribute('y', (p1.y + p2.y) / 2 - 3);
        text.setAttribute('fill', '#64748b');
        text.setAttribute('font-size', '9');
        text.setAttribute('font-family', 'var(--font-mono)');
        text.setAttribute('text-anchor', 'middle');
        text.textContent = e.type;
        g.appendChild(text);
      }
    });

    // Draw Nodes
    nodes.forEach(n => {
      const pos = nodePos[n.id] || { x: cx, y: cy };
      const nodeG = document.createElementNS('http://www.w3.org/2000/svg', 'g');
      nodeG.style.cursor = 'pointer';

      let fill = '#3b82f6';
      let circle_stroke = '#fff';
      if (n.type === 'Alert') fill = n.severity === 'CRITICAL' ? '#ef4444' : '#f97316';
      else if (n.type === 'IPAddress') fill = '#06b6d4';
      else if (n.type === 'Host') fill = '#3b82f6';
      else if (n.type === 'Process') fill = '#eab308';
      else if (n.type === 'User') fill = '#10b981';
      else if (n.type === 'Technique') fill = '#a855f7';
      else if (n.type === 'Hash' || n.type === 'CVE') fill = '#f43f5e';
      else if (n.type === 'Domain' || n.type === 'Port') fill = '#14b8a6';
      if (n.type !== 'Alert' && n.properties && n.properties.alert_count > 1) circle_stroke = '#facc15';

      const circle = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
      circle.setAttribute('cx', pos.x);
      circle.setAttribute('cy', pos.y);
      circle.setAttribute('r', n.type === 'Alert' ? '18' : '13');
      circle.setAttribute('fill', fill);
      circle.setAttribute('stroke', circle_stroke);
      circle.setAttribute('stroke-width', '2');
      circle.setAttribute('opacity', '0.9');

      const label = document.createElementNS('http://www.w3.org/2000/svg', 'text');
      label.setAttribute('x', pos.x);
      label.setAttribute('y', pos.y + 24);
      label.setAttribute('fill', '#f1f5f9');
      label.setAttribute('font-size', '10');
      label.setAttribute('font-weight', '600');
      label.setAttribute('text-anchor', 'middle');
      label.textContent = String(n.label || n.id).substring(0, 22);
      const tip = document.createElementNS('http://www.w3.org/2000/svg', 'title');
      tip.textContent = `${n.type}: ${n.label || n.id}`;
      nodeG.appendChild(tip);

      nodeG.appendChild(circle);
      nodeG.appendChild(label);

      nodeG.addEventListener('click', () => {
        $('osg-node-info').innerHTML = `
          <strong>${esc(n.type)}: ${esc(n.label || n.id)}</strong>
          ${n.type !== 'Alert' && n.properties && n.properties.alert_count > 1 ? `<div style="font-size:11px;color:#facc15;margin-top:4px;">Shared by ${n.properties.alert_count} alerts</div>` : ''}
          <div style="font-size:10px;color:var(--text-muted);margin:4px 0;">Category: <code>${esc(n.category || 'OSG_TELEMETRY')}</code></div>
          <div class="code-box" style="margin-top:6px;max-height:120px;">${esc(JSON.stringify(n.properties || {}, null, 2))}</div>
        `;
      });

      g.appendChild(nodeG);
    });
  }

  $('btn-refresh-osg').addEventListener('click', loadAndRenderOsg);
  $('osg-alert-filter').addEventListener('change', loadAndRenderOsg);

  /* HYBRID RAG TESTER */
  window.runQuickRag = function(q) {
    $('rag-query-input').value = q;
    $('btn-run-rag-test').click();
  };

  $('btn-run-rag-test').addEventListener('click', async () => {
    const q = $('rag-query-input').value.trim();
    if (!q) return;
    const container = $('rag-results-container');
    container.innerHTML = '<div style="color:var(--text-muted);font-size:11px;">Querying Hybrid RAG (BM25 + Vector + Graph)...</div>';
    try {
      const res = await apiFetch('/api/knowledge/retrieval-test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ question: q }),
      });
      if (!res || !res.ok) throw new Error("HTTP " + res.status);
      const data = await res.json();
      if (!data.evidence || !data.evidence.length) {
        container.innerHTML = '<div style="color:var(--text-muted);font-size:11px;">No evidence matched in the local knowledge corpus.</div>';
        return;
      }
      container.innerHTML = data.evidence.map(ev => `
        <div class="rag-item">
          <div class="rag-item-head">
            <span>${esc(ev.source || 'Knowledge Base')} &middot; ${esc(ev.entity_type || 'Evidence')}</span>
            <span class="rag-provenance-tag">${esc(ev.evidence_id || 'ID')}</span>
          </div>
          <div class="rag-desc">${esc(ev.description || '')}</div>
        </div>
      `).join('');
    } catch(err) {
      container.innerHTML = `<div style="color:var(--sev-critical);font-size:11px;">Retrieval error: ${esc(err.message)}</div>`;
    }
  });

  /* APPROVAL DECISION HANDLER */
  function askDecisionReason(apprId, decision) {
    const dlg = $('decision-dialog');
    if (!dlg || typeof dlg.showModal !== 'function') return Promise.resolve(null);
    const a = (appState.approvals || []).find(x => x.approval_id === apprId) || {};
    const me = (JSON.parse(sessionStorage.getItem('soc_user') || '{}') || {}).username || 'you';
    $('dd-title').textContent = decision === 'APPROVED' ? 'Approve proposal' : 'Reject proposal';
    $('dd-facts').innerHTML = [['Proposal', apprId], ['Action', a.action || '–'], ['Target', a.target || '–'], ['Risk', a.risk_score != null ? `${a.risk_score}/100` : '–'], ['Requested by', a.requested_by || '–'], ['Decided by', me]]
      .map(([k, v]) => `<dt>${esc(k)}</dt><dd class="mono" style="margin:0">${esc(v)}</dd>`).join('');
    $('dd-foureyes').innerHTML = `Four-Eyes: requester and approver must differ — enforced by the server. <span class="adv-line">ADVISORY ONLY — executed: false</span>`;
    const btn = $('dd-submit'); btn.className = decision === 'APPROVED' ? 'primary' : 'danger';
    btn.textContent = decision === 'APPROVED' ? 'Approve' : 'Reject';
    const ta = $('dd-reason'); ta.value = ''; btn.disabled = true;
    ta.oninput = () => { btn.disabled = ta.value.trim().length < 5; };
    return new Promise(resolve => {
      const done = (v) => { dlg.close(); resolve(v); };
      $('dd-cancel').onclick = () => done(null);
      dlg.onclose = () => resolve(null);
      $('decision-form').onsubmit = (e) => { e.preventDefault(); const v = ta.value.trim(); if (v.length >= 5) done(v); };
      dlg.showModal(); ta.focus();
    });
  }
  function askEscalationReason(rec, requestApproval) {
    const dlg = $('decision-dialog');
    if (!dlg || typeof dlg.showModal !== 'function') return Promise.resolve(null);
    const me = (JSON.parse(sessionStorage.getItem('soc_user') || '{}') || {}).username || 'you';
    const ap = rec.approval || {};
    $('dd-title').textContent = requestApproval ? 'Request L2 approval' : 'Escalate to L2';
    $('dd-facts').innerHTML = [['Alert', rec.recommendation_id], ['Attacker → target', `${rec.source_ip || '–'} → ${rec.host || '–'}`], ['Proposal', requestApproval ? `${ap.action || '–'} → ${ap.target || '–'}` : '—'], ['Requested by', me]]
      .map(([k, v]) => `<dt>${esc(k)}</dt><dd class="mono" style="margin:0">${esc(v)}</dd>`).join('');
    $('dd-foureyes').innerHTML = `Status becomes <b>ESCALATED</b>. You become the requester of a pending proposal, so Four-Eyes prevents you from approving it yourself. <span class="adv-line">ADVISORY ONLY — executed: false</span>`;
    const btn = $('dd-submit'); btn.className = 'primary'; btn.textContent = requestApproval ? 'Request approval' : 'Escalate';
    const ta = $('dd-reason'); ta.value = ''; btn.disabled = true;
    ta.oninput = () => { btn.disabled = ta.value.trim().length < 10; };  // L2-ACT: L2 must know why
    return new Promise(resolve => {
      const done = (v) => { dlg.close(); resolve(v); };
      $('dd-cancel').onclick = () => done(null);
      dlg.onclose = () => resolve(null);
      $('decision-form').onsubmit = (e) => { e.preventDefault(); const v = ta.value.trim(); if (v.length >= 10) done(v); };
      dlg.showModal(); ta.focus();
    });
  }
  window.escalateRec = async function(recId, requestApproval) {
    const rec = (appState.recommendations || []).find(r => r.recommendation_id === recId); if (!rec) return;
    const note = await askEscalationReason(rec, requestApproval);
    if (note == null) return;
    try {
      const res = await apiFetch(`/api/v1/recommendations/${encodeURIComponent(recId)}/status`, {
        method: 'PATCH', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ status: 'ESCALATED', decision_note: note }),
      });
      if (!res) throw new Error('no response');
      if (!res.ok) throw new Error(await apiErrorDetail(res));
      await loadAllData();
    } catch (err) { alert(`Escalation failed: ${err.message}`); }
  };
  window.triggerApprovalDecision = async function(apprId, decision) {
    const note = await askDecisionReason(apprId, decision);
    if (note == null) return;
    try {
      const res = await apiFetch(`/api/v1/approvals/${encodeURIComponent(apprId)}/decision`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ decision, note }),
      });
      // UI-02: no response means the session expired (apiFetch redirects) or the network failed.
      if (!res) {
        alert('Approval Error: no response from the server (session expired or network unavailable).');
        return;
      }
      let errBody = {};
      if (!res.ok) {
        try { errBody = await res.json(); } catch (_) { errBody = {}; }
      }
      if (res.status === 403) {
        // The backend decides; Four-Eyes refusals (requester == approver) also arrive as 403 with a detail.
        alert(`Permission Denied (HTTP 403): ${errBody.detail || errBody.error ||
          'your role lacks approval.approve / approval.reject (held by SENIOR_SOC_ANALYST and SOC_MANAGER).'}`);
        return;
      }
      if (!res.ok) {
        alert(`Approval Error (HTTP ${res.status}): ${errBody.detail || errBody.error || 'Could not record decision'}`);
        return;
      }
      let okBody = {}; try { okBody = await res.json(); } catch (_) { okBody = {}; }
      const ex = okBody.response_execution;
      const vi = isVi();
      if (ex && typeof ex === 'object') {
        const lab = (EXEC_LABEL[String(ex.state || '').toUpperCase()] || [ex.state, ex.state])[vi ? 0 : 1];
        alert((vi ? `Đã ghi quyết định ${decision}. Thực thi EDR: ${lab}` : `Decision ${decision} recorded. EDR execution: ${lab}`)
              + (ex.reason || ex.error ? ` — ${edrReason(ex.reason || ex.error)}` : ''));
      } else {
        alert(vi ? `Đã ghi quyết định ${decision} (chỉ khuyến nghị, executed: false).` : `Decision recorded successfully: ${decision} (executed: false advisory maintained).`);
      }
      await loadAllData();
      if (appState.currentView === 'response-approval') loadApprovals();
    } catch(err) {
      alert(`Approval Error: ${err.message}`);
    }
  };

  /* APR-03 (owner 2026-12-02): when it was proposed, until when it can be decided, when it was decided — local machine
     time, UTC in the tooltip, date shown when it is not today. */
  function apprStamp(iso) {
    const t = Date.parse(String(iso || ''));
    if (!Number.isFinite(t)) return null;
    const d = new Date(t), today = new Date();
    const day = d.toDateString() === today.toDateString() ? '' : `${pad2(d.getDate())}/${pad2(d.getMonth() + 1)} `;
    return `<span title="${esc(d.toISOString().replace('.000', ''))}">${day}${clockOf(t)}</span>`;
  }
  function apprTimesHtml(a, st) {
    const vi = isVi(), rows = [];
    const c = apprStamp(a.created_at), e = apprStamp(a.expires_at), dd = apprStamp(a.decided_at);
    if (c) rows.push(`<div>${vi ? 'Đề xuất' : 'Proposed'}: ${c}</div>`);
    if (dd) rows.push(`<div>${vi ? 'Quyết định' : 'Decided'}: ${dd}</div>`);
    else if (e) rows.push(`<div class="${st === 'EXPIRED' ? 'appr-expired' : 'appr-deadline'}">${st === 'EXPIRED' ? (vi ? 'Hết hạn lúc' : 'Expired at') : (vi ? 'Hạn chót' : 'Deadline')}: ${e}</div>`);
    return rows.join('') || '–';
  }
  async function loadApprovals() {
    const tbody = $('approvals-tbody');
    if (!tbody) return;
    try {
      const res = await apiFetch('/api/v1/approvals');
      if (!res || !res.ok) {
        tbody.innerHTML = `<tr><td colspan="10" class="q-empty"><strong>Approvals could not be loaded</strong>${res ? (res.status === 403 ? 'Your role cannot view approvals.' : 'HTTP ' + esc(res.status)) : 'No response from the server.'}</td></tr>`;
        return;
      }
      const data = await res.json();
      const list = data.approvals || [];
      appState.approvals = list;  // decision dialog shows requester/action/target from here
      if (!list.length) {
        tbody.innerHTML = '<tr><td colspan="10" class="q-empty"><strong>No containment proposals</strong>Proposals appear here when an alert requires a Four-Eyes decision.</td></tr>';
        return;
      }
      const currentUser = JSON.parse(sessionStorage.getItem('soc_user') || '{}');
      const vi = isVi();
      tbody.innerHTML = list.map(a => {
        const isSelf = currentUser.username && (a.requested_by === currentUser.username);
        const approveBtn = isSelf
          ? `<button class="btn btn-sm" disabled title="Four-Eyes: you requested this action, so you cannot approve it">Approve</button>`
          : `<button class="btn-approve-soc" onclick="triggerApprovalDecision(${jsArg(a.approval_id)}, 'APPROVED')">Approve</button>`;
        const ref = a.alert_id || a.event_id || '';
        const rec = (appState.recommendations || []).find(r => r.alert_id === ref || r.recommendation_id === ref || r.recommendation_id === 'rec-' + ref);
        const st = String(a.status || 'PENDING').toUpperCase();

        return `
        <tr>
          <td><code>${esc(a.approval_id)}</code></td>
          <td>${ref ? `<code class="alert-id-cell" title="${esc(ref)}">${esc(ref)}</code>` : '<span class="abs-time">–</span>'}</td>
          <td>${(a.severity || (rec && rec.severity)) ? sevChip(a.severity || rec.severity) : '<span class="abs-time" title="Severity not in the approval record or the loaded alerts">–</span>'}</td>
          <td><span class="appr-action">${esc(a.action)}</span></td>
          <td><span class="ip">${esc(a.target)}</span></td>
          <td>${esc(a.reason)}</td>
          <td>${a.requested_by === 'system:orchestrator'
            ? `<span class="who" title="system:orchestrator">${vi ? 'Hệ thống (tự đề xuất)' : 'System (auto-proposed)'}</span>`
            : `<span class="who">${esc(a.requested_by || '–')}</span>`}</td>
          <td><span class="who">${esc(a.approver || (st === 'EXPIRED' ? (vi ? '— (hết hạn)' : '— (expired)') : (vi ? '— (đang chờ)' : '— (pending)')))}</span></td>
          <td>${wfChip(st)}<div class="appr-times" data-no-i18n>${apprTimesHtml(a, st)}</div></td>
          <td style="white-space:nowrap">
            ${st === 'PENDING' ? `
              ${approveBtn}
              ${isSelf  // the server applies Four-Eyes to every decision (approve AND reject): mirror it, do not offer a 403
                ? `<button class="btn btn-sm" disabled title="Four-Eyes: you requested this action, so another person decides it">Reject</button>`
                : `<button class="btn-reject-soc" onclick="triggerApprovalDecision(${jsArg(a.approval_id)}, 'REJECTED')">Reject</button>`}
            ` : `<span class="abs-time" data-no-i18n title="${st === 'EXPIRED' ? (vi ? 'Không ai quyết định trước hạn. L1 gửi lại yêu cầu nếu vẫn cần.' : 'Nobody decided in time. L1 re-sends the request if still needed.') : ''}">${st === 'EXPIRED' ? (vi ? 'Hết hạn' : 'Expired') : (vi ? 'Đã quyết định' : 'Decided')}</span>`}
          </td>
        </tr>
      `;
      }).join('');
    } catch(err) {
      console.error("Error loading approvals:", err);
    }
  }

  /* STATUS TRANSITION */
  window.changeRecStatus = async function(recId, st) {
    const vi = isVi();
    let note = `Status updated to ${st} via SOC Console`;
    if (st === 'RESOLVED' || st === 'DISMISSED') {  // WF-02: closing a case needs the analyst's reason
      const ask = st === 'RESOLVED'
        ? (vi ? 'Đóng alert là ĐÃ XỬ LÝ. Ghi lý do / kết quả xử lý (ít nhất 10 ký tự):' : 'Close as RESOLVED. Reason / outcome (at least 10 characters):')
        : (vi ? 'Đóng alert là BỎ QUA (dương tính giả). Ghi lý do (ít nhất 10 ký tự):' : 'Close as DISMISSED (false positive). Reason (at least 10 characters):');
      const reason = window.prompt(ask, '');
      if (reason === null) return;
      if (reason.trim().length < 10) { alert(vi ? 'Lý do quá ngắn — chưa đổi trạng thái.' : 'Reason too short — status not changed.'); return; }
      note = reason.trim();
    }
    try {
      const res = await apiFetch(`/api/v1/recommendations/${encodeURIComponent(recId)}/status`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ status: st, decision_note: note }),
      });
      if (!res) throw new Error('no response from the server (session expired or network unavailable)');
      if (!res.ok) throw new Error(await apiErrorDetail(res));
      await loadAllData();
    } catch(err) {
      alert((isVi() ? 'Không đổi được trạng thái: ' : 'Status update failed: ') + err.message);
    }
  };

  /* Backend `detail` of a failed call (WF-01: 400/409 explain the workflow rule), else the HTTP status. */
  async function apiErrorDetail(res) {
    try { const b = await res.json(); if (b && b.detail) return `${b.detail} (HTTP ${res.status})`; } catch (_) { /* not JSON */ }
    return 'HTTP ' + res.status;
  }

  /* TASK CHECKBOX */
  window.toggleTaskState = async function(recId, taskId, isChecked) {
    try {
      const res = await apiFetch(`/api/v1/recommendations/${encodeURIComponent(recId)}/case-task`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ task_id: taskId, status: isChecked ? 'COMPLETED' : 'IN_PROGRESS' }),
      });
      if (!res) throw new Error('no response from the server (session expired or network unavailable)');
      if (!res.ok) throw new Error(await apiErrorDetail(res));
      await loadAllData();
    } catch(err) {
      alert(`Task update failed: ${err.message}`);
      await loadAllData();  // re-sync the checkbox with the stored state
    }
  };

  /* ADD NOTE */
  window.submitNote = async function(recId) {
    const input = $('inv-new-note');
    const text = input ? input.value.trim() : '';
    if (!text) return;
    try {
      await apiFetch(`/api/v1/recommendations/${encodeURIComponent(recId)}/case-note`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ note: text }),
      });
      input.value = '';
      await loadAllData();
    } catch(err) {
      alert(`Add note failed: ${err.message}`);
    }
  };

  /* INTEGRATION HEALTH */
  /* AI USAGE & COST (ADR-34): only data the backend recorded; no placeholder figures. */
  async function loadAiUsage() {
    const status = $('ai-usage-status');
    const kpis = $('ai-usage-kpis');
    if (!status || !kpis) return;
    const days = ($('ai-usage-days') || {}).value || '7';
    status.textContent = 'Loading…';
    const fmtInt = (n) => Number(n || 0).toLocaleString('en-US');
    const fmtUsd = (n) => '$' + Number(n || 0).toFixed(4);
    const setRows = (id, html) => { const el = $(id); if (el) el.innerHTML = html; };
    const emptyRow = (cols, text) => `<tr><td colspan="${cols}" class="ai-usage-empty">${esc(text)}</td></tr>`;
    const clearAll = (text) => {
      kpis.innerHTML = '';
      setRows('ai-usage-daily', emptyRow(6, text));
      setRows('ai-usage-models', emptyRow(5, text));
      setRows('ai-usage-recent', emptyRow(7, text));
    };
    let res;
    try {
      res = await apiFetch(`/api/v1/ai/usage?days=${encodeURIComponent(days)}`);
    } catch (err) {
      status.textContent = `Usage unavailable: ${err.message}`;
      clearAll('No data.');
      return;
    }
    if (!res) { status.textContent = 'Usage unavailable: no response (session expired or network error).'; clearAll('No data.'); return; }
    if (res.status === 403) { status.textContent = 'Your role lacks platform.dashboard.read.'; clearAll('Not permitted.'); return; }
    if (!res.ok) { status.textContent = `Usage unavailable (HTTP ${res.status}).`; clearAll('No data.'); return; }
    let data;
    try { data = await res.json(); } catch (_) { status.textContent = 'Usage unavailable: malformed response.'; clearAll('No data.'); return; }
    if (data.source === 'unavailable') {
      status.textContent = `Usage store unavailable (${data.error || 'database error'}). No figures are shown.`;
      clearAll('No data.');
      return;
    }
    const t = data.totals || {};
    status.textContent = `Source: ${data.source} · window ${data.window_days} day(s) · generated ${fmtTs(data.generated_at)}`
      + (data.truncated ? ' · TRUNCATED (row cap reached)' : '')
      + (data.circuit_breaker_active_in_api_process ? ' · circuit breaker OPEN in API process' : '');
    const card = (title, value, sub) => `<div class="kpi-card"><div class="kpi-title">${esc(title)}</div><div class="kpi-val">${esc(value)}</div><div class="kpi-sub">${esc(sub)}</div></div>`;
    kpis.innerHTML = [
      card('Model calls', fmtInt(t.model_calls), `${fmtInt(t.failed_calls)} failed · ${fmtInt(t.retries)} retries`),
      card('Cache hit rate', `${(Number(t.cache_hit_rate || 0) * 100).toFixed(1)}%`, `${fmtInt(t.cache_hits)} hits · ${fmtInt(t.saved_tokens)} tokens saved`),
      card('Tokens', `${fmtInt(t.input_tokens)} / ${fmtInt(t.output_tokens)}`, 'input / output'),
      card('Estimated cost', fmtUsd(t.estimated_cost_usd), 'estimate, not billing'),
      card('Latency', `${Math.round(t.avg_latency_ms || 0)} ms`, `p95 ${Math.round(t.p95_latency_ms || 0)} ms (successful calls)`),
    ].join('');
    const daily = data.daily || [];
    const maxTok = Math.max(1, ...daily.map((d) => (d.input_tokens || 0) + (d.output_tokens || 0)));
    setRows('ai-usage-daily', daily.length ? daily.slice().reverse().map((d) => {
      const tok = (d.input_tokens || 0) + (d.output_tokens || 0);
      const w = Math.round((tok / maxTok) * 100);
      return `<tr><td>${esc(d.date)}</td><td>${fmtInt(d.model_calls)}</td><td>${fmtInt(d.failed_calls)}</td><td>${fmtInt(d.cache_hits)}</td>`
        + `<td><span class="ai-usage-bar" aria-hidden="true"><span style="width:${w}%"></span></span>${fmtInt(d.input_tokens)} / ${fmtInt(d.output_tokens)}</td>`
        + `<td>${fmtUsd(d.estimated_cost_usd)}</td></tr>`;
    }).join('') : emptyRow(6, 'No AI calls recorded in this window.'));
    const models = data.by_model || [];
    setRows('ai-usage-models', models.length ? models.map((m) => `<tr><td><code>${esc(m.model)}</code></td><td>${fmtInt(m.model_calls)}</td><td>${fmtInt(m.cache_hits)}</td><td>${fmtInt(m.input_tokens)} / ${fmtInt(m.output_tokens)}</td><td>${fmtUsd(m.estimated_cost_usd)}</td></tr>`).join('')
      : emptyRow(5, 'No AI calls recorded in this window.'));
    const recent = data.recent || [];
    if (data.recent_redacted) { setRows('ai-usage-recent', emptyRow(7, 'Per-call rows hidden: your role lacks alert.read.')); }
    else setRows('ai-usage-recent', recent.length ? recent.map((r) => `<tr><td>${tsSpan(r.created_at)}</td><td><code>${esc(r.alert_id || '—')}</code></td><td><code>${esc(r.model)}</code></td>`
      + `<td><span class="ai-usage-st ${r.cache_hit ? 'is-hit' : (r.status === 'SUCCESS' ? 'is-ok' : 'is-bad')}">${esc(r.status)}</span></td>`
      + `<td>${fmtInt(r.input_tokens)} / ${fmtInt(r.output_tokens)}</td><td>${r.cache_hit ? '—' : `${Math.round(r.latency_ms || 0)} ms`}</td><td>${fmtInt(r.retry_count)}</td></tr>`).join('')
      : emptyRow(7, 'No AI calls recorded in this window.'));
    const note = $('ai-usage-note');
    if (note) note.textContent = data.note || '';
  }
  const aiUsageDays = $('ai-usage-days');
  if (aiUsageDays) aiUsageDays.addEventListener('change', loadAiUsage);
  const aiUsageRefresh = $('btn-refresh-ai-usage');
  if (aiUsageRefresh) aiUsageRefresh.addEventListener('click', loadAiUsage);
  /* UI-08: command palette — fuzzy search over loaded alerts (ID, IP, host, attack, MITRE, rule) and pages.
     Pure client side over data the user can already see; every value is escaped. */
  const cmdk = { el: $('cmdk'), input: $('cmdk-input'), list: $('cmdk-list'), items: [], idx: 0 };
  function cmdkScore(hay, q) {
    hay = String(hay || '').toLowerCase();
    if (!q) return 0;
    const i = hay.indexOf(q);
    if (i === 0) return 100; if (i > 0) return 60 - Math.min(i, 40);
    let pos = 0;                                  // subsequence match ("sqli" -> "sql injection")
    for (const ch of q) { pos = hay.indexOf(ch, pos); if (pos < 0) return -1; pos++; }
    return 10;
  }
  function cmdkHighlight(text, q) {
    const t = String(text || ''); const i = q ? t.toLowerCase().indexOf(q) : -1;
    if (i < 0) return esc(t);
    return esc(t.slice(0, i)) + '<mark>' + esc(t.slice(i, i + q.length)) + '</mark>' + esc(t.slice(i + q.length));
  }
  function cmdkPages() {
    return Array.from(document.querySelectorAll('.nav-item[data-view]'))
      .filter((a) => a.offsetParent !== null || a.closest('#main-soc-sidebar'))
      .map((a) => ({ kind: 'page', view: a.dataset.view, label: (a.textContent || '').trim().replace(/\s+/g, ' ') }))
      .filter((p, i, arr) => p.label && arr.findIndex((x) => x.view === p.view) === i);
  }
  function cmdkRender() {
    const q = cmdk.input.value.trim().toLowerCase();
    const pages = cmdkPages().map((p) => ({ ...p, score: q ? cmdkScore(p.label, q) : 1 })).filter((p) => p.score >= 0);
    const alerts = q ? (appState.recommendations || []).map((r) => {
      const fields = [r.recommendation_id, r.alert_id, r.source_ip, r.target, r.host, r.attack_type, r.rule_id,
                      (r.mitre_techniques || []).join(' '), r.severity, r.status];
      const score = Math.max(...fields.map((f) => cmdkScore(f, q)));
      return { kind: 'alert', rec: r, score };
    }).filter((a) => a.score >= 0).sort((a, b) => b.score - a.score).slice(0, 30) : [];
    pages.sort((a, b) => b.score - a.score);
    const recent = q ? [] : cmdkRecent().map((t) => ({ kind: 'recent', label: t }));
    cmdk.items = [...recent, ...alerts, ...pages.slice(0, q ? 6 : 10)];
    cmdk.idx = Math.min(cmdk.idx, Math.max(0, cmdk.items.length - 1));
    if (!cmdk.items.length) { cmdk.list.innerHTML = `<li class="cmdk-empty">No match in the ${(appState.recommendations || []).length} loaded alerts or pages.</li>`; return; }
    let html = ''; let group = '';
    cmdk.items.forEach((it, i) => {
      const g = it.kind === 'alert' ? `Alerts (${alerts.length}${alerts.length === 30 ? '+' : ''})` : it.kind === 'recent' ? 'Recent searches' : 'Go to';
      if (g !== group) { html += `<li class="cmdk-group" role="presentation">${esc(g)}</li>`; group = g; }
      const sel = i === cmdk.idx ? 'true' : 'false';
      if (it.kind === 'alert') {
        const r = it.rec;
        html += `<li class="cmdk-item" role="option" id="cmdk-opt-${i}" aria-selected="${sel}" data-i="${i}">`
          + sevChip(r.severity)
          + `<span>${cmdkHighlight(r.attack_type || 'alert', q)} · ${cmdkHighlight(r.source_ip || r.target || '–', q)} → ${cmdkHighlight(r.host || '?', q)}</span>`
          + `<span class="cmdk-meta">${cmdkHighlight(r.recommendation_id, q)}</span></li>`;
      } else if (it.kind === 'recent') {
        html += `<li class="cmdk-item" role="option" id="cmdk-opt-${i}" aria-selected="${sel}" data-i="${i}">`
          + `<span>${esc(it.label)}</span><span class="cmdk-meta">search</span></li>`;
      } else {
        html += `<li class="cmdk-item" role="option" id="cmdk-opt-${i}" aria-selected="${sel}" data-i="${i}">`
          + `<span>${cmdkHighlight(it.label, q)}</span><span class="cmdk-meta">page</span></li>`;
      }
    });
    cmdk.list.innerHTML = html;
    cmdk.input.setAttribute('aria-activedescendant', `cmdk-opt-${cmdk.idx}`);
    const cur = $(`cmdk-opt-${cmdk.idx}`); if (cur) cur.scrollIntoView({ block: 'nearest' });
  }
  function cmdkOpen(prefill) {
    if (!cmdk.el) return;
    cmdk.el.hidden = false; cmdk.idx = 0;
    cmdk.input.value = prefill || ''; cmdkRender(); cmdk.input.focus();
  }
  function cmdkClose() { if (cmdk.el) cmdk.el.hidden = true; }
  function cmdkRecent() { try { const v = JSON.parse(localStorage.getItem('soc_cmdk_recent') || '[]'); return Array.isArray(v) ? v.filter((x) => typeof x === 'string').slice(0, 5) : []; } catch (_) { return []; } }
  function cmdkRemember(q) { q = String(q || '').trim().slice(0, 80); if (!q) return; const v = [q, ...cmdkRecent().filter((x) => x !== q)].slice(0, 5); try { localStorage.setItem('soc_cmdk_recent', JSON.stringify(v)); } catch (_) {} }
  function cmdkChoose(i) {
    const it = cmdk.items[i]; if (!it) return;
    if (it.kind === 'recent') { cmdk.input.value = it.label; cmdk.idx = 0; cmdkRender(); return; }
    if (it.kind === 'alert') cmdkRemember(cmdk.input.value);
    cmdkClose();
    if (it.kind === 'alert') selectAndInvestigate(it.rec.recommendation_id);
    else switchView(it.view);
  }
  if (cmdk.el) {
    cmdk.input.addEventListener('input', () => { cmdk.idx = 0; cmdkRender(); });
    cmdk.input.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowDown') { e.preventDefault(); cmdk.idx = Math.min(cmdk.idx + 1, cmdk.items.length - 1); cmdkRender(); }
      else if (e.key === 'ArrowUp') { e.preventDefault(); cmdk.idx = Math.max(cmdk.idx - 1, 0); cmdkRender(); }
      else if (e.key === 'Enter') { e.preventDefault(); cmdkChoose(cmdk.idx); }
      else if (e.key === 'Escape') { e.preventDefault(); cmdkClose(); }
    });
    cmdk.list.addEventListener('click', (e) => { const li = e.target.closest('.cmdk-item'); if (li) cmdkChoose(Number(li.dataset.i)); });
    cmdk.el.addEventListener('mousedown', (e) => { if (e.target === cmdk.el) cmdkClose(); });
    document.addEventListener('keydown', (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); cmdk.el.hidden ? cmdkOpen($('global-search') ? $('global-search').value : '') : cmdkClose(); }
    }, true);
    const gs = $('global-search');
    if (gs) gs.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); cmdkOpen(gs.value); } });
  }

  /* UI-06: header Wazuh badge from evidence (/api/v1/integrations/health), never a static claim. */
  async function refreshWazuhBadge() {
    const label = $('wazuh-status-label');
    if (!label) return;
    const pill = $('wazuh-pill');
    const HEALTH = { '#22c55e': 'ok', '#f59e0b': 'warn', '#ef4444': 'err' };  // SystemHealthIndicator state
    const paint = (text, color) => {
      label.textContent = text; if (pill) pill.dataset.health = HEALTH[color] || 'unknown';
      const k = $('admin-kpi-ingest'); if (k) { k.textContent = text.replace(/^WAZUH:\s*/, ''); k.dataset.health = HEALTH[color] || 'unknown'; }
    };
    try {
      const res = await apiFetch('/api/v1/integrations/health');
      if (!res) return;
      if (res.status === 403) { paint('WAZUH: STATUS HIDDEN (no permission)', '#64748b'); return; }
      if (!res.ok) { paint(`WAZUH: STATUS UNAVAILABLE (HTTP ${res.status})`, '#64748b'); return; }
      const ih = await res.json();
      const w = (ih.integrations || []).find((i) => String(i.name || '').toLowerCase() === 'wazuh');
      const st = String((w && w.status) || 'NOT_CONNECTED').toUpperCase();
      const map = { RECEIVING: ['WAZUH: RECEIVING', '#22c55e'], STALE: ['WAZUH: STALE (no recent events)', '#f59e0b'],
                    AUTH_FAILING: ['WAZUH: AUTH FAILING', '#ef4444'] };
      const [text, color] = map[st] || [`WAZUH: ${st.replace(/_/g, ' ')}`, '#64748b'];
      paint(text, color);
    } catch (err) { paint('WAZUH: STATUS UNAVAILABLE', '#64748b'); }
  }
  refreshWazuhBadge();
  setInterval(refreshWazuhBadge, 30000);

  /* INCIDENTS & ATTACK CHAINS (COR-01): renders only what /api/v1/incidents returned; no client-side scoring. */
  let incidentsCache = [];
  function renderIncidentDetail(inc) {
    const box = $('inc-detail');
    if (!box) return;
    if (!inc) { box.innerHTML = '<p class="ai-usage-empty">Select an incident to see its timeline, links and risk factors.</p>'; return; }
    const chain = inc.attack_chain || {};
    const stages = (chain.stages || []).map((st) => `<span class="inc-stage" title="first seen in ${esc(st.first_alert_id)}">${esc(st.tactic)}</span>`).join('');
    const factors = ((inc.risk || {}).factors || []).map((f) => `<tr><td>${esc(f.factor)}</td><td>${Number(f.points || 0)}</td><td>${esc(f.detail)}</td><td><code>${esc((f.evidence || []).slice(0, 6).join(', '))}</code></td></tr>`).join('');
    const links = (inc.links || []).slice(0, 50).map((l) => `<tr><td><code>${esc(l.from)}</code> &rarr; <code>${esc(l.to)}</code></td><td>${esc(l.entity_type)}</td><td><code>${esc(l.value)}</code></td><td>${Math.round(Number(l.delta_seconds || 0))} s</td></tr>`).join('');
    const timeline = (inc.timeline || []).slice(0, 100).map((t) => `<tr><td>${tsSpan(t.timestamp)}</td><td><code>${esc(t.alert_id)}</code></td><td>${esc(t.severity)}</td><td>${esc((t.tactics || []).join(', ') || '—')}</td><td>${esc(t.description)}</td></tr>`).join('');
    box.innerHTML = `<h3 class="ai-usage-h">${esc(inc.incident_id)} &middot; risk ${Number((inc.risk || {}).score || 0)} <span class="inc-band b-${esc((inc.risk || {}).band)}">${esc((inc.risk || {}).band)}</span></h3>`
      + `<div class="inc-sub">Attack chain &middot; ${esc(chain.progression || 'UNMAPPED')}</div>`
      + (stages ? `<div class="inc-chain">${stages}</div>` : '<p class="ai-usage-empty">No ATT&amp;CK tactic reported by the detections.</p>')
      + `<p class="ai-usage-note">${esc(chain.basis || '')}</p>`
      + (inc.limitations || []).map((l) => `<p class="inc-lim">&#9888; ${esc(l)}</p>`).join('')
      + `<div class="inc-sub">Risk factors</div><table class="ai-usage-table"><thead><tr><th>Factor</th><th>Points</th><th>Why</th><th>Evidence</th></tr></thead><tbody>${factors}</tbody></table>`
      + `<p class="ai-usage-note">${esc((inc.risk || {}).method || '')}</p>`
      + `<div class="inc-sub">Links (${(inc.links || []).length})</div>`
      + (links ? `<table class="ai-usage-table"><thead><tr><th>Alerts</th><th>Shared</th><th>Value</th><th>&Delta;t</th></tr></thead><tbody>${links}</tbody></table>` : '<p class="ai-usage-empty">Single alert &mdash; no links.</p>')
      + `<div class="inc-sub">Timeline</div><table class="ai-usage-table"><thead><tr><th>Time</th><th>Alert</th><th>Severity</th><th>Tactics</th><th>Detection</th></tr></thead><tbody>${timeline}</tbody></table>`;
  }
  async function loadIncidents() {
    const status = $('inc-status');
    const list = $('inc-list');
    if (!status || !list) return;
    const params = new URLSearchParams({ hours: ($('inc-hours') || {}).value || '24', window_minutes: ($('inc-window') || {}).value || '30' });
    const mode = ($('inc-mode') || {}).value || '';
    if (mode) params.set('source_mode', mode);
    status.textContent = 'Loading…';
    renderIncidentDetail(null);
    const fail = (text) => { status.textContent = text; list.innerHTML = `<tr><td colspan="6" class="ai-usage-empty">${esc('No data.')}</td></tr>`; };
    let res;
    try { res = await apiFetch(`/api/v1/incidents?${params.toString()}`); } catch (err) { fail(`Incidents unavailable: ${err.message}`); return; }
    if (!res) { fail('Incidents unavailable: no response (session expired or network error).'); return; }
    if (res.status === 403) { fail('Your role lacks alert.read.'); return; }
    if (!res.ok) { fail(`Incidents unavailable (HTTP ${res.status}).`); return; }
    let data;
    try { data = await res.json(); } catch (_) { fail('Incidents unavailable: malformed response.'); return; }
    const sum = data.summary || {};
    const multiOnly = !!($('inc-multi') || {}).checked;
    incidentsCache = (data.incidents || []).filter((i) => !multiOnly || i.alert_count > 1);
    status.textContent = `${fmtInt(sum.alerts_considered)} alert(s) → ${fmtInt(sum.incidents)} incident(s), ${fmtInt(sum.multi_alert_incidents)} with correlated activity`
      + (sum.record_limit_reached ? ' · RECORD LIMIT REACHED (older alerts not read)' : '')
      + ((sum.hub_entities || []).length ? ` · ${sum.hub_entities.length} hub entit(ies) not used for linking` : '');
    if (!incidentsCache.length) { list.innerHTML = `<tr><td colspan="6" class="ai-usage-empty">${esc(multiOnly ? (isVi() ? 'Không có sự cố nhiều alert trong khoảng thời gian này.' : 'No multi-alert incidents in this window.') : (isVi() ? 'Không có alert trong khoảng thời gian này.' : 'No alerts in this window.'))}</td></tr>`; return; }
    list.innerHTML = incidentsCache.slice(0, 200).map((inc, idx) => {
      const r = inc.risk || {};
      const ents = Object.entries(inc.entities || {}).filter(([, v]) => (v || []).length).map(([k, v]) => `${k}: ${v.slice(0, 2).join(', ')}${v.length > 2 ? ` +${v.length - 2}` : ''}`).join(' · ');
      const chain = (inc.attack_chain || {}).progression || 'UNMAPPED';
      return `<tr class="inc-row" tabindex="0" data-idx="${idx}"><td><span class="inc-band b-${esc(r.band)}">${Number(r.score || 0)} ${esc(r.band)}</span></td><td>${fmtInt(inc.alert_count)}</td><td>${esc(chain)}</td><td class="inc-ents">${esc(ents || '—')}</td><td>${tsSpan(inc.first_seen)}</td><td>${esc(inc.source_mode)}</td></tr>`;
    }).join('');
  }
  function fmtInt(n) { return Number(n || 0).toLocaleString('en-US'); }
  const incList = $('inc-list');
  if (incList) {
    const pick = (row) => {
      if (!row) return;
      incList.querySelectorAll('.inc-row').forEach((r) => r.classList.toggle('is-selected', r === row));
      renderIncidentDetail(incidentsCache[Number(row.dataset.idx)]);
    };
    incList.addEventListener('click', (e) => pick(e.target.closest('.inc-row')));
    incList.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); pick(e.target.closest('.inc-row')); } });
  }
  ['inc-hours', 'inc-window', 'inc-mode', 'inc-multi'].forEach((id) => { const el = $(id); if (el) el.addEventListener('change', loadIncidents); });
  const incRefresh = $('btn-refresh-incidents');
  if (incRefresh) incRefresh.addEventListener('click', loadIncidents);


  async function loadIntegrations() {
    // 4N.39: the previous loader read data.integrations, which /api/v1/system/integrations never returned
    // (the panel was always empty). Now renders real subsystem checks + evidence-based integration health.
    const grid = $('integrations-grid');
    if (!grid) return;
    const OK = ['CONNECTED', 'OPERATIONAL', 'RECEIVING'];
    const WARN = ['NOT VERIFIED', 'NOT_CHECKED', 'REACHABLE_ONLY', 'STALE', 'NO_EVIDENCE', 'QUEUE_METRICS_ONLY',
                  'STANDBY_MOCK', 'STANDBY_FALLBACK', 'PARTIALLY_VERIFIED', 'NOT_PROBED'];
    const colorFor = (state) => {
      const st = String(state || '');
      if (OK.includes(st)) return 'var(--status-ok)';
      if (WARN.includes(st) || st.includes('not probed')) return 'var(--status-warn)';
      return 'var(--status-err)';
    };
    const card = (title, state, lines) => `
      <div class="kpi-card">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
          <strong style="font-size:13px;color:var(--text-main);">${esc(title)}</strong>
          <span class="badge-status" style="color:${colorFor(state)};border-color:${colorFor(state)};font-weight:700;">${esc(state)}</span>
        </div>
        ${lines.filter(Boolean).map(l => `<p style="font-size:11px;color:var(--text-muted);margin:6px 0 0;line-height:1.4;">${esc(l)}</p>`).join('')}
      </div>`;
    const cards = [];
    try {
      const res = await apiFetch('/api/v1/integrations/health');
      if (res && res.ok) {
        const ih = await res.json();
        const ts = ih.tailscale || {};
        cards.push(card('Tailscale (this SOAR host)', ts.state || 'UNKNOWN', [
          ts.available ? `device ${ts.hostname || '?'} · ${(ts.tailscale_ips || []).join(', ') || 'no IP'} · peers online ${ts.peers_online ?? '?'}/${ts.peers_total ?? '?'}` : ts.detail,
          'Device status only — it never marks an integration as connected.',
        ]));
        (ih.integrations || []).forEach(it => {
          const ing = it.ingress || {};
          const pr = it.probe || {};
          cards.push(card(it.label, it.status, [
            ing.last_accepted_at ? `last accepted event: ${fmtTs(ing.last_accepted_at)} · accepted ${ing.accepted} · rejected ${ing.rejected}` : 'no accepted events since API start',
            ing.last_rejection_category ? `last rejection: ${ing.last_rejection_category} at ${fmtTs(ing.last_rejected_at)}` : '',
            ing.last_peer_ip ? `last peer ${ing.last_peer_ip}${ing.last_peer_is_tailnet ? ' (tailnet)' : ''}` : '',
            `endpoint probe: ${pr.connection_state || 'NOT_PROBED'}${pr.latency_ms != null ? ` · ${pr.latency_ms} ms` : ''} — ${pr.detail || ''}`,
          ]));
        });
        if (ih.ai) cards.push(card('AI investigation', ih.ai.live_gemini_enabled ? 'ENABLED (not probed)' : 'AI_DEGRADED', [ih.ai.mode]));
      } else if (res && res.status === 403) {
        cards.push(card('Integration health', 'FORBIDDEN', ['Your role lacks platform.health.read.']));
      }
    } catch (err) {
      cards.push(card('Integration health', 'ERROR', [String(err.message || err)]));
    }
    try {
      const res = await apiFetch('/api/v1/system/integrations');
      if (res && res.ok) {
        const data = await res.json();
        Object.values(data.subsystems || {}).forEach(sub => {
          cards.push(card(sub.name, sub.state, [sub.detail, sub.latency_ms != null ? `${sub.latency_ms} ms` : '']));
        });
      }
    } catch (err) {
      console.error('Error loading subsystem health:', err);
    }
    grid.innerHTML = cards.length ? cards.join('')
      : '<p style="color:var(--text-muted);padding:20px;">No health data available for your role.</p>';
  }

  $('btn-check-integrations').addEventListener('click', loadIntegrations);

  /* AUDIT LOGS */
  async function loadAuditLogs() {
    const tbody = $('audit-tbody');
    if (!tbody) return;
    try {
      const res = await apiFetch('/api/v1/iam/audit-logs');
      if (!res || !res.ok) return;
      const data = await res.json();
      const logs = data.audit_logs || data.logs || [];
      if (!logs.length) {
        tbody.innerHTML = '<tr><td colspan="6" style="text-align:center;color:var(--text-muted);padding:30px;">No audit logs recorded.</td></tr>';
        return;
      }
      tbody.innerHTML = logs.slice(0, 50).map(l => `
        <tr>
          <td style="font-family:var(--font-mono);font-size:11px;">${tsSpan(l.timestamp)}</td>
          <td><strong>${esc(l.actor_username || l.actor_id || 'system')}</strong></td>
          <td><code>${esc(l.action)}</code></td>
          <td>${esc(l.resource_type ? `${l.resource_type}:${l.resource_id || ''}` : (l.target_user_id || '–'))}</td>
          <td><span class="badge-status ${l.result === 'SUCCESS' ? 'RESOLVED' : 'DISMISSED'}">${esc(l.result)}</span></td>
          <td style="font-family:var(--font-mono);font-size:11px;">${esc((l.metadata && (l.metadata.client_ip || l.metadata.ip)) || l.client_ip || '127.0.0.1')}</td>
        </tr>
      `).join('');
    } catch(err) {
      console.error("Error loading audit logs:", err);
    }
  }

  /* SYSTEM ADMIN DATA — IAM-DEL-01: accounts are managed here by admin; every rule is enforced by the server */
  const ROLE_LABELS = {
    SUPER_ADMIN: 'Administrator (all workspaces)', SOC_ANALYST_L1: 'SOC Analyst L1', SENIOR_SOC_ANALYST: 'Senior SOC Analyst (L2)',
    SOAR_ADMINISTRATOR: 'SOAR Administrator', SOAR_DEVELOPER: 'SOAR Developer', SOC_MANAGER: 'SOC Manager',
    AUDITOR_READONLY: 'Auditor (read-only)', BREAK_GLASS_SUPERUSER: 'Break-Glass Emergency',
  };
  const PRIMARY_ROLES = ['SOC_ANALYST_L1', 'SENIOR_SOC_ANALYST', 'SUPER_ADMIN'];
  const iamState = { users: [], roles: [], editing: null };
  const myPerms = () => { try { return JSON.parse(sessionStorage.getItem('soc_permissions') || '[]'); } catch (_) { return []; } };
  const myUserId = () => { try { return (JSON.parse(sessionStorage.getItem('soc_user') || '{}') || {}).id; } catch (_) { return null; } };
  const roleLabel = (r) => ROLE_LABELS[r] ? `${ROLE_LABELS[r]}` : r;

  function iamFlash(msg, ok) {
    const f = $('iam-flash'); if (!f) return;
    f.textContent = msg; f.style.display = msg ? 'block' : 'none';
    f.style.borderColor = ok ? 'var(--status-ok)' : 'var(--status-err)';
    f.style.color = ok ? 'var(--status-ok)' : 'var(--status-err)';
  }

  function renderIamUsers() {
    const tbody = $('admin-users-tbody'); if (!tbody) return;
    const perms = myPerms(); const me = myUserId();
    const canEdit = perms.includes('user.update'), canDelete = perms.includes('user.delete'), canUnlock = perms.includes('user.unlock');
    const btnNew = $('iam-btn-new'); if (btnNew) btnNew.hidden = !perms.includes('user.create');
    if (!iamState.users.length) { tbody.innerHTML = '<tr><td colspan="6" style="text-align:center;color:var(--text-muted);">No accounts.</td></tr>'; return; }
    tbody.innerHTML = iamState.users.map(u => {
      const st = String(u.status || 'ACTIVE').toUpperCase();
      const roles = (u.roles || []).map(r => typeof r === 'string' ? r : (r.name || ''));
      const self = u.id === me;
      const stColor = st === 'ACTIVE' ? 'var(--status-ok)' : st === 'LOCKED' ? 'var(--status-warn)' : 'var(--text-muted)';
      return `<tr>
        <td><strong>${esc(u.username)}</strong>${self ? ' <span class="abs-time">(you)</span>' : ''}</td>
        <td>${esc(u.display_name || '–')}</td>
        <td>${roles.length ? roles.map(r => `<span class="badge-status" title="${esc(r)}">${esc(roleLabel(r))}</span>`).join(' ') : '<span class="abs-time">no role</span>'}</td>
        <td><span style="font:700 11.5px var(--font-mono);color:${stColor};">${esc(st)}</span></td>
        <td class="abs-time">${u.last_login_at ? esc(String(u.last_login_at).slice(0, 16).replace('T', ' ')) : '–'}</td>
        <td><div class="iam-actions">
          ${st === 'LOCKED' && canUnlock ? `<button onclick="iamUnlock(${jsArg(u.id)})">Unlock</button>` : ''}
          ${st === 'ACTIVE' && canEdit && !self ? `<button onclick="iamSetStatus(${jsArg(u.id)}, 'LOCKED')">Lock</button>` : ''}
          ${st === 'DISABLED' && canEdit && !self && roles.length ? `<button onclick="iamSetStatus(${jsArg(u.id)}, 'ACTIVE')">Enable</button>` : ''}
          ${canEdit ? `<button onclick="iamOpenEdit(${jsArg(u.id)})">Edit</button>` : ''}
          ${canDelete ? `<button class="danger" ${self ? 'disabled title="You cannot delete your own account"' : ''} onclick="iamDelete(${jsArg(u.id)})">Delete</button>` : ''}
        </div></td>
      </tr>`;
    }).join('');
  }

  async function loadAdminData() {
    try {
      const resUsers = await apiFetch('/api/v1/iam/users');
      if (resUsers && resUsers.ok) {
        iamState.users = (await resUsers.json()).users || [];
        renderIamUsers();
        if ($('admin-kpi-users')) $('admin-kpi-users').textContent = iamState.users.filter(u => u.status === 'ACTIVE').length;
      } else if (resUsers) {
        const tbody = $('admin-users-tbody');
        if (tbody) tbody.innerHTML = `<tr><td colspan="6" style="text-align:center;color:var(--text-muted);">Not permitted (HTTP ${resUsers.status}).</td></tr>`;
      }

      const resRoles = await apiFetch('/api/v1/iam/roles');
      if (resRoles && resRoles.ok) {
        const data = await resRoles.json();
        iamState.roles = (data.roles || []).filter(r => r.is_active !== false);
        const container = $('admin-roles-container');
        if (container) {
          container.innerHTML = iamState.roles.map(r => `
            <div style="background:var(--bg-surface);border:1px solid var(--border-subtle);border-radius:var(--radius-sm);padding:8px 10px;">
              <strong style="color:var(--blue-accent);">${esc(roleLabel(r.name))}</strong> <code style="font-size:10.5px;">${esc(r.name)}</code>
              <div style="font-size:11.5px;color:var(--text-muted);margin-top:2px;">${esc(r.description || '')}</div>
              <div style="font-size:10px;color:var(--text-muted);margin-top:2px;">Permissions: ${(r.permissions || []).length} assigned</div>
            </div>
          `).join('');
        }
      }
    } catch(err) {
      console.error("Error loading admin data:", err);
    }
  }

  function iamFillRoles(current) {
    const sel = $('iam-f-role'); if (!sel) return;
    const names = iamState.roles.map(r => r.name);
    const primary = PRIMARY_ROLES.filter(n => names.includes(n));
    const other = names.filter(n => !primary.includes(n)).sort();
    const opt = (n) => `<option value="${esc(n)}">${esc(roleLabel(n))}${ROLE_LABELS[n] ? '' : ''}</option>`;
    sel.innerHTML = `<optgroup label="SOC accounts">${primary.map(opt).join('')}</optgroup>`
      + (other.length ? `<optgroup label="Other roles">${other.map(opt).join('')}</optgroup>` : '');
    sel.value = current && names.includes(current) ? current : (primary[0] || names[0] || '');
  }

  function iamOpenDialog(user) {
    iamState.editing = user ? user.id : null;
    const dlg = $('iam-user-dialog'); if (!dlg) return;
    const err = $('iam-f-error'); err.style.display = 'none'; err.textContent = '';
    const roles = user ? (user.roles || []).map(r => typeof r === 'string' ? r : r.name) : [];
    $('iam-dlg-title').textContent = user ? `Edit account · ${user.username}` : 'New account';
    $('iam-f-username').value = user ? user.username : ''; $('iam-f-username').disabled = !!user;
    $('iam-f-display').value = user ? (user.display_name || '') : '';
    $('iam-f-email').value = user ? (user.email || '') : '';
    iamFillRoles(roles[0]);
    const self = user && user.id === myUserId();
    $('iam-f-role').disabled = !!self;            // the server forbids changing your own role
    const ust = String((user || {}).status || 'ACTIVE').toUpperCase();  // ADM-01: saving must keep a LOCKED account locked
    $('iam-f-status').value = ['ACTIVE', 'DISABLED', 'LOCKED'].includes(ust) ? ust : 'ACTIVE';
    $('iam-f-status').disabled = !!self;
    $('iam-f-status').style.display = $('iam-l-status').style.display = user ? '' : 'none';
    $('iam-f-password').value = '';
    $('iam-f-password').required = !user;
    $('iam-f-password').disabled = !!self;
    $('iam-f-password').placeholder = user ? (self ? 'change your own password from the account menu' : 'leave empty to keep the current password') : 'min. length and complexity enforced by the server';
    if (roles.length > 1) $('iam-f-hint').textContent = `This account currently has ${roles.length} roles (${roles.join(', ')}); saving sets exactly the role selected.`;
    else $('iam-f-hint').textContent = 'The role decides the only workspace this account can open. Password policy is enforced by the server.';
    $('iam-f-submit').textContent = user ? 'Save' : 'Create';
    $('iam-f-submit').disabled = false;
    dlg.showModal(); (user ? $('iam-f-display') : $('iam-f-username')).focus();
  }
  window.iamOpenEdit = (id) => iamOpenDialog(iamState.users.find(u => u.id === id));
  const iamNewBtn = $('iam-btn-new'); if (iamNewBtn) iamNewBtn.addEventListener('click', () => iamOpenDialog(null));
  const iamCancel = $('iam-f-cancel'); if (iamCancel) iamCancel.addEventListener('click', () => $('iam-user-dialog').close());

  const iamForm = $('iam-user-form');
  if (iamForm) iamForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const err = $('iam-f-error'); err.style.display = 'none';
    const editing = iamState.editing ? iamState.users.find(u => u.id === iamState.editing) : null;
    const body = { display_name: $('iam-f-display').value.trim(), email: $('iam-f-email').value.trim() };
    const pw = $('iam-f-password').value;
    if (!editing) {
      body.username = $('iam-f-username').value.trim();
      body.password = pw; body.roles = [$('iam-f-role').value];
    } else {
      if (!$('iam-f-role').disabled) body.roles = [$('iam-f-role').value];
      if (!$('iam-f-status').disabled) body.status = $('iam-f-status').value;
      if (pw) body.password = pw;
    }
    $('iam-f-submit').disabled = true;
    try {
      const res = await apiFetch(editing ? `/api/v1/iam/users/${encodeURIComponent(editing.id)}` : '/api/v1/iam/users', {
        method: editing ? 'PATCH' : 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
      });
      if (!res) throw new Error('no response from the server');
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
      $('iam-user-dialog').close();
      iamFlash(editing ? `Saved ${editing.username}.` : `Created ${body.username} as ${roleLabel(body.roles[0])}.`, true);
      await loadAdminData();
    } catch (ex) {
      err.textContent = ex.message; err.style.display = 'block'; $('iam-f-submit').disabled = false;
    }
  });

  window.iamDelete = async function(id) {
    const u = iamState.users.find(x => x.id === id); if (!u) return;
    if (!confirm(`Delete account "${u.username}"?\n\nAn account that already acted (logins, approvals, audit entries) is retired instead: disabled, all roles and sessions removed, history kept for the audit trail.`)) return;
    try {
      const res = await apiFetch(`/api/v1/iam/users/${encodeURIComponent(id)}`, { method: 'DELETE' });
      if (!res) throw new Error('no response from the server');
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
      iamFlash(data.result === 'DELETED' ? `Deleted ${u.username}.` : `Retired ${u.username}: disabled, roles and sessions removed; audit history kept.`, true);
      await loadAdminData();
    } catch (ex) { iamFlash(`Delete failed: ${ex.message}`, false); }
  };
  /* ADM-01: one-click lock (takes effect at once: the server revokes the account's sessions; only another person can
     unlock) and re-enable of a disabled account. The server refuses it for your own account and the last admin. */
  window.iamSetStatus = async function(id, status) {
    const u = iamState.users.find(x => x.id === id); if (!u) return;
    const what = status === 'LOCKED' ? 'Lock' : 'Enable';
    if (status === 'LOCKED' && !confirm(`Lock account "${u.username}"?

Its open sessions end now and it cannot sign in until an administrator unlocks it.`)) return;
    try {
      const res = await apiFetch(`/api/v1/iam/users/${encodeURIComponent(id)}`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ status }) });
      const data = res ? await res.json().catch(() => ({})) : {};
      if (!res || !res.ok) throw new Error(data.detail || (res ? `HTTP ${res.status}` : 'no response'));
      iamFlash(status === 'LOCKED' ? `Locked ${u.username}: sessions revoked.` : `Enabled ${u.username}.`, true);
      await loadAdminData();
    } catch (ex) { iamFlash(`${what} failed: ${ex.message}`, false); }
  };
  window.iamUnlock = async function(id) {
    const u = iamState.users.find(x => x.id === id); if (!u) return;
    try {
      const res = await apiFetch(`/api/v1/iam/users/${encodeURIComponent(id)}/unlock`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
      const data = res ? await res.json().catch(() => ({})) : {};
      if (!res || !res.ok) throw new Error(data.detail || (res ? `HTTP ${res.status}` : 'no response'));
      iamFlash(`Unlocked ${u.username}.`, true); await loadAdminData();
    } catch (ex) { iamFlash(`Unlock failed: ${ex.message}`, false); }
  };

  /* COPY TEXT */
  window.copyToClipboard = function(text) {
    if (!navigator.clipboard) {
      const ta = document.createElement('textarea');
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      document.body.removeChild(ta);
    } else {
      navigator.clipboard.writeText(text);
    }
  };

  /* MODAL HANDLERS */
  window.closeSocModal = function() {
    $('soc-modal').classList.remove('open');
  };

  /* SIMULATOR TRIGGER */
  $('btn-trigger-sim').addEventListener('click', async () => {
    const scenario = $('sim-attack-select').value;
    try {
      const res = await apiFetch('/api/v1/alerts/simulate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scenario }),
      });
      if (res && res.ok) {
        // UI-01: say plainly whether the result was durably queued; the simulator runs the pipeline in-process.
        let body = {};
        try { body = await res.json(); } catch (_) { body = {}; }
        const badge = $('sim-result-badge');
        if (badge) {
          const durable = body.durable === true;
          badge.hidden = false;
          badge.className = 'sim-result-badge ' + (durable ? 'is-durable' : 'is-non-durable');
          badge.textContent = durable
            ? `DURABLE · ${body.queue_backend || 'queue'}`
            : `NON-DURABLE · ${body.queue_backend || 'not queued'} · ${body.provenance || 'simulation'}`;
        }
        await loadAllData();
        switchView('alert-queue');
      } else if (res) {
        // 4N.38 AUTHZ-01: simulation needs case.create; surface denials instead of failing silently.
        alert(res.status === 403
          ? 'Simulation denied: your role lacks the telemetry.replay permission.'
          : `Simulation failed (HTTP ${res.status}).`);
      }
    } catch(err) {
      alert(`Simulation error: ${err.message}`);
    }
  });

  /* WEBSOCKET CONNECTION
     UI-03: resume from the last seen event_id (server replays only newer events), drop duplicates, coalesce reloads,
     reconnect with capped exponential backoff + jitter (one timer), and detect a server restart (event ids reset). */
  appState.wsCursor = 0;
  appState.wsRetry = 0;
  appState.wsTimer = null;
  appState.wsReloadTimer = null;

  const WS_MODE_RANK = { meta: 1, new: 2, full: 3 };
  function scheduleWsReload(mode = 'full') {
    // Strongest mode requested inside one debounce window wins: full > new > meta.
    const cur = appState.wsReloadMode;
    appState.wsReloadMode = (!cur || WS_MODE_RANK[mode] > WS_MODE_RANK[cur]) ? mode : cur;
    if (appState.wsReloadTimer) return;
    appState.wsReloadTimer = setTimeout(() => {
      const m = appState.wsReloadMode; appState.wsReloadTimer = null; appState.wsReloadMode = null;
      const incremental = appState.loaded && !appState.loadError && (appState.recommendations || []).length;
      if (m === 'new' && incremental) loadNewAlerts();
      else if (m === 'meta' && incremental) refreshMeta();
      else loadAllData();
    }, 400);
  }
  function renderAllAlertViews() { renderQueueTable(); renderInvestigationWorkspace(); renderCasesView(); renderMyDashboard(); }
  async function refreshMeta() {
    try {
      await loadOverviewMetrics();
      if ($('approvals-tbody') && appState.currentView === 'response-approval') await loadApprovals();
      renderAllAlertViews();
    } catch (e) { loadAllData(); }
  }
  function applyRecUpdate(ev) {
    const rec = ev.recommendation_id && (appState.recommendations || []).find(r => r.recommendation_id === ev.recommendation_id);
    if (rec && ev.status) {
      rec.status = String(ev.status).toUpperCase();
      rec.detail_loaded = false;  // ESC-REASON: reason / requester changed server-side — refetch before showing
      if (appState.selectedRecId === rec.recommendation_id && appState.currentView === 'alert-investigation') {
        ensureRecDetail(rec.recommendation_id).then(() => renderInvestigationWorkspace());
      }
      renderAllAlertViews();
    }
    if (appState.activeWorkspace === 'soc_l2') refreshL2Inbox();  // L2-INBOX: escalations appear without a reload
    scheduleWsReload('meta');  // counters (NEW / IN_REVIEW / pending approvals) changed server-side
  }
  /* ESC-REASON (ADR-57): why L1 sent this case to L2. Two sources, both persisted server-side:
     analyst_review.escalations[] (the "Escalate to L2" button: who, when, note — append-only, never overwritten) and
     case_file.escalation (agent handoff, HF-05: L1 note, L1 review decision, the analysis' escalation criteria). */
  function escalationInfo(rec) {
    const rv = rec.analyst_review || {};
    const escs = Array.isArray(rv.escalations) ? rv.escalations : [];
    const last = escs.length ? escs[escs.length - 1] : null;
    const cf = rv.case_file || rec.case_file || {};
    const ho = cf.escalation && cf.escalation.handoff_id ? cf.escalation : null;
    // records escalated before ESC-REASON only have the (overwritable) decision note
    const legacy = !last && String(rec.status || '').toUpperCase() === 'ESCALATED' && rv.decision_note
      ? { by: rv.reviewed_by, at: rv.reviewed_at, note: rv.decision_note, legacy: true } : null;
    return { last: last || legacy, count: escs.length, handoff: ho };
  }
  function escalationReasonText(rec) {
    const i = escalationInfo(rec);
    const parts = [];
    if (i.last && i.last.note) parts.push(i.last.note);
    if (i.handoff) {
      if (i.handoff.l1_note) parts.push(i.handoff.l1_note);
      (i.handoff.reasons || []).slice(0, 2).forEach(r => parts.push(r));
    }
    return parts.join(' · ');
  }
  function escalationReasonHtml(rec) {
    const i = escalationInfo(rec);
    if (!i.last && !i.handoff) return '';
    const vi = isVi();
    const rows = [];
    if (i.last) {
      rows.push(`<div class="esc-row"><span class="esc-k">${vi ? 'Chuyển bởi' : 'Escalated by'}</span>
        <b>${esc(i.last.by || '—')}</b> · ${i.last.at ? tsSpan(i.last.at) : '—'}${i.count > 1 ? ` · ${vi ? 'lần' : 'time'} ${i.count}` : ''}</div>
        <div class="esc-row"><span class="esc-k">${vi ? 'Lý do' : 'Reason'}</span>${i.last.note ? esc(i.last.note)
          : `<i>${vi ? 'L1 không ghi lý do' : 'no reason recorded by L1'}</i>`}${i.last.legacy ? ` <span class="action-note">(${vi ? 'ghi chú cũ, có thể đã bị ghi đè' : 'legacy note, may have been overwritten'})</span>` : ''}</div>`);
    }
    if (i.handoff) {
      const h = i.handoff;
      rows.push(`<div class="esc-row"><span class="esc-k">${vi ? 'Bàn giao' : 'Handoff'}</span>${esc(h.from || '—')} → L2 ·
        <span class="chip chip-wf plain">${esc(h.state || '')}</span>${h.l1_decision ? ` · ${vi ? 'review L1' : 'L1 review'}: ${esc(h.l1_decision)}` : ''}</div>`);
      if (h.l1_note || h.l1_review_note) rows.push(`<div class="esc-row"><span class="esc-k">${vi ? 'Ghi chú L1' : 'L1 note'}</span>${esc(h.l1_note || h.l1_review_note)}</div>`);
      if ((h.reasons || []).length) rows.push(`<div class="esc-row"><span class="esc-k">${vi ? 'Tiêu chí' : 'Criteria'}</span>${(h.reasons || []).map(esc).join('; ')}</div>`);
    }
    return `<div class="esc-reason" data-esc-reason><div class="esc-title">${vi ? 'Lý do chuyển L2' : 'Why this was escalated to L2'}</div>${rows.join('')}</div>`;
  }

  /* L2-INBOX: work waiting for SOC L2 is server state, not a realtime blip — escalated cases and OPEN agent handoffs to
     L2 are listed in the bell on every load (refresh / re-login safe) while the L2 workspace is active. */
  appState.l2Inbox = { escalated: [], handoffs: [] };
  /* NOTIF-02 (owner 2026-12-02): the bell lists only what L2 still has to do. An escalated case whose proposal is
     already APPROVED / REJECTED or has EXPIRED leaves the list (the case itself is unchanged; an expired one is re-sent
     by L1, ADR-59). A case with no proposal stays: L2 still has to take or close it. */
  function l2StillOwes(r) {
    const apr = (r.analyst_review || {}).approval;
    if (!apr || !apr.approval_id) return true;
    return window.aprEff(apr) === 'PENDING';
  }
  window.l2StillOwes = l2StillOwes;
  async function refreshL2Inbox() {
    if (appState.activeWorkspace !== 'soc_l2') { appState.l2Inbox = { escalated: [], handoffs: [] }; renderNotifs(); return; }
    let escalated = (appState.recommendations || []).filter(r => String(r.status || '').toUpperCase() === 'ESCALATED');
    try {
      const r = await apiFetch('/api/v1/recommendations?view=summary&status=ESCALATED&limit=100');
      if (r && r.ok) { const d = await r.json(); escalated = d.recommendations || escalated; }
    } catch (_) {}
    // the summary list carries no reason: read it from the detail of the newest few (cached per update time)
    appState.escReasonCache = appState.escReasonCache || {};
    await Promise.all(escalated.slice(0, 30).map(async r => {
      const key = r.recommendation_id + '|' + (r.updated_at || '');
      if (!appState.escReasonCache[key]) {
        try {
          const res = await apiFetch(`/api/v1/recommendations/${encodeURIComponent(r.recommendation_id)}`);
          if (res && res.ok) { const d = await res.json(); appState.escReasonCache[key] = { analyst_review: d.analyst_review || {}, status: d.status }; }
        } catch (_) {}
      }
      const c = appState.escReasonCache[key];
      if (c) { r.analyst_review = c.analyst_review; }
    }));
    escalated = escalated.filter(l2StillOwes);
    let handoffs = [];
    try {
      const r = await apiFetch('/api/v1/agent/handoffs?status=OPEN');
      if (r && r.ok) { const d = await r.json(); handoffs = (d.inbox || []).filter(h => h.status === 'OPEN' && h.to_profile === 'soc_l2'); }
    } catch (_) {}
    appState.l2Inbox = { escalated, handoffs };
    renderNotifs();
  }
  window.refreshL2Inbox = refreshL2Inbox;
  window.openHandoffNotif = function(alertId) {
    closeNotifPanel();
    const rec = (appState.recommendations || []).find(r => r.alert_id === alertId);
    if (rec) { appState.jumpToHead = true; window.selectAndInvestigate(rec.recommendation_id); }
    const panel = document.getElementById('agent-panel');
    if (panel && panel.hidden) { const t = document.getElementById('agent-toggle'); if (t) t.click(); }
    setTimeout(() => { const b = document.querySelector('#agent-panel .agent-tabs button[data-tab="handoffs"]'); if (b) b.click(); }, 300);
  };
  setInterval(() => { if (appState.activeWorkspace === 'soc_l2' && !document.hidden) refreshL2Inbox(); }, 60000);

  /* NOTIF-01: the bell lists alerts that arrived through the realtime stream since the console was opened (newest first,
     at most 20). The badge counts the ones not seen yet; opening the list marks them seen. Nothing is stored server-side. */
  function renderNotifs() {
    const list = appState.notifs || [];
    const l2 = appState.l2Inbox || { escalated: [], handoffs: [] };
    const l2n = l2.escalated.length + l2.handoffs.length;
    const unread = list.filter(n => !n.seen).length;
    const badge = unread + l2n;
    if ($('notif-count')) $('notif-count').textContent = badge > 99 ? '99+' : String(badge);
    const pill = $('notif-pill');
    if (pill) pill.classList.toggle('has-unread', badge > 0);
    const box = $('notif-list'); if (!box) return;
    const vi = isVi();
    const l2html = l2n ? `<div class="notif-sub">${vi ? 'Chờ L2 xử lý' : 'Waiting for L2'} (${l2n})</div>`
      + l2.escalated.map(r => `<button type="button" class="notif-item unread" onclick="openNotif(${jsArg(r.recommendation_id)})">
          <span class="notif-row">${sevChip(r.severity)}<strong>${esc(shortAttack(r.attack_type || r.summary))}</strong><span class="chip chip-approval">${vi ? 'Đã chuyển L2' : 'Escalated'}</span></span>
          <span class="notif-meta">${esc((escalationInfo(r).last || {}).by || '—')}: ${esc(escalationReasonText(r) || (vi ? 'không ghi lý do' : 'no reason given'))}</span>
        </button>`).join('')
      + l2.handoffs.map(h => `<button type="button" class="notif-item unread" onclick="openHandoffNotif(${jsArg(h.alert_id || '')})">
          <span class="notif-row"><strong>${esc(h.title || 'Handoff')}</strong><span class="chip chip-approval">${vi ? 'Bàn giao' : 'Handoff'}</span></span>
          <span class="notif-meta">${esc(h.created_by || '—')}: ${esc([((h.payload || {}).sender_note || ''), ...(((h.payload || {}).escalation_reason) || []).slice(0, 2)].filter(Boolean).join(' · ') || (vi ? 'không ghi lý do' : 'no reason given'))}</span>
        </button>`).join('')
      + `<div class="notif-sub">${vi ? 'Alert mới (realtime)' : 'New alerts (realtime)'}</div>` : '';
    box.innerHTML = l2html + (list.length ? list.map(n => `
      <button type="button" class="notif-item ${n.seen ? '' : 'unread'}" onclick="openNotif(${jsArg(n.id)})">
        <span class="notif-row">${sevChip(n.severity)}<strong>${esc(shortAttack(n.attack))}</strong>${srcChip(n.rec)}</span>
        <span class="notif-meta">${esc(n.src || '—')} → ${esc(n.target || '—')} · ${esc(relTime(n.ts))}</span>
      </button>`).join('')
      : '<div class="notif-empty">No new alert since this console was opened. New alerts appear here in realtime.</div>');
  }
  function pushNotifs(recs) {
    appState.notifs = appState.notifs || [];
    recs.forEach(r => appState.notifs.unshift({
      id: r.recommendation_id, severity: r.severity, attack: r.attack_type || r.summary, rec: r,
      src: r.source_ip, target: r.agent_name || r.target, ts: tsOf(r) || Date.now(), seen: false }));
    appState.notifs = appState.notifs.slice(0, 20);
    const panel = $('notif-panel');
    if (panel && !panel.hidden) appState.notifs.forEach(n => { n.seen = true; });
    renderNotifs();
  }
  function closeNotifPanel() {
    const panel = $('notif-panel'); if (!panel || panel.hidden) return;
    panel.hidden = true;
    if ($('notif-pill')) $('notif-pill').setAttribute('aria-expanded', 'false');
  }
  window.toggleNotifPanel = function(e) {
    if (e) e.stopPropagation();
    const panel = $('notif-panel'); if (!panel) return;
    if (!panel.hidden) { closeNotifPanel(); return; }
    panel.hidden = false;
    $('notif-pill').setAttribute('aria-expanded', 'true');
    renderNotifs();                                        // render with unread highlight first,
    (appState.notifs || []).forEach(n => { n.seen = true; });
    if ($('notif-count')) $('notif-count').textContent = '0';   // then the badge clears
    if ($('notif-pill')) $('notif-pill').classList.remove('has-unread');
  };
  window.clearNotifs = function() { appState.notifs = []; renderNotifs(); };
  window.openNotif = function(recId) {
    closeNotifPanel();
    const l2 = appState.l2Inbox || { escalated: [] };
    appState.jumpToHead = true;
    ensureRecListed((l2.escalated || []).find(r => r.recommendation_id === recId) || (appState.notifs || []).map(n => n.rec).find(r => r && r.recommendation_id === recId));
    window.selectAndInvestigate(recId);
  };
  window.openQueueFromNotif = function() { closeNotifPanel(); switchView('alert-queue'); };
  document.addEventListener('click', (e) => { const w = e.target.closest && e.target.closest('.notif-wrap'); if (!w) closeNotifPanel(); });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeNotifPanel(); });

  /* OPT-01: on 'new-alert' fetch the newest 50 summaries and merge (instead of 500 on every alert). Falls back to a full
     reload on any error or when all 50 are unseen (more may have arrived than one page covers). */
  async function loadNewAlerts() {
    try {
      const res = await apiFetch('/api/v1/recommendations?view=summary&limit=50');
      if (!res || !res.ok) return loadAllData();
      const data = await res.json();
      const fresh = data.recommendations || [];
      const byId = new Map(appState.recommendations.map(r => [r.recommendation_id, r]));
      const added = fresh.filter(r => !byId.has(r.recommendation_id));
      if (fresh.length >= 50 && added.length === fresh.length) return loadAllData();
      // analysis-completed changes alerts already in the list: refresh their summary fields in place
      fresh.forEach(f => { const cur = byId.get(f.recommendation_id); if (cur) { const kept = cur.detail_loaded; Object.assign(cur, f); if (kept) cur.detail_loaded = true; } });
      if (added.length) { appState.recommendations = [...added, ...appState.recommendations].slice(0, 500); pushNotifs(added); }
      if (data.total_available != null) {
        appState.totalAvailable = data.total_available;
        if ($('nav-count-alerts')) if ($('nav-count-alerts')) $('nav-count-alerts').textContent = data.total_available;
        if ($('nav-count-cases')) if ($('nav-count-cases')) $('nav-count-cases').textContent = data.total_available;
      }
      await loadOverviewMetrics();
      renderAllAlertViews();
    } catch (e) {
      console.warn('incremental refresh failed, reloading', e);
      loadAllData();
    }
  }

  function scheduleWsReconnect() {
    if (appState.wsTimer) return;
    const delay = Math.min(30000, 1000 * Math.pow(2, appState.wsRetry)) + Math.floor(Math.random() * 500);
    appState.wsRetry = Math.min(appState.wsRetry + 1, 5);
    appState.wsTimer = setTimeout(() => { appState.wsTimer = null; connectWebSocket(); }, delay);
  }

  function connectWebSocket() {
    if (appState.ws && appState.ws.readyState <= WebSocket.OPEN) return;
    const wsd = $('wsd');
    const wsl = $('wsl');
    const protocol = location.protocol === 'https:' ? 'wss:' : 'ws:';
    const token = getToken();
    // WS-TOKEN-01: the per-tab session token goes in the handshake header (Sec-WebSocket-Protocol), never in the URL —
    // uvicorn/nginx log request URLs. Without a tab token the same-origin HttpOnly cookie authenticates the handshake.
    const protocols = token && /^[A-Za-z0-9._~-]+$/.test(token) ? ['soc.v1', 'soc.token.' + token] : undefined;
    const ws = new WebSocket(`${protocol}//${location.host}/ws/events?since=${appState.wsCursor}`, protocols);
    appState.ws = ws;

    ws.addEventListener('open', () => {
      appState.wsRetry = 0;
      wsd.classList.add('on');
      document.body.dataset.ws = 'open';
      wsl.textContent = 'REALTIME';  // connection state only — 'LIVE' is reserved for data provenance
    });

    ws.addEventListener('message', (msg) => {
      try {
        const ev = JSON.parse(msg.data);
        if (ev.type === 'heartbeat') {
          // Server restarted: its event ids start again below our cursor — resync from scratch.
          if (Number.isInteger(ev.event_id) && ev.event_id < appState.wsCursor) {
            appState.wsCursor = ev.event_id;
            scheduleWsReload();
          }
          return;
        }
        if (ev.type === 'history-sync-required') {
          // Our subscriber queue overflowed: events were dropped, so reload state instead of trusting the stream.
          appState.wsCursor = Math.max(appState.wsCursor, Number(ev.event_id) || 0);
          scheduleWsReload();
          return;
        }
        if (Number.isInteger(ev.event_id)) {
          if (ev.event_id <= appState.wsCursor) return;  // already seen (replay after reconnect)
          appState.wsCursor = ev.event_id;
        }

        // Push to overview activity stream
        const stream = $('overview-event-stream');
        if (stream) {
          const entry = document.createElement('div');
          entry.className = 'note-entry';
          entry.innerHTML = `<strong>${tsSpan(ev.timestamp || new Date().toISOString())}</strong> &middot; Event: <code>${esc(ev.type)}</code>`;
          stream.prepend(entry);
          if (stream.children.length > 20) stream.lastElementChild.remove();
        }

        // OPT-02: every ingest publishes new-alert AND analysis-completed; both only need the newest page.
        // Status changes carry the new status in the event, so they are applied in place (no list download).
        // UI-RT-01: recommendations-changed = rows written by the soar-worker process (async ingestion).
        if (ev.type === 'new-alert' || ev.type === 'analysis-completed' || ev.type === 'recommendations-changed') {
          scheduleWsReload('new');
        } else if (ev.type === 'recommendation-updated') {
          applyRecUpdate(ev);
        } else if (ev.type === 'approval-decided') {
          scheduleWsReload('meta');
          refreshL2Inbox();  // NOTIF-02: a decided proposal leaves the L2 bell at once
        } else if (ev.type === 'handoff-updated') {
          refreshL2Inbox();
        }
      } catch(e) {}
    });

    ws.addEventListener('close', () => {
      wsd.classList.remove('on');
      document.body.dataset.ws = 'closed';
      wsl.textContent = 'RECONNECTING';
      scheduleWsReconnect();
    });

    ws.addEventListener('error', () => ws.close());
  }

  /* SEARCH INPUT */
  $('global-search').addEventListener('input', (e) => {
    appState.searchQuery = e.target.value.trim();
    if (appState.currentView === 'alert-queue') renderQueueTable();
  });

  /* FILTERS */
  document.querySelectorAll('[data-sev-filter]').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('[data-sev-filter]').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      appState.sevFilter = btn.dataset.sevFilter;
      renderQueueTable();
    });
  });

  document.querySelectorAll('[data-st-filter]').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('[data-st-filter]').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      appState.statusFilter = btn.dataset.stFilter;
      renderQueueTable();
    });
  });

  $('queue-mode-select').addEventListener('change', (e) => {
    appState.modeFilter = e.target.value;
    renderQueueTable();
  });

  $('btn-refresh-all').addEventListener('click', loadAllData);

  document.querySelectorAll('.soc-sidebar .nav-item').forEach((a) => { if (!a.title) a.title = (a.textContent || '').trim().replace(/\s+/g, ' '); });
  const btnToggleSidebar = $('btn-toggle-sidebar');
  if (btnToggleSidebar) {
    btnToggleSidebar.addEventListener('click', () => {
      const sidebar = $('main-soc-sidebar');
      if (sidebar) sidebar.classList.toggle('collapsed');
    });
  }

  const globalSearchInput = $('global-search');
  if (globalSearchInput) {
    globalSearchInput.addEventListener('input', (e) => {
      const q = e.target.value.toLowerCase().trim();
      document.querySelectorAll('#queue-tbody tr').forEach(row => {
        const text = row.textContent.toLowerCase();
        row.style.display = (!q || text.includes(q)) ? '' : 'none';
      });
      document.querySelectorAll('.inv-list-item').forEach(item => {
        const text = item.textContent.toLowerCase();
        item.style.display = (!q || text.includes(q)) ? '' : 'none';
      });
    });
  }

  document.addEventListener('keydown', (e) => {
    if (e.ctrlKey && e.key.toLowerCase() === 'b') {
      e.preventDefault();
      const sidebar = $('main-soc-sidebar');
      if (sidebar) sidebar.classList.toggle('collapsed');
    } else if (e.key === '/' && document.activeElement.tagName !== 'INPUT' && document.activeElement.tagName !== 'TEXTAREA') {
      e.preventDefault();
      if (typeof cmdkOpen === 'function') cmdkOpen(''); else { const search = $('global-search'); if (search) search.focus(); }
    } else if (e.key === 'Escape') {
      closeSocModal();
    }
  });

  function updateUtcClock() {
    const el = $('utc-clock');
    if (!el) return;
    const now = new Date();
    /* TIME-02 (owner 2026-12-02): the header showed UTC while every list shows the machine's local time (TIME-01),
       so 13:18 next to 20:06 looked like a 7-hour drift. Local time + offset here too; UTC in the tooltip. */
    const off = -now.getTimezoneOffset();
    const tz = 'UTC' + (off >= 0 ? '+' : '-') + Math.floor(Math.abs(off) / 60) + (Math.abs(off) % 60 ? ':' + pad2(Math.abs(off) % 60) : '');
    el.textContent = `${clockOf(now.getTime())} ${tz}`;
    el.title = `${now.toUTCString().split(' ')[4]} UTC`;
  }
  setInterval(updateUtcClock, 1000);
  updateUtcClock();

  /* INIT */
  initUserBadge();
  /* ADR-48: narrow bridge for the AI assistant panel (soc1-agent.js). Read-only helpers; the agent and its
     permissions are decided by the backend. Alert context is offered only on alert-centred views. */
  const AGENT_ALERT_VIEWS = new Set(['alert-queue', 'alert-investigation', 'case-management', 'incidents']);
  window.SOC_CONSOLE = {
    apiFetch, esc, isVi, relTime,
    workspace: () => appState.activeWorkspace,
    getContext: () => {
      const view = appState.currentView;
      const navEl = document.querySelector(`#main-soc-sidebar .nav-item[data-view="${view}"]`);
      const out = { view, view_label: navEl ? navEl.textContent.trim() : view };
      // UI-QA-4/10: an alert the analyst picked, or the one the investigation screen is showing right now
      const recs = appState.recommendations || [];
      const shownId = view === 'alert-investigation' ? (appState.selectedRecId || (recs[0] || {}).recommendation_id) : null;
      const pickId = shownId || appState.agentRecId;
      if (AGENT_ALERT_VIEWS.has(view) && pickId) {
        const rec = recs.find(r => r.recommendation_id === pickId);
        if (rec && rec.alert_id) {
          out.alert_id = rec.alert_id;
          out.alert_label = `${rec.alert_id} · ${rec.attack_type || rec.severity || ''}`;
        }
      }
      return out;
    },
    onWorkspaceChange: (fn) => document.addEventListener('soc:workspace', fn),
    onViewChange: (fn) => document.addEventListener('soc:view', fn),
  };

  /* TOPBAR-FIT (F-069 / UI-05 guard): Sign out must always be inside the viewport. Thresholds alone regressed when a
     new topbar item was added, so the real position is measured after load, on resize and when the agent mounts. */
  function fitTopbar() {
    const out = document.querySelector('#user-profile-badge a.btn-top');
    if (!out) return;
    document.body.classList.remove('topbar-compact');
    const r = out.getBoundingClientRect();
    if (r.right > window.innerWidth - 4 || r.width === 0) document.body.classList.add('topbar-compact');
  }
  window.socFitTopbar = fitTopbar;
  window.addEventListener('resize', () => { clearTimeout(window.__fitT); window.__fitT = setTimeout(fitTopbar, 120); });
  [300, 1500, 4000].forEach(ms => setTimeout(fitTopbar, ms));

  initWorkspaceNavigation();
  loadAllData();
  connectWebSocket();

})();
