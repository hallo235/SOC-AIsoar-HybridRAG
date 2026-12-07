const state = { catalog: null, lastRun: null, alerts: new Map(), selectedAlertId: null, cursor: 0, reconnectTimer: null, socket: null };
const byId = (id) => document.getElementById(id);

function getToken() {
  const match = document.cookie.match(new RegExp('(^| )soc_session_token=([^;]+)'));
  if (match) return match[2];
  return sessionStorage.getItem('soc_token') || '';
}

async function api(path, options = {}) {
  const token = getToken();
  const headers = Object.assign({}, options.headers || {});
  if (token && !headers['Authorization']) {
    headers['Authorization'] = `Bearer ${token}`;
  }
  options.headers = headers;
  options.credentials = options.credentials || 'same-origin';
  const response = await fetch(path, options);
  if (response.status === 401) {
    window.location.href = `/login?next=${encodeURIComponent(window.location.pathname)}`;
    return {};
  }
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.detail || `Request failed (${response.status})`);
  return data;
}

function setText(id, value) { byId(id).textContent = value == null ? '' : String(value); }
function showMessage(container, message, isError = false) {
  container.replaceChildren();
  const item = document.createElement('p');
  item.className = isError ? 'error-message' : 'empty-state';
  item.textContent = message;
  container.append(item);
}

function activateDashboard(name) {
  document.querySelectorAll('.nav-tab').forEach((button) => {
    const active = button.dataset.tab === name;
    button.classList.toggle('active', active);
    button.setAttribute('aria-selected', String(active));
  });
  document.querySelectorAll('.dashboard').forEach((section) => {
    const active = section.id === name;
    section.classList.toggle('active', active);
    section.hidden = !active;
  });
}

document.querySelectorAll('.nav-tab').forEach((button) => button.addEventListener('click', () => activateDashboard(button.dataset.tab)));

async function loadCatalog() {
  const catalog = await api('/api/catalog');
  state.catalog = catalog;
  const select = byId('dataset-select');
  select.replaceChildren(new Option('-- Chọn nguồn dữ liệu đã cấu hình trong dự án --', ''));
  catalog.directories.forEach((directory) => select.add(new Option(`Thư mục · ${directory.path}`, directory.path)));
  catalog.files.forEach((file) => select.add(new Option(`${file.format.toUpperCase()} · ${file.path} (${formatBytes(file.size_bytes)})`, file.path)));
  const datatestOption = Array.from(select.options).find(opt => opt.value.includes('datatest.zip'));
  if (datatestOption) {
    select.value = datatestOption.value;
  }
}

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function selectedMapping() {
  const raw = byId('mapping-input').value.trim();
  return raw ? JSON.parse(raw) : null;
}

async function runDryRun() {
  byId('dry-run').disabled = true;
  byId('mock-ingest').disabled = true;
  setText('dry-status', 'VALIDATING');
  try {
    const mapping = selectedMapping();
    const file = byId('file-upload').files[0];
    let result;
    if (file) {
      const form = new FormData();
      form.append('file', file, file.name);
      if (mapping) form.append('mapping', JSON.stringify(mapping));
      result = await api('/api/dry-runs', { method: 'POST', body: form });
    } else {
      const sourcePath = byId('dataset-select').value;
      if (!sourcePath) throw new Error('Choose a catalogued source or upload a file first.');
      result = await api('/api/dry-runs', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ source_path: sourcePath, mapping }) });
    }
    state.lastRun = result;
    setText('dry-status', result.status);
    byId('dry-status').className = `tag ${result.status === 'READY' ? 'tag-success' : result.status === 'ERROR' ? 'tag-error' : 'tag-neutral'}`;
    const values = [result.records_read, result.valid_records, result.expected_nodes ?? 'n/a', result.expected_relationships ?? 'n/a'];
    byId('dry-summary').querySelectorAll('strong').forEach((node, index) => { node.textContent = values[index]; });
    setText('run-id', result.run_id);
    const errors = [...(result.parse_errors || []), ...(result.validation_errors || [])];
    const messages = byId('dry-messages');
    messages.replaceChildren();
    if (errors.length) errors.slice(0, 20).forEach((message) => { const row = document.createElement('p'); row.textContent = message; messages.append(row); });
    else showMessage(messages, `${result.classification} · ${result.valid_records} valid · ${result.rejected_records} rejected`, false);
    byId('record-preview').textContent = JSON.stringify(result.preview, null, 2) || 'No bounded preview available.';
    byId('mock-ingest').disabled = result.valid_records < 1;
    byId('mock-ingest').textContent = result.classification === 'knowledge_document' ? 'Xác nhận nạp tri thức' : 'Xác nhận nạp vào SOAR Pipeline';
  } catch (error) {
    setText('dry-status', 'ERROR');
    byId('dry-status').className = 'tag tag-error';
    showMessage(byId('dry-messages'), error.message, true);
  } finally {
    byId('dry-run').disabled = false;
  }
}

async function runMockIngest() {
  if (!state.lastRun) return;
  const isDocument = state.lastRun.classification === 'knowledge_document';
  const accepted = window.confirm(isDocument ? 'Nạp tài liệu này vào cơ sở tri thức SOAR?' : 'Nạp dữ liệu đã xác thực vào SOAR Pipeline để phân tích và sinh khuyến nghị?');
  if (!accepted) return;
  byId('mock-ingest').disabled = true;
  try {
    const endpoint = isDocument ? `/api/knowledge/index/${encodeURIComponent(state.lastRun.run_id)}` : `/api/ingest/${encodeURIComponent(state.lastRun.run_id)}`;
    const body = isDocument ? { confirm_mock_indexing: true } : { confirm_mock_ingestion: true };
    const result = await api(endpoint, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    showMessage(byId('dry-messages'), `NẠP THÀNH CÔNG: ${result.status} · ${isDocument ? `${result.chunks_added} chunks` : `${result.accepted_alerts} cảnh báo, ${result.graph.created_nodes} nodes, ${result.graph.created_relationships} relationships`}`);
    await refreshGraph();
    await syncAlerts();
    if (isDocument) {
      setText('index-status', `${result.total_chunks} chunks trong bộ nhớ Chroma.`);
      await loadKnowledgeConfig();
    }
  } catch (error) {
    showMessage(byId('dry-messages'), error.message, true);
  } finally {
    byId('mock-ingest').disabled = false;
  }
}

async function refreshGraph() {
  const result = await api('/api/graph/status');
  setText('node-count', result.counts.nodes);
  setText('relationship-count', result.counts.relationships);
  const tag = byId('graph-tag');
  if (tag) {
    if (result.mode === 'NEO4J_LIVE') {
      tag.textContent = 'NEO4J LIVE (CONNECTED)';
      tag.style.background = '#0e4429';
      tag.style.color = '#3fb950';
      tag.style.border = '1px solid #238636';
    } else {
      tag.textContent = 'GRAPH PIPELINE';
    }
  }
  const schema = byId('graph-schema');
  schema.replaceChildren();
  [...result.labels, ...result.relationships.map((name) => `:${name}`)].forEach((name) => {
    const chip = document.createElement('span'); chip.textContent = name; schema.append(chip);
  });
}

async function checkLiveNeo4j() {
  setText('live-neo4j-result', 'Running an explicitly requested read-only connectivity and schema check...');
  try {
    const result = await api('/api/graph/check-live', { method: 'POST' });
    const summary = result.connected ? `ĐÃ KẾT NỐI NEO4J · Database: ${result.database} · ${result.counts.nodes} Nodes / ${result.counts.relationships} Relationships · 10 Labels` : `${result.status} · ${result.detail || 'Không kết nối được'}`;
    setText('live-neo4j-result', summary);
  } catch (error) { setText('live-neo4j-result', error.message); }
}

async function loadKnowledgeConfig() {
  const config = await api('/api/knowledge/config');
  byId('graph-source').value = config.graph_source;
  byId('vector-store').value = config.vector_store;
  byId('embedding-model').value = config.embedding_model;
  byId('embedding-provider').value = config.embedding_provider;
  byId('chunk-size').value = config.chunk_size;
  byId('chunk-overlap').value = config.chunk_overlap;
  byId('knowledge-include').value = config.include.join(', ');
  byId('knowledge-exclude').value = config.exclude.join(', ');
  byId('knowledge-sources').value = config.knowledge_sources.join('\n');
  setText('index-status', config.index_status);
}

async function saveKnowledgeConfig() {
  try {
    const config = {
      graph_source: byId('graph-source').value,
      vector_store: byId('vector-store').value,
      embedding_model: byId('embedding-model').value,
      chunk_size: Number(byId('chunk-size').value),
      chunk_overlap: Number(byId('chunk-overlap').value),
      knowledge_sources: byId('knowledge-sources').value.split('\n').map((item) => item.trim()).filter(Boolean),
      include: byId('knowledge-include').value.split(',').map((item) => item.trim()).filter(Boolean),
      exclude: byId('knowledge-exclude').value.split(',').map((item) => item.trim()).filter(Boolean),
    };
    const result = await api('/api/knowledge/config', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(config) });
    setText('index-status', `Configuration saved · mock mode · ${result.vector_store} unchanged.`);
  } catch (error) { setText('index-status', error.message); }
}

async function testRetrieval() {
  const question = byId('retrieval-question').value.trim();
  if (!question) return;
  const resultContainer = byId('retrieval-results');
  try {
    const result = await api('/api/knowledge/retrieval-test', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ question }) });
    resultContainer.replaceChildren();
    if (!result.evidence.length) { showMessage(resultContainer, 'No evidence matched the selected mock graph or indexed mock documents.'); return; }
    result.evidence.forEach((evidence) => {
      const item = document.createElement('article'); item.className = 'evidence-item';
      const title = document.createElement('strong'); title.textContent = `${evidence.source} · ${evidence.entity_type}`;
      const desc = document.createElement('p'); desc.textContent = evidence.description;
      const id = document.createElement('p'); id.textContent = evidence.evidence_id;
      item.append(title, desc, id); resultContainer.append(item);
    });
  } catch (error) { showMessage(resultContainer, error.message, true); }
}

async function loadKnowledgeSources() {
  const catalog = await api('/api/knowledge/sources');
  const select = byId('kb-source-id');
  select.replaceChildren(new Option('Select one approved source type', ''));
  catalog.sources.forEach((source) => {
    select.add(new Option(`${source.name} · ${source.format}`, source.source_id));
  });
  setText('kb-source-status', `${catalog.local_files.length} local staged files in ${catalog.local_root}; downloads disabled.`);
}

async function runKnowledgeDryRun() {
  const resultElement = byId('kb-dry-result');
  try {
    const result = await api('/api/knowledge/dry-run', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ source_id: byId('kb-source-id').value, source_path: byId('kb-source-path').value.trim() }),
    });
    resultElement.textContent = JSON.stringify(result, null, 2);
    setText('kb-source-status', `${result.status} · ${result.accepted_records} valid · ${result.rejected_records} rejected · writes disabled`);
  } catch (error) {
    resultElement.textContent = JSON.stringify({ status: 'ERROR', error: error.message, db_writes: 0, vector_writes: 0, network_calls: 0 }, null, 2);
    setText('kb-source-status', 'Selection rejected; no imports or writes performed.');
  }
}

async function sendWebhook() {
  try {
    const payload = JSON.parse(byId('webhook-payload').value);
    await api('/api/webhook/wazuh', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ source: 'wazuh', alert: payload }) });
    activateDashboard('monitor');
  } catch (error) { window.alert(`Webhook rejected: ${error.message}`); }
}

function renderQueue() {
  const container = byId('alert-queue');
  container.replaceChildren();
  const alerts = [...state.alerts.values()].sort((a, b) => (b.alert.timestamp || '').localeCompare(a.alert.timestamp || ''));
  setText('queue-count', alerts.length);
  if (!alerts.length) { showMessage(container, 'Waiting for alert lifecycle events.'); return; }
  alerts.forEach((row) => {
    const button = document.createElement('button'); button.className = `queue-item${row.alert.alert_id === state.selectedAlertId ? ' active' : ''}`;
    const title = document.createElement('strong'); title.textContent = `${row.alert.severity || 'UNKNOWN'} · ${row.alert.description || row.alert.alert_id}`;
    const metadata = document.createElement('span'); metadata.textContent = `${row.alert.host || 'unknown host'} · ${row.status} · ${row.alert.trace_id}`;
    button.append(title, metadata); button.addEventListener('click', () => { state.selectedAlertId = row.alert.alert_id; renderQueue(); renderDetails(); }); container.append(button);
  });
}

function addNotification(event) {
  if (!['new-alert', 'analysis-completed', 'analysis-failed'].includes(event.type)) return;
  const container = byId('notifications');
  if (container.querySelector('.empty-state')) container.replaceChildren();
  const item = document.createElement('article'); item.className = 'notification';
  const title = document.createElement('strong'); title.textContent = event.type.replaceAll('-', ' ').toUpperCase();
  const detail = document.createElement('span'); detail.textContent = `${event.alert_id || ''} · ${event.timestamp || ''} · REALTIME`;
  item.append(title, detail); container.prepend(item);
  while (container.children.length > 40) container.lastElementChild.remove();
}

function processEvent(event) {
    if (event.type === 'history-sync-required') {
      state.cursor = Math.max(0, event.event_id - 1);
      syncHistory().catch(() => {});
      return;
    }
  if (Number.isInteger(event.event_id)) {
    if (event.event_id <= state.cursor) return;
    state.cursor = event.event_id;
  }
  addNotification(event);
  if (event.type === 'new-alert' && event.alert) {
    state.alerts.set(event.alert_id, { alert: event.alert, status: 'RECEIVED', context: null, analysis: null });
    if (!state.selectedAlertId) state.selectedAlertId = event.alert_id;
  } else if (event.type === 'analysis-completed') {
    const row = state.alerts.get(event.alert_id) || { alert: event.alert, status: 'ANALYZED' };
    row.alert = event.alert || row.alert; row.context = event.context; row.analysis = event.analysis; row.status = 'ANALYZED'; state.alerts.set(event.alert_id, row);
    if (!state.selectedAlertId) state.selectedAlertId = event.alert_id;
  } else if (event.type === 'analysis-failed') {
    const row = state.alerts.get(event.alert_id); if (row) row.status = 'ANALYSIS_FAILED';
  }
  renderQueue(); renderDetails();
}

function renderDetails() {
  const row = state.alerts.get(state.selectedAlertId);
  const container = byId('alert-detail'); container.replaceChildren();
  if (!row) { setText('analysis-status', 'NO SELECTION'); showMessage(container, 'Select an alert to inspect its raw and normalized fields.'); return; }
  setText('analysis-status', row.analysis ? 'AI ANALYSIS COMPLETE' : row.status);
  const fields = (title, data) => {
    const section = document.createElement('section'); section.className = 'detail-section';
    const heading = document.createElement('h3'); heading.textContent = title; section.append(heading);
    const grid = document.createElement('div'); grid.className = 'field-grid';
    Object.entries(data || {}).slice(0, 24).forEach(([key, value]) => {
      if (['original_source', 'raw_event'].includes(key)) return;
      const cell = document.createElement('div'); const name = document.createElement('span'); const content = document.createElement('strong');
      name.textContent = key; content.textContent = typeof value === 'object' ? JSON.stringify(value) : String(value); cell.append(name, content); grid.append(cell);
    });
    section.append(grid); return section;
  };
  container.append(fields('NORMALIZED ALERT', row.alert));
  container.append(fields('RAW FIELD PREVIEW · REDACTED', row.alert.raw_event || {}));
  if (row.analysis) {
    const section = document.createElement('section'); section.className = 'detail-section'; const heading = document.createElement('h3'); heading.textContent = `ANALYSIS · ${row.analysis.provider.toUpperCase()} · ${row.analysis.verdict}`;
    const box = document.createElement('div'); box.className = 'analysis-box'; const summary = document.createElement('p'); summary.textContent = row.analysis.summary; const refs = document.createElement('p'); refs.textContent = 'Evidence references: ';
    (row.analysis.evidence || []).forEach((evidence) => { const ref = document.createElement('span'); ref.className = 'evidence-ref'; ref.textContent = `${evidence.evidence_id} · ${evidence.source}`; refs.append(ref); });
    const uncertainty = document.createElement('p'); uncertainty.textContent = `Uncertainties: ${(row.analysis.uncertainties || []).join('; ') || 'None returned'}`; box.append(summary, refs, uncertainty); section.append(heading, box); container.append(section);
  }
}

async function syncAlerts() {
  const result = await api('/api/alerts');
  result.alerts.forEach((item) => {
    const prior = state.alerts.get(item.alert_id) || {};
    state.alerts.set(item.alert_id, { ...prior, alert: item.alert, status: item.status, analysis: item.analysis, context: prior.context });
    if (!state.selectedAlertId) state.selectedAlertId = item.alert_id;
  });
  renderQueue(); renderDetails();
}

async function syncHistory() {
  const result = await api(`/api/history?after=${state.cursor}`);
  result.events.forEach(processEvent);
  await syncAlerts();
}

function setSocketState(label, connected) {
  const status = byId('ws-status'); status.className = `connection-state ${connected ? 'connected' : 'disconnected'}`;
  status.lastElementChild.textContent = label;
}

async function connectEvents() {
  if (state.socket && state.socket.readyState <= WebSocket.OPEN) return;
  setSocketState('SYNCING HISTORY', false);
  try { await syncHistory(); } catch (_error) { /* The socket will retry and history sync repeats. */ }
  const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  const token = getToken();
  const socket = new WebSocket(`${protocol}//${window.location.host}/ws/events?since=${state.cursor}&token=${encodeURIComponent(token)}`);
  state.socket = socket;
  socket.addEventListener('open', () => setSocketState('CONNECTED', true));
  socket.addEventListener('message', (message) => {
    try { const event = JSON.parse(message.data); if (event.type !== 'heartbeat') processEvent(event); }
    catch (_error) { /* Ignore malformed or non-JSON frames. */ }
  });
  socket.addEventListener('close', () => {
    setSocketState('DISCONNECTED · RESYNCING', false);
    if (!state.reconnectTimer) state.reconnectTimer = window.setTimeout(() => { state.reconnectTimer = null; connectEvents(); }, 1200);
  });
  socket.addEventListener('error', () => socket.close());
}

byId('refresh-catalog').addEventListener('click', () => loadCatalog().catch((error) => window.alert(error.message)));
byId('dry-run').addEventListener('click', runDryRun);
byId('mock-ingest').addEventListener('click', runMockIngest);
byId('refresh-graph').addEventListener('click', () => refreshGraph().catch((error) => setText('live-neo4j-result', error.message)));
byId('check-live-neo4j').addEventListener('click', checkLiveNeo4j);
byId('save-knowledge').addEventListener('click', saveKnowledgeConfig);
byId('test-retrieval').addEventListener('click', testRetrieval);
byId('kb-dry-run').addEventListener('click', runKnowledgeDryRun);
byId('send-webhook').addEventListener('click', sendWebhook);
byId('sync-alerts').addEventListener('click', () => syncHistory().catch((error) => window.alert(error.message)));

function escHtml(s) {
  if (s == null) return '';
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function initUserBar() {
  const token = getToken();
  const user = JSON.parse(sessionStorage.getItem('soc_user') || '{}');
  const roles = JSON.parse(sessionStorage.getItem('soc_roles') || '[]');
  const userEl = document.getElementById('user-profile-bar');
  if (userEl) {
    const displayName = escHtml(user.display_name || user.username || 'Analyst');
    const rolesStr = escHtml(roles.join(', ') || 'USER');
    const consoleHost = window.location.hostname || '127.0.0.1';
    const consolePort = window.location.protocol === 'https:' ? '' : ':8501';
    const consoleUrl = `${window.location.protocol}//${consoleHost}${consolePort}/?token=${encodeURIComponent(token)}`;
    userEl.innerHTML = `
      <span class="user-badge" style="font-size:11px;color:#cbd5e1;background:rgba(255,255,255,0.08);padding:4px 8px;border-radius:4px;border:1px solid rgba(255,255,255,0.15);">👤 <strong>${displayName}</strong> <small style="color:#38bdf8;">[${rolesStr}]</small></span>
      <a href="/soc1" class="nav-tab" style="display:inline-flex;align-items:center;color:#38bdf8;border:1px solid #38bdf8;font-weight:bold;text-decoration:none;border-radius:4px;padding:4px 10px;">🖥️ SOC L1 Enterprise Console &rarr;</a>
      <a href="/logout" class="nav-tab" style="display:inline-flex;align-items:center;color:#f87171;border:1px solid rgba(248,113,113,0.5);text-decoration:none;border-radius:4px;padding:4px 10px;">🚪 Đăng xuất</a>
    `;
  }
}

initUserBar();
Promise.all([loadCatalog(), refreshGraph(), loadKnowledgeConfig(), loadKnowledgeSources()]).catch((error) => window.alert(error.message));
connectEvents();