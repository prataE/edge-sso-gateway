'use strict';

const el = (id) => document.getElementById(id);
const nodePath = (id) => `/api/v1/nodes/${encodeURIComponent(id)}`;
const appPath = (node, id) => `${nodePath(node)}/apps/${encodeURIComponent(id)}`;
const editor = el('editor');
const appForm = el('app-form');
const confirmBox = el('confirm');
const confirmInput = el('confirm-input');
const field = (name) => appForm.elements.namedItem(name);
const state = {nodes: [], applications: [], pending: [], selected: '', loaded: false, appRequest: 0};
let editContext;
let confirmAction;
let previewed = false;
let busy = false;
let dialogBusy = false;
let loadingOverview = false;

function element(type, text, className) {
  const result = document.createElement(type);
  if (text != null) result.textContent = text;
  if (className) result.className = className;
  return result;
}

function action(text, callback, className) {
  const result = element('button', text, className);
  result.type = 'button';
  result.addEventListener('click', callback);
  return result;
}

function notice(id, text, error = false) {
  const target = el(id);
  target.textContent = text;
  target.classList.toggle('error', error);
}

async function request(path, method = 'GET', payload) {
  const headers = new Headers({Accept: 'application/json'});
  const options = {method, headers, credentials: 'same-origin', mode: 'same-origin', redirect: 'error', cache: 'no-store'};
  if (method !== 'GET') headers.set('X-SSO-Admin-CSRF', '1');
  if (payload !== undefined) {
    headers.set('Content-Type', 'application/json');
    options.body = JSON.stringify(payload);
  }
  const response = await fetch(path, options);
  let data;
  if (response.headers.get('Content-Type')?.includes('application/json')) data = await response.json();
  if (!response.ok || (response.status !== 204 && !data)) {
    const error = new Error('Request failed');
    error.status = response.status;
    error.data = data;
    throw error;
  }
  return data || {};
}

// Never render an arbitrary response body or exception. Known server messages
// give actionable feedback without echoing submitted fields or credentials.
const knownErrors = new Set([
  'backend verification failed', 'probe failed', 'invalid application JSON',
  'application ID does not match path', 'invalid application ID or domain for node',
  'pending domains do not accept application credentials', 'raw application requires matching ID',
  'unexpected raw configuration', 'cookie name is required', 'API login configuration is required',
  'trusted header services do not accept credentials', 'unknown preset',
  'upstream and applicable credential reference required', 'new application requires a credential',
  'credential reference already exists in vault', 'none auth does not accept a credential',
  'upstream or auth change requires a fresh unused credential reference and new credential',
  'node admin unavailable or invalid response', 'no revocation targets configured', 'invalid revocation target',
  'application uses no backend credential', 'valid credential required', 'unknown application',
]);

function errorText(error) {
  if (!error.status) return 'Could not reach the control plane or read its response.';
  if (error.status === 401 || error.status === 403) return 'Access denied. Check your administrator session and refresh the page.';
  const message = knownErrors.has(error.data?.error) ? `: ${error.data.error}` : '';
  return `Request failed (HTTP ${error.status})${message}.${testText(error.data?.test)}`;
}

function testText(test) {
  if (typeof test?.authenticated !== 'boolean') return '';
  const status = Number.isInteger(test.status) && test.status > 0 ? ` · HTTP ${test.status}` : '';
  const latency = Number.isFinite(test.latency_ms) ? ` · ${test.latency_ms} ms` : '';
  return `\nBackend check ${test.authenticated ? 'passed' : 'failed'}${status}${latency}.`;
}

function renderNodes() {
  const wrap = el('nodes');
  const query = el('node-search').value.trim().toLowerCase();
  const status = el('node-status').value;
  const mode = el('node-mode').value;
  const shown = state.nodes.filter((node) => {
    const text = [node.id, node.display_name, node.domain_suffix].join(' ').toLowerCase();
    return text.includes(query) && (status === 'all' || node.online === (status === 'online')) && (mode === 'all' || node.mode === mode);
  });
  const focused = document.activeElement?.dataset.node;
  let restore;
  wrap.replaceChildren();
  for (const node of shown) {
    const button = action(null, () => selectNode(node.id), 'node');
    button.dataset.node = node.id;
    if (focused === node.id) restore = button;
    button.setAttribute('aria-pressed', String(state.selected === node.id));
    button.append(element('strong', node.display_name || node.id));
    button.append(element('span', `${node.id} · ${node.domain_suffix || 'No domain suffix'}`, 'node-info'));
    button.append(element('span', `${node.online ? 'Online' : 'Offline'}${node.mode ? ` · ${node.mode}` : ''}`, node.online ? '' : 'error'));
    if (node.online) {
      button.append(element('span', `${node.app_count ?? 0} apps · ${node.pending_count ?? 0} pending`, 'node-info'));
      if (node.mode === 'oidc') button.append(element('span', `Snapshot ${node.snapshot_fresh ? 'fresh' : 'unavailable or stale'}${node.snapshot_version ? ` · v${node.snapshot_version}` : ''}`, 'node-info'));
    }
    wrap.append(button);
  }
  if (!shown.length) wrap.append(element('p', state.nodes.length ? 'No nodes match these filters.' : 'No nodes available.'));
  restore?.focus();
}

async function refreshOverview() {
  if (loadingOverview) return;
  loadingOverview = true;
  el('refresh').disabled = true;
  try {
    const data = await request('/api/v1/overview');
    state.nodes = Array.isArray(data.nodes) ? data.nodes : [];
    const mode = el('node-mode');
    const currentMode = mode.value;
    mode.replaceChildren(new Option('All modes', 'all'));
    for (const value of [...new Set(state.nodes.map((node) => node.mode).filter(Boolean))].sort()) mode.add(new Option(value, value));
    mode.value = [...mode.options].some((option) => option.value === currentMode) ? currentMode : 'all';
    if (!state.nodes.some((node) => node.id === state.selected)) state.selected = state.nodes.find((node) => node.online)?.id || '';
    renderNodes();
    await loadApps(state.selected);
  } catch (error) {
    notice('notice', errorText(error), true);
  } finally {
    loadingOverview = false;
    el('refresh').disabled = false;
  }
}

function selectNode(id) {
  if (busy) return;
  state.selected = id;
  el('app-search').value = '';
  notice('notice', '');
  renderNodes();
  void loadApps(id);
}

async function loadApps(id) {
  const revision = ++state.appRequest;
  const node = state.nodes.find((candidate) => candidate.id === id);
  const section = el('applications');
  section.hidden = !node;
  state.applications = [];
  state.pending = [];
  state.loaded = false;
  if (!node) return;
  el('apps-title').textContent = node.display_name || node.id;
  renderApps(node.online ? 'Loading applications…' : 'This node is offline.');
  if (!node.online) return;
  try {
    const data = await request(`${nodePath(id)}/apps`);
    if (revision !== state.appRequest) return;
    state.applications = Array.isArray(data.applications) ? data.applications : [];
    state.pending = Array.isArray(data.pending_domains) ? data.pending_domains : [];
    state.loaded = true;
    renderApps();
  } catch (error) {
    if (revision === state.appRequest) renderApps(errorText(error));
  }
}

function renderApps(unavailable) {
  el('add').disabled = !state.loaded;
  const query = el('app-search').value.trim().toLowerCase();
  const node = state.selected;
  const shown = state.applications.filter((app) => [app.id, app.domain, app.auth?.type].join(' ').toLowerCase().includes(query));
  el('app-table').hidden = !shown.length;
  el('apps-empty').textContent = unavailable || (shown.length ? '' : state.loaded ? query ? 'No applications match this filter.' : 'No applications on this node.' : 'Application list unavailable.');
  const rows = el('apps');
  rows.replaceChildren();
  for (const app of shown) {
    const row = element('tr');
    const appTitle = element('td');
    appTitle.append(element('strong', app.id), element('div', app.domain, 'muted'));
    const auth = element('td', app.auth?.type || 'none');
    if (app.auth?.type && app.auth.type !== 'none') auth.append(element('div', app.has_credential ? 'Credential configured' : 'No stored credential', 'muted'));
    const operations = element('td');
    const buttons = element('div', null, 'actions');
    const path = appPath(node, app.id);
    buttons.append(action('Edit', () => openEditor(app)), action('Test', () => testApp(path, app.id)));
    if (app.auth?.type && app.auth.type !== 'none') {
      buttons.append(action('Rotate', () => confirmOperation({title: `Rotate credential for ${app.id}`, description: 'The new credential must pass the backend check before it replaces the current one.', label: 'New credential', secret: true, button: 'Rotate credential', run: (credential) => request(`${path}/credential`, 'POST', {credential}), success: 'Credential rotated.', refresh: true})));
    }
    buttons.append(action('Delete', () => confirmOperation({title: `Delete ${app.id}?`, description: `Remove the application for ${app.domain} on node ${node}.`, button: 'Delete application', run: () => request(path, 'DELETE'), success: 'Application deleted.', refresh: true}), 'danger'));
    operations.append(buttons);
    row.append(appTitle, element('td', app.upstream), auth, operations);
    rows.append(row);
  }
  const pending = el('pending');
  pending.replaceChildren();
  for (const domain of state.pending) {
    const item = element('li');
    const path = `${nodePath(node)}/pending/${encodeURIComponent(domain)}`;
    item.append(element('span', domain), action('Delete', () => confirmOperation({title: `Delete pending domain ${domain}?`, description: `Remove the pending domain from node ${node}.`, button: 'Delete pending domain', run: () => request(path, 'DELETE'), success: 'Pending domain deleted.', refresh: true}), 'danger'));
    pending.append(item);
  }
  if (!state.pending.length) pending.append(element('li', state.loaded ? 'No pending domains.' : 'Pending domains unavailable.', 'muted'));
}

async function testApp(path, id) {
  if (busy) return;
  busy = true;
  notice('notice', `Testing ${id}…`);
  try {
    const data = await request(`${path}/test`, 'POST');
    notice('notice', `Test for ${id} completed.${testText(data.test || data)}`);
  } catch (error) {
    notice('notice', errorText(error), true);
  } finally {
    busy = false;
  }
}

const appOptions = ['upstream_tls_server_name', 'upstream_host', 'allowed_users', 'allowed_groups', 'oidc_device_token_compat', 'strip_query', 'strip_sso_headers', 'login_url', 'token_passthrough_paths', 'routes'];
const authOptions = ['type', 'header', 'capture_cookies', 'browser_cookie_allowlist', 'login', 'verify', 'refresh', 'invalidation', 'logout_paths'];
const pick = (value, keys) => Object.fromEntries(keys.filter((key) => Object.hasOwn(value || {}, key)).map((key) => [key, value[key]]));

function invalidatePreview() {
  previewed = false;
  el('publish').disabled = true;
  notice('preview-result', '');
}

function renderPreset() {
  const preset = field('preset').value;
  const pending = preset === 'pending';
  const raw = preset === 'raw';
  const authAdvanced = raw || preset === 'api_login_service';
  const credential = !pending && preset !== 'trusted_header_service';
  const adaptable = !pending && preset !== 'codexhost_relay';
  const visibility = {upstream: !pending, credential_ref: credential, credential, cookie: raw || preset === 'cookie_service', forward_user_header: raw || preset === 'trusted_header_service', test_path: adaptable, test_status: adaptable, app: raw, auth: authAdvanced, probe: !pending};
  for (const [name, visible] of Object.entries(visibility)) {
    const input = field(name);
    input.disabled = !visible;
    input.closest('label').hidden = !visible;
  }
  if (!credential) field('credential').value = '';
  field('upstream').required = adaptable;
  el('credential-help').hidden = !credential;
  el('advanced').hidden = !authAdvanced;
  invalidatePreview();
}

function openEditor(app) {
  if (busy || !state.loaded) return;
  if (!field('preset').options.length) {
    notice('notice', 'Application presets are not available. Refresh the page and retry.', true);
    return;
  }
  appForm.reset();
  editContext = {node: state.selected, existing: app?.id, existingTest: app?.test};
  el('editor-title').textContent = app ? `Edit ${app.id}` : 'Add application';
  el('editor-context').textContent = `Node: ${state.selected}`;
  field('preset').value = app ? 'raw' : field('preset').options[0].value;
  field('preset').disabled = Boolean(app);
  field('id').readOnly = Boolean(app);
  el('advanced').open = false;
  if (app) {
    const values = {id: app.id, domain: app.domain, upstream: app.upstream, credential_ref: app.auth?.credential_ref, cookie: app.auth?.cookie, forward_user_header: app.auth?.forward_user_header, test_path: app.test?.path, test_status: app.test?.status || '', app: JSON.stringify(pick(app, appOptions), null, 2), auth: JSON.stringify(pick(app.auth, authOptions), null, 2)};
    for (const [name, value] of Object.entries(values)) field(name).value = value ?? '';
  }
  renderPreset();
  editor.showModal();
}

function readObject(name, label) {
  const value = field(name).value.trim();
  if (!value) return {};
  try {
    const parsed = JSON.parse(value);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) return parsed;
  } catch { /* Show a fixed message below. */ }
  throw new Error(`${label} must be a JSON object.`);
}

function draft() {
  const text = (name) => field(name).disabled ? '' : field(name).value.trim();
  const preset = field('preset').value;
  const id = field('id').value.trim();
  const domain = text('domain').toLowerCase();
  const data = {
    id, preset, domain, upstream: text('upstream'), credential_ref: text('credential_ref'),
    credential: field('credential').disabled ? '' : field('credential').value,
    cookie: text('cookie'), forward_user_header: text('forward_user_header'),
    test_path: text('test_path'), test_status: Number(text('test_status')), probe: !field('probe').disabled && field('probe').checked,
  };
  if (preset === 'raw') {
    const auth = readObject('auth', 'Authentication options');
    const test = {...editContext.existingTest};
    if (data.test_path) test.path = data.test_path; else delete test.path;
    if (data.test_status) test.status = data.test_status; else delete test.status;
    if (!test.method && test.path) test.method = 'GET';
    if (data.credential_ref) auth.credential_ref = data.credential_ref; else delete auth.credential_ref;
    if (data.cookie) auth.cookie = data.cookie; else delete auth.cookie;
    if (data.forward_user_header) auth.forward_user_header = data.forward_user_header; else delete auth.forward_user_header;
    data.app = {...readObject('app', 'Application options'), id, domain, upstream: data.upstream, auth, test};
  } else if (preset === 'api_login_service') {
    data.auth = readObject('auth', 'Authentication options');
  }
  return data;
}

async function submitApp(publish) {
  if (dialogBusy || (publish && !previewed) || !appForm.reportValidity()) return;
  let data;
  try {
    data = draft();
  } catch (error) {
    notice('preview-result', error.message, true);
    return;
  }
  if (!editContext.existing && data.preset !== 'pending' && state.applications.some((app) => app.id === data.id)) {
    notice('preview-result', 'This application ID already exists. Use Edit to update it.', true);
    return;
  }
  dialogBusy = true;
  const inputs = [...appForm.elements].filter((input) => !input.disabled);
  for (const input of inputs) input.disabled = true;
  invalidatePreview();
  notice('preview-result', publish ? 'Publishing…' : 'Validating…');
  const node = editContext.node;
  try {
    const response = await request(publish ? appPath(node, data.id) : `${nodePath(node)}/apps/preview`, publish ? 'PUT' : 'POST', data);
    if (publish) {
      editor.close();
      notice('notice', `${data.preset === 'pending' ? 'Pending domain' : 'Application'} published.${testText(response.test)}`);
      void refreshOverview();
    } else if (response.valid === true) {
      previewed = true;
      notice('preview-result', `Preview validated for ${data.domain}.${testText(response.test)}`);
    } else {
      notice('preview-result', 'The node did not confirm that the preview is valid.', true);
    }
  } catch (error) {
    notice('preview-result', errorText(error), true);
  } finally {
    data.credential = '';
    for (const input of inputs) input.disabled = false;
    el('publish').disabled = !previewed;
    dialogBusy = false;
  }
}

function confirmOperation(operation) {
  if (busy || confirmBox.open) return;
  confirmAction = operation;
  el('confirm-title').textContent = operation.title;
  el('confirm-description').textContent = operation.description;
  el('confirm-label').textContent = operation.label || '';
  el('confirm-input-wrap').hidden = !operation.label;
  el('confirm-submit').textContent = operation.button;
  confirmInput.type = operation.secret ? 'password' : 'text';
  confirmInput.autocomplete = operation.secret ? 'new-password' : 'off';
  confirmInput.required = Boolean(operation.label);
  confirmInput.maxLength = operation.secret ? 8192 : 128;
  confirmInput.value = '';
  notice('confirm-result', '');
  confirmBox.showModal();
}

function resultsText(results) {
  if (!Array.isArray(results)) return '';
  return results.filter((result) => typeof result?.target === 'string' && Number.isInteger(result.status))
    .map((result) => `\n${result.target}: ${result.ok ? 'applied' : 'failed'} (HTTP ${result.status})`).join('');
}

function revoke(kind) {
  const detail = {
    'revoke-all': ['Revoke all sessions?', 'Invalidate all applicable sessions across the managed targets. Type REVOKE ALL to confirm.', 'Type REVOKE ALL', 'Revoke all sessions', ''],
    'revoke-user': ['Revoke user sessions', 'Invalidate sessions for the specified user.', 'Username', 'Revoke user sessions', 'user'],
    'ban-kid': ['Ban signing key', 'Invalidate sessions using the specified signing key.', 'Signing key ID (kid)', 'Ban signing key', 'kid'],
  }[kind];
  if (!detail) return;
  const [title, description, label, button, key] = detail;
  confirmOperation({title, description, label, button, verify: key ? (value) => Boolean(value.trim()) : (value) => value === 'REVOKE ALL', run: (value) => request(`/api/v1/revocation/${kind}`, 'POST', key ? {[key]: value.trim()} : undefined), success: 'Revocation applied.'});
}

el('refresh').addEventListener('click', () => { notice('notice', ''); void refreshOverview(); });
for (const id of ['node-search', 'node-status', 'node-mode']) el(id).addEventListener('input', renderNodes);
el('app-search').addEventListener('input', () => { if (state.loaded) renderApps(); });
el('add').addEventListener('click', () => openEditor());
field('preset').addEventListener('change', renderPreset);
appForm.addEventListener('input', invalidatePreview);
appForm.addEventListener('submit', (event) => { event.preventDefault(); void submitApp(false); });
el('publish').addEventListener('click', () => void submitApp(true));
el('editor-cancel').addEventListener('click', () => editor.close());
editor.addEventListener('close', () => { appForm.reset(); editContext = undefined; invalidatePreview(); });
el('confirm-cancel').addEventListener('click', () => confirmBox.close());
confirmBox.addEventListener('close', () => { confirmInput.value = ''; confirmAction = undefined; });
for (const dialog of [editor, confirmBox]) dialog.addEventListener('cancel', (event) => { if (dialogBusy) event.preventDefault(); });
for (const button of document.querySelectorAll('[data-revoke]')) button.addEventListener('click', () => revoke(button.dataset.revoke));
el('confirm-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  if (dialogBusy || !confirmAction) return;
  const operation = confirmAction;
  if (operation.verify && !operation.verify(confirmInput.value)) {
    notice('confirm-result', 'Enter the requested value to confirm this action.', true);
    return;
  }
  dialogBusy = true;
  el('confirm-submit').disabled = el('confirm-cancel').disabled = confirmInput.disabled = true;
  notice('confirm-result', 'Applying…');
  try {
    const pending = operation.run(confirmInput.value);
    if (operation.secret) confirmInput.value = '';
    const response = await pending;
    confirmBox.close();
    notice('notice', operation.success + testText(response.test || response) + resultsText(response.results));
    if (operation.refresh) void refreshOverview();
  } catch (error) {
    notice('confirm-result', errorText(error) + resultsText(error.data?.results), true);
  } finally {
    dialogBusy = false;
    el('confirm-submit').disabled = el('confirm-cancel').disabled = confirmInput.disabled = false;
  }
});

request('/healthz').then((data) => { el('identity').textContent = data.user ? `Signed in as ${data.user}` : 'Administrator'; })
  .catch(() => { el('identity').textContent = 'Identity unavailable'; });
request('/api/v1/presets').then((data) => {
  for (const preset of data.presets || []) field('preset').add(new Option(preset.label, preset.id));
}).catch((error) => notice('notice', errorText(error), true));
void refreshOverview();
