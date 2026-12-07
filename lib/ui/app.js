/*
 * ssh-unique-key web UI — no frameworks, no socket.io.
 *
 * All dynamic data arrives over JSON endpoints and is rendered client-side
 * with DOM APIs (user-supplied strings only ever pass through textContent).
 * The terminal runs over the browser-native WebSocket with the JSON envelope
 * protocol from ARCHITECTURE.md §8:
 *   → {op:"spawn", cmd, args} | {op:"input", data} | {op:"resize", cols, rows}
 *   ← {op:"output", data} | {op:"ended", exit_code} | {op:"error", message}
 *
 * CSP note: no inline styles or handlers — interactions bind through
 * [data-action] delegation, presentation lives in style.css.
 */

let identitiesMap = {};
let term = null;
let fitAddon = null;
let ws = null;
let currentPayload = null;
let sawReattach = false;

const ICONS = {
    info: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="16" x2="12" y2="12"></line><line x1="12" y1="8" x2="12.01" y2="8"></line></svg>',
    terminal: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="4 17 10 11 4 5"></polyline><line x1="12" y1="19" x2="20" y2="19"></line></svg>',
    copy: '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg>',
};

// --- Small helpers ---

const $ = (id) => document.getElementById(id);

function postForm(url, fields) {
    return fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams(fields),
    });
}

function showModal(id) { $(id).style.display = 'block'; }
function hideModal(id) { $(id).style.display = 'none'; }

function showToast(message) {
    const toast = $('toast');
    toast.textContent = message;
    toast.className = 'show';
    setTimeout(() => { toast.className = ''; }, 3000);
}

function showResult(title, output) {
    $('result_title').textContent = title;
    $('result_output').textContent = output || '(no output)';
    showModal('resultModal');
}

// el('td', {class: 'mono'}, child|string, ...) — DOM builder, XSS-safe.
function el(tag, attrs = {}, ...children) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value);
    for (const child of children) {
        node.append(typeof child === 'string' ? document.createTextNode(child) : child);
    }
    return node;
}

function iconButton(icon, attrs) {
    const btn = el('button', { class: 'btn-copy', ...attrs });
    btn.innerHTML = ICONS[icon]; // static markup only, never user data
    return btn;
}

// --- Data loading & rendering ---

async function loadIdentities() {
    const res = await fetch('/api/identities');
    const identities = await res.json();
    identitiesMap = {};
    identities.forEach((ident) => { identitiesMap[ident.uuid] = ident; });
    renderIdentities(identities);
}

function hostCell(ident) {
    const names = el('div');
    if (ident.aliases.length) {
        const last = ident.aliases.length === 1;
        ident.aliases.forEach((a) => {
            const del = el('button', {
                class: 'btn-copy action-delete name-delete', 'data-action': 'delete-name',
                'data-uuid': ident.uuid, 'data-name': a,
                title: last ? 'The last name of a host cannot be removed: delete its logins instead'
                    : `Remove the name ${a} (the host and its logins stay)`,
            }, '\u00D7');
            if (last) del.disabled = true;
            names.append(el('div', { class: 'host-alias' }, a, del));
        });
    } else {
        names.append(el('span', { class: 'muted-italic' }, '(No alias)'));
    }
    const info = iconButton('info', {
        title: 'View Host Details', 'data-action': 'host-info', 'data-uuid': ident.uuid,
    });
    return el('div', { class: 'host-cell' }, names, info);
}

// Key ladder (strongest first, OpenSSH's own order): post-quantum hybrid >
// ecdsa P-384 > ed25519 > ecdsa P-256 > P-521 > rsa >= 3072; rsa < 3072 and
// dsa are weak. "Upgrade weak keys" moves each
// login as far up as its server allows.
const KEY_STRENGTH = {
    'post-quantum': { badge: 'badge-green', title: 'Post-quantum hybrid (ML-DSA-44 + Ed25519): the strongest type' },
    strong: { badge: 'badge-gray', title: 'Strong; a server that accepts the post-quantum hybrid can be upgraded to it' },
    weak: { badge: 'badge-red', title: 'Weak key: upgrade it (RSA under 3072 bits, or DSA)' },
    hardware: { badge: 'badge-blue', title: 'Hardware-backed key' },
    unknown: { badge: 'badge-gray', title: 'Unrecognised key type' },
};

function userKeyCell(user) {
    const cell = el('td');
    if (user.is_template) {
        cell.append(el('span', { class: 'badge badge-purple', title: 'This key template is inherited' },
            `Template: ${user.template_name}`));
    } else if (user.ssh_keys.length) {
        user.ssh_keys.forEach((key) => {
            const strength = KEY_STRENGTH[key.strength] || KEY_STRENGTH.unknown;
            const chip = el('div', { class: 'key-chip' },
                el('span', { class: `badge ${strength.badge}`, title: strength.title }, key.type));
            const btn = iconButton('copy', { title: 'Copy Public Key', 'data-action': 'copy-key' });
            btn.dataset.content = key.content;
            chip.append(btn);
            cell.append(chip);
        });
    } else {
        cell.append(el('span', { class: 'no-key' }, 'No key found'));
    }
    return cell;
}

function renderIdentities(identities) {
    const tbody = $('identityList');
    tbody.textContent = '';
    if (!identities.length) {
        tbody.append(el('tr', {}, el('td', { colspan: '4', class: 'empty-row' }, 'No identities found.')));
        return;
    }
    identities.forEach((ident, index) => {
        const groupClass = index % 2 ? 'group-even' : 'group-odd';
        if (!ident.users.length) {
            const row = el('tr', { class: groupClass });
            row.append(el('td', { class: 'host-td' }, hostCell(ident)),
                el('td', { colspan: '3', class: 'muted-italic' }, 'No users found for this host UUID.'));
            tbody.append(row);
            return;
        }
        ident.users.forEach((user, userIndex) => {
            const row = el('tr', { class: groupClass });
            if (userIndex === 0) {
                row.append(el('td', { rowspan: String(ident.users.length), class: 'host-td' }, hostCell(ident)));
            }
            const userCell = el('td', {},
                el('div', { class: 'user-chip' },
                    el('span', { class: 'badge badge-blue' }, user.name),
                    iconButton('terminal', {
                        title: 'Connect in Terminal', 'data-action': 'connect',
                        'data-uuid': ident.uuid, 'data-user': user.name,
                    })));
            const actions = el('td', { class: 'cell-actions' });
            const rotate = el('button', {
                class: 'btn-copy icon-lg action-rotate', 'data-action': 'rotate',
                'data-uuid': ident.uuid, 'data-user': user.name,
                title: 'Rotate Key (Generate New, Install, Remove Old)',
            }, '↻');
            const del = el('button', {
                class: 'btn-copy icon-lg action-delete', 'data-action': 'delete-user',
                'data-uuid': ident.uuid, 'data-user': user.name,
                title: 'Delete login (removes its key from the server, then locally)',
            }, '\u{1F5D1}');
            actions.append(rotate, del);
            row.append(userCell, userKeyCell(user), actions);
            tbody.append(row);
        });
    });
}

async function fetchTemplates() {
    const res = await fetch('/api/templates');
    const templates = await res.json();

    const list = $('templateList');
    list.textContent = '';
    if (!templates.length) {
        list.textContent = 'No templates found.';
    } else {
        const tbody = el('tbody');
        templates.forEach((t) => {
            const type = el('td', {}, t.type || 'standard');
            if (t.issuer) type.append(' ', el('small', {}, `(${t.issuer})`));
            const del = el('button', { class: 'btn-red btn-sm', 'data-action': 'delete-template', 'data-name': t.name }, 'Delete');
            tbody.append(el('tr', {},
                el('td', {}, el('strong', {}, t.name)), type,
                el('td', {}, t.keys.join(', ')), el('td', { class: 'cell-actions' }, del)));
        });
        const table = el('table', { class: 'table' },
            el('thead', {}, el('tr', {}, el('th', {}, 'Name'), el('th', {}, 'Type'), el('th', {}, 'Keys'), el('th', {}, 'Actions'))),
            tbody);
        list.append(table);
    }

    // Keep the create-identity template selector in sync.
    const select = $('create_template_select');
    select.textContent = '';
    select.append(el('option', { value: 'none' }, 'None (Auto-detect Key Type)'));
    templates.forEach((t) => select.append(el('option', { value: t.name }, t.name)));
    toggleKeyComment();
}

async function fetchHistory() {
    const tbody = $('historyList');
    tbody.textContent = '';
    const res = await fetch('/api/history');
    const entries = await res.json();
    if (!entries.length) {
        tbody.append(el('tr', {}, el('td', { colspan: '5' }, 'No history.')));
        return;
    }
    entries.forEach((entry) => {
        tbody.append(el('tr', {},
            el('td', {}, entry.ts.replace('T', ' ').replace('Z', '')),
            el('td', {}, entry.user),
            el('td', {}, el('strong', {}, entry.action)),
            el('td', {}, entry.target),
            el('td', {}, entry.details)));
    });
}

// --- Views & actions ---

function switchView(view) {
    document.querySelectorAll('.view-section').forEach((elm) => { elm.style.display = 'none'; });
    document.querySelectorAll('.nav-item').forEach((elm) => elm.classList.remove('active'));
    $(`view-${view}`).style.display = 'block';
    $(`nav-${view}`).classList.add('active');
    if (view === 'templates') fetchTemplates();
    if (view === 'history') fetchHistory();
}

async function rotateUserKey(uuid, user) {
    if (!confirm(`Rotate key for ${user}?\n\nThis will:\n1. Generate a new key of the strongest type the host accepts\n2. Install it and prove it can log in\n3. Only then remove the old key from the host.`)) return;
    const res = await postForm('/api/user/rotate', { uuid, user });
    const data = await res.json().catch(() => ({}));
    showResult(res.ok ? 'Rotation successful' : 'Rotation FAILED', data.output || data.error);
    loadIdentities();
}

function rotationLines(items) {
    return items.map((i) => `${i.status.padEnd(8)} ${i.target}  ${i.from} -> ${i.to}  ${i.reason}`).join('\n');
}

async function upgradeWeakKeys() {
    showToast('Checking which keys can be upgraded…');
    const planRes = await fetch('/api/rotate/plan');
    const plan = await planRes.json().catch(() => ({}));
    if (!plan.items) {
        showResult('Upgrade check FAILED', plan.error || `HTTP ${planRes.status}`);
        return;
    }
    const planned = plan.items.filter((i) => i.status === 'planned');
    if (planned.length === 0) {
        showResult('Nothing to upgrade', rotationLines(plan.items) || 'No identities found.');
        return;
    }
    if (!confirm(`Upgrade ${planned.length} key(s) to a stronger type?\n\n${rotationLines(planned)}\n\nEach old key is removed from its host only after the new key has logged in.`)) return;
    showToast('Rotating keys — this can take a while…');
    const res = await postForm('/api/rotate/upgrade', {});
    const data = await res.json().catch(() => ({}));
    const body = data.items ? `${rotationLines(data.items)}\n\n${data.log || ''}` : data.error;
    showResult(data.ok ? 'Upgrade complete' : 'Upgrade finished WITH PROBLEMS', body);
    loadIdentities();
}

const REMOTE_RESULT = {
    removed: 'Its key was removed from the server.',
    kept: 'Its key was left on the server.',
    none: 'No public key was stored, so nothing was removed from the server.',
};

async function deleteUser(uuid, user) {
    const ident = identitiesMap[uuid];
    const host = ident && ident.aliases.length ? ident.aliases[0] : uuid.slice(0, 8);
    const lastLogin = ident && ident.users.length === 1;
    if (!confirm(`Delete the login ${user}@${host}?\n\nIts key is removed from the server's authorized_keys, then deleted here. This cannot be undone.`
        + (lastLogin ? '\n\nIt is the host\'s last login, so the host is forgotten too.' : ''))) return;
    showToast('Deleting — contacting the server…');
    const res = await postForm('/api/user/delete', { uuid, user });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || !data.ok) {
        showResult('Delete FAILED: nothing was changed', `${data.error || res.status}\n\n${data.log || ''}`);
    } else if (data.remote === 'failed') {
        showResult('Deleted here, but NOT on the server',
            `The server could not be reached or refused: ${data.remote_error}\n\n`
            + `Remove this key from its authorized_keys by hand: ${data.fingerprint || '(unknown fingerprint)'}`);
    } else {
        showToast(`Deleted ${user}@${host}. ${REMOTE_RESULT[data.remote] || ''}`
            + (data.host_forgotten ? ' The host was forgotten.' : ''));
    }
    loadIdentities();
}

async function deleteName(uuid, name) {
    if (!confirm(`Remove the name ${name} from this host?\n\nThe host, its other names and its logins stay. `
        + `If ${name} still reaches the same server, connecting to it adds the name back.`)) return;
    const res = await postForm('/api/name/delete', { uuid, name });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || !data.ok) {
        showResult('Removing the name FAILED', `${data.error || res.status}\n\n${data.log || ''}`);
    } else {
        showToast(`Removed the name ${name}.`);
    }
    loadIdentities();
}

async function deleteTemplate(name) {
    if (!confirm(`Delete template ${name}?`)) return;
    const res = await fetch(`/api/templates/${encodeURIComponent(name)}`, { method: 'DELETE' });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || !data.ok) {
        showResult('Template NOT deleted', `${data.error || res.status}\n\n${data.log || ''}`);
    } else {
        showToast(`Deleted template ${name}.`);
    }
    fetchTemplates();
}

function openInfoModal(uuid) {
    const data = identitiesMap[uuid];
    if (!data) return;
    $('info_uuid').textContent = data.uuid;
    const tbody = $('info_host_keys_body');
    tbody.textContent = '';
    if (data.host_keys.length) {
        data.host_keys.forEach((key) => tbody.append(el('tr', {},
            el('td', {}, key.type), el('td', { class: 'mono break-all' }, key.key))));
    } else {
        tbody.append(el('tr', {}, el('td', { colspan: '2', class: 'empty-row' }, 'No keys')));
    }
    showModal('infoModal');
}

function copyToClipboard(text) {
    navigator.clipboard.writeText(text).then(() => showToast('Copied to clipboard!'));
}

function toggleKeyComment() {
    $('create_key_comment_div').style.display =
        $('create_template_select').value === 'none' ? 'block' : 'none';
}

// --- Connect flow ---

function prepareConnect(uuid, user) {
    const data = identitiesMap[uuid];
    if (!data) return;
    const aliases = data.aliases.length ? data.aliases : [data.short_uuid];
    if (aliases.length === 1) {
        openTerminal({ cmd: 'connect', args: { user, host: aliases[0] } });
        return;
    }
    $('connect_user').value = user;
    const list = $('connect_aliases_list');
    list.textContent = '';
    aliases.forEach((alias, index) => {
        const radio = el('input', { type: 'radio', name: 'connect_host', value: alias });
        if (index === 0) radio.checked = true;
        list.append(el('div', { class: 'radio-row' }, el('label', { class: 'check-label' }, radio, ` ${alias}`)));
    });
    showModal('connectModal');
}

function connectSubmit() {
    const user = $('connect_user').value;
    const selected = document.querySelector('input[name="connect_host"]:checked');
    if (selected) {
        hideModal('connectModal');
        openTerminal({ cmd: 'connect', args: { user, host: selected.value } });
    }
}

// --- Terminal over native WebSocket ---

function terminalTitle(payload) {
    const { cmd, args } = payload;
    if (cmd === 'connect') return `Connect: ${args.user}@${args.host}`;
    if (cmd === 'create') return `Create Identity: ${args.user_host}`;
    if (cmd === 'template') return `Template: ${args.action} ${args.name}`;
    return 'Terminal';
}

function sendWs(message) {
    if (ws?.readyState === WebSocket.OPEN) ws.send(JSON.stringify(message));
}

function openTerminal(payload) {
    if (!payload.term_id) payload.term_id = crypto.randomUUID().replaceAll('-', '');
    currentPayload = payload;
    sawReattach = false;

    showModal('terminalModal');
    const title = terminalTitle(payload);
    $('terminal-title').textContent = title;
    if (document.body.classList.contains('popout-mode')) document.title = title;

    if (term) { term.dispose(); term = null; }
    if (ws) { ws.close(); ws = null; }
    $('terminal-container').textContent = '';

    term = new Terminal({ cursorBlink: true, macOptionIsMeta: true, scrollback: 1000 });
    fitAddon = new FitAddon.FitAddon();
    term.loadAddon(fitAddon);
    term.open($('terminal-container'));
    fitAddon.fit();
    setTimeout(() => term.focus(), 100);

    term.onData((data) => sendWs({ op: 'input', data }));

    const scheme = location.protocol === 'https:' ? 'wss' : 'ws';
    ws = new WebSocket(`${scheme}://${location.host}/ws?term_id=${encodeURIComponent(payload.term_id)}`);

    ws.addEventListener('open', () => {
        sendWs({ op: 'spawn', cmd: payload.cmd, args: payload.args });
        sendWs({ op: 'resize', cols: term.cols, rows: term.rows });
    });

    ws.addEventListener('message', (event) => {
        let msg;
        try { msg = JSON.parse(event.data); } catch { return; }
        if (msg.op === 'output') {
            if (msg.data.includes('Re-attached to session')) sawReattach = true;
            term.write(msg.data);
        } else if (msg.op === 'ended') {
            endTerminalSession();
        } else if (msg.op === 'error') {
            // A re-attach makes our optimistic spawn redundant; that "error" is expected.
            if (sawReattach && msg.message === 'a PTY is already attached') return;
            term.write(`\r\n[error] ${msg.message}\r\n`);
        }
    });

    ws.addEventListener('close', () => {
        if (term) term.write('\r\n--- Disconnected ---\r\n');
    });

    setTimeout(() => {
        if (fitAddon) { fitAddon.fit(); sendWs({ op: 'resize', cols: term.cols, rows: term.rows }); }
    }, 300);
}

function endTerminalSession() {
    if (document.body.classList.contains('popout-mode')) {
        globalThis.close();
    } else {
        closeTerminal();
    }
}

function closeTerminal() {
    if (document.body.classList.contains('popout-mode')) { globalThis.close(); return; }
    hideModal('terminalModal');
    if (ws) { ws.close(); ws = null; }
    loadIdentities();
}

function detachTerminal() {
    if (!currentPayload) return;
    const params = new URLSearchParams({ popout: 'true', payload: JSON.stringify(currentPayload) });
    globalThis.open(`${location.pathname}?${params}`, '_blank',
        'width=900,height=700,menubar=no,toolbar=no,location=no,status=no');
    if (ws) { ws.close(); ws = null; } // server keeps the PTY alive for the grace window
    hideModal('terminalModal');
}

// --- Event wiring ---

const ACTIONS = {
    'nav': (d) => switchView(d.view),
    'open-modal': (d) => showModal(d.modal),
    'close-modal': (d) => hideModal(d.modal),
    'refresh-history': () => fetchHistory(),
    'host-info': (d) => openInfoModal(d.uuid),
    'connect': (d) => prepareConnect(d.uuid, d.user),
    'connect-submit': () => connectSubmit(),
    'rotate': (d) => rotateUserKey(d.uuid, d.user),
    'upgrade-keys': () => upgradeWeakKeys(),
    'delete-user': (d) => deleteUser(d.uuid, d.user),
    'delete-name': (d) => deleteName(d.uuid, d.name),
    'delete-template': (d) => deleteTemplate(d.name),
    'copy-key': (d) => copyToClipboard(d.content),
    'terminal-detach': () => detachTerminal(),
    'terminal-close': () => closeTerminal(),
    'popout-close': () => globalThis.close(),
};

document.addEventListener('click', (event) => {
    const target = event.target.closest('[data-action]');
    if (!target) return;
    const handler = ACTIONS[target.dataset.action];
    if (handler) handler(target.dataset);
});

window.addEventListener('resize', () => {
    if (fitAddon && term) {
        fitAddon.fit();
        sendWs({ op: 'resize', cols: term.cols, rows: term.rows });
    }
});

document.addEventListener('DOMContentLoaded', () => {
    $('create_template_select').addEventListener('change', toggleKeyComment);

    $('createForm').addEventListener('submit', (event) => {
        event.preventDefault();
        hideModal('createModal');
        openTerminal({
            cmd: 'create',
            args: {
                user_host: $('create_user_host').value,
                template: $('create_template_select').value,
                key_comment: $('create_key_comment').value,
                legacy: $('create_legacy').checked,
            },
        });
    });

    $('templateCreateForm').addEventListener('submit', async (event) => {
        event.preventDefault();
        const name = $('tmpl_create_name').value.trim();
        const type = $('tmpl_create_type').value;
        if (!name) return;
        hideModal('templateCreateModal');
        $('tmpl_create_name').value = '';
        if (type === 'standard') showToast('Generating keys (ed25519, ecdsa P-384, rsa 4096)…');
        const res = await postForm('/api/templates', { name, type });
        const data = await res.json().catch(() => ({}));
        if (!res.ok || !data.ok) {
            showResult('Template NOT created', `${data.error || res.status}\n\n${data.log || ''}`);
            return;
        }
        if (type === 'sk' || type === 'opk') {
            openTerminal({ cmd: 'template', args: { action: `generate-${type}`, name } });
        } else {
            fetchTemplates();
        }
    });

    $('deployForm').addEventListener('submit', async (event) => {
        event.preventDefault();
        hideModal('deployModal');
        const res = await postForm('/api/deploy', {
            uuid: $('deploy_uuid').value,
            user: $('deploy_user_input').value,
            target_host: $('deploy_target_host').value,
            password: $('deploy_password').value,
        });
        $('deploy_password').value = '';
        const data = await res.json().catch(() => ({}));
        showResult(res.ok ? 'Deploy successful' : 'Deploy FAILED', data.output || data.error);
    });

    // Popout mode: ?popout=true&payload=<json> re-opens a detached terminal.
    const params = new URLSearchParams(location.search);
    if (params.has('popout')) {
        document.body.classList.add('popout-mode');
        $('btn-detach').style.display = 'none';
        try {
            const payload = JSON.parse(params.get('payload'));
            setTimeout(() => openTerminal(payload), 100);
        } catch {
            document.body.textContent = 'Error: invalid popout payload.';
        }
        return;
    }

    loadIdentities();
    fetchTemplates();
});

// --- Security banner ---
(function checkLocalOrigin() {
    const { hostname } = location;
    if (hostname !== 'localhost' && hostname !== '127.0.0.1') {
        const banner = document.getElementById('security-warning');
        banner.classList.add('visible');
        banner.textContent += ` (Current: ${hostname})`;
    }
}());
