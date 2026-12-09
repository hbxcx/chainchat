/* Administrator-only front end: loaded only by the admin edition. This file is
   not copied into public packages. It relies on globals defined first in app.js:
   S, api, me, toast, render, go, showModal, hideModal, touchActive, esc, tx, etc. */

/* ================= Admin console ================= */
function adminHeader(extra) {
  const m = me();
  return `<div class="admin-top">
    <div class="brand" style="margin:0"><div class="logo" style="width:40px;height:40px;font-size:19px">CC</div>
      <div><div style="font-size:19px;font-weight:800">Admin console</div>
        <div class="hint">Sole administrator ${esc(m.user_id)} · node ${esc((S.boot?.node_id || '').slice(0, 10))}</div></div></div>
    <div class="spacer"></div>
    ${extra || ''}
    <button class="btn ghost small" onclick="go('chat');startChatPoll()">Chat</button>
    <button class="btn ghost small" onclick="doLogout()">Sign out</button>
  </div>`;
}

function copyNetworkCode() {
  const el = document.getElementById('network-code');
  const code = (el && el.textContent || '').trim();
  if (!code) return;
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(code).then(() => toast('Network code copied', 'ok'),
        () => toast('Copy failed; please select the text manually', 'err'));
      return;
    }
  } catch (e) {}
  toast('Please select the network code manually to copy it', 'err');
}

function adminUserPerPage() {
  const n = Number(S.adminUserPerPage || 0);
  return (n === 50 || n === 100) ? n : 50;
}

function switchAdminUserPage(delta) {
  S.adminUserPage = Math.max(1, Number(S.adminUserPage || 1) + Number(delta || 0));
  renderAdminUserTable();
}

function adminUserGoPage(page) {
  S.adminUserPage = Math.max(1, Number(page || 1));
  renderAdminUserTable();
}

function adminUserSearchInput(value) {
  S.adminUserQ = String(value || '');
  S.adminUserPage = 1;
  renderAdminUserTable();
}

function adminUserSetPerPage(value) {
  const n = Number(value);
  S.adminUserPerPage = (n === 50 || n === 100) ? n : 50;
  S.adminUserPage = 1;
  renderAdminUserTable();
}

function adminUserSetFilter(value) {
  S.adminUserFilter = ['online', 'offline', 'all'].includes(value) ? value : 'all';
  S.adminUserPage = 1;
  renderAdminUserTable();
}

function adminUserToolbarHtml() {
  const per = adminUserPerPage();
  const flt = S.adminUserFilter || 'all';
  return `<div class="admin-user-tools">
    <input class="input" id="admin-user-search" placeholder="Search by user ID / nickname"
      value="${esc(S.adminUserQ || '')}" oninput="adminUserSearchInput(this.value)"
      autocomplete="off" autocapitalize="off" spellcheck="false">
    <select class="select" id="admin-user-filter" onchange="adminUserSetFilter(this.value)">
      ${[['all', 'All status'], ['online', 'Online only'], ['offline', 'Offline only']]
        .map(([v, t]) => `<option value="${v}" ${flt === v ? 'selected' : ''}>${t}</option>`).join('')}
    </select>
    <select class="select" id="admin-user-perpage" onchange="adminUserSetPerPage(this.value)">
      ${[50, 100].map(n => `<option value="${n}" ${per === n ? 'selected' : ''}>Show ${n} per page</option>`).join('')}
    </select>
    <span class="hint" id="admin-user-tools-hint"></span>
  </div>`;
}

function adminUserCmp(a, b) {
  if (!!a.online !== !!b.online) return a.online ? -1 : 1;
  if (!!a.revoked !== !!b.revoked) return a.revoked ? 1 : -1;
  return String(a.nickname || a.user_id || '').localeCompare(String(b.nickname || b.user_id || ''));
}

function adminUserMatched(u) {
  const q = String(S.adminUserQ || '').trim().toLowerCase();
  if (q && !String(u.user_id || '').toLowerCase().includes(q)
      && !String(u.nickname || '').toLowerCase().includes(q)) return false;
  const flt = S.adminUserFilter || 'all';
  if (flt === 'online' && !u.online) return false;
  if (flt === 'offline' && u.online) return false;
  return true;
}

function adminUserRowHtml(u) {
  return `<tr>
    <td class="mono">${esc(u.user_id)}${u.linked === false ? ' <span class=\"tag\">Pending sync</span>' : ''}</td>
    <td>${esc(u.nickname)}</td>
    <td>${u.role === 'admin' ? '<span class=\"tag acc\">Administrator</span>' : 'User'}</td>
    <td>${u.slots}</td>
    <td>${u.revoked ? '<span class=\"tag danger\">Revoked</span>' : (u.online ? '<span class=\"tag ok\">Online</span>' : '<span class=\"tag\">Offline</span>')}</td>
    <td class="actions">
      ${u.role === 'admin'
        ? '<span class=\"hint\">Sole administrator</span>'
        : (u.linked === false
          ? '<span class=\"hint\" title=\"The identity public key has synced through the network directory, so this user can be queried and messaged directly; revoking or editing the profile waits until the registration block reaches this device\'s chain\">Reachable · write pending sync</span>'
          : `<button class="btn small ghost" onclick="adminRevoke('${jsq(u.user_id)}', ${!u.revoked})">${u.revoked ? 'Restore' : 'Revoke'}</button>`)}
    </td></tr>`;
}

function renderAdminUserTable() {
  // Only the table rows and pager are rebuilt; the search box above is left alone so the 5s light poll does not interrupt typing.
  const all = S.adminUsersAll || [];
  const matched = all.filter(adminUserMatched);
  const perPage = adminUserPerPage();
  const pages = Math.max(1, Math.ceil(matched.length / perPage));
  S.adminUserPage = Math.min(Math.max(1, Number(S.adminUserPage || 1)), pages);
  const users = matched.slice((S.adminUserPage - 1) * perPage, S.adminUserPage * perPage);
  const tbody = document.getElementById('admin-user-tbody');
  if (tbody) {
    tbody.innerHTML = users.map(adminUserRowHtml).join('')
      || `<tr><td colspan="6" class="hint">${S.adminUserQ ? 'No matching users' : 'No users yet'}</td></tr>`;
  }
  const pager = document.getElementById('admin-user-pager');
  if (pager) {
    pager.innerHTML = pages > 1
      ? `<button class="btn small ghost" ${S.adminUserPage <= 1 ? 'disabled' : ''} onclick="adminUserGoPage(1)">First page</button>
         <button class="btn small ghost" ${S.adminUserPage <= 1 ? 'disabled' : ''} onclick="switchAdminUserPage(-1)">Previous page</button>
         <span class="hint">Page ${S.adminUserPage} / ${pages} · ${matched.length} users</span>
         <button class="btn small ghost" ${S.adminUserPage >= pages ? 'disabled' : ''} onclick="switchAdminUserPage(1)">Next page</button>
         <button class="btn small ghost" ${S.adminUserPage >= pages ? 'disabled' : ''} onclick="adminUserGoPage(${pages})">Last page</button>`
      : (matched.length
        ? `<span class="hint">Page 1 / 1 · ${matched.length} users</span>`
        : '');
  }
  const hint = document.getElementById('admin-user-tools-hint');
  if (hint) {
    hint.textContent = S.adminUserQ
      ? `Matched ${matched.length} / ${all.length} users`
      : `Total ${all.length} users`;
  }
}

function renderAdminUsers(usersAll) {
  S.adminUsersAll = (usersAll || []).slice().sort(adminUserCmp);
  renderAdminUserTable();
}

async function loadAdminUsers() {
  if (S.view !== 'admin') return;
  try {
    const d = await api('/api/admin/users');
    if (S.view === 'admin') renderAdminUsers(d.users || []);
  } catch (e) { /* The light poll fails silently, so it does not spam every 5s; the full stats call still acts as a fallback */ }
}

function renderAdminUsersFallback() {
  // The heavy stats endpoint can time out for a long time while the chain is catching up; use the light /api/admin/users first
  // to render the user table, so the administrator always sees who is online network-wide instead of a blank page.
  S.view = 'admin';
  $app().innerHTML = `<div class="admin-shell">
    ${adminHeader(`<button class="btn small" onclick="loadAdmin()">Retry full statistics</button>`)}
    <div class="admin-body">
      <div class="admin-col">
        <div class="card">
          <div class="row"><h3>User management</h3><div class="spacer"></div>
            <span class="tag ok">Live online status</span></div>
          <div class="hint" style="margin:8px 0 12px">Users on this device's chain plus users from the network directory (including offline ones). "Pending sync" means the identity public key has synced through the network directory and the user can be queried and messaged, but their registration block has not reached this device's chain yet; this is usually seconds to minutes while they are online and their chain syncs normally, and takes longer if they are offline. Revoking or editing a profile waits for the registration block. Chain checks, logs and link statistics sync in the background without affecting the user list.</div>
          ${adminUserToolbarHtml()}
          <div style="max-height:520px;overflow:auto">
            <table class="table"><thead><tr><th>User ID</th><th>Nickname</th><th>Role</th><th>Passphrase slots</th><th>Status</th><th>Actions</th></tr></thead>
            <tbody id="admin-user-tbody"></tbody></table>
          </div>
          <div class="pager" id="admin-user-pager"></div>
        </div>
      </div>
    </div>
  </div>`;
  loadAdminUsers();
}

function renderAdminDashboard(data) {
  const d = data || {};
  const v = d.chain || {};
  // A full re-render loses focus in the search box; restore it by id around the rebuild so the 15s refresh does not interrupt typing.
  const prevFocus = document.activeElement;
  const keepSearchFocus = !!(prevFocus && prevFocus.id === 'admin-user-search');
  let keepCaret = null;
  if (keepSearchFocus) {
    try { keepCaret = prevFocus.selectionStart; } catch (e) { keepCaret = null; }
  }
  // The user table follows the 5s light poll (fresher than the 15s stats); stats is only used to initialise an empty cache.
  if (!(S.adminUsersAll || []).length) {
    S.adminUsersAll = (d.users || []).slice().sort(adminUserCmp);
  }
  S.view = 'admin';
  $app().innerHTML = `<div class="admin-shell">
    ${adminHeader(`<button class="btn small" onclick="go('adminSettings')">Settings</button>
      <button class="btn small ghost" onclick="go('adminReset')">Initialize / clear data</button>
      <button class="btn small ghost" onclick="loadAdmin()">Refresh</button>`)}
    <div class="stats-grid">
      ${[
        ['Online now', d.online ?? 0, 'users'],
        ['Registered network-wide', d.total_users ?? 0, 'users', `On-chain ${d.chain_total_users ?? 0} · pending sync ${d.pending_users ?? 0}`],
        ['Network neighbours', d.peers ?? 0, ''],
        ['Block height', d.height ?? 0, 'blocks'],
        ['Total transactions', d.txs ?? 0, 'txs'],
        ['Node uptime', dur(d.uptime), ''],
        ['Local sessions', d.local_sessions ?? 0, ''],
        ['Total system coins', d.total_coins ?? 0, ''],
      ].map(([k, val, unit, sub]) => `<div class="stat"><div class="k">${k}</div>
        <div class="v">${val}<small>${S.lang === 'en' && unit ? ' ' : ''}${unit}</small></div>
        ${sub ? `<div style="font-size:12px;font-weight:600;opacity:.72;margin-top:4px">${sub}</div>` : ''}</div>`).join('')}
    </div>
    ${d.network_id ? `<div class="card flat" style="margin:14px 0">
      <div class="row"><h3>System network code</h3><div class="spacer"></div>
        <button class="btn small ghost" onclick="copyNetworkCode()">Copy</button></div>
      <div class="mono" id="network-code" style="font-size:22px;font-weight:800;letter-spacing:1.5px;margin:10px 0 6px">${esc(d.network_id)}</div>
      <div class="hint">After installing on another device, tap "Join an existing network (enter the code)" on the sign-in page and enter this code; no second administrator is created.</div>
    </div>` : ''}
    <div class="admin-body">
      <div class="admin-col">
        <div class="card">
          <div class="row"><h3>User management</h3><div class="spacer"></div>
            <span class="tag ${v.valid ? 'ok' : 'danger'}">Chain check ${v.valid ? 'passed' : 'failed'}</span>
            <span class="tag">Revoked ${d.revoked ?? 0}</span></div>
          <div class="hint" style="margin:8px 0 12px">Users on this device's chain plus users from the network directory (including offline ones). "Pending sync" means the identity public key has synced and the user can be messaged directly; the status changes to on-chain once the registration block catches up, usually seconds to minutes while online and longer while offline.</div>
          ${adminUserToolbarHtml()}
          <div style="max-height:520px;overflow:auto">
            <table class="table"><thead><tr><th>User ID</th><th>Nickname</th><th>Role</th><th>Passphrase slots</th><th>Status</th><th>Actions</th></tr></thead>
            <tbody id="admin-user-tbody"></tbody></table>
          </div>
          <div class="pager" id="admin-user-pager"></div>
        </div>
        <div class="card flat">
          <div class="row"><h3>Live log</h3><div class="spacer"></div><span class="hint">Last 100 entries</span></div>
          <div class="admin-log" id="admin-log">
            ${(d.logs || []).slice(-60).map(l => `<div><span>${esc(l.time)}</span>${esc(l.msg)}</div>`).join('') || '<div>No log entries yet</div>'}
          </div>
        </div>
      </div>
      <div class="admin-col">
        <div class="card flat">
          <h3>Links and shards</h3>
          <div class="hint" style="margin-top:10px;line-height:2">
            Node ID: <span class="mono">${esc(d.node_id || '')}</span><br>
            P2P port: ${d.p2p_port || ''} · storage mode: <b>${d.test_mode ? 'Test mode (keeps basic information)' : 'Live mode (entry only)'}</b><br>
            Merkle root and PoW check: ${v.valid ? '<span style=\"color:var(--ok)\">all passed</span>' : '<span style=\"color:var(--danger)\">anomalies found</span>'}
          </div>
          <div class="hint" style="margin:14px 0 8px">Neighbour connections</div>
          <div class="mono" style="line-height:1.9;max-height:140px;overflow:auto">
            ${(d.peers_info || []).map(p => `${esc(p.addr)} · ${esc(p.node)} · rep ${p.rep}`).join('<br>') || 'No neighbours'}
          </div>
          <div class="hint" style="margin:14px 0 8px">Shard hosting</div>
          <div class="mono" style="line-height:1.9;max-height:120px;overflow:auto">
            ${(d.shards || []).map(s => `${esc(s.user)} · ${s.k}-of-${s.n} · ${(s.holders || []).length} shares online`).join('<br>') || 'Not hosting yet'}
          </div>
        </div>
        <div class="card flat">
          <h3>Quick toggles</h3>
          <div class="settings-grid" style="margin-top:12px;grid-template-columns:1fr">
            ${[['allow_group', 'Group chats'], ['allow_file', 'File transfer'], ['allow_save_history', 'Chat history saving'], ['allow_exp', 'EXP'], ['allow_coins', 'Coins']].map(([k, n]) => {
              const on = !!(d.settings || {})[k];
              return `<label class="switch ${on ? 'on' : ''}" onclick="quickToggle('${k}', ${on})">
                <div class="track"><i></i></div><span>${n}</span>
                <div class="spacer"></div><span class="tag ${on ? 'ok' : ''}">${on ? 'On' : 'Off'}</span></label>`;
            }).join('')}
          </div>
          <button class="btn block" style="margin-top:12px" onclick="go('adminSettings')">Open full settings</button>
        </div>
      </div>
    </div>
  </div>`;
  renderAdminUserTable();
  if (keepSearchFocus) {
    const el = document.getElementById('admin-user-search');
    if (el) {
      try {
        el.focus();
        const pos = Math.min(Number(keepCaret ?? el.value.length), el.value.length);
        el.setSelectionRange(pos, pos);
      } catch (e) { /* A failed focus restore does not break anything */ }
    }
  }
  S.lastLogTs = (d.logs || []).length ? d.logs[d.logs.length - 1].ts : 0;
}

async function loadAdmin() {
  // stats carries heavy fields such as chain checks, transactions and logs and can be very slow while the chain-sync lock is contended; do not issue it again before the previous call returns,
  // to avoid 5s polling stacking concurrent requests and slowing the backend. The user table is covered by the separate light poll.
  if (S.adminStatsLoading) return;
  // On first entering the console, mount the interface immediately with the light /api/admin/users (about 0.05s);
  // do not block for 10s+ waiting on stats, or the page stays blank for ten-odd seconds after sign-in.
  // Once stats returns, renderAdminDashboard replaces the fallback with the full dashboard.
  if (S.view === 'admin' && !document.getElementById('admin-user-tbody')) {
    renderAdminUsersFallback();
  }
  S.adminStatsLoading = true;
  try {
    // 12s timeout: while the chain is catching up stats may not return for tens of seconds, so fall back to the light user table on timeout.
    const d = await api('/api/admin/stats', { timeout: 12000 });
    S.adminStatsErr = false;
    // While the administrator is typing in the search box (including IME composition) do not rebuild the whole page, to avoid interrupting input;
    // the user table itself refreshes through the 5s light poll and stats is merged in on the next round (15s later).
    const typing = !!(document.activeElement && document.activeElement.id === 'admin-user-search');
    if (S.view === 'admin' && !typing) renderAdminDashboard(d);
  } catch (e) {
    if (e.expired) return; // Sign-in expiry already triggers forceRelogin inside api(), so no fallback is rendered.
    const hasTable = !!document.getElementById('admin-user-tbody');
    if (!hasTable && S.view === 'admin') {
      // The full console is not mounted yet (first entry with a stats timeout): fall back immediately to the light user table to avoid a blank page.
      renderAdminUsersFallback();
      S.adminStatsErr = true;
    } else if (!S.adminStatsErr) {
      toast(e.message || 'Statistics sync is slow; the user list is already live', 'err');
      S.adminStatsErr = true;
    }
  } finally {
    S.adminStatsLoading = false;
  }
}

function startAdminPoll() {
  stopPolls();
  // The heavy stats includes chain checks, logs, shards and other heavy fields and may take ten-odd seconds while the chain syncs; polling is relaxed to 15s,
  // to avoid rebuilding the whole DOM every 5s when everything is healthy. The user table still refreshes through the 5s light poll.
  S.adminPoll = setInterval(() => { if (S.view === 'admin') loadAdmin(); }, 15000);
  // The user table uses the light /api/admin/users, independent of slow stats, so online users network-wide stay fresh.
  S.adminUserPoll = setInterval(() => { if (S.view === 'admin') loadAdminUsers(); }, 5000);
  loadAdmin();
  loadAdminUsers();
}

async function adminRevoke(uid, revoke) {
  try {
    await api('/api/admin/user', { body: { user_id: uid, revoked: revoke } });
    toast(revoke ? 'User revoked' : 'User restored', 'ok');
    loadAdmin();
  } catch (e) { toast(e.message, 'err'); }
}

async function quickToggle(key, current) {
  try {
    await api('/api/admin/settings', { body: { patch: { [key]: !current } } });
    toast('Settings updated', 'ok');
    S.boot = await api('/api/bootstrap');
    loadAdmin();
  } catch (e) { toast(e.message, 'err'); }
}

/* ---- Console settings screen ---- */
function linksToText(links) {
  if (!links || typeof links !== 'object') return '';
  return Object.keys(links).map(k => `${k}=${links[k]}`).join('\n');
}

function parseDirectLinks(text) {
  const out = {};
  String(text || '').split(/\r?\n/).forEach(line => {
    const i = line.indexOf('=');
    if (i < 0) return;
    const name = line.slice(0, i).trim();
    const url = line.slice(i + 1).trim();
    if (name && url) out[name] = url;
  });
  return out;
}

function settingsField(key, label, type, value, opts) {
  if (type === 'bool') {
    return `<label class="switch ${value ? 'on' : ''}" onclick="toggleSwitch(this,'${key}')" data-key="${key}">
      <div class="track"><i></i></div><span>${label}</span>
      <div class="spacer"></div><span class="tag ${value ? 'ok' : ''}">${value ? 'On' : 'Off'}</span></label>`;
  }
  if (type === 'select') {
    return `<div class="set-item"><label>${label}</label>
      <select class="select" id="set-${key}">${opts.map(o => {
        const val = Array.isArray(o) ? o[0] : o;
        const lab = Array.isArray(o) ? o[1] : o;
        return `<option value="${val}" ${String(value) === String(val) ? 'selected' : ''}>${lab}</option>`;
      }).join('')}</select></div>`;
  }
  if (type === 'textarea') {
    const ph = (opts && !Array.isArray(opts) && opts.placeholder)
      || 'One keyword per line, or comma-separated';
    return `<div class="set-item" style="grid-column:1/-1"><label>${label}</label>
      <textarea class="input" id="set-${key}" rows="4" placeholder="${esc(ph)}">${esc(Array.isArray(value) ? value.join('\n') : (value || ''))}</textarea></div>`;
  }
  return `<div class="set-item"><label>${label}</label>
    <input class="input" id="set-${key}" value="${esc(value)}" ${type === 'number' ? 'type="number" step="0.01"' : ''}></div>`;
}

function toggleSwitch(el, key) {
  el.classList.toggle('on');
  const on = el.classList.contains('on');
  el.querySelector('.tag').textContent = on ? 'On' : 'Off';
  el.querySelector('.tag').className = 'tag ' + (on ? 'ok' : '');
}

function annRow(title, text) {
  return `<div class="ann-edit" data-ann>
    <input class="input" data-ann-title placeholder="Announcement title (optional)" value="${esc(title || '')}">
    <textarea data-ann-text placeholder="Announcement text, shown on the sign-in page">${esc(text || '')}</textarea>
    <button class="btn small ghost" onclick="this.closest('[data-ann]').remove()">Delete</button>
  </div>`;
}

function addAnnRow() {
  const box = document.getElementById('ann-list');
  if (!box) return;
  const wrap = document.createElement('div');
  wrap.innerHTML = annRow('', '');
  box.appendChild(wrap.firstElementChild);
}

/* Interface text editor: leave blank to use the default text; announcements can be added or removed */
function txSettingsSection(st) {
  const texts = st.ui_texts || {};
  const hidden = st.ui_hidden || [];
  const rows = TX_DEFS.map(([k, label, def]) => `
    <label class="field"><span>${esc(label)} <span class="hint" style="font-size:11px;opacity:.7">${k}</span>
      <span class="tx-hide"><input type="checkbox" data-hide="${k}" ${hidden.indexOf(k) >= 0 ? 'checked' : ''}> Hide</span></span>
      <input class="input" data-tx="${k}" value="${esc(texts[k] || '')}" placeholder="${esc(def)}"></label>`).join('');
  const anns = st.ui_announcements || [];
  return `<div class="divider"></div>
    <h3 style="margin-bottom:6px">Interface text</h3>
    <div class="hint" style="margin-bottom:12px">Leave blank to use the built-in default text; changes take effect immediately after saving, no restart needed. Supports the {admin_id} placeholder.</div>
    <div class="settings-grid">${rows}</div>
    <div class="divider"></div>
    <h3 style="margin-bottom:6px">Sign-in page announcements (add / remove)</h3>
    <div class="hint" style="margin-bottom:10px">Announcements appear on the left of the sign-in page on every node; use them for notices, contact details or usage tips.</div>
    <div id="ann-list">${anns.map((a) => annRow(a.title, a.text)).join('')}</div>
    <button class="btn small ghost" onclick="addAnnRow()">+ Add announcement</button>`;
}

async function renderAdminSettings() {
  const d = await api('/api/admin/stats');
  const st = d.settings || {};
  S.view = 'adminSettings';
  refreshAdminUpdateFiles();
  const num = (k) => Number(st[k]);
  $app().innerHTML = `<div class="admin-shell">
    ${adminHeader(`<button class="btn small ghost" onclick="go('admin');loadAdmin()">Dashboard</button>
      <button class="btn small ghost" onclick="go('adminReset')">Initialize / clear data</button>`)}
    <div class="card" style="flex:1;overflow:auto">
      <div class="row"><h2>System settings</h2><div class="spacer"></div>
        <button class="btn primary" onclick="saveSettings()">Save all settings</button></div>
      <div class="hint" style="margin:8px 0 6px">Every setting is written on-chain and signed by the sole administrator, taking effect on all nodes immediately.</div>
      <div class="divider"></div>
      <h3 style="margin-bottom:12px">Interface</h3>
      <div class="settings-grid">
      </div>
      <div class="divider"></div>
      <h3 style="margin-bottom:12px">Version updates</h3>
      <div class="settings-grid">
        ${settingsField('allow_update_check', 'Auto-check for new network versions', 'bool', st.allow_update_check !== false)}
        ${settingsField('update_latest_version', 'Latest network version (leave blank to only detect online nodes)', 'text', st.update_latest_version || '')}
        ${settingsField('update_download_url', 'Update download URL (http/https, optional)', 'text', st.update_download_url || '')}
        ${settingsField('update_direct_base', 'Update direct directory (http/https, optional)', 'text', st.update_direct_base || '', { placeholder: 'e.g. https://dl.example.com/chainchat; set once and it applies network-wide' })}
        ${settingsField('update_direct_links', 'Direct link per file (one per line: filename=URL, optional)', 'textarea', linksToText(st.update_direct_links), { placeholder: 'ChainChat-Public-Android-0.0.1.apk=https://… (takes priority over directory joining)' })}
        ${settingsField('update_notes', 'Update notes', 'textarea', st.update_notes || '', { placeholder: 'Shown in the client update dialog; line breaks allowed' })}
      </div>
      <div class="hint" style="margin:-4px 0 10px">${S.lang === 'zh'
        ? `Current version <span class="mono">v${esc(d.version || (S.boot && S.boot.version) || '')}</span> · After saving, every node is prompted to update automatically. Versions of online nodes are collected over P2P / public rendezvous, so no manual entry is needed.`
        : `Current version <span class="mono">v${esc(d.version || (S.boot && S.boot.version) || '')}</span> · After saving, every node will automatically show an update prompt. Online node versions are collected automatically over P2P and the public rendezvous, no manual entry needed.`}</div>
      <div class="row"><div class="spacer"></div><button class="btn small ghost" onclick="checkAdminUpdate()">Check for updates now</button></div>
      <div class="divider"></div>
      <h3 style="margin-bottom:12px">Installer publishing (direct download from nodes)</h3>
      <div class="hint" style="margin:-4px 0 10px">${S.lang === 'zh'
        ? 'Upload platform installers to this node and clients can download them straight from the discovered node in the \"new version\" dialog, with no external link. Files are stored under updates/ in the local data directory and the manifest is broadcast during the node handshake.'
        : 'Upload installers for each platform to this node. Clients can download packages directly from discovered nodes in the update dialog, no external link needed. Files are stored in the local data dir (updates/) and advertised to peers automatically.'}</div>
      <input type="file" id="admin-upd-file-input" accept=".apk,.exe,.dmg,.zip,.pkg,.msi" style="display:none" onchange="adminUploadUpdateFile(this)">
      <div class="row">
        <button class="btn primary" onclick="document.getElementById('admin-upd-file-input').click()">${S.lang === 'zh' ? 'Upload installer' : 'Upload installer'}</button>
        <button class="btn small ghost" onclick="refreshAdminUpdateFiles()">${S.lang === 'zh' ? 'Refresh list' : 'Refresh'}</button>
      </div>
      <div class="hint" style="margin-top:6px">${S.lang === 'zh'
        ? 'Supports .apk / .exe / .dmg / .zip / .pkg / .msi, up to 600MB per file; progress is shown while uploading.'
        : 'Supports .apk / .exe / .dmg / .zip / .pkg / .msi, up to 600MB per file, with upload progress.'}</div>
      <div id="admin-upd-progress" class="hint" style="margin-top:4px;min-height:18px"></div>
      <div id="admin-upd-files" style="margin-top:10px"></div>
      <div class="divider"></div>
      <h3 style="margin-bottom:12px">Identity and passphrases</h3>
      <div class="settings-grid">
        ${settingsField('max_passwords', 'Maximum passphrase slots per user', 'select', st.max_passwords, [1, 2, 3])}
        ${settingsField('require_cert', 'Sign-in requires a certificate import', 'bool', st.require_cert)}
        ${settingsField('slot2_wipes_slot1', 'The second passphrase clears the primary passphrase data', 'bool', st.slot2_wipes_slot1)}
        ${settingsField('slot3_self_destruct', 'The third passphrase is the self-destruct slot', 'bool', st.slot3_self_destruct)}
      </div>
      <div class="divider"></div>
      <h3 style="margin-bottom:12px">Feature toggles</h3>
      <div class="settings-grid">
        ${settingsField('allow_group', 'Allow group chats', 'bool', st.allow_group)}
        ${settingsField('group_disband_enabled', 'Allow group owners to disband groups (requires every node on 1.12.45+)', 'bool', st.group_disband_enabled)}
        ${settingsField('allow_file', 'Allow file transfer', 'bool', st.allow_file)}
        ${settingsField('allow_save_history', 'Chat history save button', 'bool', st.allow_save_history)}
        ${settingsField('allow_add_friend', 'Allow adding friends', 'bool', st.allow_add_friend)}
        ${settingsField('allow_online_query', 'Allow online lookup', 'bool', st.allow_online_query)}
        ${settingsField('ui_show_status', 'Show the node status bar (height / online / neighbours)', 'bool', st.ui_show_status)}
        ${settingsField('max_file_mb', 'Max file size (MB)', 'number', st.max_file_mb)}
        ${settingsField('file_chunk_kb', 'File chunk size (KB)', 'number', st.file_chunk_kb)}
        ${settingsField('nonfriend_msg_limit', 'Messages per window from non-friends', 'number', st.nonfriend_msg_limit)}
        ${settingsField('nonfriend_msg_window_sec', 'Non-friend rate-limit window (seconds)', 'number', st.nonfriend_msg_window_sec)}
      </div>
      <div class="divider"></div>
      <h3 style="margin-bottom:12px">Content filtering</h3>
      <div class="settings-grid">
        ${settingsField('register_filter_keywords', 'Registration ID filter keywords (one per line, or comma-separated)', 'textarea', st.register_filter_keywords || [])}
        ${settingsField('chat_filter_keywords', 'Message content filter keywords (direct chat / group chat / files)', 'textarea', st.chat_filter_keywords || [])}
        ${settingsField('blocked_ip_ranges', 'Blocked IP ranges (one IP or CIDR per line)', 'textarea', st.blocked_ip_ranges || [], { placeholder: 'e.g. 192.168.1.50 or 10.0.0.0/24' })}
        ${settingsField('ip_block_message', S.lang === 'zh' ? 'Message shown when an IP is blocked' : 'Message shown to blocked IPs', 'text', st.ip_block_message || '', { placeholder: S.lang === 'zh' ? 'Leave blank for the built-in message; up to 200 characters' : 'Leave empty for the built-in message; max 200 characters' })}
      </div>
      <div class="hint" style="margin:-4px 0 10px">IDs matching registration filters cannot register; messages matching communication filters are rejected. Blocked IP ranges only affect sign-in, registration and certificate import; loopback is always allowed so the administrator cannot lock themselves out. Leave empty to disable. The custom message is stored on-chain and synced to every node, up to 200 characters.</div>
      <div class="divider"></div>
      <h3 style="margin-bottom:12px">EXP and coins</h3>
      <div class="settings-grid">
        ${settingsField('allow_exp', 'Enable EXP', 'bool', st.allow_exp)}
        ${settingsField('allow_coins', 'Enable the coin system', 'bool', st.allow_coins)}
        ${settingsField('exp_per_min_online', 'EXP per minute online', 'number', st.exp_per_min_online)}
        ${settingsField('exp_per_min_node', 'EXP per minute for an idle node', 'number', st.exp_per_min_node)}
        ${settingsField('coin_name', 'Coin name', 'text', st.coin_name)}
        ${settingsField('coins_per_exp', 'Coins per EXP point', 'number', st.coins_per_exp)}
        ${settingsField('coins_per_min_online', 'Coins per minute online', 'number', st.coins_per_min_online)}
        ${settingsField('coin_reward_onchain', 'Settle online earnings on-chain periodically', 'bool', st.coin_reward_onchain)}
        ${settingsField('coin_reward_period_minutes', 'Settlement period (minutes, 0 = off)', 'number', st.coin_reward_period_minutes)}
        ${settingsField('coin_reward_max_per_period', 'Per-account settlement cap per period (0 = unlimited)', 'number', st.coin_reward_max_per_period)}
        ${settingsField('level_base_exp', 'Base EXP to level up', 'number', st.level_base_exp)}
        ${settingsField('level_growth', 'Level-up growth factor', 'number', st.level_growth)}
      </div>
      <div class="hint" style="margin:-4px 0 10px">Coins from online time, EXP conversion and node rewards are batched on-chain per this period and restored with the backup; the shorter the period, the smaller the loss window but the more on-chain transactions. Unsettled amounts are not restored.</div>
      <div class="divider"></div>
      <h3 style="margin-bottom:12px">Subchain allowance and coin transfers</h3>
      <div class="settings-grid">
        ${settingsField('allow_subchain', 'Allow ordinary users to create subchains', 'bool', st.allow_subchain)}
        ${settingsField('subchain_free_count', 'Free subchains per user', 'number', st.subchain_free_count)}
        ${settingsField('subchain_extra_coins', 'Chain coins per subchain beyond the free allowance', 'number', st.subchain_extra_coins)}
        ${settingsField('subchain_extra_min_level', 'Minimum level beyond the free allowance', 'number', st.subchain_extra_min_level)}
        ${settingsField('allow_coin_trade', 'Allow coin transfers between users', 'bool', st.allow_coin_trade)}
        ${settingsField('coin_trade_min', 'Minimum amount per transfer', 'number', st.coin_trade_min)}
        ${settingsField('coin_trade_max', 'Maximum amount per transfer', 'number', st.coin_trade_max)}
        ${settingsField('coin_trade_min_level', 'Minimum level to use transfers (1 = no limit)', 'number', st.coin_trade_min_level)}
      </div>
      <div class="hint" style="margin:-4px 0 10px">Example: with 1 free subchain, the 2nd one checks both level and coin balance; deleting a subchain neither refunds coins nor restores the free allowance.</div>
      <div class="divider"></div>
      <h3 style="margin-bottom:12px">Storage policy</h3>
      <div class="settings-grid">
        ${settingsField('test_mode', 'Test mode (keeps basic information)', 'bool', st.test_mode)}
        ${settingsField('keep_chain_local', 'Keep a local chain copy in test mode', 'bool', st.keep_chain_local)}
      </div>
      <div class="notice" style="margin-top:14px">In live mode only the encrypted entry is kept locally; on sign-out chat data, state files and the chain copy are cleared automatically. Test mode is for functional verification.</div>
      ${txSettingsSection(st)}
      <div class="divider"></div>
      <h3 style="margin-bottom:12px">Node storage and incentives</h3>
      <div class="settings-grid">
        ${settingsField('node_storage_enabled', 'Shard hosting allowed by default', 'bool', st.node_storage_enabled)}
        ${settingsField('node_max_storage_mb', 'Default maximum hosting capacity (MB)', 'number', st.node_max_storage_mb)}
        ${settingsField('node_exp_per_hour', 'EXP per hour for a node', 'number', st.node_exp_per_hour)}
        ${settingsField('node_coins_per_gb_hour', 'Coins per GB·hour hosted', 'number', st.node_coins_per_gb_hour)}
        ${settingsField('node_coins_per_served_gb', 'Coins per GB of served traffic', 'number', st.node_coins_per_served_gb)}
      </div>
      <div class="hint" style="margin:-4px 0 10px">Node reputation weights: online 0.30 / storage 0.25 / service 0.20 / reputation 0.15 / level 0.10; each node can override the storage toggle and capacity in the Node centre.</div>
      <div class="divider"></div>
      <h3 style="margin-bottom:12px">Mainnet description (shipped with the public edition)</h3>
      <div class="settings-grid">
        <label class="field wide"><span>Mainnet name</span>
          <input class="input" id="mn-name" value="${esc((S.boot && S.boot.mainnet && S.boot.mainnet.name) || 'ChainChat Mainnet')}"></label>
        <label class="field wide"><span>Seed nodes (one host:port per line, the first hop for the public edition)</span>
          <textarea class="input" id="mn-seeds" rows="3">${esc(((S.boot && S.boot.mainnet && S.boot.mainnet.seeds) || []).join('\n'))}</textarea></label>
      </div>
      <div class="hint mono" style="margin:8px 0 10px;line-height:1.9">
        Network code: ${esc((S.boot && S.boot.network_id) || '—')}<br>
        Mainnet check: ${(S.boot && S.boot.mainnet && S.boot.mainnet.valid) ? 'passed' : 'not generated / incomplete'}<br>
        Fingerprint: ${esc((S.boot && S.boot.mainnet && S.boot.mainnet.admin_fingerprint) || '—')}<br>
        Description hash: ${esc((S.boot && S.boot.mainnet && S.boot.mainnet.descriptor_hash) || '—')}
      </div>
      <div class="row"><div class="spacer"></div><button class="btn" onclick="exportMainnet()">Export mainnet description</button><button class="btn primary" onclick="saveMainnet()">Save mainnet description</button></div>
      <div class="divider"></div>
      <h3 style="margin-bottom:12px">Network / blockchain / shards</h3>
      <div class="settings-grid">
        ${settingsField('pow_difficulty', 'PoW difficulty (leading zero bits)', 'number', st.pow_difficulty)}
        ${settingsField('shard_k', 'Shard threshold k', 'number', st.shard_k)}
        ${settingsField('shard_n', 'Total shards n', 'number', st.shard_n)}
        ${settingsField('entry_ttl_sec', 'Entry validity (seconds)', 'number', st.entry_ttl_sec)}
        ${settingsField('online_ttl_sec', 'Online grace (seconds, 30-3600)', 'number', st.online_ttl_sec)}
        ${settingsField('session_idle_sec', 'Session idle expiry (seconds, 300-86400; admin consoles and public relay nodes are never signed out automatically)', 'number', st.session_idle_sec)}
        ${settingsField('system_name', 'System name', 'text', st.system_name)}
        ${settingsField('bootstrap_peers', 'Private relay seeds (one host:port per line, delivered on-chain, the first hop for new nodes)', 'textarea', st.bootstrap_peers || [], { placeholder: 'e.g. 203.0.113.10:39600' })}
      </div>
      <div class="divider"></div>
      <h3 style="margin-bottom:12px">Public discovery (no self-hosted server needed)</h3>
      <div class="settings-grid">
        ${settingsField('public_relay_enabled', 'Enable public rendezvous (cross-LAN discovery / relaying)', 'bool', st.public_relay_enabled)}
        ${settingsField('public_relay_host', 'Public MQTT rendezvous address', 'text', st.public_relay_host)}
        ${settingsField('public_relay_port', 'Public MQTT port', 'number', st.public_relay_port)}
        ${settingsField('relay_server_enabled', 'Act as a relay (forward neighbour messages / blocks / snapshots)', 'bool', st.relay_server_enabled)}
        <div class="hint">The relay's announced address is detected from this device's public IP automatically; there is no manual entry. Nodes behind NAT need the P2P port mapped on their router.</div>
      </div>
      <div class="hint" style="margin:-4px 0 10px">A public MQTT broker is used as the rendezvous by default, with no self-hosted domain or server required; chat envelopes are end-to-end encrypted before leaving this device. With the local relay enabled, online neighbours can route chain data and encrypted envelopes through this node; when the network is down or the broker is unreachable, LAN discovery resumes automatically.</div>
      ${renderRelayGuide((S.boot && S.boot.relay) || {})}
      <div class="row" style="margin-top:18px"><div class="spacer"></div>
        <button class="btn primary" onclick="saveSettings()">Save all settings</button></div>
    </div>
  </div>`;
}

async function checkAdminUpdate() {
  await checkUpdate({ notify: true });
  try {
    S.boot = await api('/api/bootstrap');
    if (S.view === 'adminSettings') renderAdminSettings();
  } catch (e) { /* Keep the current page */ }
}

/* ---- Installer publishing: upload / list / delete (admin console) ---- */
async function adminUploadUpdateFile(input) {
  const f = input && input.files && input.files[0];
  input.value = '';
  if (!f) return;
  const zh = S.lang === 'zh';
  const prog = document.getElementById('admin-upd-progress');
  const setProg = (txt) => { if (prog) prog.textContent = txt; };
  if (!/\.(apk|exe|dmg|zip|pkg|msi)$/i.test(f.name)) {
    return toast(zh ? 'Installers only: .apk / .exe / .dmg / .zip / .pkg / .msi'
                    : 'Only installers can be uploaded: .apk / .exe / .dmg / .zip / .pkg / .msi', 'err');
  }
  if (!f.size) {
    return toast(zh ? 'The file is empty and cannot be uploaded' : 'Empty file cannot be uploaded', 'err');
  }
  if (f.size > 600 * 1024 * 1024) {
    return toast(zh ? 'The file exceeds the 600MB limit' : 'File exceeds the 600MB limit', 'err');
  }
  const fmt = (n) => n >= 1048576 ? (n / 1048576).toFixed(1) + ' MB'
                                  : Math.max(1, Math.ceil(n / 1024)) + ' KB';
  try {
    setProg(zh ? `Uploading ${f.name} · ${fmt(f.size)}` : `Uploading ${f.name} · ${fmt(f.size)}`);
    // Send the File directly over XHR (streaming, without reading the whole package into memory) to get real upload progress.
    const data = await new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open('POST', '/api/admin/update/upload');
      xhr.setRequestHeader('X-Token', S.token || '');
      xhr.setRequestHeader('X-File-Name', encodeURIComponent(f.name));
      xhr.setRequestHeader('Content-Type', 'application/octet-stream');
      xhr.upload.onprogress = (e) => {
        if (!e.lengthComputable) return;
        const pct = Math.min(100, Math.round(e.loaded * 100 / e.total));
        setProg(zh ? `Uploading ${f.name} · ${fmt(e.loaded)} / ${fmt(e.total)} · ${pct}%`
                   : `Uploading ${f.name} · ${fmt(e.loaded)} / ${fmt(e.total)} · ${pct}%`);
      };
      xhr.onload = () => {
        let d = {};
        try { d = JSON.parse(xhr.responseText || '{}'); } catch (e) {}
        if (xhr.status >= 200 && xhr.status < 300 && d && d.ok !== false) resolve(d);
        else reject(new Error((d && d.error) || ('HTTP ' + xhr.status)));
      };
      xhr.onerror = () => reject(new Error(zh ? 'Network interrupted' : 'Network error'));
      xhr.ontimeout = () => reject(new Error(zh ? 'Upload timed out' : 'Upload timed out'));
      xhr.send(f);
    });
    setProg('');
    toast(zh ? 'Upload complete; the manifest has been broadcast network-wide with the handshake' : 'Upload complete, manifest broadcast to peers', 'ok');
    // The upload endpoint returns this device's manifest (without the local flag); rendering it directly would put everything under "other nodes"
    // or partitions and look like a failed refresh. Add local entries first so they show immediately, then fetch the full manifest to sync remote items.
    renderAdminUpdateFiles((data.files || []).map(f => Object.assign({}, f, { local: true })));
    refreshAdminUpdateFiles();
  } catch (e) {
    setProg('');
    toast((zh ? 'Upload failed: ' : 'Upload failed: ') + (e.message || e), 'err');
  }
}

async function refreshAdminUpdateFiles() {
  const box = document.getElementById('admin-upd-files');
  if (!box) return;
  const files = await fetchAdminUpdateFiles();
  const local = files.filter(f => f.local);
  const remote = files.filter(f => !f.local);
  const zh = S.lang === 'zh';
  if (!files.length) {
    box.innerHTML = `<div class="hint">${zh ? 'This node has not published any installer yet.' : 'No installer uploaded to this node yet.'}</div>`;
    return;
  }
  const row = (f, isLocal) => {
    const bad = f.downloadable === false;
    const sizeText = f.size >= 1048576 ? (f.size / 1048576).toFixed(1) + ' MB' : Math.ceil((f.size || 0) / 1024) + ' KB';
    const badge = bad ? ` · <b style="color:#e57373">${zh ? 'No source available; download not possible' : 'No source, unavailable'}</b>` : '';
    return `
    <div class="row" style="margin-top:6px;align-items:center">
      <div style="flex:1;min-width:0">
        <div style="font-size:13px;word-break:break-all">${esc(f.name)}${isLocal ? '' : `<span class="hint"> · ${zh ? 'From another node' : 'from another node'}</span>`}</div>
        <div class="hint">${esc(f.platform || '')}${f.version ? ' · v' + esc(f.version) : ''} · ${sizeText}${badge}${(f.sha256 || '') ? ' · sha256 ' + esc((f.sha256 || '').slice(0, 12)) + '…' : ''}</div>
      </div>
      ${isLocal ? `<button class="btn small ghost" onclick="adminUpdateDeleteFile('${jsq(f.name)}')">${zh ? 'Delete' : 'Delete'}</button>` : ''}
    </div>`;
  };
  box.innerHTML =
    local.map(f => row(f, true)).join('') +
    (remote.length ? `<div class="divider"></div><div class="hint">${zh ? 'Installers published by other nodes on the network:' : 'Packages published by other nodes:'}</div>` + remote.map(f => row(f, false)).join('') : '');
}

async function adminUpdateDeleteFile(name) {
  const zh = S.lang === 'zh';
  try {
    const r = await api('/api/admin/update/delete', { body: { name } });
    toast(zh ? 'Deleted' : 'Deleted', 'ok');
    renderAdminUpdateFiles((r.files || []).map(f => Object.assign({}, f, { local: true })));
    refreshAdminUpdateFiles();
  } catch (e) {
    toast((zh ? 'Delete failed: ' : 'Delete failed: ') + (e.message || e), 'err');
  }
}

function renderAdminUpdateFiles(files) {
  const box = document.getElementById('admin-upd-files');
  if (!box) return;
  const local = (files || []).filter(f => f.local);
  const zh = S.lang === 'zh';
  box.innerHTML = local.length
    ? local.map(f => `
      <div class="row" style="margin-top:6px;align-items:center">
        <div style="flex:1;min-width:0">
          <div style="font-size:13px;word-break:break-all">${esc(f.name)}</div>
          <div class="hint">${esc(f.platform || '')}${f.version ? ' · v' + esc(f.version) : ''} · ${f.size >= 1048576 ? (f.size / 1048576).toFixed(1) + ' MB' : Math.ceil((f.size || 0) / 1024) + ' KB'}</div>
        </div>
        <button class="btn small ghost" onclick="adminUpdateDeleteFile('${jsq(f.name)}')">${zh ? 'Delete' : 'Delete'}</button>
      </div>`).join('')
    : `<div class="hint">${zh ? 'This node has not published any installer yet.' : 'No installer uploaded to this node yet.'}</div>`;
}

async function saveSettings() {
  try {
    const keys = ['max_passwords', 'require_cert', 'slot2_wipes_slot1', 'slot3_self_destruct',
      'allow_group', 'group_disband_enabled', 'allow_file', 'allow_save_history', 'allow_add_friend', 'allow_online_query',
      'max_file_mb', 'file_chunk_kb', 'allow_exp', 'allow_coins', 'exp_per_min_online',
      'exp_per_min_node', 'coin_name', 'coins_per_exp', 'coins_per_min_online',
      'coin_reward_period_minutes', 'coin_reward_max_per_period',
      'level_base_exp', 'level_growth', 'test_mode', 'keep_chain_local',
      'pow_difficulty', 'shard_k', 'shard_n', 'entry_ttl_sec', 'online_ttl_sec', 'session_idle_sec', 'system_name', 'ui_lang',
      'allow_update_check', 'update_latest_version', 'update_download_url', 'update_direct_base', 'update_notes',
      'allow_subchain', 'subchain_free_count', 'subchain_extra_coins',
      'subchain_extra_min_level', 'allow_coin_trade', 'coin_trade_min', 'coin_trade_max',
      'coin_trade_min_level',
      'public_relay_enabled', 'public_relay_host', 'public_relay_port',
      'relay_server_enabled',
      'node_storage_enabled', 'node_max_storage_mb', 'node_exp_per_hour',
      'node_coins_per_gb_hour', 'node_coins_per_served_gb',
      'register_filter_keywords', 'chat_filter_keywords', 'blocked_ip_ranges',
      'ip_block_message', 'bootstrap_peers'];
    const patch = {};
    keys.forEach(k => {
      const el = document.getElementById('set-' + k);
      if (el) patch[k] = el.value;
    });
    document.querySelectorAll('.switch[data-key]').forEach(el => { patch[el.dataset.key] = el.classList.contains('on'); });
    // Interface text: submit only non-empty keys; empty values fall back to the built-in defaults
    const uiTexts = {};
    document.querySelectorAll('[data-tx]').forEach(el => {
      const v = (el.value || '').trim();
      if (v) uiTexts[el.dataset.tx] = v;
    });
    patch.ui_texts = uiTexts;
    // Announcements
    const anns = [];
    document.querySelectorAll('[data-ann]').forEach(box => {
      const title = (box.querySelector('[data-ann-title]')?.value || '').trim();
      const text = (box.querySelector('[data-ann-text]')?.value || '').trim();
      if (text) anns.push({ title, text });
    });
    patch.ui_announcements = anns;
    // Text that needs hiding
    patch.ui_hidden = Array.from(document.querySelectorAll('[data-hide]'))
      .filter(el => el.checked).map(el => el.dataset.hide);
    // Direct link per file: parse text lines into a filename→URL dictionary
    const linksEl = document.getElementById('set-update_direct_links');
    if (linksEl) patch.update_direct_links = parseDirectLinks(linksEl.value);
    const r = await api('/api/admin/settings', { body: { patch } });
    toast('Settings written to the blockchain and in effect', 'ok');
    S.boot = await api('/api/bootstrap');
    await checkUpdate();
    S.lang = bootLang(S.boot);
    updateLangBtn();
    if (Number(patch.pow_difficulty) !== Number(r.settings.pow_difficulty)) {
      toast('PoW difficulty takes effect from the next blocks', 'ok');
    }
    renderAdminSettings();
  } catch (e) { toast(e.message, 'err'); }
}


async function saveMainnet() {
  try {
    const name = (document.getElementById('mn-name')?.value || '').trim();
    const seeds = (document.getElementById('mn-seeds')?.value || '')
      .split(/\n\u002c\u003b\uFF0C\uFF1B/).map(s => s.trim()).filter(Boolean);
    const r = await api('/api/admin/mainnet', { body: { name, seeds } });
    S.boot = await api('/api/bootstrap');
    toast('Mainnet description saved; the public edition must ship data/mainnet.json', 'ok');
    renderAdminSettings();
  } catch (e) { toast(e.message, 'err'); }
}

async function exportMainnet() {
  try {
    const r = await api('/api/admin/mainnet');
    const blob = new Blob([JSON.stringify(r.mainnet, null, 1)], { type: 'application/json' });
    await saveBlob(blob, 'mainnet.json');
    toast('Mainnet description exported; use it as the public edition\'s bundled mainnet.json', 'ok');
  } catch (e) { toast(e.message, 'err'); }
}

/* ---- Initialize / clear data (administrator only) ---- */
const RESET_OPTIONS = [
  ['chain', 'Blockchain data', 'Users, administrators, friends, groups, announcements and all settings; after clearing, the chain height returns to 0.', true],
  ['certs', 'Local certificates', 'Administrator and regular-user .ccert files stored on this device; after clearing, all old certificates stop working.', true],
  ['state', 'Chat history and offline messages', 'Local direct/group chat records, the offline mailbox and the file shard cache.', false],
  ['entries', 'Entry and neighbour caches', 'Cached addresses of discovered nodes; on-chain data is unaffected.', false],
  ['node_identity', 'Node identity', 'Generates a new node ID; other nodes treat it as a new node.', false],
  ['logs', 'Run logs', 'Clears only this device\'s run logs; chat and the chain are unaffected.', false],
  ['all', 'Clear everything', 'All of the above together, returning the node to a brand-new state.', true],
];

function resetTr(zh, en) { return S.lang === 'en' ? en : zh; }

function resetNames(items) {
  const map = {};
  RESET_OPTIONS.forEach(([k, n]) => { map[k] = n; });
  const en = (window.CC_I18N && window.CC_I18N.en) || {};
  return items.map(k => {
    const zh = map[k] || k;
    return S.lang === 'en' ? (en[zh] || zh) : zh;
  }).join(resetTr(', ', ', '));
}

async function renderAdminReset() {
  let d;
  try { d = await api('/api/admin/stats'); }
  catch (e) {
    S.token = null; S.me = null;
    toast(e.message, 'err');
    return go('login');
  }
  S.view = 'adminReset';
  $app().innerHTML = `<div class="admin-shell">
    ${adminHeader(`<button class="btn small ghost" onclick="go('admin');loadAdmin()">Dashboard</button>
      <button class="btn small ghost" onclick="go('adminSettings')">Settings</button>`)}
    <div class="card" style="flex:1;overflow:auto">
      <div class="row"><h2>Initialize / clear data</h2><div class="spacer"></div>
        <span class="tag danger">Administrator only</span></div>
      <div class="notice" style="margin:12px 0;border-color:rgba(255,107,122,.35);background:rgba(255,107,122,.06);color:#ffb1ba">
        <div>This cannot be undone. Clearing "blockchain data" also clears the sole administrator from the chain; clearing "local certificates" makes the old certificates stop working.</div>
        <div>To clear only chat history, tick just "chat history and offline messages". Exporting the certificate first is recommended.</div>
        <div>After clearing the chain, this device refuses to sync back the old chain from neighbours, so old administrators and users cannot come back.</div>
      </div>
      <div class="hint" style="margin-bottom:12px">The node is rebuilt immediately afterwards; administrator sessions expire and you need to sign in again or re-initialize the administrator.</div>
      <div class="settings-grid">
        ${RESET_OPTIONS.map(([k, n, desc, danger]) => `<label class="set-item" style="display:flex;gap:10px;align-items:flex-start;grid-column:1/-1;padding:10px 12px;border:1px solid var(--line);border-radius:10px">
          <input type="checkbox" data-reset="${k}" style="margin-top:4px">
          <span><b style="color:${danger ? '#ffb1ba' : 'inherit'}">${n}</b><br>
            <span class="hint">${desc}</span></span></label>`).join('')}
      </div>
      <div class="row" style="margin-top:14px">
        <button class="btn small ghost" onclick="toggleAllReset(true)">Select all</button>
        <button class="btn small ghost" onclick="toggleAllReset(false)">Clear selection</button>
        <div class="spacer"></div>
      </div>
      <label class="field" style="margin-top:18px;max-width:420px"><span>Confirm clearing (type RESET)</span>
        <input class="input" id="reset-confirm" autocomplete="off" placeholder="RESET">
      </label>
      <div class="row" style="margin-top:14px"><div class="spacer"></div>
        <button class="btn danger" onclick="doAdminReset()">Start clearing</button></div>
    </div>
  </div>`;
  document.querySelectorAll('[data-reset]').forEach(el => {
    el.addEventListener('change', () => {
      if (el.dataset.reset === 'all' && el.checked) {
        document.querySelectorAll('[data-reset]').forEach(other => {
          if (other !== el) other.checked = false;
        });
      } else if (el.dataset.reset !== 'all' && el.checked) {
        const all = document.querySelector('[data-reset="all"]');
        if (all) all.checked = false;
      }
    });
  });
}

function toggleAllReset(on) {
  document.querySelectorAll('[data-reset]').forEach(el => {
    if (el.dataset.reset !== 'all') el.checked = !!on;
  });
  const all = document.querySelector('[data-reset="all"]');
  if (all) all.checked = false;
}

async function doAdminReset() {
  if (S.resetBusy) return;
  const items = Array.from(document.querySelectorAll('[data-reset]'))
    .filter(el => el.checked).map(el => el.dataset.reset);
  if (!items.length) { toast('Select at least one item to clear', 'err'); return; }
  const confirm = (document.getElementById('reset-confirm')?.value || '').trim().toUpperCase();
  if (confirm !== 'RESET') { toast('Type RESET to confirm the wipe', 'err'); return; }
  // Clearing the chain also clears old certificates; the dialog states this honestly so nobody assumes the old certificate still works
  if (items.includes('chain') && !items.includes('certs')) items.push('certs');
  S.resetItems = items;
  showModal(`<h2>Confirm clearing</h2>
    <div class="notice" style="margin:12px 0;border-color:rgba(255,107,122,.35);background:rgba(255,107,122,.06);color:#ffb1ba">
      ${esc(resetTr('About to clear: ', 'About to clear: ') + resetNames(items))}
    </div>
    <div class="hint">This cannot be undone; administrator sessions expire immediately.</div>
    <div class="row" style="margin-top:18px"><div class="spacer"></div>
      <button class="btn ghost" onclick="hideModal()">Cancel</button>
      <button class="btn danger" onclick="executeAdminReset()">Confirm clearing</button>
    </div>`);
}

async function executeAdminReset() {
  hideModal();
  S.resetBusy = true;
  try {
    const r = await api('/api/admin/reset', { body: { items: S.resetItems || [], confirm: 'RESET' } });
    S.token = null; S.me = null;
    stopPolls();
    try { S.boot = await api('/api/bootstrap'); } catch (e) { S.boot = {}; }
    showModal(`<h2>Initialization complete</h2>
      <div class="hint" style="margin:10px 0">${esc(resetTr('Cleared: ', 'Cleared: ') + resetNames(r.items || []))}</div>
      <div class="hint">${esc(resetTr('Chain height: ', 'Height: '))}${r.chain_height ?? 0} · ${esc(resetTr('Node: ', 'Node: '))}${esc((r.node_id || '').slice(0, 10))}</div>
      ${r.node_error ? `<div class="notice" style="margin-top:12px;color:#ffb1ba">${esc(resetTr('Node restart failed: ', 'Node restart failed: '))}${esc(r.node_error)}${esc(resetTr('. Please close and reopen the app.', '. Close and reopen the app.'))}</div>` : ''}
      <div class="hint" style="margin-top:12px">Administrator sessions have expired. If the chain data was cleared, initialize the administrator again; if only chat history was cleared, sign in again.</div>
      <div class="row" style="margin-top:18px"><div class="spacer"></div>
        <button class="btn primary" onclick="hideModal();go('login')">Back to sign-in</button>
      </div>`);
  } catch (e) {
    toast(e.message, 'err');
  } finally {
    S.resetBusy = false;
  }
}

async function fetchAdminUpdateFiles() {
  try { return (await api('/api/admin/update/files')).files || []; }
  catch (e) { return []; }
}

function openAdminInit() {
  const b = S.boot || {};
  if (adminInitialized(b)) { hideModal(); return; }
  showModal(`
    <h2>Initialize administrator</h2>
    <div class="hint" style="margin:10px 0 10px">The administrator identity is generated at random and is unique within a network; no further administrators can be added later, and regular users never see administrator details.</div>
    <div class="notice" style="margin-bottom:14px"><span>⚠</span><div>If you already created an administrator on a computer or phone, do not create one here. Use "Join an existing network" with the system network code shown in that device's admin console, otherwise the two chains will each have an administrator.</div></div>
    <div class="notice" style="margin-bottom:14px"><span>⚠</span><div>If this is a reinstall, import the old certificate and sign in first; the system restores the original chain automatically. Do not create a new administrator then.</div></div>
    <label class="field"><span>Administrator passphrase (at least 8 characters, letters and digits)</span>
      <input class="input" id="admin-init-pw" type="password"></label>
    <div class="row"><button class="btn" onclick="hideModal()">Cancel</button>
      <div class="spacer"></div><button class="btn primary" onclick="doAdminInit()">Create administrator</button></div>
  `);
}

async function doAdminInit() {
  try {
    const pw = document.getElementById('admin-init-pw').value;
    const admPwErr = passphraseStrengthError(pw);
    if (admPwErr) return toast(admPwErr, 'err');
    const r = await api('/api/admin/init', { body: { password: pw } });
    try { localStorage.setItem('cc.adminInitialized', '1'); } catch (e) {}
    S.token = r.token; S.me = r.state;
    S.certSlot1Pw = pw;
    touchActive();
    hideModal();
    await new Promise((resolve) => showCertWizard(r.cert, resolve));
    S.boot = await api('/api/bootstrap');
    go('admin');
    startAdminPoll();
  } catch (e) { toast(e.message, 'err'); }
}
