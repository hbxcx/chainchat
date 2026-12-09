/* ChainChat front end: eight screens plus chat, file transfer and admin console */
const S = {
  token: null, me: null, boot: null, view: 'login',
  tab: 'convs', conv: null, convKind: 'direct', poll: null, adminPoll: null, adminUserPoll: null, adminStatsLoading: false, chatPolling: false,
  netPoll: null, netLoading: false, langPoll: null, langLoading: false,
  netWaitStart: 0, netWaitTimer: null,
  uploading: false, lastLogTs: 0, onlinePage: 1, adminUserPage: 1, onlineFilter: 'online',
  adminUserQ: '', adminUserPerPage: 50, adminUserFilter: 'all', adminUsersAll: [],
  update: null, updatePoll: null, updateChecking: false, updateBannerHtml: '',
  acceptedReqs: {},
  transferCancel: false, reqSeenIds: null, friendSeenIds: null,
  certBundleB64: '', backupBundleB64: '',
  lang: 'en',   // English-only UI
  onboarding: false,
  lastActiveTs: 0, idleCheck: null, relogging: false,
};

const $app = () => document.getElementById('app');
const esc = (s) => String(s == null ? '' : s)
  .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
  .replace(/"/g, '&quot;');
// String argument for inline onclick="fn('...')": escape it as a JS string first (backslash, single quote, newline),
// then escape it as an HTML attribute. esc() alone does not escape single quotes, so a file or group name containing ' can break the JS string.
const jsq = (s) => esc(String(s == null ? '' : s)
  .replace(/\\/g, '\\\\')
  .replace(/'/g, "\\'")
  .replace(/\r/g, '\\r')
  .replace(/\n/g, '\\n')
  .replace(/\t/g, '\\t'));
const now = () => Math.floor(Date.now() / 1000);
const tstr = (ts) => {
  const d = new Date(ts * 1000);
  const p = (n) => String(n).padStart(2, '0');
  return `${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
};
const dur = (sec) => {
  sec = Math.max(0, Math.floor(sec || 0));
  const h = Math.floor(sec / 3600), m = Math.floor((sec % 3600) / 60);
  return h ? `${h}h ${m}m` : `${m}m`;
};

/* ---------- UI copy (editable and extensible by the administrator) ---------- */
const TX_DEFS = [
  ['tab.login', 'Tab · Sign in', 'Sign in'],
  ['tab.register', 'Tab · Register', 'Register'],
  ['tab.import', 'Tab · Import certificate', 'Import certificate'],
  ['brand.subtitle', 'Brand subtitle', 'BLOCKCHAIN · E2E · SHARD'],
  ['brand.intro', 'Brand description', 'Identities and friend relationships live on the blockchain, chats are end-to-end encrypted, and profile data is sharded with Shamir across online neighbors. Nodes are discovered automatically; no server address is needed.'],
  ['brand.f1', 'Feature 1', 'Three passphrase slots: normal view / decoy view / self-destruct'],
  ['brand.f2', 'Feature 2', 'Nodes are discovered on the LAN and over the internet; messages reach peers through neighbor relays'],
  ['brand.f3', 'Feature 3', 'Only the encrypted entry point is kept; nothing else stays on this device (test mode can be enabled)'],
  ['brand.f4', 'Feature 4', '4-of-6 threshold sharding; shards are rebuilt automatically when neighbors go offline'],
  ['login.certMissing', 'No-certificate notice', 'No local certificate found. Import a certificate first, or register if you are new.'],
  ['login.uidLabel', 'User ID label', 'User ID'],
  ['login.uidPlaceholder', 'User ID placeholder', 'Enter or pick an ID with an imported certificate'],
  ['login.pwLabel', 'Sign-in passphrase label', 'Sign-in passphrase'],
  ['login.pwPlaceholder', 'Passphrase placeholder', 'Enter your passphrase'],
  ['login.submit', 'Sign-in button', 'Enter chat'],
  ['login.importEntry', 'Certificate import link', 'Import a certificate →'],
  ['login.registerEntry', 'Register link', 'No account yet? Register'],
  ['login.adminHint', 'Administrator initialization notice', 'First deployment: the system generates a unique administrator identity; no further administrators can be added later.'],
  ['login.adminBtn', 'Initialize administrator button', 'Initialize administrator'],
  ['register.notice', 'Registration notice', 'Keep every passphrase safe: passphrases are never written to disk and cannot be recovered. After registering, a save wizard appears; store the .ccert certificate in your own folder.'],
  ['register.uidLabel', 'Registration user ID label', 'User ID (letters, digits, underscore or hyphen; 3-24 characters)'],
  ['register.uidPlaceholder', 'Registration user ID placeholder', 'e.g. alice_01'],
  ['register.nickLabel', 'Nickname label', 'Nickname'],
  ['register.nickPlaceholder', 'Nickname placeholder', 'The name shown in chats'],
  ['register.slot1', 'Passphrase slot 1 label', 'Primary passphrase (normal chat)'],
  ['register.slot2', 'Passphrase slot 2 label', 'Second passphrase (fresh decoy view)'],
  ['register.slot3', 'Passphrase slot 3 label', 'Third passphrase (self-destruct)'],
  ['register.pwHint', 'Passphrase count notice', 'Up to {max} passphrases (each slot must use a different passphrase)'],
  ['register.submit', 'Register button', 'Create identity and download certificate'],
  ['import.notice', 'Import notice', 'A certificate holds only the encrypted entry point and no chat plaintext. You need the matching passphrase to unlock it.'],
  ['import.fileLabel', 'Certificate file label', 'Certificate file (.ccert)'],
  ['import.filePick', 'Choose-file button text', 'Choose a .ccert certificate file'],
  ['import.pasteHint', 'Paste hint', 'Or paste the certificate content directly:'],
  ['import.submit', 'Import button', 'Import and return to sign-in'],
  ['chat.secureTag', 'Chat page encryption badge', 'End-to-end encrypted'],
  ['friends.reqTitle', 'Friend requests section title', 'Friend requests'],
  ['friends.add', 'Add-friend button', 'Add friend'],
  ['friends.title', 'Friends section title', 'Friends'],
  ['friends.empty', 'Empty friends list hint', 'No friends yet'],
  ['friends.blocked', 'Blocklist section title', 'Blocklist'],
  ['friends.accepted', 'Accepted request label', 'Accepted'],
  ['chat.emptyTitle', 'Chat empty-state title', 'Pick a conversation to start chatting'],
  ['chat.emptyDesc', 'Chat empty-state description', 'Messages use X25519 key agreement plus ChaCha20-Poly1305 and are stored only locally on both sides and in neighbor mailboxes. Profiles, friendships, blocklists and group members live in the on-chain ledger and are verifiable network-wide.'],
  ['onboard.title', 'Onboarding title', 'Welcome to ChainChat'],
  ['onboard.intro', 'Onboarding description', 'Identities and friendships are written on the blockchain and chats are end-to-end encrypted. Follow the steps below the first time; after that you will not need to manage certificates again.'],
];
function txHidden(key) {
  const list = (S.boot && S.boot.settings && S.boot.settings.ui_hidden) || [];
  return list.indexOf(key) >= 0;
}
function tx(key, fallback) {
  if (txHidden(key)) return '';
  const map = (S.boot && S.boot.settings && S.boot.settings.ui_texts) || {};
  if (typeof map[key] === 'string' && map[key].trim()) return map[key];
  if (fallback != null) return fallback;
  const d = TX_DEFS.find((x) => x[0] === key);
  return d ? d[2] : '';
}
function txTpl(key, fallback, vars) {
  return String(tx(key, fallback)).replace(/\{(\w+)\}/g,
    (m, k) => (vars && vars[k] != null ? String(vars[k]) : m));
}

function announcementBlocks() {
  const list = (S.boot && S.boot.settings && S.boot.settings.ui_announcements) || [];
  if (!list.length) return '';
  return `<div class="ann-list">${list.map((a) => `
    <div class="ann-item">
      ${a.title ? `<div class="ann-title">${esc(a.title)}</div>` : ''}
      <div class="ann-text">${esc(a.text).replace(/\n/g, '<br>')}</div>
    </div>`).join('')}</div>`;
}

/* ---------- Software updates ---------- */
function updateSnoozeKey(u) {
  return 'cc_update_snooze_' + String((u && u.latest) || '');
}
function updateIsSnoozed(u) {
  try {
    const ts = Number(localStorage.getItem(updateSnoozeKey(u)) || 0);
    return ts > 0 && Date.now() - ts < 24 * 3600 * 1000;
  } catch (e) { return false; }
}
function ensureUpdateBanner() {
  let el = document.getElementById('update-banner');
  if (!el) {
    el = document.createElement('div');
    el.id = 'update-banner';
    el.className = 'update-banner hidden';
    document.body.appendChild(el);
  }
  return el;
}
function hideUpdateBanner() {
  const el = document.getElementById('update-banner');
  if (el) el.classList.add('hidden');
}
function refreshUpdateBanner() {
  const u = S.update || (S.boot && S.boot.update) || {};
  const el = ensureUpdateBanner();
  if (!u || !u.available) { el.classList.add('hidden'); return; }
  if (updateIsSnoozed(u)) { el.classList.add('hidden'); return; }
  const zh = S.lang === 'zh';
  el.innerHTML = `<span class="update-pulse"></span>
    <span class="update-banner-text">${zh ? 'New version available' : 'New version'} <b>v${esc(u.latest)}</b>
      <small>${zh ? 'Current' : 'current'} v${esc(u.current)}</small></span>
    <button class="btn small primary" onclick="openUpdateDetails()">${zh ? 'Details' : 'Details'}</button>
    <button class="btn small ghost" onclick="snoozeUpdate()">${zh ? 'Later' : 'Later'}</button>`;
  el.classList.remove('hidden');
}
function snoozeUpdate() {
  const u = S.update || {};
  try { localStorage.setItem(updateSnoozeKey(u), String(Date.now())); } catch (e) {}
  hideUpdateBanner();
}
// Sign-in passphrase strength: at least 8 characters with both letters and digits (aligned with identity.validate_passphrase_strength on the backend)
function passphraseStrengthError(pw) {
  if (!pw || pw.length < 8) return S.lang === 'en'
    ? 'Passphrase must be at least 8 characters, with a letter and a digit'
    : 'The passphrase must be at least 8 characters and contain both letters and digits';
  if (!/[A-Za-z]/.test(pw) || !/\d/.test(pw)) return S.lang === 'en'
    ? 'Passphrase must contain at least one letter and one digit'
    : 'The passphrase must contain both letters and digits';
  return '';
}

function clientPlatform() {
  if (window.CCAndroid) return 'android';
  if (window.webkit && window.webkit.messageHandlers &&
      window.webkit.messageHandlers.saveFile) return 'macos';
  if (window.CCDesktop) return 'windows';
  const ua = (navigator.userAgent || '').toLowerCase();
  if (ua.includes('android')) return 'android';
  if (ua.includes('mac os') || ua.includes('macintosh')) return 'macos';
  if (ua.includes('windows') || ua.includes('win32') || ua.includes('win64')) return 'windows';
  return 'other';
}

/* Installer metadata: platform, edition, extension */
function updatePlatformLabel(p) {
  const zh = S.lang === 'zh';
  if (p === 'macos') return 'macOS';
  if (p === 'windows') return zh ? 'Windows' : 'Windows';
  if (p === 'android') return 'Android';
  return zh ? 'Unknown platform' : 'Unknown';
}
function updateEditionOf(f) {
  const n = String((f && f.name) || '');
  if (/admin/i.test(n)) return 'admin';
  if (/public/i.test(n)) return 'public';
  return '';
}
function updateExtOf(f) {
  const m = String((f && f.name) || '').match(/\.([a-z0-9]+)$/i);
  return m ? m[1].toLowerCase() : '';
}
/* Extension priority within a platform: dmg first on macOS, exe first on Windows, apk only on Android */
function updateExtRank(plat, ext) {
  if (plat === 'macos') return ext === 'dmg' ? 0 : (ext === 'pkg' ? 1 : (ext === 'zip' ? 2 : 9));
  if (plat === 'windows') return ext === 'exe' ? 0 : (ext === 'msi' ? 1 : (ext === 'zip' ? 2 : 9));
  if (plat === 'android') return ext === 'apk' ? 0 : 9;
  return 0;
}
/* Edition that should be installed here: public client -> public, everything else (admin edition / browser admin) -> admin */
function wantedEdition() {
  return (S.boot && S.boot.edition === 'client') ? 'public' : 'admin';
}
/* Whether the package matches this device exactly (platform + edition) */
function isUpdateMatch(f) {
  if (!f || f.platform !== clientPlatform()) return false;
  const ed = updateEditionOf(f);
  return !ed || ed === wantedEdition();
}

/* Update list filter: keep only packages usable on this device whose version is newer than the current one.\n   Packages for other platforms, same or older versions, and entries with unparseable versions are hidden. */
function filterUpdatableFiles(files, curVer) {
  const cur = String(curVer || '');
  return (files || []).filter(f => {
    if (!isUpdateMatch(f)) return false;
    if (!cur) return true;
    const v = String((f && f.version) || '');
    if (!v) return false;
    return cmpVersion(v, cur) > 0;
  });
}

function versionParts(v) {
  return String(v || '').split('.').map(x => parseInt(x, 10) || 0);
}
// Compare two semantic versions: a>b returns 1, equal returns 0, a<b returns -1.
function cmpVersion(a, b) {
  const pa = versionParts(a), pb = versionParts(b);
  const n = Math.max(pa.length, pb.length);
  for (let i = 0; i < n; i++) {
    const d = (pa[i] || 0) - (pb[i] || 0);
    if (d) return d > 0 ? 1 : -1;
  }
  return 0;
}

/* Pick the installer that best fits this device from the node manifest:\n   same platform -> same edition -> higher version -> better extension (dmg/exe/apk first) */
function pickUpdateFile(files) {
  const plat = clientPlatform();
  const want = wantedEdition();
  const cands = (files || []).filter(f => f && f.platform === plat);
  cands.sort((a, b) => {
    const ea = updateEditionOf(a), eb = updateEditionOf(b);
    const ra = ea === want ? 0 : (ea === '' ? 1 : 2);
    const rb = eb === want ? 0 : (eb === '' ? 1 : 2);
    if (ra !== rb) return ra - rb;
    const va = String(a.version || ''), vb = String(b.version || '');
    if (va !== vb) {
      // Semantic version, descending (1.12.10 is newer than 1.12.9, so string comparison does not work)
      const d = cmpVersion(vb, va);
      if (d) return d;
    }
    const xa = updateExtRank(plat, updateExtOf(a)), xb = updateExtRank(plat, updateExtOf(b));
    if (xa !== xb) return xa - xb;
    return String(a.name || '').localeCompare(String(b.name || ''));
  });
  return cands[0] || null;
}

async function fetchUpdateFiles() {
  try { return (await api('/api/update/files')).files || []; }
  catch (e) { return []; }
}


// Update package download progress: Android reports through the native __ccUpdateProgress callback, desktop shells stream it from the response.
const __upd = { active: false, total: 0 };

function fmtMB(n) { return (Number(n) || 0) / 1048576 >= 10 ? Math.round(n / 1048576) + ' MB' : (n / 1048576).toFixed(1) + ' MB'; }

function startUpdateProgress(name, total) {
  const zh = S.lang === 'zh';
  const box = document.getElementById('update-files-box');
  __upd.active = true;
  __upd.total = Number(total) || 0;
  if (!box) return;
  box.innerHTML = `
    <div class="update-match" id="upd-prog-card" style="margin-top:12px;padding:10px;border:1px solid var(--line,#2a313c);border-radius:8px">
      <div class="hint" id="upd-prog-name">${zh ? 'Downloading the update package' : 'Downloading update'} · ${esc(name || '')}</div>
      <div class="progress" style="margin-top:8px"><i id="upd-prog-bar" style="width:0%"></i></div>
      <div class="hint" id="upd-prog-text" style="margin-top:6px">0%</div>
    </div>`;
}

window.__ccUpdateProgress = function(loaded, total) {
  loaded = Number(loaded) || 0;
  total = Number(total) || __upd.total || 0;
  const bar = document.getElementById('upd-prog-bar');
  const text = document.getElementById('upd-prog-text');
  if (!bar || !text) return;
  const pct = total > 0 ? Math.min(100, loaded * 100 / total) : 0;
  bar.style.width = pct + '%';
  text.textContent = total > 0
    ? `${Math.floor(pct)}% · ${fmtMB(loaded)} / ${fmtMB(total)}`
    : `${fmtMB(loaded)}`;
};

window.__ccUpdateFailed = function(msg) {
  __upd.active = false;
  const zh = S.lang === 'zh';
  toast((zh ? 'Download failed: ' : 'Download failed: ') + (msg || ''), 'err');
  renderUpdateFileBox({});
};

window.__ccUpdateDone = function() {
  __upd.active = false;
};

async function updateSourceOf(name) {
  try {
    const r = await api('/api/update/source?name=' + encodeURIComponent(name));
    return String((r && r.source) || '');
  } catch (e) {
    return '';
  }
}

async function downloadNodeUpdate(name, size, sha) {
  const zh = S.lang === 'zh';
  if (!name) return;
  // The manifest may have changed since the dialog opened (a bad local cache was quarantined, a neighbor published a new package), so before downloading
  // fetch the authoritative length and hash of the same entry again, so the shell does not fail with a stale need value.
  let declSize = Number(size) || 0;
  let declSha = String(sha || '').trim().toLowerCase();
  try {
    const r = await api('/api/update/files');
    const hit = ((r && r.files) || []).find((f) => f && f.name === name);
    if (hit) {
      declSize = Number(hit.size) || declSize;
      declSha = String(hit.sha256 || declSha).trim().toLowerCase();
    }
  } catch (e) {}
  const wantSize = declSize;
  const wantSha = declSha;
  const path = '/api/update/proxy?name=' + encodeURIComponent(name);
  // Ask the local node where this package really comes from; if there is no source at all, report a clear error.
  const src = await updateSourceOf(name);
  if (src === 'none') {
    toast(zh
      ? 'This package has no source right now: the publishing node is offline, or both sides are behind carrier NAT without a public rendezvous. Keep the publishing node running and try again.'
      : 'This package cannot be fetched right now: the node that published it is offline, or neither side reached the public rendezvous. Keep the publishing node running and retry.', 'err');
    return;
  }
  // Android: stream from the local node proxy inside the app process with HttpURLConnection and write into the public
  // Download/ChainChat folder. The system download manager cannot be used: on Android 10+ each app has its own network namespace,
  // and the system download service cannot reach the 127.0.0.1 loopback this process listens on, producing empty files or error responses
  // that the downloader then reports as DRM-protected.
  // Pass the manifest byte count and SHA-256 to the shell before downloading; after writing into the public download folder the shell checks
  // both. On a length or digest mismatch it deletes the file and downloads again, never handing a truncated or corrupt package to the system installer
  // (which would only report a parse error). Older manifests without a sha fall back to the length check.
  const bridgeChecked = window.CCAndroid && typeof window.CCAndroid.downloadUpdateChecked === 'function'
    ? window.CCAndroid.downloadUpdateChecked : null;
  if (bridgeChecked) {
    try {
      startUpdateProgress(name, 0);
      bridgeChecked.call(window.CCAndroid, location.origin + path, name, String(wantSize), wantSha);
    } catch (e) {
      toast((zh ? 'Download failed: ' : 'Download failed: ') + (e.message || e), 'err');
    }
    return;
  }
  if (window.CCAndroid && typeof window.CCAndroid.downloadUpdate === 'function') {
    try {
      startUpdateProgress(name, 0);
      window.CCAndroid.downloadUpdate(location.origin + path, name);
    } catch (e) {
      toast((zh ? 'Download failed: ' : 'Download failed: ') + (e.message || e), 'err');
    }
    return;
  }
  // Desktop: when the stream is cut by the network or a relay, retry automatically (the backend keeps a .part file, so the retry resumes
  // from the cached prefix and the client reassembles the full package). Business HTTP errors (404 / no source) are not retried.
  const MAX_ATTEMPTS = 3;
  let blob = null;
  try {
    for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
      try {
        const res = await fetch(path);
        if (!res.ok) {
          let msg = '';
          try { msg = (await res.json()).error || ''; } catch (e) {}
          const err = new Error(msg || ('HTTP ' + res.status));
          err.retryable = false;
          throw err;
        }
        const total = Number(res.headers.get('content-length')) || 0;
        startUpdateProgress(name, total);
        // Stream the response and report progress; do not buffer the whole blob in memory.
        const chunks = [];
        let loaded = 0;
        const reader = res.body && res.body.getReader ? res.body.getReader() : null;
        if (reader) {
          for (;;) {
            const r = await reader.read();
            if (r.done) break;
            chunks.push(r.value);
            loaded += r.value.length;
            window.__ccUpdateProgress(loaded, total);
          }
        } else {
          const b = await res.blob();
          chunks.push(new Uint8Array(await b.arrayBuffer()));
        }
        blob = new Blob(chunks);
        if (!wantSize || blob.size === wantSize) break;
        // Short package: usually the stream dropped mid-way; leave it to the next retry.
        throw new Error(`short stream ${blob.size}/${wantSize}`);
      } catch (e) {
        if (e.retryable === false || attempt === MAX_ATTEMPTS) throw e;
        await new Promise(r => setTimeout(r, 1000 * attempt));
      }
    }
    // When the manifest gives a byte count, verify it: a short package will not install on desktop either, so stopping here beats
    // letting the user double-click a broken installer.
    if (wantSize > 0 && blob.size !== wantSize) {
      toast(zh ? `Incomplete package: this device received ${blob.size} bytes but the manifest lists ${wantSize} bytes; please download again.`
               : `Package incomplete: got ${blob.size} bytes, manifest says ${wantSize}. Please download again.`, 'err');
      return;
    }
    // When the manifest carries SHA-256, the desktop must verify the digest too: equal length does not mean the content is untouched.
    // Aligned with the Android bridge downloadUpdateChecked; older manifests without a sha fall back to the length check.
    if (wantSha) {
      try {
        const digestBuf = await crypto.subtle.digest('SHA-256', await blob.arrayBuffer());
        const gotSha = Array.from(new Uint8Array(digestBuf))
          .map((b) => b.toString(16).padStart(2, '0')).join('');
        if (gotSha !== wantSha) {
          toast(zh
            ? 'Package verification failed: the SHA-256 does not match the manifest (it may be corrupted or tampered with). Saving was refused; download again.'
            : 'Package verification failed: SHA-256 mismatch (corrupted or tampered). Save refused. Please download again.', 'err');
          return;
        }
      } catch (e) {
        toast((zh ? 'Package verification failed: ' : 'Package verification error: ') + (e.message || e), 'err');
        return;
      }
    }
    // Desktop: show the system save panel so the user picks the location; a cancelled save is no longer treated as a failure.
    const r = await saveBlob(blob, name, { ask: true });
    if (r && r.ok === false) {
      toast(zh ? 'Save cancelled; nothing was written to disk' : 'Save cancelled; nothing was written to disk');
      return;
    }
    const mb = (blob.size / 1048576).toFixed(1);
    const where = (r && r.path) ? ' ' + r.path : '';
    toast(zh ? `Download complete (${mb} MB), saved to${where || ' Downloads'}; you can install it now.`
             : `Downloaded (${mb} MB) and saved to${where || ' your Downloads folder'}, ready to install.`, 'ok');
    // Desktop: ask, then quit the old version and open the installer; once the new version is installed it opens again and returns to the sign-in page.
    const macBridge = window.webkit && window.webkit.messageHandlers
      && window.webkit.messageHandlers.installAndQuit;
    const winBridge = window.CCDesktop && typeof window.CCDesktop.installAndQuit === 'function';
    if ((macBridge || winBridge) && r && r.path) {
      const doInstall = confirm(zh
        ? 'Download complete. Quit the old version and open the installer? You will need to sign in again after installing.'
        : 'Downloaded. Quit the old version and open the installer? You will sign in again after installing.');
      if (doInstall) {
        if (macBridge) {
          macBridge.postMessage({ path: r.path });
        } else {
          const installRes = await window.CCDesktop.installAndQuit(r.path);
          if (installRes && installRes.ok === false && !installRes.canceled) {
            toast((zh ? 'Could not start the installation: ' : 'Installer failed to start: ') + (installRes.error || ''), 'err');
            return;
          }
        }
      }
    }
    hideModal();
  } catch (e) {
    toast((zh ? 'Download failed: ' : 'Download failed: ') + (e.message || e), 'err');
  }
}

async function openInstallers() {
  await checkUpdate({ notify: false });
  openUpdateDetails();
}

function openUpdateDetails() {
  const u = S.update || {};
  const zh = S.lang === 'zh';
  const preview = String(u.download_url || '').startsWith('http');
  const title = u.available
    ? (zh ? 'New version available' : 'New version available')
    : (zh ? 'Check for updates · Installer' : 'Updates · Installers');
  let latestLabel;
  if (u.state === 'offline') latestLabel = zh ? 'Offline, not checked' : 'Offline, not checked';
  else if (u.state === 'disabled') latestLabel = zh ? 'Check disabled' : 'Disabled';
  else latestLabel = u.latest ? `v${esc(u.latest)}` : (zh ? 'Up to date' : 'Up to date');
  showModal(`<h2>${title}</h2>
    <div class="update-grid">
      <div><span>${zh ? 'Current version' : 'Current version'}</span><b>v${esc(u.current)}</b></div>
      <div><span>${zh ? 'Latest on network' : 'Latest on network'}</span><b>${latestLabel}</b></div>
    </div>
    ${u.notes ? `<div class="update-notes"><div class="hint">${zh ? 'Release notes' : 'Release notes'}</div><div>${esc(u.notes).replace(/\n/g, '<br>')}</div></div>` : ''}
    <div id="update-files-box"><div class="hint" style="margin-top:10px">${zh ? 'Looking up installers available on the network…' : 'Looking for downloadable packages on the network…'}</div></div>
    ${preview ? `<div class="hint" style="margin-top:10px">${zh ? 'You can also download it in your browser with the button below.' : 'You can also download it in your browser below.'}</div>` : ''}
    <div class="row" style="margin-top:18px">
      <button class="btn ghost" onclick="checkUpdate({notify:false})">${zh ? 'Refresh' : 'Refresh'}</button>
      <div class="spacer"></div>
      ${preview ? `<button class="btn primary" onclick="downloadUpdate()">${zh ? 'Browser download' : 'Download in browser'}</button>` : ''}
      <button class="btn ghost" onclick="hideModal()">${zh ? 'Close' : 'Close'}</button>
    </div>`);
  renderUpdateFileBox(u);
}

async function renderUpdateFileBox(u) {
  const zh = S.lang === 'zh';
  const box = document.getElementById('update-files-box');
  if (!box) return;
  const files = await fetchUpdateFiles();
  if (!box.isConnected) return;
  if (!files.length) {
    box.innerHTML = `<div class="hint" style="margin-top:10px">${zh
      ? 'This node has not published a downloadable installer yet; try again later or watch for an update broadcast.'
      : 'No installer package has been published by network nodes yet. Try again later or watch for node update announcements.'}</div>`;
    return;
  }
  const plat = clientPlatform();
  const curVer = String(u.current || (S.boot && S.boot.version) || '');
  const platLabel = updatePlatformLabel(plat);
  const edLabel = wantedEdition() === 'public' ? (zh ? 'Public edition' : 'Public edition')
                                               : (zh ? 'Admin edition' : 'Admin edition');
  // The update list shows only packages usable on this device whose version is newer than the current one; see filterUpdatableFiles for the exact rule.
  const updatable = filterUpdatableFiles(files, curVer);
  const pick = pickUpdateFile(updatable);
  if (!updatable.length) {
    const offline = u.state === 'offline';
    const msg = offline
      ? (zh ? 'Not connected to a network node, so updates cannot be confirmed; no downloadable installer on this device either.'
            : 'Offline: cannot check for updates; no local installer package is available yet.')
      : (zh
          ? `No installer newer than v${esc(curVer)} for this device (${platLabel} · ${edLabel}); you are up to date or the node has not published one yet.`
          : `No ${platLabel} · ${edLabel} package above v${esc(curVer)} right now — you are up to date, or nodes have not published one yet.`);
    box.innerHTML = `<div class="hint" style="margin-top:10px">${msg}</div>`;
    return;
  }
  const fmtSize = (n) => n >= 1048576 ? (n / 1048576).toFixed(1) + ' MB' : Math.ceil(n / 1024) + ' KB';
  const tagOf = (f) => {
    const bits = [updatePlatformLabel(f.platform)];
    const ed = updateEditionOf(f);
    if (ed) bits.push(ed === 'public' ? (zh ? 'Public edition' : 'Public') : (zh ? 'Admin edition' : 'Admin'));
    return bits.join(' · ');
  };
  const rows = (list) => list.map(f => {
    const stale = f.match_latest === false;
    return `
    <div class="update-file-row" style="display:flex;align-items:center;gap:10px;margin-top:8px">
      <div style="flex:1;min-width:0">
        <div style="font-size:13px;word-break:break-all">${esc(f.name)}</div>
        <div class="hint">${esc(tagOf(f))}${f.version ? ' · v' + esc(f.version) : ''} · ${fmtSize(f.size || 0)}${stale ? (zh ? ' · <b>differs from the announced version</b>' : ' · <b>differs from announced version</b>') : ''}${f.from_node ? ' · ' + (zh ? 'From node' : 'from node') + ' ' + esc(f.from_node.slice(0, 10)) : ''}</div>
      </div>
      <button class="btn small primary" onclick="downloadNodeUpdate('${jsq(f.name)}', ${Number(f.size) || 0}, '${jsq(f.sha256 || '')}')">${zh ? 'Download' : 'Get'}</button>
    </div>`;
  }).join('');
  const head = pick
    ? `<div class="update-match" style="margin-top:12px;padding:10px;border:1px solid var(--line,#2a313c);border-radius:8px">
        <div class="hint">${zh ? `Auto-matched to this device: ${platLabel} · ${edLabel}` : `Auto-matched to this device: ${platLabel} · ${edLabel}`}</div>
        <div style="font-size:13px;margin-top:4px;word-break:break-all">${esc(pick.name)}</div>
        <button class="btn primary" style="margin-top:8px" onclick="downloadNodeUpdate('${jsq(pick.name)}', ${Number(pick.size) || 0}, '${jsq(pick.sha256 || '')}')">${zh ? 'Download and save to this device' : 'Download to this device'}</button>
      </div>`
    : '';
  // Besides the auto-matched one, other formats of the same platform and edition (such as a zip next to the dmg) are listed too.
  const extras = updatable.filter(f => !pick || f.name !== pick.name);
  const extraNote = extras.length
    ? `<div class="hint" style="margin-top:14px">${zh ? 'Other installers usable on this device:' : 'Other packages for this device:'}</div>${rows(extras)}`
    : '';
  box.innerHTML = `${head}${extraNote}`;
}
async function downloadUpdate() {
  const u = S.update || {};
  const url = String(u.download_url || '');
  if (!/^https?:\/\//i.test(url)) return toast(S.lang === 'zh' ? 'Invalid update URL' : 'Invalid update URL', 'err');
  try {
    if (window.webkit && window.webkit.messageHandlers &&
        window.webkit.messageHandlers.openExternal) {
      window.webkit.messageHandlers.openExternal.postMessage({ url });
    } else if (window.CCDesktop && typeof window.CCDesktop.openExternal === 'function') {
      await window.CCDesktop.openExternal(url);
    } else {
      window.open(url, '_blank', 'noopener');
    }
    toast(S.lang === 'zh' ? 'Download page opened in your browser' : 'Download page opened in your browser', 'ok');
  } catch (e) {
    toast(e.message || 'Unable to open link', 'err');
  }
}
async function checkUpdate(opts) {
  if (S.updateChecking) return;
  opts = opts || {};
  S.updateChecking = true;
  try {
    const u = await api('/api/update/check');
    S.update = u;
    if (S.boot) S.boot.update = u;
    refreshUpdateBanner();
    if (opts.notify) {
      const msg = u.available
        ? (S.lang === 'zh' ? `New version v${u.latest}` : `New version v${u.latest} available`)
        : u.state === 'offline'
          ? (S.lang === 'zh' ? 'Not connected to a network node; version unknown' : 'Offline: version unknown')
          : (S.lang === 'zh' ? 'You are up to date' : 'You are up to date');
      toast(msg, u.available ? 'ok' : '');
    }
  } catch (e) {
    if (opts.notify) toast(e.message, 'err');
  } finally {
    S.updateChecking = false;
  }
}
function startUpdatePoll() {
  ensureUpdateBanner();
  checkUpdate();
  if (!S.updatePoll) {
    S.updatePoll = setInterval(() => { checkUpdate(); }, 60000);
  }
}

function toast(msg, type = '') {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.className = 'toast show ' + type;
  clearTimeout(el._t);
  el._t = setTimeout(() => { el.className = 'toast ' + type; }, 3200);
}

// ---------- File transfer progress bar (standalone DOM, unaffected by chat re-renders) ----------
function ccTransferEl() {
  let el = document.getElementById('cc-transfer');
  if (!el) {
    el = document.createElement('div');
    el.id = 'cc-transfer';
    el.className = 'cc-transfer';
    el.innerHTML = `
      <div class="cc-transfer-head">
        <span id="cc-transfer-title"></span>
        <button class="icon-btn" title="Cancel" onclick="ccTransferCancel()">×</button>
      </div>
      <div class="cc-transfer-bar"><div id="cc-transfer-fill"></div></div>
      <div class="cc-transfer-foot">
        <span id="cc-transfer-sub"></span><span id="cc-transfer-pct">0%</span>
      </div>`;
    document.body.appendChild(el);
  }
  return el;
}

function ccFmtBytes(n) {
  n = Number(n || 0);
  if (n >= 1024 * 1024) return (n / 1024 / 1024).toFixed(1) + ' MB';
  if (n >= 1024) return (n / 1024).toFixed(1) + ' KB';
  return n + ' B';
}

function ccFmtSpeed(bps) {
  if (!bps || !isFinite(bps)) return '';
  return ccFmtBytes(bps) + '/s';
}

function ccTransferShow(title) {
  const el = ccTransferEl();
  S.transferCancel = false;
  document.getElementById('cc-transfer-title').textContent = title;
  document.getElementById('cc-transfer-sub').textContent = 'Preparing…';
  document.getElementById('cc-transfer-pct').textContent = '0%';
  document.getElementById('cc-transfer-fill').style.width = '0%';
  el.classList.add('show');
}

function ccTransferUpdate(done, total, sub, pctOverride) {
  const el = document.getElementById('cc-transfer');
  if (!el) return;
  const pct = pctOverride != null ? pctOverride
    : (total ? Math.max(0, Math.min(100, Math.round(done * 100 / total))) : 0);
  document.getElementById('cc-transfer-fill').style.width = pct + '%';
  document.getElementById('cc-transfer-pct').textContent = pct + '%';
  if (sub != null) document.getElementById('cc-transfer-sub').textContent = sub;
}

function ccTransferHide(delay = 1200) {
  const el = document.getElementById('cc-transfer');
  if (!el) return;
  clearTimeout(el._hide);
  el._hide = setTimeout(() => el.classList.remove('show'), delay);
}

function ccTransferCancel() {
  S.transferCancel = true;
  const el = document.getElementById('cc-transfer');
  if (el) document.getElementById('cc-transfer-sub').textContent = 'Cancelling…';
}

function expiredOf(data, res) {
  if (data && data.expired === true) return true;
  const msg = String((data && data.error) || (res && res.status === 400) ? (data && data.error) : '');
  return /expired|sign in again/i.test(msg);
}

async function api(path, opts = {}) {
  const headers = { 'Content-Type': 'application/json' };
  if (S.token) headers['X-Token'] = S.token;
  // Optional timeout in milliseconds, enabled only when the caller passes it explicitly; the default behaviour is unchanged (no timeout).
  // Used for heavy endpoints such as admin/stats that may wait on the chain lock for a long time, so the front end does not stay pending forever.
  let ac = null, timer = null;
  if (opts.timeout && opts.timeout > 0 && typeof AbortController !== 'undefined') {
    ac = new AbortController();
    timer = setTimeout(() => { try { ac.abort(); } catch (e) {} }, opts.timeout);
  }
  try {
    const fetchOnce = () => fetch(path, {
      method: opts.method || (opts.body ? 'POST' : 'GET'),
      headers, body: opts.body ? JSON.stringify(opts.body) : undefined,
      signal: ac ? ac.signal : undefined,
    });
    const method = opts.method || (opts.body ? 'POST' : 'GET');
    let res;
    try {
      res = await fetchOnce();
    } catch (e) {
      // An explicit timeout abort is not retried, to avoid doubling the wait, and the message is written in plain language,
      // never dumping WebKit's raw "Fetch is aborted" on the user.
      if (e && e.name === 'AbortError') {
        const err = new Error('Statistics sync timed out; switched to the lightweight list and will refresh automatically');
        err.timeout = true;
        throw err;
      }
      // On WKWebView, weak networks or a backend restart, fetch rejects at once with TypeError("Load failed"/"Failed to fetch").
      // Retry idempotent GETs once automatically, so a POST (message/sign-in) already handled on the server is not submitted twice;
      // POST failures are reported by the caller with a friendly retry hint.
      const netErr = e instanceof TypeError
        || /load failed|failed to fetch|networkerror|network request failed/i.test(String(e && e.message));
      if (!opts.noRetry && netErr && method === 'GET') {
        await new Promise(r => setTimeout(r, 600));
        res = await fetchOnce();
      } else {
        throw e;
      }
    }
    let data = null;
    try { data = await res.json(); } catch (e) { data = null; }
    if (!res.ok || (data && data.ok === false)) {
      const err = new Error((data && data.error) || `Request failed (${res.status})`);
      err.expired = expiredOf(data, res);
      if (err.expired) forceRelogin('expired');
      throw err;
    }
    return data;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

function stopPolls() {
  S.chatPolling = false;
  S.pollGen = (S.pollGen || 0) + 1;  // Invalidate in-flight polling callbacks from the old round
  if (S.poll) { clearInterval(S.poll); clearTimeout(S.poll); S.poll = null; }
  if (S.adminPoll) { clearInterval(S.adminPoll); S.adminPoll = null; }
  if (S.adminUserPoll) { clearInterval(S.adminUserPoll); S.adminUserPoll = null; }
  if (S.netPoll) { clearInterval(S.netPoll); S.netPoll = null; }
  if (S.netWaitTimer) { clearInterval(S.netWaitTimer); S.netWaitTimer = null; }
  S.netWaitStart = 0;
}

/* ---- Session idle expiry: local interaction timer plus a backend fallback ---- */
function idleTtlSec() {
  const v = Number((S.boot && S.boot.settings && S.boot.settings.session_idle_sec) || 1800);
  return Math.max(300, Math.min(86400, Number.isFinite(v) ? v : 1800));
}
function touchActive() { S.lastActiveTs = now(); }

async function forceRelogin(reason) {
  if (S.relogging) return;
  if (!S.token) { renderLogin(); return; }
  // Idle sign-out matches a manual sign-out: unless the account turned off "sign out and wipe", the backend clears the local certificate as well
  const certCleared = !(S.me && S.me.prefs && S.me.prefs.clear_on_logout === false);
  S.relogging = true;
  // Tell the backend to destroy the session (failures ignored), then clear the local signed-in state
  try { await api('/api/logout', { body: {} }); } catch (e) { /* ignore */ }
  S.token = null; S.me = null; S.conv = null;
  S.reqSeenIds = null; S.friendSeenIds = null; S.transferCancel = false;
  stopPolls();
  const el = document.getElementById('cc-transfer');
  if (el) el.classList.remove('show');
  try { S.boot = await api('/api/bootstrap'); } catch (e) { S.boot = {}; }
  S.relogging = false;
  renderLogin();
  if (reason === 'idle') {
    toast(S.lang === 'en'
      ? (certCleared
        ? 'Idle timeout: session ended and the local certificate was cleared, so import the certificate again before signing in.'
        : 'Session timed out. Please sign in again.')
      : (certCleared
        ? 'Idle timeout: signed out; the session and the local certificate were cleared. Import the certificate again and sign in.'
        : 'The session expired; please sign in again'), 'err');
  }
}

/* While this device runs as a node or relay it is exempt from idle sign-out (same rule as idle_exempt_active on the backend):
   an administrator console with the node started, or a relay that advertises an address, can only sign out manually. */
function idleExemptOn() {
  const st = (S.boot && S.boot.settings) || {};
  return st.session_idle_exempt === true;
}

function startIdleWatch() {
  if (S.idleCheck) return;
  S.idleCheck = setInterval(() => {
    if (!S.token || S.relogging) return;
    if (S.view !== 'chat' && S.view !== 'admin') return;
    if (idleExemptOn()) {
      // While exempt, keep the local timer flat: after the node or relay is stopped the TTL counts from that moment,
      // so an earlier idle period cannot kick the user out immediately.
      touchActive();
      return;
    }
    if (!S.lastActiveTs) { touchActive(); return; }
    if (now() - S.lastActiveTs >= idleTtlSec()) forceRelogin('idle');
  }, 1000);
}

function go(view) {
  if (view !== 'login' && S.netPoll) { clearInterval(S.netPoll); S.netPoll = null; }
  if (view !== 'login') stopNetWaitTimer();
  S.view = view;
  render();
}

/* ================= Sign in / sign up / import ================= */
// Node status bar (node / chain height / online / neighbours) visibility: administrators always see it, regular users follow the console setting
function statusVisible(b) {
  if (S && S.role === 'admin') return true;
  const st = (b && b.settings) || (S.boot && S.boot.settings) || {};
  return !!st.ui_show_status;
}

function authShell(inner, tab) {
  const b = S.boot || {};
  const certs = (b.certs || []);
  return `
  <div class="auth-wrap">
    <div class="auth-left">
      <div class="brand">
        <div class="logo">CC</div>
        <div class="brand-txt">
          <div class="name">${esc(b.system_name || 'ChainChat')}</div>
          <div class="sub">${esc(tx('brand.subtitle', 'BLOCKCHAIN · E2E · SHARD'))}</div>
        </div>
      </div>
      ${tx('brand.intro') ? `<div class="auth-copy">${esc(tx('brand.intro'))}</div>` : ''}
      <div class="feature-list">
        ${['brand.f1', 'brand.f2', 'brand.f3', 'brand.f4'].map((k) =>
          tx(k) ? `<div class="feature"><span class="dot"></span><span>${esc(tx(k))}</span></div>` : '').join('')}
      </div>
      ${announcementBlocks()}
    </div>
    <div class="auth-right">
      <div class="auth-form">
        ${statusVisible(b) ? `<div class="node-bar">
          <span class="led"></span>
          <span>Node ${esc((b.node_id || '-').slice(0, 10))}</span>
          <span>Chain height ${b.height ?? 0}</span>
          <span>Online ${b.online ?? 0}</span>
          <span>Neighbours ${b.peers ?? 0}</span>
          <span class="tag ${b.test_mode ? 'warn' : 'ok'}">${b.test_mode ? 'Test mode' : 'Live mode'}</span>
        </div>` : ''}
        <div class="auth-tabs">
          <button class="${tab === 'login' ? 'on' : ''}" onclick="go('login')">${esc(tx('tab.login', 'Sign in'))}</button>
          <button class="${tab === 'register' ? 'on' : ''}" onclick="go('register')">${esc(tx('tab.register', 'Register'))}</button>
          <button class="${tab === 'import' ? 'on' : ''}" onclick="go('import')">${esc(tx('tab.import', 'Import certificate'))}</button>
        </div>
        ${inner}
      </div>
    </div>
  </div>`;
}

function loginFormBusy() {
  const uid = document.getElementById('login-uid');
  const pw = document.getElementById('login-pw');
  if ((uid && uid.value) || (pw && pw.value)) return true;
  const focus = document.activeElement;
  return !!(focus && focus.closest && focus.closest('.auth-form'));
}

function isPublicEdition(b) {
  b = b || S.boot || {};
  return b.can_init_admin === false || b.edition === 'client';
}

// Decide "public client" strictly from the installed edition: an initialized admin also reports can_init_admin === false,
// so that alone must not make the admin sign-in page run the network-dropdown poll or the join wait.
function isClientEdition(b) {
  b = b || S.boot || {};
  return b.edition === 'client';
}

function bootLang(b) {
  /* The English edition is single-language: always English. */
  return 'en';
}

function captureUiDraft() {
  const values = {};
  document.querySelectorAll('#app input, #app select, #app textarea').forEach((el) => {
    if (!el.id) return;
    values[el.id] = el.type === 'checkbox' ? !!el.checked : el.value;
  });
  const a = document.activeElement;
  const focus = (a && a.id) ? {
    id: a.id,
    start: (typeof a.selectionStart === 'number' ? a.selectionStart : null),
    end: (typeof a.selectionEnd === 'number' ? a.selectionEnd : null),
  } : null;
  return { values, focus };
}

function restoreUiDraft(draft) {
  if (!draft) return;
  Object.keys(draft.values || {}).forEach((id) => {
    const el = document.getElementById(id);
    if (!el) return;
    if (el.type === 'checkbox') el.checked = !!draft.values[id];
    else el.value = draft.values[id];
  });
  if (draft.focus) {
    const el = document.getElementById(draft.focus.id);
    if (el && el.focus) {
      el.focus();
      if (draft.focus.start != null) {
        try { el.setSelectionRange(draft.focus.start, draft.focus.end); } catch (e) {}
      }
    }
  }
}

async function setUiLanguage(lang, opts) {
  opts = opts || {};
  if (lang !== S.lang) {
    S.lang = lang;
    updateLangBtn();
    if (opts.render !== false) {
      const draft = captureUiDraft();
      await render();
      restoreUiDraft(draft);
    }
  }
  if (typeof refreshUpdateBanner === 'function') refreshUpdateBanner();
}

async function refreshUiLang() {
  if (S.langLoading) return;
  // The public sign-in page pulls bootstrap through the network-dropdown poll to avoid duplicate requests;
  // the admin sign-in page has no such poll, and its language is fixed too.
  if (S.view === 'login' && isClientEdition(S.boot)) return;
  S.langLoading = true;
  try {
    const b = await api('/api/bootstrap');
    S.boot = b;
    await setUiLanguage(bootLang(b));
  } catch (e) {
    /* A settings sync failure must not interrupt the current screen */
  } finally {
    S.langLoading = false;
  }
}

function startLangPoll() {
  if (S.langPoll) return;
  S.langPoll = setInterval(refreshUiLang, 8000);
}

function adminInitialized(b) {
  b = b || S.boot || {};
  if (b.can_init_admin === true) return false;
  if (typeof b.needs_admin_init === 'boolean') return !b.needs_admin_init;
  let local = false;
  try { local = localStorage.getItem('cc.adminInitialized') === '1'; } catch (e) {}
  const adminCert = (b.certs || []).some(c => c.role === 'admin');
  return !!b.admin_initialized || local || adminCert;
}

function maskNetworkCode(code) {
  const s = String(code || '').trim();
  if (!s) return '';
  if (s.length <= 7) return s.slice(0, 2) + '•••' + s.slice(-2);
  return s.slice(0, 6) + '•••' + s.slice(-3);
}

function networkAvailable(n) {
  if (!n || !n.network_id) return false;
  if (typeof n.available === 'boolean') return n.available;
  return Number(n.height || 0) > 0;
}

function networkOptionsHtml(b) {
  const current = String(b.network_id || '');
  const seen = {};
  const list = [];
  (b.network_catalog || []).forEach((n) => {
    if (!networkAvailable(n)) return;
    const code = String(n.network_id);
    if (seen[code]) return;
    seen[code] = true;
    list.push({ code, name: n.name || '' });
  });
  const defaultCode = current || (list.length ? list[0].code : '');
  return list.map((n) => {
    const displayName = S.lang === 'en'
      ? String(n.name || '').replace(/ChainChat/g, '').trim()
      : n.name;
    const label = displayName
      ? `${displayName} · ${maskNetworkCode(n.code)}`
      : maskNetworkCode(n.code);
    return `<option value="${esc(n.code)}"${n.code === defaultCode ? ' selected' : ''}>${esc(label)}</option>`;
  }).join('');
}

function loginNetworkPlaceholder() {
  return S.lang === 'en' ? 'Please select' : 'Please select';
}

async function refreshLoginNetworks() {
  if (S.netLoading || S.view !== 'login' || !S.boot || !isClientEdition(S.boot)) return;
  S.netLoading = true;
  try {
    const b = await api('/api/bootstrap');
    if (S.view !== 'login') return;
    const oldSel = document.getElementById('login-network');
    const keep = String((oldSel && oldSel.value) || '');
    const touched = !!(oldSel && oldSel.dataset.touched === '1');
    S.boot = b;
    // Administrators used to change ui_lang on-chain; this edition always renders English.
    await setUiLanguage(bootLang(b));
    const sel = document.getElementById('login-network');
    if (!sel) return;
    sel.dataset.touched = touched ? '1' : '';
    sel.innerHTML = `<option value="">${loginNetworkPlaceholder()}</option>${networkOptionsHtml(b)}`;
    const has = (code) => Array.from(sel.options).some((o) => o.value === code);
    if (keep && has(keep)) sel.value = keep;
    else if (!touched) {
      const first = Array.from(sel.options).find((o) => o.value);
      if (b.network_id && has(b.network_id)) sel.value = b.network_id;
      else sel.value = first ? first.value : '';
    } else sel.value = '';
    syncNetWaitBar();
  } catch (e) {
    /* Keep the existing options when auto-detection fails, and do not interrupt typing */
  } finally {
    S.netLoading = false;
  }
}

function startLoginNetPoll() {
  if (S.netPoll) return;
  S.netPoll = setInterval(refreshLoginNetworks, 8000);
}

/* ---------- First sign-in: finding the network code with visible timing and stage feedback ---------- */
function loginNetworkHasOptions(b) {
  b = b || S.boot || {};
  return (b.network_catalog || []).some((n) => networkAvailable(n));
}

function netWaitActive(b) {
  b = b || S.boot || {};
  // Does not rely on S.view: the sign-in template is built before S.view is assigned, and forceRelogin calling renderLogin directly can leave a stale view behind.
  // The status bar is emitted only by the sign-in template; the timer starts only on sign-in render or dropdown refresh, and each tick re-checks that the DOM node exists.
  return isPublicEdition(b) && !loginNetworkHasOptions(b);
}

function netWaitStage(b) {
  b = b || S.boot || {};
  const relay = b.relay || {};
  if (relay.enabled && !relay.connected) {
    const host = relay.host || 'broker.emqx.io';
    const port = relay.port || 1883;
    return S.lang === 'en'
      ? { stage: `Connecting to public relay ${host}:${port}…`, hint: 'The node is trying to reach the public rendezvous relay. This can take a while on a restricted network.' }
      : { stage: `Connecting to the public relay ${host}:${port}…`, hint: 'The node is connecting to the public rendezvous relay; on restricted networks this can take a while.' };
  }
  if (b.network_waiting || (b.network_id && b.network_ready !== true)) {
    return S.lang === 'en'
      ? { stage: 'Syncing chain blocks with the admin node…', hint: 'Network code found. Waiting for the administrator node to sync the chain before sign-in.' }
      : { stage: 'Syncing blocks with the administrator node…', hint: 'Network code found; waiting for the administrator node to sync chain data, after which you can sign in.' };
  }
  return S.lang === 'en'
    ? { stage: 'Searching LAN and public networks…', hint: 'Looking for nearby nodes and public rendezvous. You can also enter the network code manually.' }
    : { stage: 'Searching LAN and public networks…', hint: 'Looking for nearby nodes and public rendezvous points; you can also enter the network code manually.' };
}

function fmtWaitElapsed(ms) {
  let s = Math.max(0, Math.floor(ms / 1000));
  const h = Math.floor(s / 3600); s -= h * 3600;
  const m = Math.floor(s / 60); const sec = s - m * 60;
  const p = (n) => String(n).padStart(2, '0');
  return h ? `${h}:${p(m)}:${p(sec)}` : `${p(m)}:${p(sec)}`;
}

function tickNetWait() {
  const bar = document.getElementById('net-wait-bar');
  if (!bar) return;
  const st = netWaitStage(S.boot || {});
  const stageEl = document.getElementById('net-wait-stage');
  const hintEl = document.getElementById('net-wait-hint');
  const timeEl = document.getElementById('net-wait-elapsed');
  if (stageEl) stageEl.textContent = st.stage;
  if (hintEl) hintEl.textContent = st.hint;
  if (timeEl) timeEl.textContent = fmtWaitElapsed(Date.now() - (S.netWaitStart || Date.now()));
}

function startNetWaitTimer() {
  if (S.netWaitTimer) return;
  S.netWaitTimer = setInterval(tickNetWait, 1000);
  tickNetWait();
}

function stopNetWaitTimer() {
  if (S.netWaitTimer) { clearInterval(S.netWaitTimer); S.netWaitTimer = null; }
}

/* Re-checked after every renderLogin rebuild: start the timer when a wait is needed, otherwise stop and reset it */
function syncNetWaitTimer() {
  if (netWaitActive(S.boot)) {
    if (!S.netWaitStart) S.netWaitStart = Date.now();
    startNetWaitTimer();
    tickNetWait();
  } else {
    S.netWaitStart = 0;
    stopNetWaitTimer();
  }
}

/* Refresh status-bar visibility incrementally after an async network dropdown refresh (no form rebuild, so typing is not interrupted) */
function syncNetWaitBar() {
  const bar = document.getElementById('net-wait-bar');
  if (!bar) return;
  if (netWaitActive(S.boot)) {
    bar.style.display = '';
    if (!S.netWaitStart) S.netWaitStart = Date.now();
    startNetWaitTimer();
    tickNetWait();
  } else {
    bar.style.display = 'none';
    S.netWaitStart = 0;
    stopNetWaitTimer();
  }
}

function openLoginManualNetwork() {
  const b = S.boot || {};
  if (b.admin_initialized || b.network_waiting) {
    toast(S.lang === 'en' ? 'This device already has an administrator or has joined a network' : 'This device already has an administrator or has joined a network', 'err');
    return;
  }
  showModal(`
    <h2>${S.lang === 'en' ? 'Enter network code' : 'Enter the network code manually'}</h2>
    <div class="notice" style="margin:10px 0 14px"><span>⚠</span><div>${S.lang === 'en'
      ? 'Copy the system network code (CC-XXXXXXXX) from the administrator device. This device will join the same network and sync through the public rendezvous.'
      : 'Copy the system network code (CC-XXXXXXXX) from the administrator device. This device joins the same network and syncs on-chain data through the public rendezvous automatically.'}</div></div>
    <label class="field"><span>${S.lang === 'en' ? 'System network code' : 'System network code'}</span>
      <input class="input mono" id="login-manual-code" placeholder="CC-XXXXXXXX" autocomplete="off" spellcheck="false"></label>
    <div class="row"><button class="btn" onclick="hideModal()">${S.lang === 'en' ? 'Cancel' : 'Cancel'}</button>
      <div class="spacer"></div><button class="btn primary" onclick="doLoginManualNetwork()">${S.lang === 'en' ? 'Join network' : 'Join network'}</button></div>
  `);
  setTimeout(() => { const el = document.getElementById('login-manual-code'); if (el) el.focus(); }, 50);
}

async function doLoginManualNetwork() {
  const code = normalizeInputNetworkCode((document.getElementById('login-manual-code')?.value || '').trim());
  if (!code) return toast(S.lang === 'en' ? 'Enter the system network code' : 'Enter the system network code', 'err');
  try {
    const r = await api('/api/network/join', { body: { code } });
    hideModal();
    S.boot = await api('/api/bootstrap');
    renderLogin();
    toast(S.lang === 'en' ? `Joined network ${r.network_id}; waiting for the admin node`
      : `Joined network ${r.network_id}; waiting for the admin node to sync`, 'ok');
  } catch (e) { toast(e.message, 'err'); }
}

function renderLogin() {
  const b = S.boot || {};
  const publicEdition = isPublicEdition(b);
  const oldUid = (document.getElementById('login-uid') || {}).value || '';
  const oldPw = (document.getElementById('login-pw') || {}).value || '';
  const certs = b.certs || [];
  const inner = `
    ${certs.length === 0 && b.needs_admin_init !== false && tx('login.certMissing') ? `
      <div class="notice">
        <span>⚠</span>
        <div>${esc(tx('login.certMissing'))}
          <div class="row" style="margin-top:9px">
            <button class="btn small" onclick="go('import')">${esc(tx('tab.import', 'Import certificate'))}</button>
            <button class="btn small ghost" onclick="go('register')">${esc(tx('tab.register', 'Register'))}</button>
          </div>
        </div>
      </div>` : ''}
    <form onsubmit="event.preventDefault();doLogin()">
    <label class="field"><span>${esc(tx('login.uidLabel'))}</span>
      <input class="input" id="login-uid" name="cc-uid" autocomplete="off" autocapitalize="off"
        spellcheck="false" placeholder="${esc(tx('login.uidPlaceholder'))}" value="">
    </label>
    <label class="field">${tx('login.pwLabel') ? `<span>${esc(tx('login.pwLabel'))}</span>` : ''}
      <input class="input" id="login-pw" name="cc-pw" autocomplete="off" type="password"
        placeholder="${esc(tx('login.pwPlaceholder'))}">
    </label>
    ${publicEdition ? `<label class="field"><span>${S.lang === 'en' ? 'Network' : 'Network'}</span>
      <select class="select" id="login-network" onchange="selectLoginNetwork(this)">
        <option value="">${S.lang === 'en' ? 'Please select' : 'Please select'}</option>
        ${networkOptionsHtml(b)}
      </select></label>` : ''}
    ${publicEdition && netWaitActive(b) ? `
      <div class="net-wait" id="net-wait-bar">
        <span class="net-wait-spin" aria-hidden="true"></span>
        <div class="net-wait-body">
          <div class="net-wait-line">
            <span id="net-wait-stage">${S.lang === 'en' ? 'Searching LAN and public networks…' : 'Searching LAN and public networks…'}</span>
            <span class="net-wait-time" id="net-wait-elapsed">00:00</span>
          </div>
          <div class="net-wait-hint" id="net-wait-hint">${S.lang === 'en' ? 'Looking for nearby nodes and public rendezvous. You can also enter the network code manually.' : 'Looking for nearby nodes and public rendezvous points; you can also enter the network code manually.'}</div>
          <button type="button" class="btn small ghost" onclick="openLoginManualNetwork()">${S.lang === 'en' ? 'Enter network code manually' : 'Enter the network code manually'}</button>
        </div>
      </div>` : ''}
    <button class="btn primary block" type="submit">${esc(tx('login.submit', 'Enter chat'))}</button>
    </form>
    <div class="row" style="margin-top:12px;justify-content:space-between">
      <a class="hint" style="cursor:pointer;color:var(--acc)" onclick="go('import')">${esc(tx('login.importEntry'))}</a>
      <a class="hint" style="cursor:pointer" onclick="go('register')">${esc(tx('login.registerEntry'))}</a>
    </div>
    ${b.needs_mainnet ? `
      <div class="notice">
        <span>⚠</span>
        <div>${S.lang === 'en'
          ? 'The mainnet descriptor mainnet.json is missing, so this device cannot join the mainnet yet. Use a complete installer or place the descriptor in the data directory.'
          : 'The mainnet description mainnet.json is missing, so this device cannot join the mainnet yet. Use a complete installer or place the description in the data directory.'}
        </div>
      </div>` : ''}
    ${b.no_rejoin && b.no_rejoin.enabled ? `
      <div class="notice">
        <span>⚠</span>
        <div>${S.lang === 'en'
          ? 'This device was self-destructed, so automatic re-join is blocked: the old chain will not be synced back. Re-join the mainnet explicitly if you want to return.'
          : 'This device has self-destructed and automatic re-joining is disabled, so the old chain will not sync back. Tap the button below if you want to join again.'}
          <div class="row" style="margin-top:9px">
            <button class="btn small" onclick="rejoinMainnet()">${S.lang === 'en' ? 'Re-join mainnet' : 'Re-join mainnet'}</button>
          </div>
        </div>
      </div>` : ''}
    ${b.network_waiting && !publicEdition ? `
      <div class="divider"></div>
      <div class="notice">
        <span>⚠</span><div>${S.lang === 'en'
          ? `Joined network ${esc(b.network_id || '')}. Waiting for synchronization before registration or sign-in.`
          : `Joined network ${esc(b.network_id || '')}. You can register or sign in once syncing finishes.`}</div>
      </div>` : (!publicEdition && !adminInitialized(b) ? `
      <div class="divider"></div>
      <div class="hint" style="margin-bottom:8px">${esc(txTpl('login.adminHint',
        'First deployment: the system creates a unique administrator identity; no further administrators can be added later.', {}))}</div>
      <button class="btn ghost block" onclick="typeof openAdminInit==='function'&&openAdminInit()">${esc(tx('login.adminBtn', 'Initialize administrator'))}</button>
      <button class="btn ghost block" style="margin-top:8px" onclick="openJoinNetwork()">Join an existing network (enter the code)</button>` : '')}
  `;
  $app().innerHTML = authShell(inner, 'login');
  S.view = 'login';
  if (oldUid) document.getElementById('login-uid').value = oldUid;
  if (oldPw) document.getElementById('login-pw').value = oldPw;
  if (isClientEdition(b)) startLoginNetPoll();
  syncNetWaitTimer();
  maybeOnboard();
}

/* First-run onboarding: shown once when this device has no certificate and the chain has no users yet */
function maybeOnboard() {
  const b = S.boot || {};
  const certs = b.certs || [];
  const publicEdition = isPublicEdition(b);
  const canInitAdmin = !publicEdition && b.can_init_admin !== false;
  let seen = false;
  try { seen = localStorage.getItem('cc.onboarded') === '1'; } catch (e) {}
  try {
    if (new URLSearchParams(location.search).get('onboarded') === '1') seen = true;
  } catch (e) {}
  if (seen || certs.length || (b.needs_admin_init === false && !canInitAdmin)) return;
  const emptyChain = canInitAdmin ? true : (typeof b.needs_admin_init === 'boolean'
    ? b.needs_admin_init
    : ((b.height || 0) === 0 && !b.admin_initialized));
  const step = (n, title, desc, btn, action) => `
    <div class="onboard-step">
      <div class="onboard-num">${n}</div>
      <div style="flex:1">
        <div style="font-size:13.5px;color:var(--txt);margin-bottom:4px">${title}</div>
        <div class="hint" style="line-height:1.75">${desc}</div>
      </div>
      ${btn ? `<button class="btn small ${action === 'go(\'register\')' ? 'primary' : 'ghost'}" onclick="${action}">${btn}</button>` : ''}
    </div>`;
  showModal(`
    <h2>${esc(tx('onboard.title'))}</h2>
    <div class="hint" style="margin:8px 0 14px;line-height:1.8">${esc(tx('onboard.intro'))}</div>
    ${emptyChain && canInitAdmin ? step(1, 'Set up an administrator or register directly', 'On a first deployment you can create the administrator. If a computer or phone already has one, use \"Join an existing network\" below instead of creating another.', 'Initialize administrator', 'hideModal();typeof openAdminInit===\'function\'&&openAdminInit()') : ''}
    ${emptyChain && canInitAdmin ? `<div class="row" style="margin:-6px 0 12px 46px"><button class="btn small ghost" onclick="hideModal();openJoinNetwork()">Join an existing network (enter the code)</button></div>` : ''}
    ${emptyChain ? step(canInitAdmin ? 2 : 1, 'Register a regular account', publicEdition
      ? 'Pick a network on the sign-in page first, then register. One ID supports up to three passphrases, each opening its own view.'
      : 'One ID supports at most three passphrases: the primary opens the normal view, the second a fresh decoy view, and the third wipes the device on sign-in.', 'Register account', "go('register')") : ''}
    ${step(emptyChain ? (canInitAdmin ? 3 : 2) : 1, 'Save the .ccert certificate', 'After registering, a save wizard lets you pick a folder for the .ccert certificate. It is your identity file; if it is lost you can only register again.', '', '')}
    ${step(emptyChain ? (canInitAdmin ? 4 : 3) : 2, 'Sign in directly next time', 'Import the certificate, then pick an ID and any passphrase to enter. The certificate stays on this device and is never uploaded.', 'Import certificate', "go('import')")}
    <div class="row" style="margin-top:16px">
      <div class="spacer"></div>
      <button class="btn ghost" onclick="onboardDone()">Got it, start using it</button>
    </div>
  `);
  S.onboarding = true;
}

function onboardDone() {
  try { localStorage.setItem('cc.onboarded', '1'); } catch (e) {}
  try {
    const b = window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.setOnboarded;
    if (b) b.postMessage({ done: true });
  } catch (e) {}
  hideModal();
}


function openJoinNetwork() {
  const b = S.boot || {};
  if (b.admin_initialized || b.network_waiting) { toast('This device already has an administrator or has joined a network', 'err'); return; }
  showModal(`
    <h2>Join an existing network</h2>
    <div class="notice" style="margin:10px 0 14px"><span>⚠</span><div>First copy the "system network code" from the existing administrator's computer or phone console. After joining, this device does not create a second administrator and syncs on-chain data through the public rendezvous.</div></div>
    <label class="field"><span>System network code</span>
      <input class="input mono" id="join-code" placeholder="CC-XXXXXXXX" autocomplete="off" spellcheck="false"></label>
    <div class="hint" style="margin:8px 0 14px">Nodes discover each other through a public rendezvous, so they no longer have to share a LAN; when the rendezvous is unreachable, LAN discovery still runs automatically.</div>
    <div class="row"><button class="btn" onclick="hideModal()">Cancel</button>
      <div class="spacer"></div><button class="btn primary" onclick="doJoinNetwork()">Join network</button></div>
  `);
  setTimeout(() => { const el = document.getElementById('join-code'); if (el) el.focus(); }, 50);
}

async function doJoinNetwork() {
  try {
    const code = (document.getElementById('join-code')?.value || '').trim();
    if (!code) return toast('Enter the system network code', 'err');
    const r = await api('/api/network/join', { body: { code } });
    hideModal();
    S.boot = await api('/api/bootstrap');
    renderLogin();
    toast(S.lang === 'en' ? `Joined network ${r.network_id}; waiting for the admin node`
      : `Joined network ${r.network_id}; waiting for the admin node to sync`, 'ok');
  } catch (e) { toast(e.message, 'err'); }
}

async function selectLoginNetwork(el) {
  if (el) el.dataset.touched = '1';
  const code = String((el && el.value) || '').trim();
  if (!code) return;
  const prev = String((S.boot && S.boot.network_id) || '');
  if (code === prev) return;
  if (el) el.disabled = true;
  try {
    await api('/api/network/join', { body: { code } });
    S.boot = await api('/api/bootstrap');
    renderLogin();
    toast(S.lang === 'en'
      ? `Selected network ${maskNetworkCode(code)}`
      : `Network selected: ${maskNetworkCode(code)}`, 'ok');
  } catch (e) {
    toast(e.message, 'err');
    if (el) { el.disabled = false; el.value = prev; }
  }
}

/* After a self-destruct, "no automatic re-join": the user must tap explicitly to join again from the mainnet description */
async function rejoinMainnet() {
  try {
    const r = await api('/api/network/rejoin', { body: {} });
    S.boot = await api('/api/bootstrap');
    renderLogin();
    toast(S.lang === 'en'
      ? `Re-joined mainnet ${r.network_id}; waiting for the admin node to sync`
      : `Re-joined mainnet ${r.network_id}; waiting for the admin node to sync`, 'ok');
  } catch (e) { toast(e.message, 'err'); }
}


function normalizeInputNetworkCode(code) {
  let value = String(code || '').trim().toUpperCase();
  if (value && !value.startsWith('CC-')) value = 'CC-' + value;
  return value;
}

async function waitNetworkReady(rounds = 20) {
  let relayDown = false;
  for (let i = 0; i < rounds && !(S.boot && S.boot.network_ready); i++) {
    const relay = (S.boot && S.boot.relay) || {};
    relayDown = !!relay.enabled && !relay.connected;
    toast(S.lang === 'en' ? 'Waiting for network sync...' : 'Waiting for the network to sync...', 'ok');
    await new Promise(r => setTimeout(r, 3000));
    S.boot = await api('/api/bootstrap');
  }
  if (!(S.boot && S.boot.network_ready)) {
    const relay = (S.boot && S.boot.relay) || {};
    if (relay.enabled && !relay.connected) {
      throw new Error(S.lang === 'en'
        ? 'Public relay is offline: check that this network can reach ' + (relay.host || 'broker.emqx.io') + ':' + (relay.port || 1883)
        : 'Public relay not connected: check whether this device can reach ' + (relay.host || 'broker.emqx.io') + ':' + (relay.port || 1883));
    }
    throw new Error(S.lang === 'en'
      ? 'The network is not synced yet. Wait for the admin node or choose another network.'
      : 'The network has not synced yet; wait until the administrator node is online and retry, or pick another network');
  }
}

async function joinLoginNetworkAndSync() {
  const b0 = S.boot || {};
  // Only public clients need to pick a network and wait for sync; the admin node is the network authority and must not go through this join wait.
  if (!isClientEdition(b0)) return;
  const el = document.getElementById('login-network');
  let code = normalizeInputNetworkCode((el && el.value) || '');
  if (!code) code = String(b0.network_id || '');
  let joined = false;
  if (code && code !== String(b0.network_id || '')) {
    await api('/api/network/join', { body: { code } });
    S.boot = await api('/api/bootstrap');
    joined = true;
  }
  // Wait for chain sync only when this run actually joined a new network; existing users of the current network sign in directly,
  // so sign-in is not blocked by up to 60s of waiting during chain-sync or snapshot storms; polling keeps refreshing the state after entering chat.
  if (joined) await waitNetworkReady(20);
}

async function doLogin() {
  const uid = (document.getElementById('login-uid').value || '').trim();
  const pw = document.getElementById('login-pw').value;
  if (!uid || !pw) return toast('Enter the user ID and passphrase', 'err');
  try {
    await joinLoginNetworkAndSync();
    const b = S.boot || {};
    const hasCert = (b.certs || []).some(c => c.user_id === uid) || b.needs_admin_init === false;
    if (b.settings && b.settings.require_cert && !hasCert) {
      toast('No certificate found for that ID; import the certificate first', 'err');
      go('import');
      return;
    }
    const r = await api('/api/login', { body: { user_id: uid, password: pw } });
    if (r.self_destructed) {
      toast(r.message, 'err');
      S.boot = await api('/api/bootstrap');
      renderLogin();
      return;
    }
    S.token = r.token; S.me = r.state;
    S.view = r.role === 'admin' && !r.state.slot ? 'admin' : 'chat';
    touchActive();
    if (r.recovered) toast('No local data; recovered from neighbour shards', 'ok');
    if (r.chain_restored) toast('Restored the local chain and friend data from the certificate', 'ok');
    S.view = r.role === 'admin' ? 'admin' : 'chat';
    render();
    if (S.view === 'chat') startChatPoll(); else if (typeof startAdminPoll === 'function') startAdminPoll();
  } catch (e) {
    const netErr = e instanceof TypeError
      || /load failed|failed to fetch|networkerror|network request failed/i.test(String(e && e.message));
    toast(netErr
      ? (S.lang === 'en'
        ? 'Cannot reach the local node. Please make sure ChainChat is running and click Sign in again.'
        : 'Cannot reach the local node; make sure ChainChat is running and tap sign-in again.')
      : (e.message || (S.lang === 'en' ? 'Sign in failed' : 'Sign-in failed')), 'err');
  }
}

/* Fetch the whole encrypted binary certificate bundle from the backend (passphrase slot 1); no plaintext ever reaches the UI */
async function fetchCertBundle(slot1Password) {
  const r = await api('/api/cert/export', { body: { password: slot1Password || '' } });
  return { bundle: r.bundle, filename: r.filename };
}

function renderRegister() {
  const b = S.boot || {};
  const maxPw = Math.min(3, Math.max(1, (b.settings || {}).max_passwords || 3));
  let slots = '';
  for (let i = 1; i <= maxPw; i++) {
    const label = tx('register.slot' + i, '');
    slots += `<label class="field">${label ? `<span>${esc(label)}</span>` : ''}
      <input class="input reg-pw" data-slot="${i}" type="password" autocomplete="off"
        placeholder="At least 8 characters, with letters and digits${i === 1 ? ' (required)' : ' (optional)'}"></label>`;
  }
  const inner = `
    ${tx('register.notice') ? `<div class="notice"><span>⚠</span><div>${esc(tx('register.notice'))}</div></div>` : ''}
    <label class="field"><span>${esc(tx('register.uidLabel'))}</span>
      <input class="input" id="reg-uid" placeholder="${esc(tx('register.uidPlaceholder'))}"></label>
    <label class="field"><span>${esc(tx('register.nickLabel'))}</span>
      <input class="input" id="reg-nick" placeholder="${esc(tx('register.nickPlaceholder'))}"></label>
    ${isPublicEdition(b) ? `<label class="field"><span>${S.lang === 'en' ? 'Network' : 'Network'}</span>
      <select class="select" id="reg-network">
        <option value="">${loginNetworkPlaceholder()}</option>
        ${networkOptionsHtml(b)}
      </select></label>
      <label class="field"><span>${S.lang === 'en' ? 'Or enter network code' : 'Or enter the network code manually'}</span>
        <input class="input" id="reg-network-manual" autocomplete="off" placeholder="CC-XXXXXXXX"></label>` : ''}
    ${slots}
    <button class="btn primary block" onclick="doRegister()">${esc(tx('register.submit', 'Create identity and download certificate'))}</button>
    ${tx('register.pwHint') ? `<div class="auth-foot">${esc(txTpl('register.pwHint',
      'Up to {max} passphrases (each slot must use a different passphrase)', { max: maxPw }))}</div>` : ''}
  `;
  $app().innerHTML = authShell(inner, 'register');
  S.view = 'register';
}

async function doRegister() {
  try {
    const b0 = S.boot || {};
    if (isPublicEdition(b0)) {
      const netEl = document.getElementById('reg-network');
      const manualEl = document.getElementById('reg-network-manual');
      let code = normalizeInputNetworkCode((manualEl && manualEl.value) || '');
      if (!code) code = normalizeInputNetworkCode((netEl && netEl.value) || '');
      if (!code) return toast(S.lang === 'en' ? 'Select an available network or enter its code' : 'Pick an available network or enter its code', 'err');
      if (code !== String(b0.network_id || '')) {
        await api('/api/network/join', { body: { code } });
        S.boot = await api('/api/bootstrap');
      }
      // Right after joining, the chain is still syncing; give the administrator node a moment instead of failing immediately.
      await waitNetworkReady(20);
    }
    const uid = (document.getElementById('reg-uid').value || '').trim();
    const nick = (document.getElementById('reg-nick').value || '').trim() || uid;
    if (!/^[A-Za-z0-9_\-]{3,24}$/.test(uid)) return toast('Invalid user ID format', 'err');
    const pws = [...document.querySelectorAll('.reg-pw')];
    const passwords = [];
    pws.forEach((el, i) => {
      const v = el.value;
      if (i === 0 && v.length < 8) return;
      if (v.length === 0) return;
      const pwErr = passphraseStrengthError(v);
      if (pwErr) throw new Error(S.lang === 'en' ? `Passphrase ${i + 1}: ${pwErr}` : `Passphrase${i + 1}:${pwErr}`);
      passwords.push({ slot: i + 1, password: v, label: ['Primary passphrase', 'Second passphrase', 'Third passphrase'][i] });
    });
    if (passwords.length === 0) return toast('Enter at least the first passphrase', 'err');
    if (new Set(passwords.map(x => x.password)).size !== passwords.length) {
      return toast('Passphrases must differ: each slot has to use a different passphrase', 'err');
    }
    const r = await api('/api/register', { body: { user_id: uid, passwords, profile: { nickname: nick } } });
    S.token = r.token; S.me = r.state;
    S.certSlot1Pw = (passwords[0] && passwords[0].password) || '';
    touchActive();
    await new Promise((resolve) => showCertWizard(r.cert, resolve));
    S.boot = await api('/api/bootstrap');
    go('chat');
    startChatPoll();
  } catch (e) { toast(e.message, 'err'); }
}

function renderImport() {
  S.certBundleB64 = '';
  const inner = `
    ${tx('import.notice') ? `<div class="notice"><span>⚠</span><div>${esc(tx('import.notice'))}</div></div>` : ''}
    <div class="field"><span>${esc(tx('import.fileLabel'))}</span>
      <div class="file-pick" id="cert-pick">
        <input type="file" id="cert-file" accept=".ccert">
        <span class="file-pick-ico">+</span>
        <span class="file-pick-txt" id="cert-file-name">${esc(tx('import.filePick', 'Choose a .ccert certificate file'))}</span>
      </div>
    </div>
    <label class="field"><span>${esc(tx('import.passwordLabel', 'Passphrase slot 1'))}</span>
      <input class="input" id="cert-pw" type="password" autocomplete="off"
        placeholder="${esc(tx('import.passwordPlaceholder', 'Enter the passphrase for passphrase slot 1 of this certificate'))}"></label>
    <button class="btn primary block" style="margin-top:14px" onclick="doImportCert()">${esc(tx('import.submit', 'Import and return to sign-in'))}</button>
    <div class="row" style="margin-top:10px"><div class="spacer"></div>
      <a class="hint" style="cursor:pointer" onclick="go('backupimport')">Import a state backup (.ccbak)</a>
      <a class="hint" style="cursor:pointer" onclick="go('login')">← Back to sign-in</a></div>
  `;
  $app().innerHTML = authShell(inner, 'import');
  S.view = 'import';
  const certInput = document.getElementById('cert-file');
  const certPick = document.getElementById('cert-pick');
  const certName = document.getElementById('cert-file-name');
  const onFile = (f) => {
    if (!f) return;
    if (certName) certName.textContent = f.name;
    const rd = new FileReader();
    rd.onload = () => { S.certBundleB64 = b64FromBuf(rd.result); };
    rd.onerror = () => toast('Could not read the certificate; please choose the file again', 'err');
    rd.readAsArrayBuffer(f);
  };
  certInput.onchange = (e) => onFile(e.target.files[0]);
  /* Android WebView native file picker callback: the native layer reads the file and returns base64, avoiding content:// URIs that WebView cannot read */
  window.ccCertPicked = (name, content) => {
    if (!content) { toast('Could not read the certificate; please choose the file again', 'err'); return; }
    S.certBundleB64 = String(content);
    if (certName) certName.textContent = name || 'Certificate selected';
  };
  if (window.CCAndroid && window.CCAndroid.pickCert) {
    certInput.style.display = 'none';
    certPick.style.cursor = 'pointer';
    certPick.onclick = () => window.CCAndroid.pickCert();
  }
}

async function doImportCert() {
  const btn = document.querySelector('button[onclick="doImportCert()"]');
  const originalLabel = btn ? btn.textContent : '';
  if (btn) {
    btn.disabled = true;
    btn.textContent = S.lang === 'en' ? 'Importing…' : 'Importing…';
  }
  try {
    if (!S.certBundleB64) { toast('Select a certificate file', 'err'); return; }
    const pw = (document.getElementById('cert-pw').value || '').trim();
    if (!pw) { toast('Enter passphrase slot 1', 'err'); return; }
    const r = await api('/api/cert/import', { body: { bundle: S.certBundleB64, password: pw } });
    toast(`Certificate imported: ${r.user_id}`, 'ok');
    S.certBundleB64 = '';
    // After a successful import we return to the sign-in page right away instead of waiting for a full bootstrap sync (which can take tens of seconds on a weak network).
    // Do a minimal optimistic update first so the sign-in page does not briefly show "no certificate"; then refresh S.boot silently in the background
    // and re-render if we are still on the sign-in page when it finishes (renderLogin keeps the typed ID and passphrase).
    if (S.boot && Array.isArray(S.boot.certs) &&
        !S.boot.certs.some((c) => c && c.user_id === r.user_id)) {
      S.boot.certs = S.boot.certs.concat([{ user_id: r.user_id, role: 'user', slots: r.slots }]);
    }
    go('login');
    api('/api/bootstrap').then((b) => {
      S.boot = b;
      if (S.view === 'login') renderLogin();
    }).catch(() => {});
  } catch (e) {
    toast(e.message, 'err');
  } finally {
    // The success path calls go('login') and destroys the old button; restore it only while the button is still in the DOM (the failure stayed on this page), so the user can retry.
    if (btn && btn.isConnected) {
      btn.disabled = false;
      btn.textContent = originalLabel;
    }
  }
}

function renderBackupImport() {
  S.backupBundleB64 = '';
  const inner = `
    <div class="notice"><span>⚠</span><div>A state backup contains the identity certificate, the chain snapshot and this device's chat state. After importing, sign in with the matching account and the chat history is written back to this device. It cannot be opened if the backup passphrase is wrong or the file is damaged.</div></div>
    <div class="field"><span>Backup file (.ccbak)</span>
      <div class="file-pick" id="backup-pick">
        <input type="file" id="backup-file" accept=".ccbak,application/octet-stream">
        <span class="file-pick-ico">+</span>
        <span class="file-pick-txt" id="backup-file-name">Choose a .ccbak state backup file</span>
      </div>
    </div>
    <label class="field"><span>Backup passphrase</span>
      <input class="input" id="backup-pw" type="password" autocomplete="off"
        placeholder="The backup passphrase set when the backup was exported"></label>
    <button class="btn primary block" style="margin-top:14px" onclick="doImportBackup()">Decrypt and import backup</button>
    <div class="row" style="margin-top:10px"><div class="spacer"></div>
      <a class="hint" style="cursor:pointer" onclick="go('import')">← Import certificate</a>
      <a class="hint" style="cursor:pointer" onclick="go('login')">Back to sign-in</a></div>
  `;
  $app().innerHTML = authShell(inner, 'import');
  S.view = 'backupimport';
  const fileInput = document.getElementById('backup-file');
  const pick = document.getElementById('backup-pick');
  const name = document.getElementById('backup-file-name');
  const onFile = (f) => {
    if (!f) return;
    if (name) name.textContent = f.name;
    const rd = new FileReader();
    rd.onload = () => { S.backupBundleB64 = b64FromBuf(rd.result); };
    rd.onerror = () => toast('Could not read the backup; please choose the file again', 'err');
    rd.readAsArrayBuffer(f);
  };
  fileInput.onchange = (e) => onFile(e.target.files[0]);
  window.ccCertPicked = (fname, content) => {
    if (!content) { toast('Could not read the backup; please choose the file again', 'err'); return; }
    S.backupBundleB64 = String(content);
    if (name) name.textContent = fname || 'Backup selected';
  };
  if (window.CCAndroid && window.CCAndroid.pickCert) {
    fileInput.style.display = 'none';
    pick.style.cursor = 'pointer';
    pick.onclick = () => window.CCAndroid.pickCert();
  }
}

async function doImportBackup() {
  try {
    if (!S.backupBundleB64) return toast('Select a backup file', 'err');
    const pw = (document.getElementById('backup-pw').value || '').trim();
    if (!pw) return toast('Enter the backup passphrase', 'err');
    const r = await api('/api/backup/import', { body: { bundle: S.backupBundleB64, password: pw } });
    toast(`Backup imported: ${r.user_id} (${r.messages} conversations, chain height ${r.height}). Sign in with the matching account`, 'ok');
    S.backupBundleB64 = '';
    S.boot = await api('/api/bootstrap');
    go('login');
  } catch (e) { toast(e.message, 'err'); }
}

/* ================= Chat screen ================= */
function me() { return S.me || {}; }
function settings() {
  // After sign-in always trust the on-chain parameters returned by /api/me; S.boot may still hold the snapshot from sign-in.
  if (S.me && S.me.settings && Object.keys(S.me.settings).length) return S.me.settings;
  return (S.boot && S.boot.settings) || {};
}

function coinLabel(name) { return S.lang === 'en' ? 'Coins' : (name || 'Coins'); }

function quickBtn(label, fn, cls = '') {
  return `<button class="tool-btn ${cls}" onclick="${fn}">${label}</button>`;
}

function renderChat() {
  if (!S.me) return renderLogin();
  const m = me();
  const lv = m.level || { level: 1, cur: 0, need: 100, percent: 0 };
  const coinName = coinLabel(m.coin_name);
  const side = `
  <div class="sidebar">
    <div class="me-card">
      <div class="avatar">${esc((m.profile || {}).avatar || '◈')}</div>
      <div class="me-meta">
        <div class="me-name">${esc((m.profile || {}).nickname || m.user_id)}
          <span class="tag acc">Lv ${lv.level}</span></div>
        <div class="me-sub"><span>ID ${esc(m.user_id)}</span>
          <span>· ${dur(m.online_seconds)}</span></div>
        <div class="lvbar"><i style="width:${lv.percent}%"></i></div>
        <div class="stat-pills">
          <span class="tag">${m.exp ?? 0} EXP</span>
          <span class="tag warn">${m.coins ?? 0} ${esc(coinName)}</span>
          ${m.role === 'admin' ? `<span class="tag acc">${S.lang === 'en' ? 'Admin' : 'Administrator'}</span>` : ''}
        </div>
      </div>
    </div>
    <div class="row wrap" style="gap:6px">
      ${quickBtn('Settings', "go('settings')")}
      ${quickBtn('Network hub', "openNetworkCenter()")}
      ${(m.settings || {}).allow_coins ? quickBtn(coinName, "openCoinCenter()") : ''}
      ${m.role === 'admin' ? quickBtn('Console', "go('admin');typeof startAdminPoll==='function'&&startAdminPoll()") : ''}
      ${quickBtn('Sign out', 'doLogout()')}
    </div>
    <div class="side-panel">
      <div class="side-tabs">
        ${['convs|Conversations', 'friends|Friends', 'groups|Groups', 'online|Online'].map(t => {
          const [k, n] = t.split('|');
          const count = k === 'convs' ? totalUnread()
            : (k === 'friends' ? pendingReqCount() : 0);
          return `<button class="${S.tab === k ? 'on' : ''}" onclick="switchTab('${k}')">${n}${count ? `<span class="unread-badge">${count > 99 ? '99+' : count}</span>` : ''}</button>`;
        }).join('')}
      </div>
      <div class="side-search"><input class="input" id="side-q" placeholder="Search user ID / nickname" oninput="renderSideList()"></div>
      <div class="side-list" id="side-list"></div>
    </div>
  </div>`;
  const main = renderChatMain();
  $app().innerHTML = `<div class="chat-shell ${S.conv ? 'has-conv' : ''}">${side}${main}</div>`;
  updateUnreadTitle();
  renderSideList();
}

function switchTab(tab) {
  S.tab = tab;
  renderChat();
}

function conversationUnread(userId) {
  const m = me() || {};
  const convs = m.convs || [];
  return convs.reduce((sum, c) => {
    const key = String(c.conv || '');
    return sum + ((key === userId || key.endsWith(':' + userId)) ? Number(c.unread || 0) : 0);
  }, 0);
}

function totalUnread() {
  return (me()?.convs || []).reduce((sum, c) => sum + Number(c.unread || 0), 0);
}

function unreadMap(m) {
  const out = {};
  (m && m.convs || []).forEach((c) => {
    const key = String(c.conv || '');
    if (key) out[key] = Number(c.unread || 0);
  });
  return out;
}

function appVisible() {
  return !document.hidden && document.visibilityState !== 'hidden' && document.hasFocus();
}

function notifyNewUnread(prev, m) {
  const before = prev || {};
  const curr = unreadMap(m);
  const changed = Object.keys(curr).filter((k) => curr[k] > Number(before[k] || 0))
    .filter((k) => !(appVisible() && String(k) === String(S.conv || '')));
  if (!changed.length) return;
  const totalNew = changed.reduce((sum, k) => sum + (curr[k] - Number(before[k] || 0)), 0);
  if (!totalNew) return;
  const labelOf = (key) => {
    if (key.startsWith('g')) {
      const g = (m && m.groups || []).find((x) => String(x.gid || x.id || '') === key);
      return (g && (g.name || g.title)) || key;
    }
    const f = (m && m.friends || []).find((x) => String(x.user_id || x.uid || '') === key);
    return (f && (f.nickname || f.name)) || key;
  };
  const first = labelOf(changed[0]);
  const body = changed.length === 1
    ? (S.lang === 'en' ? `New message from ${first}` : ` from ${first} new messages`)
    : (S.lang === 'en' ? `${totalNew} new messages` : `${totalNew} new messages`);
  toast(body, 'ok');
  try { if (navigator.vibrate) navigator.vibrate(120); } catch (e) {}
  try {
    if (window.CCAndroid && window.CCAndroid.notifyMessage) {
      window.CCAndroid.notifyMessage('ChainChat', body);
    }
  } catch (e) {}
  try {
    // macOS native shell: in the background the native layer posts a system notification (the foreground is ignored there)
    if (window.webkit && window.webkit.messageHandlers &&
        window.webkit.messageHandlers.notifyMessage) {
      window.webkit.messageHandlers.notifyMessage.postMessage({ title: 'ChainChat', body });
    }
  } catch (e) {}
  try {
    // Electron (Windows) / browser PWA: fall back to the Web Notification API
    if (typeof Notification !== 'undefined' && !window.CCAndroid &&
        !(window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.notifyMessage)) {
      if (Notification.permission === 'granted') {
        new Notification('ChainChat', { body });
      } else if (Notification.permission === 'default') {
        Notification.requestPermission().then((p) => {
          if (p === 'granted') new Notification('ChainChat', { body });
        }).catch(() => {});
      }
    }
  } catch (e) {}
}

function updateUnreadTitle() {
  const n = totalUnread();
  document.title = n ? `(${n > 99 ? '99+' : n}) ChainChat` : 'ChainChat';
}

function refreshUnreadBadges() {
  // On unread changes, refresh the tab badge, the title and the sidebar list in place without a full re-render,
  // so typing or an upload in progress is not interrupted.
  updateUnreadTitle();
  const total = totalUnread();
  document.querySelectorAll('.side-tabs button').forEach((btn) => {
    if (!String(btn.getAttribute('onclick') || '').includes('convs')) return;
    let badge = btn.querySelector('.unread-badge');
    if (total > 0) {
      if (!badge) {
        badge = document.createElement('span');
        badge.className = 'unread-badge';
        btn.appendChild(badge);
      }
      badge.textContent = total > 99 ? '99+' : total;
    } else if (badge) {
      badge.remove();
    }
  });
  renderSideList();
}

function unreadBadge(n) {
  n = Number(n || 0);
  return n ? `<span class="unread-badge">${n > 99 ? '99+' : n}</span>` : '';
}

function pendingReqCount() {
  const reqs = (me().requests || []);
  return reqs.filter(r => !r.accepted && !S.acceptedReqs[r.user_id]).length;
}

function checkNewFriendRequests(m) {
  const reqs = (m && m.requests) || [];
  const ids = reqs.filter(r => !r.accepted).map(r => String(r.user_id));
  const prev = S.reqSeenIds;
  S.reqSeenIds = ids;
  if (prev == null) return;                       // First sign-in should not be interrupted
  const added = reqs.filter(r => !r.accepted && !prev.includes(String(r.user_id)));
  if (!added.length) return;
  added.forEach((r) => {
    const name = r.nickname || r.user_id;
    toast(`Friend request from: ${name}`, 'ok');
    notifyDesktop('ChainChat', `Friend request from: ${name}`);
  });
}

function checkNewFriendAccepts(m) {
  const friends = (m && m.friends) || [];
  const ids = friends.map(f => String(f.user_id));
  const prev = S.friendSeenIds;
  S.friendSeenIds = ids;
  if (prev == null) return;                       // First sign-in should not be interrupted
  const added = friends.filter(f => !prev.includes(String(f.user_id))
    && !S.acceptedReqs[String(f.user_id)]);
  added.forEach((f) => {
    const name = f.nickname || f.user_id;
    toast(`Friend request accepted: ${name}`, 'ok');
    notifyDesktop('ChainChat', `Friend request accepted: ${name}`);
  });
}

// Always go through the desktop / Android / browser system notification channel.
function notifyDesktop(title, body) {
  try { if (window.CCAndroid && window.CCAndroid.notifyMessage) window.CCAndroid.notifyMessage(title, body); } catch (e) {}
  try {
    if (window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.notifyMessage) {
      window.webkit.messageHandlers.notifyMessage.postMessage({ title, body });
    }
  } catch (e) {}
  try {
    if (typeof Notification !== 'undefined' && !window.CCAndroid &&
        !(window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.notifyMessage)) {
      if (Notification.permission === 'granted') new Notification(title, { body });
      else if (Notification.permission === 'default') Notification.requestPermission();
    }
  } catch (e) {}
}

function reqBannerHtml() {
  const n = pendingReqCount();
  if (!n) return '';
  return `<div class="req-banner" onclick="switchTab('friends')">
    <span class="req-banner-dot">+</span>
    <span class="req-banner-text">Received ${n} friend requests</span>
    <span class="req-banner-go">View ›</span></div>`;
}

function renderSideList() {
  const el = document.getElementById('side-list');
  if (!el) return;
  const m = me();
  const q = (document.getElementById('side-q')?.value || '').trim().toLowerCase();
  const match = (s) => !q || String(s).toLowerCase().includes(q);

  if (S.tab === 'convs') {
    const banner = reqBannerHtml();
    const convs = (m.convs || []).filter(c => match(c.title) || match(c.conv));
    if (!convs.length) { el.innerHTML = `${banner}<div class="empty">No conversations yet<br>Start one from Friends or Online</div>`; return; }
    el.innerHTML = banner + convs.map(c => {
      const unread = Number(c.unread || 0);
      return `
      <div class="list-item ${S.conv === c.conv ? 'on' : ''}" onclick="openConv('${jsq(c.conv)}')">
        <div class="mini-avatar">${c.conv.startsWith('g') ? '#' : '◈'}</div>
        <div class="li-main">
          <div class="li-title">${esc(c.title)}${unread ? `<span class="unread-badge">${unread > 99 ? '99+' : unread}</span>` : ''}</div>
          <div class="li-sub">${esc(c.last || '')}</div>
        </div>
        <div class="hint mono">${c.ts ? tstr(c.ts).slice(6) : ''}</div>
      </div>`;
    }).join('');
    updateUnreadTitle();
    return;
  }
  if (S.tab === 'friends') {
    const friends = (m.friends || []).filter(f => match(f.user_id) || match(f.nickname));
    const reqs = (m.requests || []).filter(f => match(f.user_id));
    const blocked = (m.blocked || []).filter(f => match(f.user_id));
    const pendingReqs = reqs.filter(r => !r.accepted && !S.acceptedReqs[r.user_id]);
    const outgoing = (m.outgoing_requests || []).filter(r => !r.accepted && match(r.user_id));
    const outgoingRows = outgoing.map(r => `
        <div class="list-item" style="padding-left:20px">
          <div class="mini-avatar">…</div>
          <div class="li-main"><div class="li-title">${esc(r.nickname || r.user_id)}</div><div class="li-sub">${esc(r.user_id)} · awaiting confirmation</div></div>
          <div class="li-act" style="opacity:1"><span class="tag warn">Pending</span></div>
        </div>`).join('');
    const reqRows = reqs.map(r => {
      const accepted = !!r.accepted || !!S.acceptedReqs[r.user_id];
      const act = accepted
        ? `<span class="tag ok" style="opacity:1">${esc(tx('friends.accepted', 'Accepted'))}</span>`
        : `<button class="icon-btn" title="Accept" onclick="acceptFriend('${jsq(r.user_id)}')">✓</button>`;
      return `
        <div class="list-item" style="padding-left:20px">
          <div class="mini-avatar">+</div>
          <div class="li-main"><div class="li-title">${esc(r.nickname)}</div><div class="li-sub">${esc(r.user_id)} wants to add you</div></div>
          <div class="li-act" style="opacity:1">${act}</div>
        </div>`;
    }).join('');
    const friendRows = friends.map(f => `
        <div class="list-item">
          <div class="mini-avatar">${esc(f.avatar || '◈')}</div>
          <div class="li-main">
            <div class="li-title">${esc(f.nickname)}
              <span class="${f.online ? 'dot-on' : 'dot-off'}"></span>${unreadBadge(conversationUnread(f.user_id))}</div>
            <div class="li-sub">${esc(f.user_id)}</div>
          </div>
          <div class="li-act">
            <button class="icon-btn" title="Chat" onclick="openConv('${jsq(f.user_id)}')">💬</button>
            <button class="icon-btn" title="Block" onclick="blockUser('${jsq(f.user_id)}')">⊘</button>
            <button class="icon-btn" title="Delete" onclick="removeFriend('${jsq(f.user_id)}')">×</button>
          </div>
        </div>`).join('');
    el.innerHTML = `
      ${reqs.length ? `<div class="hint" style="padding:6px 8px 2px">${esc(tx('friends.reqTitle', 'Friend requests'))} (${pendingReqs.length})</div>${reqRows}` : ''}
      ${outgoing.length ? `<div class="hint" style="padding:6px 8px 2px">Sent (${outgoing.length})</div>${outgoingRows}` : ''}
      <div class="row" style="padding:8px"><button class="btn small block ghost" onclick="openAddFriend()">+ ${esc(tx('friends.add', 'Add friend'))}</button></div>
      <div class="hint" style="padding:6px 8px 2px">${esc(tx('friends.title', 'Friends'))} (${friends.length})</div>
      ${friends.length ? friendRows : `<div class="empty">${esc(tx('friends.empty', 'No friends yet'))}</div>`}
      ${blocked.length ? `<div class="hint" style="padding:8px 8px 2px">${esc(tx('friends.blocked', 'Blocklist'))}</div>` + blocked.map(b => `
        <div class="list-item"><div class="mini-avatar">⊘</div>
          <div class="li-main"><div class="li-title">${esc(b.nickname)}</div><div class="li-sub">${esc(b.user_id)}</div></div>
          <div class="li-act" style="opacity:1"><button class="icon-btn" title="Unblock" onclick="unblockUser('${jsq(b.user_id)}')">↺</button></div>
        </div>`).join('') : ''}`;
    return;
  }
  if (S.tab === 'groups') {
    const groups = (m.groups || []).filter(g => match(g.name));
    el.innerHTML = `
      ${groups.map(g => `
        <div class="list-item" onclick="openConv('${jsq(g.gid)}')">
          <div class="mini-avatar">#</div>
          <div class="li-main"><div class="li-title">${esc(g.name)}${unreadBadge(conversationUnread(g.gid))}</div>
            <div class="li-sub">${g.members.length} members</div></div>
          <div class="li-act" style="opacity:1"><button class="icon-btn" title="Delete group" onclick="event.stopPropagation();deleteGroup('${jsq(g.gid)}', '${jsq(g.name)}')">×</button></div>
        </div>`).join('')}
      ${!groups.length ? `<div class="empty">No groups yet</div>` : ''}
      <div class="row" style="padding:8px"><button class="btn small block ghost" onclick="openCreateGroup()">+ Create group</button></div>`;
    return;
  }
  // Online / network-wide user directory
  const onlineOnly = S.onlineFilter !== 'all';
  const pageSize = window.innerWidth <= 560 ? 10 : 24;
  // The count no longer occupies its own full-width bar; it sits as small text to the right of the filter buttons.
  const onlineBar = (hint) => `<div class="row online-bar" style="padding:8px 8px 6px;gap:6px;align-items:center">
    <button class="btn small ${onlineOnly ? 'primary' : 'ghost'}" onclick="switchOnlineFilter('online')">${S.lang === 'en' ? 'Online' : 'Online only'}</button>
    <button class="btn small ${onlineOnly ? 'ghost' : 'primary'}" onclick="switchOnlineFilter('all')">${S.lang === 'en' ? 'All users' : 'All users'}</button>
    ${hint ? `<span class="online-bar-hint">${hint}</span>` : ''}
  </div>`;
  const filterBar = onlineBar('');
  el.innerHTML = filterBar + `<div class="empty">${S.lang === 'en' ? 'Scanning network users…' : 'Scanning network users…'}</div>`;
  api('/api/online?page=' + S.onlinePage + '&limit=' + pageSize + '&filter=' + (onlineOnly ? 'online' : 'all')).then(r => {
    if (S.tab !== 'online') return;
    if (r.disabled) { el.innerHTML = filterBar + `<div class="empty">${isPublicEdition(S.boot) ? 'Online directory disabled' : 'The administrator disabled the online directory'}</div>`; return; }
    const users = (r.users || []).filter(u => match(u.user_id) || match(u.nickname));
    const total = Number(r.total || users.length);
    const allTotal = Number(r.all_total || total);
    const pages = Math.max(1, Number(r.pages || 1));
    S.onlinePage = Math.min(Math.max(1, Number(r.page || S.onlinePage)), pages);
    const mine = S.me && S.me.user_id;
    const rows = users.length ? users.map(u => `
      <div class="list-item ${u.revoked ? 'is-revoked' : ''}" ${u.revoked ? '' : `onclick="openConv('${jsq(u.user_id)}')"`}>
        <div class="mini-avatar">${esc(u.avatar || '◈')}</div>
        <div class="li-main"><div class="li-title">${esc(u.nickname)}
          <span class="${u.online ? 'dot-on' : 'dot-off'}"></span>${unreadBadge(conversationUnread(u.user_id))}</div>
          <div class="li-sub">${esc(u.user_id)} ${u.revoked ? ' · revoked' : (u.local ? ' · this node' : (u.online ? ' · online' : ' · offline'))}
            <span class="tag ${(u.rep ?? 0) >= 60 ? 'ok' : 'warn'}">Reputation ${u.rep ?? 0}</span></div></div>
        ${!u.revoked && u.user_id !== mine ? (u.i_endorsed || u.online
          ? `<button class="btn small ghost" onclick="event.stopPropagation();endorseUser('${jsq(u.user_id)}', ${u.i_endorsed ? 'false' : 'true'})">${u.i_endorsed ? 'Revoke acceptance' : 'Accept'}</button>`
          : `<button class="btn small ghost" disabled title="${S.lang === 'en' ? 'Offline users cannot be endorsed' : 'Offline users cannot be accepted'}">${S.lang === 'en' ? 'Offline' : 'Offline'}</button>`) : ''}
      </div>`).join('') : `<div class="empty">${onlineOnly ? (S.lang === 'en' ? 'No other users online right now' : 'No other users online right now') : (S.lang === 'en' ? 'No registered users yet' : 'No other registered users yet')}</div>`;
    const pagerHint = (onlineOnly ? `Online ${total}` : `${total} users`) + (allTotal !== total ? ` · all ${allTotal}` : '');
    // The pager only appears when there is more than one page; a single page renders nothing
    // and the total goes into the small text next to the filter buttons.
    const pagerHtml = pages > 1 ? `
      <div class="pager">
        <button class="btn small ghost" ${S.onlinePage <= 1 ? 'disabled' : ''} onclick="switchOnlinePage(-1)">Previous</button>
        <span class="pager-page">${S.onlinePage} / ${pages}</span>
        <button class="btn small ghost" ${S.onlinePage >= pages ? 'disabled' : ''} onclick="switchOnlinePage(1)">Next</button>
      </div>` : '';
    el.innerHTML = onlineBar(pagerHint) + rows + pagerHtml;
  }).catch(() => { el.innerHTML = filterBar + `<div class="empty">Online lookup failed</div>`; });
}

function switchOnlineFilter(filter) {
  S.onlineFilter = filter === 'all' ? 'all' : 'online';
  S.onlinePage = 1;
  renderSideList();
}

function switchOnlinePage(delta) {
  S.onlinePage = Math.max(1, Number(S.onlinePage || 1) + Number(delta || 0));
  renderSideList();
}

function renderChatMain() {
  const m = me();
  if (!S.conv) {
    return `<div class="chat-main">
      <div class="chat-head"><div><div class="chat-title">On-chain status</div>
        ${statusVisible(S.boot) ? `<div class="chat-sub">Node ${esc((S.boot?.node_id || '').slice(0, 12))} · auto-discovery ${S.boot?.peers ?? 0} neighbors</div>` : ''}</div>
        <div class="spacer"></div><span class="tag ok">${esc(tx('chat.secureTag', 'End-to-end encrypted'))}</span></div>
      <div class="msg-list" style="justify-content:center;align-items:center">
        <div class="status-hero" style="text-align:center;max-width:520px">
          <div style="font-size:38px;margin-bottom:14px">◈</div>
          ${tx('chat.emptyTitle') ? `<h2>${esc(tx('chat.emptyTitle'))}</h2>` : ''}
          ${tx('chat.emptyDesc') ? `<div class="hint" style="margin-top:10px;line-height:2">${esc(tx('chat.emptyDesc'))}</div>` : ''}
          <div class="row wrap" style="justify-content:center;margin-top:18px">
            <button class="btn small" onclick="openAddFriend()">Add friend</button>
            <button class="btn small ghost" onclick="openChainInfo()">View blockchain</button>
          </div>
        </div>
      </div>
    </div>`;
  }
  const isGroup = S.conv.startsWith('g');
  let title = S.conv, sub = '';
  if (isGroup) {
    const g = (m.groups || []).find(x => x.gid === S.conv);
    title = g ? g.name : S.conv;
    sub = g ? `${g.members.length} members · group chat` : 'Group chat';
  } else {
    const f = (m.friends || []).find(x => x.user_id === S.conv);
    title = f ? f.nickname : S.conv;
    sub = f ? (f.online ? 'Online' : 'Offline (messages are queued on neighbor relays)') + ' · direct message' : 'Direct message · end-to-end encrypted';
  }
  const msgs = (m.messages || {})[S.conv] || [];
  const isFriend = !isGroup && (m.friends || []).some(f => String(f.user_id) === String(S.conv));
  const saveBtn = settings().allow_save_history
    ? quickBtn('Save history', 'saveHistory()') : '';
  const blockBtn = !isGroup ? quickBtn('Block', `blockUser('${jsq(S.conv)}')`) : '';
  const delGroupBtn = isGroup ? quickBtn('Delete group', `deleteGroup('${jsq(S.conv)}', '${jsq(title)}')`) : '';
  // Disband group: shown only to the group owner and only when the administrator enabled "Group disband" in the console
  const iOwnGroup = isGroup && settings().group_disband_enabled
    && (m.groups || []).some(g => String(g.gid) === String(S.conv) && String(g.owner) === String(m.user_id));
  const disbandBtn = iOwnGroup ? quickBtn('Disband group', `disbandGroup('${jsq(S.conv)}', '${jsq(title)}')`) : '';

  return `<div class="chat-main">
    <div class="chat-head">
      <button class="icon-btn chat-back" onclick="closeConv()">←</button>
      <div class="avatar" style="width:38px;height:38px;font-size:17px">${isGroup ? '#' : '◈'}</div>
      <div><div class="chat-title">${esc(title)}</div><div class="chat-sub">${esc(sub)}</div></div>
      <div class="spacer"></div>
      <div class="chat-actions">${disbandBtn}${delGroupBtn}${blockBtn}${quickBtn('Clear', 'clearScreen()')}${quickBtn('Shard hosting', 'doShard()')}</div>
    </div>
    <div class="msg-list" id="msg-list">
      ${msgs.length ? msgs.map(msgHtml).join('') : `<div class="empty">No messages yet; send one to start</div>`}
    </div>
    <div class="composer">
      <div class="composer-tools">
        ${settings().allow_file
          ? (isFriend
            ? `<button class="tool-btn" onclick="document.getElementById('file-input').click()">📎 Chunked file transfer</button>`
            : `<span class="tag warn">Only friends can receive files</span>`)
          : `<span class="tag warn">File transfer is disabled</span>`}
        ${saveBtn}
        <input type="file" id="file-input" style="display:none">
        <span class="spacer"></span>
        <span class="hint" id="upload-hint"></span>
      </div>
      <div class="composer-row">
        <textarea id="msg-text" placeholder="Type a message, Enter to send, Shift+Enter for a new line"
          onkeydown="if(event.key==='Enter'&&!event.shiftKey){event.preventDefault();sendMsg()}"></textarea>
        <button class="btn primary" onclick="sendMsg()">Send</button>
      </div>
    </div>
  </div>`;
}

function msgHtml(msg) {
  const mine = msg.self || msg.from === me().user_id;
  const who = mine ? 'Me' : (msg.from === S.conv ? (S.conv.startsWith('g') ? '' : 'Peer') : msg.from);
  let body = '';
  if (msg.kind === 'file' && msg.file) {
    const f = msg.file;
    const zh = S.lang === 'zh';
    const local = (me().files || {})[f.fid] || {};
    const got = (local.received || []).length;
    const rejected = !!local.rejected;
    const saved = !!local.saved;
    const peerRejected = !!f.rejected;
    const cancelled = !!f.cancelled || f.receipt === 'cancelled';
    const fidQ = jsq(f.fid), fromQ = jsq(msg.from), nameQ = jsq(f.name);
    let sub, pct;
    if (mine) {
      const rc = cancelled ? (zh ? 'Recalled' : 'Cancelled')
        : f.receipt === 'saved' ? (zh ? 'Saved by the peer' : 'Saved by peer')
        : f.receipt === 'received' ? (zh ? 'Received by the peer' : 'Received by peer')
        : peerRejected ? (zh ? 'Rejected by the peer' : 'Rejected by peer')
        : (zh ? 'Waiting for the peer to receive' : 'Waiting for peer');
      sub = `${fmtSize(f.size)} · ${f.chunks} chunks · <b>${rc}</b>`;
      pct = f.receipt === 'saved' ? 100 : f.receipt === 'received' ? 80 : cancelled ? 0 : 0;
    } else {
      sub = cancelled
        ? `${fmtSize(f.size)} · ${f.chunks} chunks · <b>${zh ? 'Recalled' : 'Cancelled'}</b>`
        : `${fmtSize(f.size)} · ${f.chunks} chunks · ${zh ? 'Received' : 'Received'} ${got}/${f.chunks}`
        + (rejected ? ` · <b>${zh ? 'Rejected' : 'Rejected'}</b>` : '')
        + (peerRejected ? ` · <b>${zh ? 'Rejected by the peer' : 'Rejected by peer'}</b>` : '');
      pct = cancelled ? 0 : (f.chunks ? got / f.chunks * 100 : 0);
    }
    let actions = '';
    if (!mine && !cancelled) {
      actions = rejected
        ? `<button class="btn small" onclick="acceptFile('${fidQ}','${fromQ}',${f.chunks},'${nameQ}')">${zh ? 'Receive again' : 'Receive again'}</button>`
        : saved
          ? `<button class="btn small" onclick="openSavedFile('${fidQ}','${nameQ}')">${zh ? 'Open file' : 'Open file'}</button>`
          : `<button class="btn small" onclick="downloadFile('${fidQ}','${fromQ}',${f.chunks},'${nameQ}')">${got >= f.chunks ? (zh ? 'Save' : 'Save') : (zh ? 'Resume' : 'Resume')}</button>
      <button class="btn small ghost" onclick="rejectFile('${fidQ}','${fromQ}')">${zh ? 'Reject' : 'Reject'}</button>
      ${/\.(png|jpg|jpeg|gif|webp|bmp)$/i.test(f.name) ? `<button class="btn small ghost" onclick="previewImage('${fidQ}','${fromQ}',${f.chunks},'${nameQ}')">${zh ? 'Preview' : 'Preview'}</button>` : ''}`;
    } else if (!cancelled && f.receipt !== 'received' && f.receipt !== 'saved' && !peerRejected) {
      const toQ = esc(msg.to || S.conv || '');
      actions = `<button class="btn small ghost" onclick="cancelOutgoingFile('${fidQ}','${toQ}')">${zh ? 'Recall' : 'Cancel'}</button>`;
    }
    body = `<div class="file-card">
      <div class="file-ico">◫</div>
      <div class="file-meta">
        <div class="file-name">${esc(f.name)}</div>
        <div class="file-sub">${sub}</div>
        <div class="progress"><i style="width:${pct}%"></i></div>
      </div>
      ${actions}
    </div>`;
  } else {
    body = esc(msg.text || '');
  }
  return `<div class="msg ${mine ? 'mine' : ''}">
    <div class="mini-avatar" style="width:32px;height:32px;font-size:14px">${mine ? esc((me().profile || {}).avatar || '◈') : '◈'}</div>
    <div><div class="who">${esc(who)} · ${tstr(msg.ts)}</div><div class="bubble ${msg.file ? '' : 'text'}">${body}</div></div>
  </div>`;
}

function fmtSize(n) {
  n = Number(n || 0);
  if (n > 1048576) return (n / 1048576).toFixed(1) + ' MB';
  if (n > 1024) return (n / 1024).toFixed(1) + ' KB';
  return n + ' B';
}

function closeConv() {
  S.conv = null;
  renderChat();
}

function openConv(conv) {
  S.conv = conv;
  S.convKind = conv.startsWith('g') ? 'group' : 'direct';
  // Opening a conversation clears its unread badge; the state is persisted by the backend so it never returns after a refresh or restart.
  const m = S.me || {};
  (m.convs || []).forEach(c => {
    if (String(c.conv) === String(conv)) c.unread = 0;
  });
  renderChat();
  if (S.token && !conv.startsWith('g')) {
    api('/api/conversation/read', { body: { conv } }).catch(() => {});
  } else if (S.token && conv.startsWith('g')) {
    api('/api/conversation/read', { body: { conv } }).catch(() => {});
  }
  // Scroll to the bottom of the message list automatically
  const list = document.getElementById('msg-list');
  if (list) list.scrollTop = list.scrollHeight;
}

async function sendMsg() {
  const ta = document.getElementById('msg-text');
  const text = (ta.value || '').trim();
  if (!text) return;
  try {
    if (S.conv.startsWith('g')) {
      await api('/api/group/message', { body: { gid: S.conv, text } });
    } else {
      await api('/api/message', { body: { to: S.conv, text } });
    }
    ta.value = '';
    await refreshMe();
    renderChat();
    const list = document.getElementById('msg-list');
    if (list) list.scrollTop = list.scrollHeight;
  } catch (e) { toast(e.message, 'err'); }
}

async function refreshMe() {
  try {
    const r = await api('/api/me');
    S.me = r;
  } catch (e) {
    // Session expiry already triggers forceRelogin inside api(); other polling errors stay silent and are retried next round.
  }
}

function chatSig() {
  const m = S.me || {};
  // Besides the message count, sign every file message's receipt/rejection state as well:
  // once the peer saves a file the count is unchanged, and without comparing receipts the UI would stay at "waiting for the peer".
  const msgs = Object.entries(m.messages || {}).map(([k, v]) => {
    const arr = v || [];
    const files = arr.map(x => {
      const f = x.file || {};
      return f.fid ? `${f.fid}:${f.receipt || ''}:${f.receipt_by || ''}:${f.rejected ? 1 : 0}` : '';
    }).filter(Boolean);
    return k + ':' + arr.length + ':' + files.join(',');
  });
  return JSON.stringify([msgs, (m.convs || []).map(c => c.conv + '|' + (c.ts || '') + '|' + (c.unread || 0)),
    m.friends, m.requests, m.outgoing_requests, m.online, m.coins, m.exp, m.level, m.shards]);
}

function startChatPoll() {
  stopPolls();
  // Adaptive polling: speed up to 1s on the friends tab or while friend requests are pending or outgoing,
  // so a request sent on the LAN refreshes quickly once the peer accepts; slow down in the background to save traffic and battery.
  const POLL_FAST = 1000, POLL_NORMAL = 2500, POLL_HIDDEN = 5000;
  const gen = S.pollGen;  // Generation of the current polling round; after stopPolls or a new start the old callbacks become inert
  async function chatPollTick() {
    if (gen !== S.pollGen) return;
    let nextDelay = POLL_NORMAL;
    try {
    if (!S.token || ['login', 'register', 'import', 'backupimport', 'admin'].includes(S.view)) {
      // Sign-in and registration views do not call /api/me and only keep the next round scheduled.
    } else if (S.chatPolling) {
      // If the previous /api/me has not returned, skip this round so requests do not pile up while chain sync is slow
    } else {
    S.chatPolling = true;
    try {
    const before = chatSig();
    const prevUnread = unreadMap(S.me);
    await refreshMe();
    // Friend request/accept state must refresh live on every post-sign-in screen: conversations, friends, online and settings.
    checkNewFriendRequests(S.me);
    checkNewFriendAccepts(S.me);
    if (S.view !== 'chat') {
      const sideList = document.getElementById('side-list');
      if (sideList && typeof renderSideList === 'function') renderSideList();
      return;
    }
    // Remind on the delta between the previous and this round's unread counts, so a conversation auto-cleared while visible does not miss it.
    notifyNewUnread(prevUnread, S.me);
    // While the active conversation is visible, a new message counts as read immediately;
    // in the background the unread badge is kept so the user sees it on return.
    if (S.conv && appVisible()) {
      const cur = (me().convs || []).find(c => String(c.conv) === String(S.conv));
      if (cur && Number(cur.unread || 0) > 0) {
        cur.unread = 0;
        api('/api/conversation/read', { body: { conv: S.conv } }).catch(() => {});
      }
    }
    if (JSON.stringify(unreadMap(S.me)) !== JSON.stringify(prevUnread)) {
      refreshUnreadBadges();
    }
    if (S.uploading) return;                       // Pause re-rendering during uploads to keep the progress hint alive
    const ta = document.getElementById('msg-text');
    // Remember the composer caret: restore it after a re-render so new messages arriving while typing do not skip a refresh.
    const caret = (ta && document.activeElement === ta) ? ta.selectionStart : null;
    if (chatSig() === before) return;               // No change, no re-render
    const list = document.getElementById('msg-list');
    const atBottom = list ? (list.scrollHeight - list.scrollTop - list.clientHeight < 40) : true;
    renderChat();
    const ta2 = document.getElementById('msg-text');
    if (ta2) {
      if (ta && ta.value) ta2.value = ta.value;
      if (caret !== null) {
        ta2.focus();
        const p = Math.max(0, Math.min(caret, ta2.value.length));
        ta2.setSelectionRange(p, p);
      }
    }
    const list2 = document.getElementById('msg-list');
    if (list2 && atBottom) list2.scrollTop = list2.scrollHeight;
    } finally {
      S.chatPolling = false;
    }
    } // End of the normal polling branch after sign-in
    } finally {
      // If stopPolls() ran during this round (e.g. sign-out) or a new round replaced it,
      // do not reschedule, so no orphan or doubled polling survives sign-out.
      if (gen === S.pollGen && S.poll !== null) {
        // The interval is computed once in finally so early returns (no change / uploading / not in chat)
        // still adapt to the friends tab and pending requests.
        const pollMe = S.me || {};
        const friendPending = (pollMe.requests && pollMe.requests.length) ||
                             (pollMe.outgoing_requests && pollMe.outgoing_requests.length);
        if (document.hidden) nextDelay = POLL_HIDDEN;
        else if (S.view === 'chat' && (S.tab === 'friends' || friendPending)) nextDelay = POLL_FAST;
        S.poll = setTimeout(chatPollTick, nextDelay);
      }
    }
  }
  S.poll = setTimeout(chatPollTick, POLL_NORMAL);
}

/* ---- Friends / groups ---- */
function openAddFriend() {
  showModal(`
    <h2>Add friend</h2>
    <div class="hint" style="margin:10px 0 14px">Within one network code just enter the user ID; across network codes enter "userID@networkcode" (for example ttt@CC-XXXXXXX). The peer receives the request while online.</div>${isPublicEdition(S.boot) ? '' : 'Administrator accounts do not take part in the friend features.'}</div>
    <label class="field"><span>User ID or userID@networkcode</span><input class="input" id="add-uid" placeholder="333 or ttt@CC-UGMKKT4N"></label>
    <div class="row"><button class="btn" onclick="hideModal()">Cancel</button>
      <div class="spacer"></div><button class="btn primary" onclick="doAddFriend()">Send friend request</button></div>
  `);
}

async function doAddFriend() {
  try {
    const to = document.getElementById('add-uid').value.trim();
    if (!to) return;
    if (to === me().user_id) { toast('You cannot add yourself as a friend', 'err'); return; }
    await api('/api/friends/add', { body: { to } });
    hideModal(); toast('Friend request sent', 'ok');
    await refreshMe(); renderChat();
  } catch (e) { toast(e.message, 'err'); }
}

async function acceptFriend(uid) {
  try {
    await api('/api/friends/accept', { body: { to: uid } });
    S.acceptedReqs[uid] = true;
    toast('Friend request accepted', 'ok'); await refreshMe(); renderChat();
  } catch (e) { toast(e.message, 'err'); }
}

async function removeFriend(uid) {
  if (!confirm(S.lang === 'en' ? `Delete friend ${uid}?` : `Remove friend ${uid}?`)) return;
  try { await api('/api/friends/remove', { body: { to: uid } }); delete S.acceptedReqs[uid]; toast('Deleted', 'ok'); await refreshMe(); renderChat(); }
  catch (e) { toast(e.message, 'err'); }
}

async function deleteGroup(gid, name) {
  if (!confirm(S.lang === 'en'
    ? `Delete group “${name || gid}”?\nOnly removes the group from this device's list and local chat history; other members are unaffected.`
    : `Delete group "${name || gid}"?
Only the local group entry and this device's chat history are removed; other members are unaffected.`)) return;
  try {
    const r = await api('/api/groups/delete', { body: { gid } });
    if (S.conv === gid) { S.conv = null; }
    toast('Group deleted', 'ok');
    S.me = r.state || S.me;
    await refreshMe();
    if (S.conv) renderChat(); else render();
  } catch (e) { toast(e.message, 'err'); }
}

async function disbandGroup(gid, name) {
  if (!confirm(S.lang === 'en'
    ? `Disband group “${name || gid}”?\nAll members will no longer see this group, and chat history is cleared permanently; this cannot be undone.`
    : `Disband group "${name || gid}"?
After disbanding, every member loses the group, the chat history is wiped and this cannot be undone.`)) return;
  try {
    const r = await api('/api/groups/disband', { body: { gid } });
    if (S.conv === gid) { S.conv = null; }
    toast('Group disbanded', 'ok');
    S.me = r.state || S.me;
    await refreshMe();
    if (S.conv) renderChat(); else render();
  } catch (e) { toast(e.message, 'err'); }
}

async function blockUser(uid) {
  // Android WebView's system confirm shows "the page at http://127.0.0.1 says",
  // so block directly without a browser confirmation dialog.
  try { await api('/api/friends/block', { body: { to: uid } }); toast('Blocked', 'ok'); await refreshMe(); renderChat(); }
  catch (e) { toast(e.message, 'err'); }
}

async function unblockUser(uid) {
  try { await api('/api/friends/unblock', { body: { to: uid } }); toast('Unblocked', 'ok'); await refreshMe(); renderChat(); }
  catch (e) { toast(e.message, 'err'); }
}

function openCreateGroup() {
  const friends = me().friends || [];
  showModal(`
    <h2>Create group</h2>
    <label class="field" style="margin-top:12px"><span>Group name</span><input class="input" id="g-name" placeholder="e.g. Late-night tech talk"></label>
    <div class="hint" style="margin-bottom:8px">Choose members:</div>
    <div style="max-height:220px;overflow:auto;border:1px solid var(--line);border-radius:10px;padding:6px">
      ${friends.length ? friends.map(f => `<label class="list-item" style="cursor:pointer">
        <input type="checkbox" class="g-mem" value="${esc(f.user_id)}">
        <span style="font-size:13px">${esc(f.nickname)} <span class="hint">${esc(f.user_id)}</span></span></label>`).join('') : '<div class=\"empty\">Add a friend before creating a group</div>'}
    </div>
    <div class="row" style="margin-top:16px"><button class="btn" onclick="hideModal()">Cancel</button>
      <div class="spacer"></div><button class="btn primary" onclick="doCreateGroup()">Create</button></div>
  `);
}

async function doCreateGroup() {
  try {
    const name = document.getElementById('g-name').value.trim() || 'New group';
    const members = [...document.querySelectorAll('.g-mem:checked')].map(x => x.value);
    if (!members.length) return toast('Select at least one member', 'err');
    const r = await api('/api/groups/create', { body: { name, members } });
    hideModal(); toast('Group created and anchored on-chain', 'ok');
    await refreshMe(); openConv(r.gid);
  } catch (e) { toast(e.message, 'err'); }
}

/* ---- Files ---- */
document.addEventListener('change', (e) => {
  if (e.target && e.target.id === 'file-input') {
    const f = e.target.files[0];
    if (f) uploadFile(f);
    e.target.value = '';
  }
});

function b64FromBuf(buf) {
  let binary = '';
  const bytes = new Uint8Array(buf);
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

function b64ToBuf(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes.buffer;
}

/* Chunk-fetch error copy: distinguish "identity not synced yet" from "chunk temporarily unavailable" instead of always blaming an offline peer */
function chunkErrMsg(err) {
  const zh = S.lang === 'zh';
  if (err === 'peer_key_missing') {
    return zh ? 'The peer\'s identity has not reached this node yet; tap \"Resume\" to retry shortly'
              : 'Peer identity not synced yet. Tap Resume later.';
  }
  return err || (zh ? 'Failed to fetch chunk' : 'Fetch failed');
}

/* Saving a file: desktop shells go through the native bridge; with ask=true a "save where" panel lets the user pick a folder */
function androidStreamSaveAvailable() {
  return !!(window.CCAndroid && typeof window.CCAndroid.beginSave === 'function');
}

// Android writes chunks to disk as they arrive: the server already returns base64, which goes straight to the native layer,
// with no JS blob and no second base64 pass, so memory holds one batch (<=16 chunks) and large files cannot OOM.
async function streamFileToAndroid(fid, from, chunks, name) {
  const zh = S.lang === 'zh';
  const begin = JSON.parse(window.CCAndroid.beginSave(String(name || 'download')) || '{}');
  if (!begin || !begin.ok) throw new Error((begin && begin.error) || (zh ? 'Could not create the file' : 'Cannot create file'));
  const BATCH = 16;
  let got = 0, bytes = 0, finished = false;
  const t0 = Date.now();
  try {
    for (let b = 0; b < chunks; b += BATCH) {
      if (S.transferCancel) throw new Error(zh ? 'Cancelled' : 'Cancelled');
      const idxs = [];
      for (let i = b; i < Math.min(chunks, b + BATCH); i++) idxs.push(i);
      const r = await fetch(`/api/files/chunks?fid=${encodeURIComponent(fid)}&from=${encodeURIComponent(from)}&idx=${idxs.join(',')}`,
        { headers: { 'X-Token': S.token } });
      if (!r.ok) throw new Error(`${zh ? 'Failed to fetch chunk' : 'Fetch failed'} (${r.status})`);
      const data = await r.json();
      if (!data.ok) throw new Error(chunkErrMsg(data.error));
      const missing = data.missing || [];
      if (missing.length) {
        throw new Error(zh
          ? `Missing ${missing.length} chunk(s); the chunk is temporarily unavailable, tap "Resume" later`
          : `${missing.length} chunk(s) not available yet. Try “Resume” later`);
      }
      for (const it of (data.items || [])) {
        const w = JSON.parse(window.CCAndroid.appendSave(it.data) || '{}');
        if (!w || !w.ok) throw new Error((w && w.error) || (zh ? 'Write failed' : 'Write failed'));
        got++;
        bytes += Math.floor((it.data || '').length * 3 / 4);
      }
      const secs = Math.max(0.5, (Date.now() - t0) / 1000);
      ccTransferUpdate(got, chunks,
        `${got}/${chunks} chunks · ${ccFmtBytes(bytes)} · ${ccFmtSpeed(bytes / secs)}`,
        Math.round(got * 100 / chunks));
    }
    const fin = JSON.parse(window.CCAndroid.finishSave() || '{}');
    if (!fin || !fin.ok) throw new Error((fin && fin.error) || (zh ? 'Save failed' : 'Save failed'));
    finished = true;
    return { ok: true, path: fin.path || '' };
  } finally {
    if (!finished) {
      try { window.CCAndroid.abortSave && window.CCAndroid.abortSave(); } catch (e) {}
    }
  }
}

async function saveBlob(blob, filename, opts) {
  opts = opts || {};
  // Android: write in 256KB blocks instead of base64-ing the whole file and decoding it in the native layer.
  if (!opts.ask && androidStreamSaveAvailable()) {
    try {
      const begin = JSON.parse(window.CCAndroid.beginSave(filename) || '{}');
      if (!begin.ok) throw new Error(begin.error || 'Cannot create file');
      const buf = await blob.arrayBuffer();
      const STEP = 256 * 1024;
      for (let off = 0; off < buf.byteLength; off += STEP) {
        const chunk = b64FromBuf(buf.slice(off, Math.min(buf.byteLength, off + STEP)));
        const w = JSON.parse(window.CCAndroid.appendSave(chunk) || '{}');
        if (!w.ok) throw new Error(w.error || 'Write failed');
      }
      const fin = JSON.parse(window.CCAndroid.finishSave() || '{}');
      if (!fin.ok) throw new Error(fin.error || 'Save failed');
      return { ok: true, path: fin.path || '' };
    } catch (e) {
      try { window.CCAndroid.abortSave && window.CCAndroid.abortSave(); } catch (_) {}
      toast('Save failed: ' + e.message, 'err');
      return { ok: false, path: '' };
    }
  }
  const ccDesktop = window.CCDesktop;
  if (ccDesktop && ccDesktop.saveFile) {
    try {
      const buf = await blob.arrayBuffer();
      const r = await ccDesktop.saveFile(filename, b64FromBuf(buf), !!opts.ask);
      return { ok: !!(r && r.ok), path: (r && r.path) || '' };
    } catch (e) {
      toast('Save failed: ' + e.message, 'err');
      return { ok: false, path: '' };
    }
  }
  const bridge = window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.saveFile;
  if (bridge) {
    const buf = await blob.arrayBuffer();
    if (opts.ask) {
      return await new Promise((resolve) => {
        window.ccCertSaved = (ok, path) => {
          window.ccCertSaved = null;
          resolve({ ok: !!ok, path: path || '' });
        };
        try { bridge.postMessage({ name: filename, data: b64FromBuf(buf), ask: true }); }
        catch (e) { window.ccCertSaved = null; resolve({ ok: false, path: '' }); }
      });
    }
    return await new Promise((resolve) => {
      window.ccCertSaved = (ok, path) => {
        window.ccCertSaved = null;
        resolve({ ok: !!ok, path: path || '' });
      };
      try { bridge.postMessage({ name: filename, data: b64FromBuf(buf) }); }
      catch (e) { window.ccCertSaved = null; resolve({ ok: false, path: '' }); }
    });
  }
  const android = window.CCAndroid;
  if (android && android.saveFile) {
    const buf = await blob.arrayBuffer();
    if (opts.ask) {
      return await new Promise((resolve) => {
        window.ccCertSaved = (ok, path) => {
          window.ccCertSaved = null;
          resolve({ ok: !!ok, path: path || '' });
        };
        try { android.saveFile(filename, b64FromBuf(buf), '1'); }
        catch (e) { window.ccCertSaved = null; resolve({ ok: false, path: '' }); }
      });
    }
    return await new Promise((resolve) => {
      window.ccCertSaved = (ok, path) => {
        window.ccCertSaved = null;
        resolve({ ok: !!ok, path: path || '' });
      };
      try { android.saveFile(filename, b64FromBuf(buf), '0'); }
      catch (e) { window.ccCertSaved = null; resolve({ ok: false, path: '' }); }
    });
  }
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  return { ok: true, path: 'Browser downloads folder' };
}

/* "Save your certificate" wizard after registration or administrator creation */
function showCertWizard(cert, done) {
  S.certWizard = { cert, done, saved: false, path: '' };
  showModal(`
    <h2>Save your certificate</h2>
    <div class="notice" style="margin:10px 0 14px"><span>⚠</span><div>The certificate is your identity key; the server never stores it and cannot recover it. The bundle is encrypted as binary ciphertext with the passphrase of slot 1, and the interface never shows any certificate content. If it is lost you can only register again with the same ID. Never send it to anyone.</div></div>
    <div class="hint" style="line-height:1.9;margin-bottom:6px">
      1. Tap the button below and the system save panel opens<br>
      2. Choose your own folder (a USB drive or a synced cloud folder both work)<br>
      3. Keep the file name ending in <b>${esc(cert.user_id)}.ccert</b>, then tap "I saved it, continue" after saving
    </div>
    <div id="cw-state" class="hint" style="margin:10px 0 14px">Status: not saved yet</div>
    <div class="row">
      <div class="spacer"></div>
      <button class="btn primary" id="cw-save" onclick="saveCertNow()">Choose a folder and save</button>
      <button class="btn" id="cw-next" onclick="finishCertWizard()" disabled>I saved it, continue</button>
    </div>
  `);
}

async function saveCertNow() {
  const w = S.certWizard;
  if (!w) return;
  const btn = document.getElementById('cw-save');
  const st = document.getElementById('cw-state');
  if (btn) { btn.disabled = true; btn.textContent = 'Waiting for a save location…'; }
  if (st) st.textContent = 'Status: generating the encrypted certificate bundle…';
  try {
    const { bundle, filename } = await fetchCertBundle(S.certSlot1Pw || '');
    const buf = b64ToBuf(bundle);
    const blob = new Blob([buf], { type: 'application/octet-stream' });
    const r = await saveBlob(blob, filename || `${w.cert.user_id}.ccert`, { ask: true });
    if (btn) { btn.disabled = false; btn.textContent = 'Save again'; }
    if (r && r.ok) {
      w.saved = true; w.path = r.path || '';
      if (st) st.innerHTML = `Status: saved${w.path ? ` to <b>${esc(w.path)}</b>` : ''}`;
      const next = document.getElementById('cw-next');
      if (next) next.disabled = false;
    } else {
      if (st) st.textContent = 'Status: not saved (you closed the save panel)';
      toast('The certificate is not saved yet; tap again and pick a folder', 'err');
    }
  } catch (e) {
    if (btn) { btn.disabled = false; btn.textContent = 'Save again'; }
    if (st) st.textContent = 'Status: the encrypted certificate bundle could not be generated';
    toast(e.message, 'err');
  }
}

function finishCertWizard() {
  const w = S.certWizard;
  if (!w) return hideModal();
  if (!w.saved) return toast('Save the certificate file first', 'err');
  S.certWizard = null;
  hideModal();
  if (w.done) w.done();
}

async function downloadFromUrl(url, name) {
  try {
    const blob = await (await fetch(url)).blob();
    const r = await saveBlob(blob, name);
    if (r && r.ok) toast('Saved to the downloads folder', 'ok');
    else toast('Save failed', 'err');
  } catch (e) { toast('Save failed: ' + e.message, 'err'); }
}

function waitingOutgoingFile() {
  const m = me();
  const msgs = (m.messages || {})[S.conv] || [];
  for (const msg of msgs) {
    if (!(msg.self || msg.from === me().user_id)) continue;
    const f = msg.file || {};
    if (!f.fid) continue;
    const terminal = f.receipt === 'received' || f.receipt === 'saved' || f.rejected
      || f.cancelled || f.receipt === 'cancelled';
    if (!terminal) return f;
  }
  return null;
}

async function cancelOutgoingFile(fid, to) {
  try {
    await api('/api/files/cancel', { body: { fid, to } });
    await refreshMe();
    renderChat();
    toast(S.lang === 'en' ? 'File cancelled' : 'File recalled', 'ok');
  } catch (e) { toast(e.message, 'err'); }
}

async function uploadFile(file) {
  if (!S.conv || S.conv.startsWith('g')) return toast('File transfer is only available in direct messages', 'err');
  if (S.uploading) return toast(S.lang === 'en' ? 'Previous file is still uploading' : 'The previous file is still sending; please wait', 'err');
  if (waitingOutgoingFile()) return toast(S.lang === 'en' ? 'Wait for the previous file to be received, or cancel it first' : 'The previous file has not been received yet; recall it or wait for the peer first', 'err');
  const st = settings();
  if (!st.allow_file) return toast(isPublicEdition(S.boot) ? 'File transfer is off' : 'The administrator disabled file transfer', 'err');
  const isFriend = (me().friends || []).some(f => String(f.user_id) === String(S.conv));
  if (!isFriend) return toast('Files can only be sent to friends', 'err');
  if (file.size > (st.max_file_mb || 20) * 1024 * 1024) return toast(`The file exceeds the ${st.max_file_mb}MB limit`, 'err');
  const chunkSize = (st.file_chunk_kb || 64) * 1024;
  const chunks = Math.ceil(file.size / chunkSize);
  if (!chunks) return toast('An empty file cannot be sent', 'err');
  const fid = 'f' + Math.random().toString(16).slice(2) + Date.now().toString(16);
  S.uploading = true;
  ccTransferShow(`Sending: ${file.name}`);
  let done = 0;
  const t0 = Date.now();
  try {
    await api('/api/files/manifest', {
      body: { to: S.conv, name: file.name, size: file.size, chunks, fid, sha256: '' },
    });
    // Upload 3 chunks concurrently: serial chunks make large files look stuck for a long time and show progress late.
    await new Promise((resolve, reject) => {
      let started = 0, active = 0, failed = null;
      const tick = () => {
        if (failed) return;
        if (S.transferCancel) { reject(new Error('Send cancelled')); return; }
        if (done >= chunks) { resolve(); return; }
        while (active < 3 && started < chunks) {
          const i = started++;
          active++;
          sendChunk(i);
        }
      };
      const sendChunk = async (i) => {
        try {
          const slice = file.slice(i * chunkSize, Math.min(file.size, (i + 1) * chunkSize));
          const buf = await slice.arrayBuffer();
          await api('/api/files/chunk', { body: { fid, to: S.conv, idx: i, data: b64FromBuf(buf) } });
          done++; active--;
          const secs = Math.max(0.5, (Date.now() - t0) / 1000);
          const bytesDone = Math.min(file.size, done * chunkSize);
          ccTransferUpdate(done, chunks,
            `${done}/${chunks} chunks · ${ccFmtBytes(bytesDone)} · ${ccFmtSpeed(bytesDone / secs)}`, Math.round(done * 100 / chunks));
          tick();
        } catch (e) {
          active--; failed = e; reject(e);
        }
      };
      tick();
    });
    await refreshMe(); renderChat();
    toast(`File sent: ${file.name}(${chunks} chunks)`, 'ok');
  } catch (e) {
    toast(`Send interrupted (${done}/${chunks} chunks sent): ${e.message}`, 'err');
  } finally { S.uploading = false; ccTransferHide(); }
}

// Fetch all chunks in batches (16 per batch) and return the complete byte array; complete=false when something is missing.
async function collectFileChunks(fid, from, chunks) {
  const BATCH = 16;
  const parts = new Array(chunks);
  let got = 0, bytes = 0;
  const t0 = Date.now();
  for (let b = 0; b < chunks; b += BATCH) {
    if (S.transferCancel) throw new Error('Cancelled');
    const idxs = [];
    for (let i = b; i < Math.min(chunks, b + BATCH); i++) idxs.push(i);
    const r = await fetch(`/api/files/chunks?fid=${encodeURIComponent(fid)}&from=${encodeURIComponent(from)}&idx=${idxs.join(',')}`,
      { headers: { 'X-Token': S.token } });
    if (!r.ok) throw new Error(`Failed to fetch chunk (${r.status})`);
    const data = await r.json();
    if (!data.ok) throw new Error(chunkErrMsg(data.error));
    for (const it of (data.items || [])) {
      const bin = atob(it.data);
      const u8 = new Uint8Array(bin.length);
      for (let j = 0; j < bin.length; j++) u8[j] = bin.charCodeAt(j);
      parts[it.idx] = u8; got++; bytes += u8.length;
    }
    const secs = Math.max(0.5, (Date.now() - t0) / 1000);
    ccTransferUpdate(got, chunks, `${got}/${chunks} chunks · ${ccFmtBytes(bytes)} · ${ccFmtSpeed(bytes / secs)}`);
  }
  return { parts, got, complete: got >= chunks && parts.filter(Boolean).length >= chunks };
}

async function markFileSaved(fid, path) {
  try { await api('/api/files/saved', { body: { fid, path: path || '' } }); } catch (e) { /* A failed marking does not affect the save */ }
}

// After a file is saved, the "Open file" action on the bubble: desktop shells reveal the file in the file manager,
// Android hands it to the native layer to open the system way; a plain browser has no local path and only shows the downloads folder.
async function openSavedFile(fid, name) {
  const zh = S.lang === 'zh';
  const local = (me().files || {})[fid] || {};
  const path = local.path || '';
  const fname = name || local.name || '';
  if (window.CCDesktop && typeof window.CCDesktop.revealFile === 'function') {
    if (!path) return toast(zh ? 'The save location of this file was not recorded' : 'File location unavailable', 'err');
    try {
      const r = await window.CCDesktop.revealFile(path);
      if (r && r.ok === false) toast((zh ? 'Could not open the folder: ' : 'Cannot open folder: ') + (r.error || ''), 'err');
    } catch (e) { toast((zh ? 'Could not open the folder: ' : 'Cannot open folder: ') + (e.message || e), 'err'); }
    return;
  }
  const macReveal = window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.revealFile;
  if (macReveal) {
    if (!path) return toast(zh ? 'The save location of this file was not recorded' : 'File location unavailable', 'err');
    macReveal.postMessage({ path, name: fname });
    return;
  }
  if (window.CCAndroid && typeof window.CCAndroid.openFile === 'function') {
    window.CCAndroid.openFile(path, fname);
    return;
  }
  toast(zh ? 'Saved to the downloads folder; find it in the system download manager' : 'File saved to your Downloads folder', 'ok');
}

async function rejectFile(fid, from) {
  const zh = S.lang === 'zh';
  try {
    await api('/api/files/reject', { body: { fid, from } });
    await refreshMe(); renderChat();
    toast(zh ? 'Rejected this file and told the peer' : 'File rejected; the sender has been notified', 'ok');
  } catch (e) {
    toast((zh ? 'Reject failed: ' : 'Reject failed: ') + (e.message || e), 'err');
  }
}

async function acceptFile(fid, from, chunks, name) {
  try { await api('/api/files/reject', { body: { fid, from, accept: true } }); }
  catch (e) { /* Ignore: continue with the receive flow */ }
  await downloadFile(fid, from, chunks, name);
}

async function downloadFile(fid, from, chunks, name) {
  const zh = S.lang === 'zh';
  S.uploading = true;
  ccTransferShow(`${zh ? 'Receiving' : 'Receiving'}:${name || (zh ? 'File' : 'file')}`);
  try {
    // Android: write chunks to disk as they arrive instead of reading the whole package into JS memory and base64-ing it for the native layer (large files would OOM).
    if (androidStreamSaveAvailable()) {
      const saved = await streamFileToAndroid(fid, from, chunks, name);
      await markFileSaved(fid, saved && saved.path);
      await refreshMe(); renderChat();
      toast(`${zh ? 'File received and saved' : 'File saved'}${saved && saved.path ? ':' + saved.path : ''}`, 'ok');
      return;
    }
    const { parts, got, complete } = await collectFileChunks(fid, from, chunks);
    if (!complete) {
      toast(`Received ${got}/${chunks} chunks, ${chunks - got} missing; the chunk is not available yet, tap "Resume" later`, 'err');
      await refreshMe(); renderChat();
      return;
    }
    const blob = new Blob(parts);
    const savedBlob = await saveBlob(blob, name || 'download');
    // When the user cancels in the "save as" panel, saveBlob returns {ok:false}, so the saved receipt must not be written back.
    if (!savedBlob || savedBlob.ok === false) {
      toast(zh ? 'Save cancelled; the file was not written to disk' : 'Save cancelled; file was not saved', 'err');
      return;
    }
    await markFileSaved(fid, savedBlob.path || '');
    await refreshMe(); renderChat();
    toast('File received and saved', 'ok');
  } catch (e) {
    toast('Receive interrupted: ' + e.message, 'err');
  } finally { S.uploading = false; ccTransferHide(); }
}

async function previewImage(fid, from, chunks, name) {
  S.uploading = true;
  ccTransferShow(`Receiving: ${name || (S.lang === 'en' ? 'Image' : 'Image')}`);
  try {
    const { parts, got, complete } = await collectFileChunks(fid, from, chunks);
    if (!complete) {
      toast(`Received ${got}/${chunks} chunks, ${chunks - got} missing; tap "Resume" later`, 'err');
      return;
    }
    const blob = new Blob(parts);
    const url = URL.createObjectURL(blob);
    showModal(`<h2>${esc(name)}</h2>
      <img src="${url}" alt="${esc(name)}"
        style="display:block;max-width:100%;max-height:62vh;border-radius:12px;margin:12px auto;
               border:1px solid var(--line-strong)">
      <div class="row" style="margin-top:14px"><div class="spacer"></div>
        <button class="btn primary" onclick="downloadFromUrl('${jsq(url)}','${jsq(name)}');hideModal()">Save image</button>
        <button class="btn ghost" onclick="hideModal()">Close</button></div>`);
    setTimeout(() => URL.revokeObjectURL(url), 120000);
  } catch (e) { toast('Preview failed: ' + e.message, 'err'); }
  finally { S.uploading = false; ccTransferHide(); }
}

async function doShard() {
  try {
    const r = await api('/api/shard/replicate', { body: {} });
    showModal(`<h2>Profile sharding completed</h2>
      <div class="hint" style="margin:12px 0;line-height:2">
        The profile and friend relationships were encrypted and split with a <b>${r.k}</b> threshold, then hosted on <b>${r.holders.length}</b> neighbours:<br>
        <span class="mono">${r.holders.map(esc).join('<br>')}</span><br><br>
        A single leaked share cannot reconstruct the profile; when a neighbour goes offline the system migrates and rebuilds the shards.
      </div>
      <button class="btn primary block" onclick="hideModal()">Got it</button>`);
  } catch (e) { toast(e.message, 'err'); }
}

function saveHistory() {
  if (!S.conv) return;
  const msgs = (me().messages || {})[S.conv] || [];
  if (settings().allow_save_history === false) return toast(isPublicEdition(S.boot) ? 'Chat history saving is off' : 'The administrator disabled chat history saving', 'err');
  const blob = new Blob([JSON.stringify({ conv: S.conv, exported: new Date().toISOString(), messages: msgs }, null, 1)], { type: 'application/json' });
  saveBlob(blob, `chat-${S.conv}-${now()}.json`);
  toast('Chat history exported (visible on this device only)', 'ok');
}

function clearScreen() {
  if (!S.conv) return;
  const zh = S.lang !== 'en';
  /* No window.confirm: Android WebView shows a system-level "the page at ... says" dialog, and the macOS shell returns false when confirm is not implemented */
  askConfirm(
    zh ? 'Clear' : 'Clear screen',
    zh
      ? 'Clear this conversation\'s history on this device? Only the local view is cleared; the peer is unaffected and no on-chain data is deleted.'
      : 'Clear this conversation on this device only? The other side and on-chain data are kept.',
    () => doClearScreen());
}

async function doClearScreen() {
  const zh = S.lang !== 'en';
  const conv = S.conv;
  if (!conv) return;
  try {
    const r = await api('/api/chat/clear', { body: { conv } });
    if (r.state) S.me = r.state;
    await refreshMe();
    renderChat();
    toast(zh ? 'Screen cleared' : 'Screen cleared', 'ok');
  } catch (e) { toast(e.message, 'err'); }
}

/* In-page confirmation dialog (consistent across Android WebView, macOS, Windows and browsers) */
let __ccConfirmFn = null;
function askConfirm(title, text, onOk) {
  const zh = S.lang !== 'en';
  __ccConfirmFn = typeof onOk === 'function' ? onOk : null;
  showModal(`<h2>${esc(title)}</h2>
    <div class="update-notes" style="margin-top:12px"><div>${esc(text)}</div></div>
    <div class="row" style="margin-top:18px">
      <button class="btn ghost" onclick="__ccConfirmCancel()">${zh ? 'Cancel' : 'Cancel'}</button>
      <div class="spacer"></div>
      <button class="btn primary" onclick="__ccConfirmOk()">${zh ? 'OK' : 'Confirm'}</button>
    </div>`);
}
function __ccConfirmCancel() { __ccConfirmFn = null; hideModal(); }
function __ccConfirmOk() {
  const fn = __ccConfirmFn;
  __ccConfirmFn = null;
  hideModal();
  if (fn) { try { fn(); } catch (e) { toast(e.message || String(e), 'err'); } }
}

/* ---- Shared detail pages ---- */
function pageShell(title, sub, body) {
  return `<div class="page"><div class="page-inner">
    <div class="page-head">
      <div class="brand" style="margin:0"><div class="logo" style="width:38px;height:38px;font-size:18px">CC</div>
        <div><div style="font-size:19px;font-weight:800">${esc(title)}</div>
        <div class="hint">${esc(sub || '')}</div></div></div>
      <div class="spacer"></div>
      <button class="btn ghost small" onclick="backChat()">← Back to chat</button>
    </div>
    ${body}</div></div>`;
}

function backChat() { go('chat'); startChatPoll(); }

function renderProfile() {
  const p = me().profile || {};
  const avatars = ['◈', '✦', '❖', '✹', '☾', '☀', '⬢', '⚡', '⚑', '◐'];
  $app().innerHTML = pageShell('Edit profile', 'The profile is committed on-chain as a transaction and sharded with Shamir across online neighbours', `
    <div class="card page-card">
      <div class="form-grid">
        <label class="field wide"><span>Avatar symbol</span>
          <div class="avatar-picker" id="avatar-picker">
            ${avatars.map(a => `<div class="avatar-opt ${p.avatar === a ? 'on' : ''}" data-a="${a}" onclick="pickAvatar('${a}')">${a}</div>`).join('')}
          </div></label>
        <label class="field"><span>Nickname</span><input class="input" id="pf-nick" value="${esc(p.nickname || '')}"></label>
        <label class="field"><span>Region</span><input class="input" id="pf-region" value="${esc(p.region || '')}"></label>
        <label class="field wide"><span>Bio</span><textarea id="pf-sign" style="min-height:78px">${esc(p.signature || '')}</textarea></label>
        <label class="field"><span>Gender</span>
          <select class="select" id="pf-gender">
            ${['Private', 'Male', 'Female'].map(g => `<option ${p.gender === g ? 'selected' : ''}>${g}</option>`).join('')}
          </select></label>
        <label class="field"><span>User ID (read-only)</span><input class="input" value="${esc(me().user_id)}</span> ·
        Current passphrase slot: ${esc(me().user_id)}(${me().slot})<br>
        Profile, friends, blocklist and group members are all written to blocks; any tampering is rejected network-wide.${esc(me().label || '')}
    <div class="card flat">
      <h3>On-chain identity</h3>
      <div class="hint" style="margin-top:10px;line-height:2">
        User ID: <span class="mono">`);
  refreshAssetLedger();
}

async function refreshAssetLedger() {
  const el = document.getElementById('asset-ledger-view');
  if (!el) return;
  try {
    const r = await api('/api/asset/status');
    const it = (r.items || []).find(x => x.user_id === me().user_id) || {};
    if (!it.batch) {
      el.textContent = 'No on-chain ledger on this device yet; the first backup runs automatically after sign-in, or tap the button below to back up now.';
      return;
    }
    const t = it.last_ts ? new Date(it.last_ts * 1000).toLocaleString() : '—';
    el.innerHTML = `Last backup: ${esc(t)}<br>
      On-chain ${it.chain_pieces} shards · local lead ${it.lead_pieces} shards · any ${it.k} shards can restore (${it.n} shards)`;
  } catch (e) {
    el.textContent = e.message || 'Load failed';
  }
}

async function doAssetBackup() {
  try {
    const r = await api('/api/asset/backup', { body: {} });
    toast(`Wrote ${r.chain_pieces} shards on-chain, keeping ${r.lead_pieces} lead shard(s) locally`, 'ok');
    refreshAssetLedger();
  } catch (e) { toast(e.message, 'err'); }
}

function pickAvatar(a) {
  document.querySelectorAll('.avatar-opt').forEach(el => el.classList.toggle('on', el.dataset.a === a));
}
async function saveProfile() {
  try {
    const avatar = document.querySelector('.avatar-opt.on')?.dataset.a || '◈';
    const r = await api('/api/profile/update', { body: { profile: {
      nickname: document.getElementById('pf-nick').value.trim(),
      region: document.getElementById('pf-region').value.trim(),
      signature: document.getElementById('pf-sign').value.trim(),
      gender: document.getElementById('pf-gender').value,
      avatar,
    } } });
    me().profile = r.profile;
    toast('Profile updated and committed on-chain', 'ok');
    renderUserSettings();
  } catch (e) { toast(e.message, 'err'); }
}
function exportCert() {
  showModal(`
    <h2>Export certificate</h2>
    <div class="notice" style="margin:10px 0 14px"><span>⚠</span><div>The certificate bundle is encrypted as binary ciphertext with the passphrase of slot 1 and the interface never shows any certificate content. The server does not store it and cannot recover it, so never send it to anyone.</div></div>
    <label class="field"><span>${esc(tx('import.passwordLabel', 'Passphrase slot 1'))}</span>
      <input class="input" id="ec-pw" type="password" autocomplete="off"
        placeholder="${esc(tx('import.passwordPlaceholder', 'Enter the passphrase for passphrase slot 1 of this certificate'))}"></label>
    <div id="ec-state" class="hint" style="margin:10px 0 14px"></div>
    <div class="row">
      <div class="spacer"></div>
      <button class="btn" onclick="hideModal()">Cancel</button>
      <button class="btn primary" id="ec-save" onclick="saveExportCertNow()">Generate the encrypted bundle and save</button>
    </div>
  `);
}

async function saveExportCertNow() {
  const pw = (document.getElementById('ec-pw').value || '').trim();
  if (!pw) return toast(tx('import.passwordPlaceholder', 'Enter passphrase slot 1'), 'err');
  const btn = document.getElementById('ec-save');
  const st = document.getElementById('ec-state');
  if (btn) btn.disabled = true;
  if (st) st.textContent = 'Status: generating the encrypted certificate bundle…';
  try {
    const { bundle, filename } = await fetchCertBundle(pw);
    const blob = new Blob([b64ToBuf(bundle)], { type: 'application/octet-stream' });
    const r = await saveBlob(blob, filename, { ask: true });
    if (btn) btn.disabled = false;
    if (r && r.ok) {
      toast('The certificate bundle is saved', 'ok');
      hideModal();
    } else {
      if (st) st.textContent = 'Status: not saved (you closed the save panel)';
    }
  } catch (e) {
    if (btn) btn.disabled = false;
    if (st) st.textContent = '';
    toast(e.message, 'err');
  }
}

/* State backup bundle: certificate + full chain snapshot + local chat state, encrypted as one archive with its own passphrase and saved to your own storage */
function exportBackup() {
  showModal(`
    <h2>Export state backup</h2>
    <div class="notice" style="margin:10px 0 14px"><span>⚠</span><div>The backup is encrypted as one archive with the passphrase you set and contains the identity certificate, the chain snapshot and this device's chat state. The passphrase is never written to disk and cannot be recovered, so keep the file in your own folder or cloud drive and never send it to anyone.</div></div>
    <label class="field"><span>Backup passphrase (at least 6 characters)</span>
      <input class="input" id="bb-pw" type="password" autocomplete="off"
        placeholder="Set a backup passphrase; you need it to import"></label>
    <label class="field"><span>Confirm backup passphrase</span>
      <input class="input" id="bb-pw2" type="password" autocomplete="off"
        placeholder="Enter the backup passphrase again"></label>
    <div id="bb-state" class="hint" style="margin:10px 0 14px"></div>
    <div class="row">
      <div class="spacer"></div>
      <button class="btn" onclick="hideModal()">Cancel</button>
      <button class="btn primary" id="bb-save" onclick="saveExportBackupNow()">Generate the encrypted backup and save</button>
    </div>
  `);
}

async function saveExportBackupNow() {
  const pw = (document.getElementById('bb-pw').value || '').trim();
  const pw2 = (document.getElementById('bb-pw2').value || '').trim();
  if (pw.length < 6) return toast('The backup passphrase must be at least 6 characters', 'err');
  if (pw !== pw2) return toast('The two backup passphrases do not match', 'err');
  const btn = document.getElementById('bb-save');
  const st = document.getElementById('bb-state');
  if (btn) btn.disabled = true;
  if (st) st.textContent = 'Status: generating the encrypted backup bundle…';
  try {
    const r = await api('/api/backup/export', { body: { password: pw } });
    const blob = new Blob([b64ToBuf(r.bundle)], { type: 'application/octet-stream' });
    const res = await saveBlob(blob, r.filename, { ask: true });
    if (btn) btn.disabled = false;
    if (res && res.ok) {
      toast('The backup bundle is saved', 'ok');
      hideModal();
    } else if (st) {
      st.textContent = 'Status: not saved (you closed the save panel)';
    }
  } catch (e) {
    if (btn) btn.disabled = false;
    if (st) st.textContent = '';
    toast(e.message, 'err');
  }
}
function renderUserSettings() {
  const p = me().profile || {};
  const keep = (me().prefs || {}).clear_on_logout === false;
  const avatars = ['◈', '✦', '❖', '✹', '☾', '☀', '⬢', '⚡', '⚑', '◐'];
  const slot = me().slot;
  const publicEdition = isPublicEdition(S.boot);
  const labels = ['Primary passphrase · normal chat view', 'Second passphrase · fresh decoy view', 'Third passphrase · self-destruct'];
  const descs = [
    'Opens the regular chat view and keeps your friends, messages and assets.',
    publicEdition
      ? 'Opens a brand-new empty chat view and clears the messages of the primary passphrase.'
      : 'Opens a brand-new empty chat view and clears the messages of the primary passphrase, as configured by the administrator.',
    'Signing in destroys all local data, the certificate and chat history, and revokes the account on-chain.',
  ];
  $app().innerHTML = pageShell('Settings', 'Profile, passphrases and local data policy in one place', `
    <div class="card page-card">
      <h3>Profile</h3>
      <div class="form-grid" style="margin-top:12px">
        <label class="field wide"><span>Avatar symbol</span>
          <div class="avatar-picker" id="avatar-picker">
            ${avatars.map(a => `<div class="avatar-opt ${p.avatar === a ? 'on' : ''}" data-a="${a}" onclick="pickAvatar('${a}')">${a}</div>`).join('')}
          </div></label>
        <label class="field"><span>Nickname</span><input class="input" id="pf-nick" value="${esc(p.nickname || '')}"></label>
        <label class="field"><span>Region</span><input class="input" id="pf-region" value="${esc(p.region || '')}"></label>
        <label class="field wide"><span>Bio</span><textarea id="pf-sign" style="min-height:78px">${esc(p.signature || '')}</textarea></label>
        <label class="field"><span>Gender</span>
          <select class="select" id="pf-gender">
            ${['Private', 'Male', 'Female'].map(g => `<option ${p.gender === g ? 'selected' : ''}>${g}</option>`).join('')}
          </select></label>
        <label class="field"><span>User ID (read-only)</span><input class="input" value="${esc(me().user_id)}" disabled></label>
      </div>
      <div class="divider"></div>
      <div class="row wrap">
        <button class="btn primary" onclick="saveProfile()">Save profile</button>
        <button class="btn" onclick="doShard()">Shard profile</button>
        <button class="btn ghost" onclick="exportCert()">Export certificate</button>
        <button class="btn ghost" onclick="exportBackup()">Export state backup</button>
        <button class="btn ghost" onclick="openInstallers()">${S.lang === 'en' ? 'Updates · Installers' : 'Installers / updates'}</button>${[1, 2, 3].map(i => `<div class="slot-card ${slot === i ? 'active' : ''}">
          <h4>Passphrase ${i} ${slot === i ? '<span class=\"tag acc\">current</span>' : ''}</h4>
          <p><b>${labels[i - 1]}</b><br>${descs[i - 1]}</p></div>`).join('')}
      </div>
      <div class="divider"></div>
      <h3>Change the current passphrase</h3>
      <div class="form-grid" style="margin-top:12px">
        <label class="field"><span>Current passphrase</span><input class="input" id="pw-old" type="password"></label>
        <label class="field"><span>New passphrase (at least 8 characters, letters and digits)</span><input class="input" id="pw-new" type="password"></label>
        <label class="field"><span>Confirm new passphrase</span><input class="input" id="pw-new2" type="password"></label>
      </div>
      <button class="btn primary" onclick="doChangePw()">Change passphrase</button>
      <div class="divider"></div>
      <h3>Add a new passphrase slot</h3>
      <div class="hint" style="margin:8px 0 12px">${publicEdition
        ? `Up to ${settings().max_passwords || 3} passphrases on this device. Once added, that passphrase opens its own separate view.`
        : `The limit is configured in the administrator console (currently ${settings().max_passwords || 3}). Once added, that passphrase opens its own separate view.`}</div>
      <div class="form-grid">
        <label class="field"><span>Current passphrase (used to verify identity)</span><input class="input" id="pw-cur" type="password"></label>
        <label class="field"><span>New passphrase</span><input class="input" id="pw-add" type="password"></label>
        <label class="field wide"><span>Label</span><input class="input" id="pw-label" placeholder="e.g. backup passphrase"></label>
      </div>
      <button class="btn" onclick="doAddPw()">Add passphrase slot</button>
    </div>

    <div class="card page-card">
      <div class="row"><h3>Sign out</h3><div class="spacer"></div>
        <span class="tag ${keep ? 'ok' : ''}">${keep ? 'Keep' : 'Sign out and wipe'}</span></div>
      <label class="switch ${keep ? 'on' : ''}" style="margin-top:16px" onclick="toggleLogoutClear(this)">
        <div class="track"><i></i></div>
        <span>Keep chats and sessions after signing out</span>
        <div class="spacer"></div>
        <span class="tag ${keep ? 'ok' : ''}">${keep ? 'Keep' : 'Wipe'}</span>${me().slot})<br>
        Profile, friends, blocklist and group members are all written to blocks.${esc(me().label || '')}Chat history is kept after signing out`);
}

async function toggleLogoutClear(el) {
  const keep = !el.classList.contains('on');
  try {
    const r = await api('/api/prefs', { body: { clear_on_logout: !keep } });
    S.me.prefs = r.prefs;
    toast(keep ? 'Chat history is wiped after signing out' : 'Chat history is wiped after signing out', 'ok');
    renderUserSettings();
  } catch (e) { toast(e.message, 'err'); renderUserSettings(); }
}

/* ---- Node centre: online time / level / reputation / shard hosting / EXP and coins ---- */
function renderRelayGuide(relay) {
  const ep = relay.endpoint || '';
  const lan = relay.lan_ip || '';
  const pub = relay.public_ip || '';
  const port = relay.p2p_port || '';
  const peers = (relay.relay_peers || []).length;
  const on = !!relay.relay_server;
  const en = S.lang === 'en';
  const reachable = !!relay.reachable;
  const needMap = !!relay.port_mapping_required;
  const statusTag = !on
    ? `<span class="tag warn">${en ? 'Relay off' : 'Relay stopped'}</span>`
    : ep
      ? `<span class="tag ${reachable ? 'ok' : 'warn'}">${en ? 'Advertising' : 'Endpoint announced'} ${esc(ep)}${reachable ? '' : (en ? ' (unverified)' : '(reachability unverified)')}</span>`
      : `<span class="tag">${en ? 'LAN only' : 'LAN announcement only'}</span>`;
  const reachTag = ep
    ? `<span class="tag ${reachable ? 'ok' : 'warn'}">${reachable ? (en ? 'Reachable' : 'Endpoint reachable') : (en ? 'Unreachable' : 'Endpoint unreachable')}</span>`
    : `<span class="tag warn">${en ? 'No public address detected' : 'No public address detected'}</span>`;
  return `
    <h3>${en ? 'Relay & public reachability' : 'Relay and public network reachable'}</h3>
    <div class="row wrap" style="margin:8px 0 10px">
      ${statusTag}
      ${reachTag}
      <span class="tag">${en ? 'Neighbor relays' : 'Neighbour relay'} ${peers}</span>
    </div>
    <div class="hint mono" style="line-height:1.9">
      ${en ? 'LAN IP' : 'Local LAN IP'}:${esc(lan || '—')}<br>
      ${relay.lan_ipv6 ? `${en ? 'LAN IPv6' : 'Local LAN IPv6'}:${esc(relay.lan_ipv6)}<br>` : ''}
      ${en ? 'Detected public IP' : 'Auto-detected public IP'}:${esc(pub || '—')}<br>
      ${en ? 'Announced endpoint' : 'Announced endpoint'}:${esc(ep || '—')}
    </div>
    <div class="hint" style="line-height:1.85">
      ${en
        ? 'The announce address is detected automatically by the app; manual entry is disabled.'
        : 'The announced address is detected from this device\'s IP automatically and cannot be entered manually.'}<br>
      ${en
        ? 'Same LAN: auto-discovered, no setup needed.'
        : 'Same LAN: direct connections are discovered automatically with no configuration.'}<br>
      ${en
        ? 'To let nodes on other networks forward through you (public relay):'
        : 'To relay traffic for nodes on the internet or other home networks (public relay):'}
      <ol style="margin:6px 0 0 18px;padding:0">
        <li>${en ? 'Check public IP: if the detected address is blank or starts with 10.x / 100.64.x / 192.168.x / 172.16–31.x, you are behind carrier NAT: apply for a public IP, or use a tunnel / DDNS.'
                 : 'Check your public IP: if detection returns nothing, or the address starts with 10.x / 100.64.x / 192.168.x / 172.16–31.x, you are behind carrier-grade NAT and need a public IP, port forwarding, or a tunnel / DDNS.'}</li>
        <li>${en ? `Router port mapping (virtual server / NAT forwarding): external and internal port both = P2P port ${esc(port)}; internal IP = this machine's LAN IP ${esc(lan || '(see above)')}; protocol TCP (UDP also recommended).`
                 : `Map the port in your router (virtual server / NAT forwarding): set both the external and internal port to this device's P2P port ${esc(port)}; set the internal IP to this device's LAN IP ${esc(lan || '(see above)')}; choose TCP (allowing UDP as well is recommended).`}</li>
        <li>${en ? 'Allow this P2P port in the local firewall / security software.'
                 : 'Allow this P2P port in the local firewall / security software.'}</li>
      </ol>
      <div style="margin-top:6px">${needMap
        ? (en ? 'No reachable public endpoint detected yet: map the P2P port on the router, or use a tunnel/DDNS. Until the endpoint verifies as reachable, node online/storage rewards will not be earned; real shard serving still counts.'
              : 'No reachable public endpoint detected yet: map the P2P port on your router, or use a tunnel / DDNS. Node online and storage rewards are not counted until the endpoint verifies as reachable; actual shard service is still counted.')
        : (en ? 'Without mapping, external nodes cannot connect to you proactively (same-LAN peers can still discover you directly). You can still dial out to reachable online peers, so normal chat is unaffected.'
              : 'Without port mapping, nodes on the internet cannot connect in to this device (nodes on the same LAN segment are still discovered automatically); this device can still connect out to known reachable online nodes, so messaging works normally.')}</div>
    </div>`;
}

async function openNodeCenter() {
  try {
    const r = await api('/api/node');
    let rep = { score: 0, factors: [], endorsement_count: 0, has_announce: false };
    try { rep = await api('/api/rep'); } catch (e) {}
    const mb = Math.round((r.storage_limit_bytes || 0) / 1048576);
    const score = r.score || {};
    const sh = r.shard_host || { mode: 'auto', choices: [], peers: [] };
    const shMode = ['auto', 'manual'].includes(sh.mode) ? sh.mode : 'auto';
    const shChoices = new Set(sh.choices || []);
    const shPeers = [...(sh.peers || [])].sort((a, b) => (b.rep ?? 0) - (a.rep ?? 0));
    const np = r.network_prefs || {};
    const eff = (k, d) => (np[k] && np[k].effective != null ? np[k].effective : d);
    const fmt = (n) => (n >= 1073741824 ? (n / 1073741824).toFixed(2) + ' GB'
      : n >= 1048576 ? (n / 1048576).toFixed(1) + ' MB' : (n || 0) + ' B');
    const html = `
      <div class="row wrap" style="margin:10px 0 14px">
        <span class="tag acc">Node ${esc(r.node_id)}</span>
        <span class="tag">Online ${dur(r.uptime_seconds)}</span>
        <span class="tag">Neighbours ${r.peers}</span>
        <span class="tag ${score.score >= 60 ? 'ok' : 'warn'}">Reputation ${score.score ?? 0}</span>
      </div>
      <div class="hint mono" style="line-height:1.9">Global ID: ${esc(r.global_id || '')}<br>
        Network code: ${esc(r.network_id || '—')} · ${esc(r.edition || '')} edition<br>
        Level score: online ${score.online_score ?? 0} / storage ${score.storage_score ?? 0}
        / service ${score.service_score ?? 0} / reputation ${score.reputation_score ?? 0}
        / level ${score.level_score ?? 0}</div>
      <div class="divider"></div>
      <h3>${S.lang === 'en' ? 'On-chain reputation' : 'On-chain reputation'}</h3>
      <div class="row wrap" style="margin:8px 0">
        <span class="tag ${rep.score >= 60 ? 'ok' : 'warn'}">${S.lang === 'en' ? 'Rep' : 'Reputation'} ${rep.score ?? 0}</span>
        <span class="tag">${S.lang === 'en' ? 'Endorsed' : 'Adopted'} ${rep.endorsement_count ?? 0}</span>
        <span class="tag ${rep.has_announce ? 'ok' : 'warn'}">${rep.has_announce ? (S.lang === 'en' ? 'Announced' : 'Announced on-chain') : (S.lang === 'en' ? 'Not announced' : 'Not announced')}</span>
      </div>
      <div class="hint" style="line-height:1.9">
        ${(rep.factors || []).map(f => `${esc(f.label)} ${f.score}`).join(' · ') || '—'}
      </div>
      <button class="btn" style="margin-top:8px" onclick="announceRep()">${S.lang === 'en' ? 'Publish my hosting stats to chain' : 'Announce my hosted data on-chain'}</button>
      <div class="divider"></div>
      <h3>${S.lang === 'en' ? 'Node network' : 'Node network'}</h3>
      <label class="switch ${r.node_running ? 'on' : ''}" onclick="toggleNodeNetwork(event,this)">
        <div class="track"><i></i></div>
        <span>${S.lang === 'en' ? 'Enable P2P node and public relay' : 'Start the local P2P node and public rendezvous'}</span>
        <div class="spacer"></div>
        <span class="tag ${r.node_running ? 'ok' : 'warn'}">${r.node_running
          ? (S.lang === 'en' ? 'On' : 'On') : (S.lang === 'en' ? 'Off' : 'Off')}</span>
      </label>
      <div class="hint" style="margin:8px 0 12px">${S.lang === 'en'
        ? 'Turning the node off only stops network discovery and relay; local data, certificates and messages are kept.'
        : 'Turning the node off only stops network discovery and relaying; local data, certificates and chat history are kept.'}</div>
      ${renderRelayGuide(r.relay || {})}
      <div class="divider"></div>
      <h3>${S.lang === 'en' ? 'Local network preferences' : 'Local network preferences'}</h3>
      <div class="hint" style="margin:6px 0 10px;line-height:1.8">${S.lang === 'en'
        ? 'These overrides stay on this device only; they are never written to chain or broadcast. The relay announce address is detected automatically and cannot be entered manually.'
        : 'These overrides are stored on this device only and are never committed or broadcast; the relay announcement address is detected automatically and cannot be entered manually.'}</div>
      <div class="hint" style="margin:6px 0 10px;line-height:1.8">${S.lang === 'en'
        ? 'Idle auto sign-out does not apply while this device serves as an admin node or a verified reachable relay: sign out manually instead.'
        : 'Any device that serves as a node or relay (an admin console, or a local relay whose endpoint verifies as reachable) is not signed out for being idle and can only be signed out manually.'}</div>
      <label class="row wrap" style="margin:6px 0;gap:8px;align-items:center">
        <input type="checkbox" id="np-relay-server" ${eff('relay_server_enabled', true) ? 'checked' : ''}>
        <span>${S.lang === 'en' ? 'This node acts as a relay' : 'Act as a relay (forward neighbour messages, blocks and snapshots)'}</span>
      </label>
      <label class="row wrap" style="margin:6px 0;gap:8px;align-items:center">
        <input type="checkbox" id="np-public-relay" ${eff('public_relay_enabled', true) ? 'checked' : ''}>
        <span>${S.lang === 'en' ? 'Public rendezvous (discovery across LANs)' : 'Public rendezvous (cross-LAN discovery and relaying)'}</span>
      </label>
      <label class="row wrap" style="margin:6px 0;gap:8px;align-items:center">
        <input type="checkbox" id="np-ui-lan" data-prev="${r.ui_lan_access ? '1' : '0'}" ${r.ui_lan_access ? 'checked' : ''}>
        <span>${S.lang === 'en' ? 'Allow LAN browsers to open this UI' : 'Allow same-subnet browsers to open the local interface'}</span>
      </label>
      <div class="hint" style="margin:4px 0 6px;line-height:1.8">${S.lang === 'en'
        ? 'When on, the UI listens on all interfaces and other devices on the same network can reach it over plain HTTP. The change takes effect after restarting the app. Keep off unless you need to open the UI from another device\'s browser.'
        : 'When enabled the interface listens on every network card and other devices on the same network can reach it over plain HTTP; restart the app after saving. Keep it off unless you need to operate it from another device\'s browser.'}</div>
      <button class="btn" style="margin-top:10px" onclick="saveNodeNetworkPrefs()">${S.lang === 'en' ? 'Save local preferences' : 'Save local preferences'}</button>
      <div class="divider"></div>
      <h3>Shard hosting</h3>
      <div class="row wrap" style="margin:8px 0 12px">
        <span class="tag">Stored ${r.shards_stored} shards</span>${fmt(r.stored_bytes)} / ${mb} MB</span>
        <span class="tag">Service ${fmt(r.served_bytes)}</span>
        <span class="tag">Challenges ${r.challenges_passed} passed / ${r.challenges_failed} failed</span>${r.storage_enabled ? 'on' : ''}" onclick="toggleNodeStorage(event,this)">
        <div class="track"><i></i></div>
        <span>Allow this node to host neighbour shards</span><div class="spacer"></div>
        <span class="tag ${r.storage_enabled ? 'ok' : ''}">${r.storage_enabled ? 'On' : 'Off'}</span>
      </label>
      <div class="form-grid" style="margin-top:12px">
        <label class="field"><span>Maximum hosting capacity (MB, 64–1048576)</span>
          <input class="input" id="node-cap" type="number" min="64" value="${mb}"></label>
      </div>
      <button class="btn" onclick="saveNodeCapacity()">Save capacity</button>
      <div class="hint" style="margin:10px 0 0;line-height:1.8">${S.lang === 'en'
        ? `Remote shard backup needs at least one online peer session (currently ${r.peers}). If the node is off or no peer is reachable, shares stay local only and recovery after reinstall may fall below the threshold; peers on the same LAN can still back each other up.`
        : ` Remote shard backups need at least one online neighbour session (currently ${r.peers}). When the node is off or no neighbour is reachable, shares can only stay on this device, so cross-device or reinstall recovery may fall short of the shard threshold; with a neighbour on the same LAN they can still back each other up.`}</div>
      <div class="divider"></div>
      <h3>${S.lang === 'en' ? 'Shard host selection' : 'Shard storage nodes'}</h3>
      <input type="radio" name="shard-mode" value="auto" ${shMode === 'auto' ? 'checked' : ''} style="display:none">
      <input type="radio" name="shard-mode" value="manual" ${shMode === 'manual' ? 'checked' : ''} style="display:none">
      <div class="row wrap" style="margin:8px 0 10px;gap:8px">
        <button class="btn ${shMode === 'auto' ? '' : 'ghost'}" data-shard-mode="auto" onclick="setShardMode('auto')">${S.lang === 'en' ? 'Auto: high-reputation peers' : 'Auto: pick high-reputation nodes'}</button>
        <button class="btn ${shMode === 'manual' ? '' : 'ghost'}" data-shard-mode="manual" onclick="setShardMode('manual')">${S.lang === 'en' ? 'Manual: pick nodes' : 'Manual: choose storage nodes'}</button>
      </div>
      <div id="shard-manual" style="display:${shMode === 'manual' ? '' : 'none'}">
        ${shPeers.length ? shPeers.map(p => `
          <label class="row wrap" style="margin:6px 0;gap:8px;align-items:center">
            <input type="checkbox" name="shard-host" value="${esc(p.node)}" ${shChoices.has(p.node) ? 'checked' : ''} ${p.store_ok ? '' : 'disabled'}>
            <span class="mono">${esc((p.node || '').slice(0, 10))}</span>
            <span class="tag ${(p.rep ?? 0) >= 0 ? 'ok' : 'warn'}">${S.lang === 'en' ? 'Rep' : 'Reputation'} ${p.rep ?? 0}</span>
            <span class="tag">${p.free_mb || 0} MB</span>
            ${p.store_ok ? '' : '<span class="tag warn">' + (S.lang === 'en' ? 'Not hosting' : 'Not hosting') + '</span>'}
          </label>`).join('')
          : `<div class="hint">${S.lang === 'en' ? 'No online peer yet. Hosting nodes appear here after they connect.' : 'No online neighbours yet; nodes appear here once they connect.'}</div>`}
      </div>
      <div class="hint" style="margin:8px 0 0;line-height:1.8">${S.lang === 'en'
        ? 'Auto mode ranks eligible online peers by reputation and recency, then samples from the top pool. Manual mode keeps your pinned nodes first; missing slots are filled from high-reputation peers, and leftovers stay local.'
        : 'Auto mode: online neighbours with hosting enabled are ranked by reputation and recent activity, then picked at random from the high-score pool. Manual mode: selected nodes are used first; missing shares are filled by high-score nodes, and if still short this device hosts them itself.'}</div>
      <button class="btn" style="margin-top:10px" onclick="saveShardHost()">${S.lang === 'en' ? 'Save shard hosts' : 'Save shard nodes'}</button>
      <div class="divider"></div>
      <h3>${S.lang === 'en' ? 'Node rewards' : 'Node incentives'}</h3>
      <div class="hint" style="line-height:1.9">${S.lang === 'en'
        ? `${r.rewards?.exp_per_hour ?? 0} EXP/hour · ${r.rewards?.coins_per_gb_hour ?? 0} Coins/GB-hour · ${r.rewards?.coins_per_served_gb ?? 0} Coins/GB served`
        : ` EXP per hour ${r.rewards?.exp_per_hour ?? 0} · per GB·hour ${r.rewards?.coins_per_gb_hour ?? 0} chain coins · actual service per GB ${r.rewards?.coins_per_served_gb ?? 0} chain coins`}</div>
      <div class="row wrap" style="margin:12px 0">
        <span class="tag warn">${S.lang === 'en' ? `${r.pending_exp ?? 0} EXP pending` : `Unclaimed ${r.pending_exp ?? 0} EXP`}</span>
        <span class="tag warn">${r.pending_coins ?? 0} ${S.lang === 'en' ? 'Coins' : 'Chain coins'}</span>
      </div>
      <div class="row"><button class="btn primary" onclick="claimNodeRewards()">${S.lang === 'en' ? 'Claim node rewards' : 'Claim node rewards'}</button></div>`;
    mountCenter(S.lang === 'en' ? 'Node' : 'Node centre', html);
  } catch (e) { toast(e.message, 'err'); }
}

async function toggleNodeNetwork(event, el) {
  if (event) { event.preventDefault(); event.stopPropagation(); }
  const on = !el.classList.contains('on');
  try {
    await api('/api/node/network', { body: { enabled: on } });
    toast(on ? (S.lang === 'en' ? 'Node network enabled' : 'Node network started')
             : (S.lang === 'en' ? 'Node network disabled' : 'Node network stopped'), 'ok');
    openNodeCenter();
  } catch (e) { toast(e.message, 'err'); openNodeCenter(); }
}

async function toggleNodeStorage(event, el) {
  if (event) { event.preventDefault(); event.stopPropagation(); }
  const on = !el.classList.contains('on');
  try {
    await api('/api/node/settings', { body: { patch: { node_storage_enabled: on } } });
    toast(on ? 'Shard hosting enabled' : 'Shard hosting disabled', 'ok');
    openNodeCenter();
  } catch (e) { toast(e.message, 'err'); openNodeCenter(); }
}

async function saveNodeCapacity() {
  try {
    const mb = Number(document.getElementById('node-cap').value || 0);
    if (mb < 64) return toast('Capacity must be at least 64 MB', 'err');
    await api('/api/node/settings', { body: { patch: { node_max_storage_mb: mb } } });
    toast('Node capacity saved', 'ok');
    openNodeCenter();
  } catch (e) { toast(e.message, 'err'); }
}

async function saveNodeNetworkPrefs() {
  try {
    const lanBox = document.getElementById('np-ui-lan');
    const lanOn = lanBox.checked;
    if (lanOn && lanBox.dataset.prev !== '1') {
      const msg = S.lang === 'en'
        ? 'Allow other devices on the same network to open this UI over plain HTTP?'
        : 'Allow other devices on the same network to open this interface over plain HTTP?';
      if (!confirm(msg)) return;
    }
    const patch = {
      relay_server_enabled: document.getElementById('np-relay-server').checked,
      public_relay_enabled: document.getElementById('np-public-relay').checked,
      ui_lan_access: lanOn,
    };
    await api('/api/node/settings', { body: { patch } });
    toast(lanOn
      ? (S.lang === 'en' ? 'Saved; restart to expose the UI on the LAN' : 'Saved; LAN access takes effect after a restart')
      : (S.lang === 'en' ? 'Local preferences saved' : 'Local preferences saved'), 'ok');
    openNodeCenter();
  } catch (e) { toast(e.message, 'err'); openNodeCenter(); }
}

function setShardMode(mode) {
  document.querySelectorAll('input[name="shard-mode"]').forEach(i => {
    i.checked = i.value === mode;
  });
  const sec = document.getElementById('shard-manual');
  if (sec) sec.style.display = mode === 'manual' ? '' : 'none';
  document.querySelectorAll('button[data-shard-mode]').forEach(b => {
    b.classList.toggle('ghost', b.dataset.shardMode !== mode);
  });
}

async function saveShardHost() {
  try {
    const mode = (document.querySelector('input[name="shard-mode"]:checked') || {}).value || 'auto';
    const choices = [...document.querySelectorAll('input[name="shard-host"]:checked')].map(i => i.value);
    await api('/api/node/settings', { body: { patch: { shard_host_mode: mode, shard_host_choices: choices } } });
    toast(mode === 'manual' ? 'Manual storage nodes saved' : 'Switched to automatic shard selection', 'ok');
    openNodeCenter();
  } catch (e) { toast(e.message, 'err'); openNodeCenter(); }
}

async function announceRep() {
  try {
    await api('/api/rep/announce', { body: {} });
    toast(S.lang === 'en' ? 'Hosting stats announced to chain' : 'Hosted data announced on-chain', 'ok');
    openNodeCenter();
  } catch (e) { toast(e.message, 'err'); }
}

async function endorseUser(target, active) {
  try {
    await api('/api/rep/endorse', { body: { target, active: !!active } });
    toast(active ? (S.lang === 'en' ? 'Endorsed' : 'Adopted') : (S.lang === 'en' ? 'Endorsement removed' : 'Adoption revoked'), 'ok');
    await refreshMe(); renderChat();
  } catch (e) { toast(e.message, 'err'); }
}

async function claimNodeRewards() {
  try {
    const r = await api('/api/node/claim', { body: {} });
    if (r.state) S.me = Object.assign(S.me || {}, r.state, { token: S.token });
    toast(S.lang === 'en' ? `Claimed ${r.exp} EXP / ${r.coins} Coins` : `Claimed ${r.exp} EXP / ${r.coins} chain coins`, 'ok');
    openNodeCenter();
  } catch (e) { toast(e.message, 'err'); }
}

/* ---- Subchain centre: main-chain anchoring + cross-chain global ID ---- */
async function openSubchainCenter() {
  try {
    const r = await api('/api/subchains');
    const mineId = S.me && S.me.user_id;
    const quotaLine = r.next_is_paid
      ? (S.lang === 'en' ? `Next subchain: Lv ${r.next_min_level} + ${r.next_cost} Coins; current Lv ${r.level}, balance ${r.coins}` : `The next subchain needs Lv ${r.next_min_level} + ${r.next_cost} chain coins; currently Lv ${r.level}, balance ${r.coins}`)
      : `, and you can still create ${r.remaining_free} subchains for free (${r.free_count} free ones in total)`;
    const repLine = Number(r.min_rep || 0) > 0
      ? (r.rep_ok
        ? `Reputation threshold: ≥ ${r.min_rep} (currently ${r.my_rep}, met)`
        : `Reputation threshold: ≥ ${r.min_rep} (currently ${r.my_rep}, not met)`)
      : `Reputation threshold: none (current reputation ${r.my_rep ?? 0})`;
    const rows = (r.subchains || []).map(s => `
      <div class="list-item">
        <div><b class="mono">${esc(s.chain_id)}</b> · ${esc(s.name || '')}</div>
        <div class="li-sub">Creator ${esc(s.owner || '')} · height ${s.height ?? 0}
          · anchor ${esc((s.head || '').slice(0, 12))}</div>
        <div class="row" style="margin-top:6px">
          ${s.owner === mineId
            ? `<button class="btn small" onclick="anchorSubchain('${jsq(s.chain_id)}')">Update anchor</button>
               <button class="btn small danger" onclick="confirmDeleteSubchain('${jsq(s.chain_id)}','${jsq(s.name || '')}')">Delete subchain</button>` : ''}
          <button class="btn small" onclick="useSubchain('${jsq(s.chain_id)}')">Fill in for a cross-chain send</button>
        </div>
      </div>`).join('') || '<div class=\"hint\">No anchored subchains yet</div>';
    const html = `
      <div class="hint" style="line-height:1.9;margin:8px 0 12px">
        Main network code: <b class="mono">${esc(r.network_id || '—')}</b><br>
        A subchain is an independent namespace anchored on the main chain by an ordinary user; cross-chain sends use
        <b class="mono">userID@subchainCode</b>, and messages stay end-to-end encrypted.
      </div>
      <div class="notice" style="margin-bottom:12px">${quotaLine}</div>
      <div class="hint" style="margin-bottom:12px">${repLine}</div>
      <div class="form-grid">
        <label class="field"><span>Subchain name</span>
          <input class="input" id="sc-name" placeholder="e.g. my private space"></label>
      </div>
      <button class="btn primary" onclick="createSubchain()" ${r.can_create ? '' : 'disabled'}>Create subchain and anchor to the main chain</button>
      <div class="divider"></div>
      <h3>Anchored subchains</h3>
      <div class="list">${rows}</div>
      <div class="divider"></div>
      <h3>Cross-chain send</h3>
      <div class="form-grid">
        <label class="field"><span>Global ID</span>
          <input class="input mono" id="sc-to" placeholder="userID@SC-XXXXXXXX"></label>
        <label class="field"><span>Message</span>
          <input class="input" id="sc-text" placeholder="Enter a cross-chain message"></label>
      </div>
      <div class="row"><button class="btn primary" onclick="sendCrossChain()">Send cross-chain message</button></div>`;
    mountCenter(S.lang === 'en' ? 'Subchain' : 'Subchain centre', html);
  } catch (e) { toast(e.message, 'err'); }
}

function confirmDeleteSubchain(chainId, name) {
  showModal(`<h2>Delete subchain</h2>
    <div class="notice" style="margin:12px 0"><span>⚠</span><div>Once deleted, this subchain code stops working; the on-chain history remains but can no longer be used. This cannot be undone.</div></div>
    <div class="hint mono" style="margin-bottom:12px">${esc(chainId)} · ${esc(name || '')}</div>
    <div class="row"><button class="btn" onclick="openSubchainCenter()">Cancel</button>
      <div class="spacer"></div><button class="btn danger" onclick="deleteSubchain('${jsq(chainId)}')">Confirm deletion</button></div>`);
}

async function deleteSubchain(chainId) {
  try {
    await api('/api/subchains/delete', { body: { chain_id: chainId } });
    toast('Subchain deleted', 'ok');
    openSubchainCenter();
  } catch (e) { toast(e.message, 'err'); }
}

async function createSubchain() {
  try {
    const name = (document.getElementById('sc-name')?.value || '').trim();
    const r = await api('/api/subchains/create', { body: { name } });
    const cost = Number(r.subchain.cost || 0);
    toast(cost > 0
      ? (S.lang === 'en' ? `Subchain created: ${r.subchain.chain_id}, charged ${cost} Coins` : `Subchain created: ${r.subchain.chain_id}, spent ${cost} chain coins`)
      : `Subchain created: ${r.subchain.chain_id}`, 'ok');
    openSubchainCenter();
  } catch (e) { toast(e.message, 'err'); }
}

async function anchorSubchain(chainId) {
  try {
    const r = await api('/api/subchains/anchor', { body: { chain_id: chainId } });
    toast(`Anchor updated: height ${r.anchor.height}`, 'ok');
    openSubchainCenter();
  } catch (e) { toast(e.message, 'err'); }
}

function useSubchain(chainId) {
  const el = document.getElementById('sc-to');
  if (el && S.me) el.value = `${S.me.user_id}@${chainId}`;
  toast('Filled in this device\'s global ID on that subchain; you can replace it with the peer\'s ID', 'ok');
}

async function sendCrossChain() {
  try {
    const to = (document.getElementById('sc-to')?.value || '').trim();
    const text = (document.getElementById('sc-text')?.value || '').trim();
    if (!to || !text) return toast('Enter a global ID and a message', 'err');
    const r = await api('/api/message', { body: { to, text } });
    if (r.state) S.me = Object.assign(S.me || {}, r.state, { token: S.token });
    hideModal();
    toast(`Sent to ${r.message.to}`, 'ok');
    renderChat();
  } catch (e) { toast(e.message, 'err'); }
}

/* ---- Chain coin centre: balance / transfers / unclaimed ---- */
async function openCoinCenter() {
  try {
    const r = await api('/api/coins');
    const en = S.lang === 'en';
    const coinName = en ? 'Coins' : (r.coin_name || 'Chain coins');
    const meId = S.me && S.me.user_id;
    const recent = (r.recent || []).slice().reverse().map(x => {
      const out = x.from === meId;
      const other = out ? (x.to || x.to_user || x.recipient || '') : (x.from || '');
      const dir = out ? (en ? 'Sent' : 'Sent') : (en ? 'Received' : 'Received');
      const subLabel = out ? (en ? 'To' : 'Recipient') : (en ? 'From' : 'From');
      return `<div class="list-item"><div class="li-main">
        <div class="row wrap"><b>${dir} ${x.amount} ${esc(coinName)}</b>
        <div class="spacer"></div><span class="hint">${new Date((x.ts || 0) * 1000).toLocaleString()}</span></div>
        <div class="li-sub mono" style="white-space:normal;word-break:break-all;line-height:1.6">${subLabel} <b>${esc(other || '—')}</b>${x.memo ? ' · ' + esc(x.memo) : ''}</div></div></div>`;
    }).join('') || `<div class="hint">${en ? 'No coin records yet' : 'No coin records yet'}</div>`;
    const pending = Number(r.pending || 0) > 0
      ? `<div class="notice" style="margin-bottom:12px"><span>◈</span><div>${en
          ? `${r.pending_count} pending transfer(s), total ${r.pending} ${esc(coinName)}.`
          : `There ${r.pending_count} unclaimed entries, ${r.pending} ${esc(coinName)}.`}</div></div>
         <button class="btn primary" onclick="claimCoins()">${en ? 'Claim' : 'Claim into balance'}</button><div class="divider"></div>` : '';
    const curLevel = Number(r.level || 1);
    const minLevel = Number(r.min_level || 1);
    const levelLocked = r.allow_trade && minLevel > 1 && curLevel < minLevel;
    const form = !r.allow_trade
      ? `<div class="hint">${en ? 'Coin transfers are disabled by the administrator.' : 'The administrator disabled coin transfers.'}</div>`
      : levelLocked
        ? `<div class="notice" style="margin-top:12px"><span>🔒</span><div>${en
            ? `Transfer unlocks at level ${minLevel}; your level is ${curLevel}.`
            : `Transfers unlock at level ${minLevel}; current level ${curLevel}.`}</div></div>`
        : `
      <div class="divider"></div><h3>${en ? `Transfer ${esc(coinName)}` : `Transfer ${esc(coinName)}`}</h3>
      <div class="hint" style="margin:6px 0 10px">${en
        ? `Level ${curLevel} · transfer unlocked`
        : `Level ${curLevel} · transfers unlocked`}</div>
      <div class="form-grid">
        <label class="field"><span>${en ? 'Recipient user ID' : 'Recipient user ID'}</span><input class="input mono" id="coin-to" placeholder="${en ? 'Enter an on-chain user ID' : 'Enter an on-chain user ID'}"></label>
        <label class="field"><span>${en ? `Amount (${r.min_amount}–${r.max_amount})` : `Amount (${r.min_amount}–${r.max_amount})`}</span><input class="input" id="coin-amount" type="number" min="${r.min_amount}" max="${r.max_amount}" step="0.01" placeholder="0"></label>
        <label class="field"><span>${en ? 'Memo (optional)' : 'Note (optional)'}</span><input class="input" id="coin-memo" maxlength="80" placeholder="${en ? 'Transfer memo' : 'Transfer note'}"></label>
      </div>
      <button class="btn primary" onclick="transferCoins()">${en ? 'Confirm transfer' : 'Confirm transfer'}</button>`;
    showModal(`<h2>${esc(coinName)} ${en ? 'Center' : 'Centre'}</h2>
      <div class="row" style="margin:10px 0 14px"><span class="tag warn" style="font-size:15px">${en ? 'Balance' : 'Balance'} ${r.balance} ${esc(coinName)}</span>
        <div class="spacer"></div><span class="hint">${en ? 'User' : 'User'} ${esc(meId || '')}</span></div>
      ${pending}
      <div class="list">${recent}</div>
      ${form}
      <div class="divider"></div>
      <button class="btn block" onclick="hideModal()">${en ? 'Close' : 'Close'}</button>`);
  } catch (e) { toast(e.message, 'err'); }
}

async function claimCoins() {
  try {
    const r = await api('/api/coins/claim', { body: {} });
    const en = S.lang === 'en';
    toast(en ? `Claimed ${r.claim.claimed} Coins (${r.claim.count} transfer(s))`
            : `Claimed ${r.claim.claimed} chain coins (${r.claim.count} entries)`, 'ok');
    await refreshMe();
    openCoinCenter();
  } catch (e) { toast(e.message, 'err'); }
}

async function transferCoins() {
  try {
    const en = S.lang === 'en';
    const to = (document.getElementById('coin-to')?.value || '').trim();
    const amount = document.getElementById('coin-amount')?.value || '';
    const memo = (document.getElementById('coin-memo')?.value || '').trim();
    if (!to || !amount) return toast(en ? 'Enter a recipient and amount' : 'Enter a recipient and an amount', 'err');
    const r = await api('/api/coins/transfer', { body: { to, amount, memo } });
    toast(en ? `Sent ${r.transfer.amount} Coins to ${to}`
            : `Sent ${r.transfer.amount} ${r.transfer.coin_name} to ${to}`, 'ok');
    await refreshMe();
    openCoinCenter();
  } catch (e) { toast(e.message, 'err'); }
}

function renderPassword() {
  const slot = me().slot;
  const publicEdition = isPublicEdition(S.boot);
  const labels = ['Primary passphrase · normal chat view', 'Second passphrase · fresh decoy view', 'Third passphrase · self-destruct'];
  const descs = [
    'Opens the regular chat view and keeps your friends, messages and assets.',
    publicEdition
      ? 'Opens a brand-new empty chat view and clears the messages of the primary passphrase.'
      : 'Opens a brand-new empty chat view and clears the messages of the primary passphrase, as configured by the administrator.',
    'Signing in destroys all local data, the certificate and chat history, and revokes the account on-chain.',
  ];
  $app().innerHTML = pageShell('Passphrase management', 'One user ID can hold several passphrases, each opening its own view', `
    <div class="card page-card">
      <div class="slot-grid">
        ${[1, 2, 3].map(i => `<div class="slot-card ${slot === i ? 'active' : ''}">
          <h4>Passphrase ${i} ${slot === i ? '<span class=\"tag acc\">current</span>' : ''}</h4>
          <p><b>${labels[i - 1]}</b><br>${descs[i - 1]}</p></div>`).join('')}
      </div>
      <div class="divider"></div>
      <h3>Change the current passphrase</h3>
      <div class="form-grid" style="margin-top:12px">
        <label class="field"><span>Current passphrase</span><input class="input" id="pw-old" type="password"></label>
        <label class="field"><span>New passphrase (at least 8 characters, letters and digits)</span><input class="input" id="pw-new" type="password"></label>
        <label class="field"><span>Confirm new passphrase</span><input class="input" id="pw-new2" type="password"></label>
      </div>
      <button class="btn primary" onclick="doChangePw()">Change passphrase</button>
      <div class="divider"></div>
      <h3>Add a new passphrase slot</h3>
      <div class="hint" style="margin:8px 0 12px">${isPublicEdition(S.boot)
        ? `Up to ${settings().max_passwords || 3} passphrases on this device. Once added, that passphrase opens its own separate view.`
        : `The limit is configured in the administrator console (currently ${settings().max_passwords || 3}). Once added, that passphrase opens its own separate view.`}</div>
      <div class="form-grid">
        <label class="field"><span>Current passphrase (used to verify identity)</span><input class="input" id="pw-cur" type="password"></label>
        <label class="field"><span>New passphrase</span><input class="input" id="pw-add" type="password"></label>
        <label class="field wide"><span>Label</span><input class="input" id="pw-label" placeholder="e.g. backup passphrase"></label>
      </div>
      <button class="btn" onclick="doAddPw()">Add passphrase slot</button>
    </div>`);
}

async function doChangePw() {
  try {
    const old = document.getElementById('pw-old').value;
    const nw = document.getElementById('pw-new').value;
    const nw2 = document.getElementById('pw-new2').value;
    if (nw !== nw2) return toast('The two new passphrases do not match', 'err');
    const chgErr = passphraseStrengthError(nw);
    if (chgErr) return toast(chgErr, 'err');
    const uid = me().user_id;
    const r = await api('/api/password/change', { body: { old, new: nw } });
    // Force a re-login after a passphrase change: the server already revoked this
    // device's token, so go straight back to the sign-in page. The old passphrase
    // field is not kept; the user must sign in with the new passphrase.
    S.token = null; S.me = null; S.conv = null; stopPolls();
    S.reqSeenIds = null; S.friendSeenIds = null; S.transferCancel = false;
    S.boot = await api('/api/bootstrap');
    renderLogin();
    const uidEl = document.getElementById('login-uid');
    if (uidEl) uidEl.value = uid;
    const pwEl = document.getElementById('login-pw');
    if (pwEl) { pwEl.value = ''; pwEl.focus(); }
    toast(r && r.relogin ? 'Passphrase changed; please sign in again with the new passphrase'
                         : 'Passphrase changed; please sign in again', 'ok');
  } catch (e) { toast(e.message, 'err'); }
}

async function doAddPw() {
  try {
    const cur = document.getElementById('pw-cur').value;
    const nw = document.getElementById('pw-add').value;
    const label = document.getElementById('pw-label').value.trim();
    const addErr = passphraseStrengthError(nw);
    if (addErr) return toast(addErr, 'err');
    const r = await api('/api/password/add', { body: { current: cur, new: nw, label } });
    toast(`Added passphrase ${r.slot}`, 'ok');
    renderUserSettings();
  } catch (e) { toast(e.message, 'err'); }
}

/* ---- Chain / neighbour info ---- */
async function openChainInfo() {
  try {
    const r = await api('/api/chain');
    const v = r.verification;
    const html = `
      <div class="row wrap" style="margin:12px 0 16px">
        <span class="tag ${v.valid ? 'ok' : 'danger'}">${v.valid ? 'Integrity check passed' : 'Integrity check failed'}</span>
        <span class="tag">Height ${v.height}</span><span class="tag">Blocks ${v.blocks}</span>
        <span class="tag">Transactions ${v.txs}</span>${isPublicEdition(S.boot) ? '' : `<span class="tag">Users ${v.users}</span>`}
      </div>
      <div class="hint" style="margin-bottom:8px">Recent blocks (PoW + Merkle root)</div>
      <div class="mono" style="max-height:200px;overflow:auto;line-height:1.9;background:rgba(6,11,18,.6);padding:12px;border-radius:10px">
        ${r.blocks.slice().reverse().map(b => `#${b.index} ${esc(b.hash.slice(0, 24))}… · ${b.txs_count ?? (b.txs || []).length} tx · ${tstr(b.ts)}`).join('<br>')}
      </div>`;
    mountCenter(S.lang === 'en' ? 'Chain' : 'Blockchain status', html);
  } catch (e) { toast(e.message, 'err'); }
}

async function openPeers() {
  try {
    const r = await api('/api/peers');
    showModal(`<h2>Network neighbours</h2>
      <div class="hint" style="margin:10px 0 12px">Node ${esc(r.node_id)} · P2P port ${r.p2p_port} · discovered automatically, no address entry needed</div>
      <div class="mono" style="line-height:2;max-height:220px;overflow:auto">
        ${(r.peers || []).map(p => `${esc(p.addr)} · ${esc(p.node)} · reputation ${p.rep}`).join('<br>') || 'No neighbours yet; searching over UDP broadcast…'}
      </div>
      <div class="hint" style="margin:14px 0 8px">Encrypted entry (valid for ${settings().entry_ttl_sec || 300}s, refreshed and cleared automatically)</div>
      <div class="mono" style="line-height:1.9;max-height:150px;overflow:auto">
        ${(r.entries || []).map(e => esc(e.addr)).join('<br>') || 'None'}
      </div>
      <button class="btn primary block" style="margin-top:16px" onclick="hideModal()">Close</button>`);
  } catch (e) { toast(e.message, 'err'); }
}


/* ---- Misc ---- */
async function doLogout() {
  let r = {};
  try { r = await api('/api/logout', { body: {} }); } catch (e) { /* ignore */ }
  S.token = null; S.me = null; S.conv = null; stopPolls();
  S.reqSeenIds = null; S.friendSeenIds = null; S.transferCancel = false;
  const el = document.getElementById('cc-transfer');
  if (el) el.classList.remove('show');
  S.boot = await api('/api/bootstrap');
  renderLogin();
  toast(r.cleared === false ? 'Signed out; chat history kept' : 'Signed out; chat history wiped', 'ok');
}

function showModal(html) {
  if (document.activeElement && document.activeElement.blur) document.activeElement.blur();
  let m = document.getElementById('modal');
  if (!m) {
    m = document.createElement('div');
    m.id = 'modal';
    m.className = 'modal-mask hidden';
    m.innerHTML = '<div class="modal" id="modal-body"></div>';
    document.body.appendChild(m);
  }
  let body = m.querySelector('#modal-body');
  if (!body) {
    body = document.createElement('div');
    body.className = 'modal';
    body.id = 'modal-body';
    m.appendChild(body);
  }
  body.innerHTML = html;
  /* Android WebView handles fixed/inset from older CSS inconsistently; the inline fallback here guarantees the dialog is visible */
  m.style.position = 'fixed';
  m.style.top = '0'; m.style.right = '0'; m.style.bottom = '0'; m.style.left = '0';
  m.style.width = '100%'; m.style.height = '100%';
  m.style.zIndex = '9999';
  m.style.display = 'flex';
  m.classList.remove('hidden');
}
function hideModal() {
  S.onboarding = false;
  const m = document.getElementById('modal');
  if (!m) return;
  m.classList.add('hidden');
  m.style.display = 'none';
}

/* Centre panel mount: when the network centre is already open, fill the resident panel; otherwise wrap the standalone dialog. */
function mountCenter(title, html) {
  let el = document.getElementById('net-panel');
  if (!el) {
    showModal(`<h2>${esc(title)}</h2><div id="net-panel"></div>
      <div class="row" style="margin-top:14px"><button class="btn primary block" onclick="hideModal()">Close</button></div>`);
    el = document.getElementById('net-panel');
  }
  if (el) el.innerHTML = html;
}

let netTab = 'node';
function openNetworkCenter(tab) {
  netTab = tab || netTab || 'node';
  const m = me();
  const en = S.lang === 'en';
  const tabs = [['node', en ? 'Node' : 'Node']];
  if (m.role !== 'admin') tabs.push(['subchain', en ? 'Subchain' : 'Subchain']);
  tabs.push(['chain', en ? 'Chain' : 'On-chain']);
  showModal(`<h2>${en ? 'Network' : 'Network centre'}</h2>
    <div class="side-tabs" style="margin:10px 0 14px">
      ${tabs.map(([k, n]) => `<button class="${netTab === k ? 'on' : ''}" onclick="switchNetTab('${k}')">${n}</button>`).join('')}
    </div>
    <div id="net-panel"></div>
    <div class="row" style="margin-top:14px"><button class="btn primary block" onclick="hideModal()">Close</button></div>`);
  loadNetPanel(netTab);
}
function switchNetTab(tab) { netTab = tab; openNetworkCenter(tab); }
async function loadNetPanel(tab) {
  if (tab === 'subchain') return openSubchainCenter();
  if (tab === 'chain') return openChainInfo();
  return openNodeCenter();
}
document.addEventListener('click', (e) => {
  if (e.target && e.target.id === 'modal') hideModal();
});

async function render() {
  if (!S.boot) { try { S.boot = await api('/api/bootstrap'); } catch (e) { S.boot = {}; } }
  switch (S.view) {
    case 'login': return renderLogin();
    case 'register': return renderRegister();
    case 'import': return renderImport();
    case 'backupimport': return renderBackupImport();
    case 'chat': return renderChat();
    case 'profile': return renderProfile();
    case 'password': return renderPassword();
    case 'settings': return renderUserSettings();
    case 'admin': return typeof loadAdmin === 'function' ? loadAdmin() : renderLogin();
    case 'adminSettings': return typeof renderAdminSettings === 'function' ? renderAdminSettings() : renderLogin();
    case 'adminReset': return typeof renderAdminReset === 'function' ? renderAdminReset() : renderLogin();
    default: return renderLogin();
  }
}

/* Single-language build: the interface ships English strings in the source,
   so no runtime text-mapping layer is needed. */
function updateLangBtn() {
  document.documentElement.lang = 'en';
  document.title = 'ChainChat';
}

function ensureLangBtn() {
  const old = document.getElementById('lang-btn');
  if (old) old.remove();
}

/* Kept as no-ops so any legacy call sites stay harmless. */
function applyI18n() {}

function toggleLang() {}

async function boot() {
  try { S.boot = await api('/api/bootstrap'); } catch (e) { S.boot = {}; }
  S.lang = bootLang(S.boot);
  ensureLangBtn();
  updateLangBtn();
  renderLogin();
  if (S.boot.update) S.update = S.boot.update;
  ['mousedown', 'keydown', 'touchstart', 'wheel', 'scroll'].forEach((ev) =>
    document.addEventListener(ev, touchActive, { passive: true }));
  startIdleWatch();
  startUpdatePoll();
  startLangPoll();
  setInterval(async () => {
    if (!S.token && S.view !== 'chat') {
      try {
        S.boot = await api('/api/bootstrap');
        if (adminInitialized(S.boot) && S.onboarding) hideModal();
        if (S.view === 'login' && !loginFormBusy()) renderLogin();
      } catch (e) { }
    }
  }, 8000);
}

boot();
