const { app, BrowserWindow, Menu, dialog, ipcMain, shell, session } = require('electron');
const { spawn, execFile } = require('child_process');
const http = require('http');
const fs = require('fs');
const path = require('path');

app.setName('ChainChat');

// The admin and public editions must use different Electron userData directories.
// A shared directory gives both processes the same node.identity and node ID, so LAN discovery skips
// each other as self, and both processes concurrently write the same chain data.
// userData is set before requestSingleInstanceLock.
function editionOf() {
  try {
    const candidates = app.isPackaged
      ? [path.join(process.resourcesPath, 'backend', 'chainchat', 'edition.txt')]
      : [path.resolve(__dirname, '..', '..', 'chainchat', 'edition.txt')];
    for (const file of candidates) {
      const value = fs.readFileSync(file, 'utf8').trim().toLowerCase();
      if (value === 'client' || value === 'admin') return value;
    }
  } catch (_) {}
  return 'admin';
}
const APP_DATA_FOLDER = editionOf() === 'client' ? 'ChainChat-Public' : 'ChainChat';
app.setPath('userData', path.join(app.getPath('appData'), APP_DATA_FOLDER));

// The local UI only reaches 127.0.0.1 and forces a direct connection, bypassing system/VM proxies.
app.commandLine.appendSwitch('no-proxy-server');
app.commandLine.appendSwitch('proxy-server', 'direct://');
app.commandLine.appendSwitch('proxy-auto-detect', 'false');
app.commandLine.appendSwitch('proxy-bypass-list', '127.0.0.1;localhost;<-loopback>;<local>');
app.commandLine.appendSwitch('disable-features', 'NetworkServiceSandbox');
// VMs/remote desktops often lack a usable GPU and Chromium hardware compositing goes black; use software rendering.
app.disableHardwareAcceleration();
app.commandLine.appendSwitch('disable-gpu');
app.commandLine.appendSwitch('disable-gpu-compositing');
if (!app.requestSingleInstanceLock()) {
  app.quit();
  process.exit(0);
}

const isWin = process.platform === 'win32';
const isPackaged = app.isPackaged;
const ROOT = isPackaged ? process.resourcesPath : path.resolve(__dirname, '..', '..');
const APP_DIR = process.env.CHAINCHAT_APP_DIR || (isPackaged ? path.join(ROOT, 'backend') : ROOT);
const ENTRY = path.join(APP_DIR, 'desktop_entry.py');
const PYTHON = process.env.CHAINCHAT_PYTHON || (isPackaged
  ? path.join(ROOT, 'python', isWin ? 'python.exe' : 'python3')
  : (isWin ? 'python.exe' : '/usr/bin/python3'));

let win = null;
let py = null;
let port = 0;
let lanUrl = '';
let quitting = false;
let readyTimer = null;
let logStream = null;

const LOG_MAX_BYTES = 5 * 1024 * 1024;
let logBytes = 0;

// Logs are not written by default: --debug / CHAINCHAT_DEBUG=1 / an enable-debug-log marker
// in userData writes app.log, rotating to app.log.1 beyond 5MB.
function debugLoggingEnabled() {
  const env = String(process.env.CHAINCHAT_DEBUG || '').toLowerCase();
  if (['1', 'true', 'yes', 'on'].includes(env)) return true;
  if (process.argv.includes('--debug')) return true;
  try { return fs.existsSync(path.join(app.getPath('userData'), 'enable-debug-log')); } catch (_) { return false; }
}

function logPath() {
  return path.join(app.getPath('userData'), 'app.log');
}

function openLogStream() {
  const file = logPath();
  try { logBytes = fs.statSync(file).size; } catch (_) { logBytes = 0; }
  logStream = fs.createWriteStream(file, { flags: 'a' });
}

function rotateLog() {
  try { if (logStream) logStream.end(); } catch (_) {}
  logStream = null;
  const file = logPath();
  const old = file + '.1';
  try { if (fs.existsSync(old)) fs.unlinkSync(old); } catch (_) {}
  try { if (fs.existsSync(file)) fs.renameSync(file, old); } catch (_) {}
  try { logBytes = 0; openLogStream(); } catch (_) {}
}

function log(line) {
  const text = `[${new Date().toISOString()}] ${line}\n`;
  if (logStream) {
    try {
      logStream.write(text);
      logBytes += Buffer.byteLength(text);
      if (logBytes > LOG_MAX_BYTES) rotateLog();
    } catch (_) {}
  }
  process.stdout.write(text);
}

function userDataDir() {
  const dir = path.join(app.getPath('userData'), 'data');
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

function startBackend() {
  return new Promise((resolve, reject) => {
    if (!fs.existsSync(ENTRY)) return reject(new Error(`Backend entry not found: ${ENTRY}`));
    if (!fs.existsSync(PYTHON) && path.isAbsolute(PYTHON)) return reject(new Error(`Bundled Python not found: ${PYTHON}`));

    // During startup the backend's stdout/stderr always go to app.log (rotating beyond 5MB).
    // When a cloud VM exits 1 at startup the error page shows only the code, so the real Python traceback
    // must be recoverable from app.log; the debug marker / CHAINCHAT_DEBUG stay as extra switches.
    openLogStream();
    log(`python=${PYTHON}`);
    log(`entry=${ENTRY}`);

    const args = [ENTRY, '--data-dir', userDataDir(), '--ui-port', '0'];
    py = spawn(PYTHON, args, {
      cwd: APP_DIR,
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'],
      env: Object.assign({}, process.env, { PYTHONUNBUFFERED: '1', PYTHONUTF8: '1', PYTHONIOENCODING: 'utf-8' }),
    });

    let settled = false;
    let stderrTail = '';
    const done = (err) => { if (!settled) { settled = true; if (readyTimer) clearTimeout(readyTimer); err ? reject(err) : resolve(); } };

    py.stdout.on('data', (buf) => {
      const text = buf.toString('utf8');
      log(text.trimEnd());
      for (const line of text.split(/\r?\n/)) {
        const m = line.match(/CHAINCHAT_READY\s+(\d+)/);
        if (m) { port = Number(m[1]); done(null); }
        const l = line.match(/CHAINCHAT_LAN\s+(http[^\s]+)/);
        if (l) lanUrl = l[1];
      }
    });
    py.stderr.on('data', (buf) => {
      const text = buf.toString('utf8');
      log(text.trimEnd());
      // Keep the last 8KB of stderr and put the traceback tail on the error page when the process exits before READY.
      stderrTail = (stderrTail + text).slice(-8000);
    });
    py.on('error', (err) => done(err));
    py.on('exit', (code, signal) => {
      log(`python exited code=${code} signal=${signal}`);
      if (!settled) {
        const tail = stderrTail.trim();
        const msg = `Node process exited early (${code || signal})` +
          (tail ? `\n\nBackend output (last lines):\n${tail.slice(-6000)}` : '');
        done(new Error(msg));
      } else if (!quitting && win) {
        dialog.showErrorBox('ChainChat node stopped', `Backend process exited (${code || signal}); the app will close.`);
        app.quit();
      }
    });

    readyTimer = setTimeout(() => {
      const tail = stderrTail.trim();
      done(new Error('Node startup timed out (60s)' + (tail ? `\n\nBackend output (last lines):\n${tail.slice(-6000)}` : '')));
    }, 60000);
  });
}

function clearOnClose() {
  // Closing = sign out: have the backend clear session state and certificates before killing the process.
  // taskkill /F is a hard kill on Windows, so the backend never gets a graceful signal; call this endpoint first.
  return new Promise((resolve) => {
    if (!port) return resolve();
    let done = false;
    const finish = () => { if (!done) { done = true; resolve(); } };
    try {
      const req = http.request({ host: '127.0.0.1', port, path: '/api/app/closing',
                                 method: 'POST', timeout: 1500 }, (res) => {
        res.resume();
        res.on('end', finish);
        res.on('close', finish);
      });
      req.on('timeout', () => { req.destroy(); finish(); });
      req.on('error', finish);
      req.end();
    } catch (_) { finish(); }
  });
}

function stopBackend() {
  if (!py) return;
  try {
    if (isWin) execFile('taskkill', ['/PID', String(py.pid), '/T', '/F'], { windowsHide: true }, () => {});
    else py.kill('SIGTERM');
  } catch (_) {}
  py = null;
}

// Called before an auto-update install: close the backend gracefully (/api/app/closing), then force-kill and wait
// for the Python process to really exit and release chainchat.pak / python.exe handles, so
// the NSIS over-install does not fail on locked files. Wait at most 8s without blocking IPC.
function stopBackendAndWait() {
  return new Promise((resolve) => {
    const child = py;
    if (!child) { resolve(); return; }
    let finished = false;
    const finish = () => {
      if (finished) return;
      finished = true;
      try { child.removeAllListeners('exit'); } catch (_) {}
      resolve();
    };
    child.once('exit', finish);
    try {
      if (isWin) execFile('taskkill', ['/PID', String(child.pid), '/T', '/F'], { windowsHide: true }, () => {});
      else child.kill('SIGTERM');
    } catch (_) {}
    setTimeout(finish, 8000);
  });
}

function createWindow() {
  const icon = path.join(__dirname, 'assets', isWin ? 'icon.ico' : 'icon.png');
  win = new BrowserWindow({
    width: 1180, height: 840, minWidth: 980, minHeight: 640,
    show: false, backgroundColor: '#070a10',
    title: 'ChainChat',
    icon: fs.existsSync(icon) ? icon : undefined,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      spellcheck: false,
    },
  });

  win.webContents.on('did-fail-load', (_evt, code, desc, url) => {
    log(`did-fail-load code=${code} desc=${desc} url=${url}`);
  });
  win.webContents.on('render-process-gone', (_evt, details) => {
    log(`render-process-gone reason=${details && details.reason}`);
  });
  win.webContents.on('preload-error', (_evt, preloadPath, error) => {
    log(`preload-error path=${preloadPath} error=${error && error.message || error}`);
  });
  win.webContents.on('console-message', (_evt, level, message, line, sourceId) => {
    if (level >= 2) log(`renderer console[${level}] ${message} (${sourceId}:${line})`);
  });

  win.loadFile(path.join(__dirname, 'splash.html'));
  applyNoMenu();
  win.once('ready-to-show', () => { if (!process.env.CHAINCHAT_SELFTEST) win.show(); });
  win.webContents.setWindowOpenHandler(({ url }) => {
    if (/^http:\/\/127\.0\.0\.1:|^http:\/\/192\.168\.|^http:\/\/10\./.test(url)) return { action: 'allow' };
    shell.openExternal(url);
    return { action: 'deny' };
  });
  win.on('closed', () => { win = null; });
}

function applyNoMenu() {
  // Neither the Chinese nor English build shows the top File / View / Help menu.
  Menu.setApplicationMenu(null);
  if (win) {
    try { win.setMenu(null); } catch (_) {}
    try { win.setMenuBarVisibility(false); } catch (_) {}
  }
}

ipcMain.handle('cc-open-external', async (_evt, { url }) => {
  try {
    const target = new URL(String(url || ''));
    if (target.protocol !== 'http:' && target.protocol !== 'https:') {
      return { ok: false, error: 'unsupported URL scheme' };
    }
    await shell.openExternal(target.toString());
    return { ok: true };
  } catch (e) {
    return { ok: false, error: String(e.message || e) };
  }
});

ipcMain.handle('cc-reveal-file', async (_evt, { path }) => {
  try {
    const target = String(path || '');
    if (!target) return { ok: false, error: 'empty path' };
    if (!fs.existsSync(target)) return { ok: false, error: 'file not found' };
    shell.showItemInFolder(target);
    return { ok: true };
  } catch (e) {
    return { ok: false, error: String(e.message || e) };
  }
});

// Update log: every auto-install appends the time, installer path and NSIS exit code to
// userData/update.log; after success NSIS also writes install-log.txt, helping diagnose
// silent failures such as "download finished but nothing installed".
function updateLog(line) {
  try {
    const f = path.join(app.getPath('userData'), 'update.log');
    fs.appendFileSync(f, `[${new Date().toISOString()}] ${line}\n`);
    return f;
  } catch (_) { return ''; }
}

// Correct order for a visible wizard: fully quit the old version first (release exe/pak/python handles),
// then let a detached cmd wait a few seconds and launch the NSIS GUI installer, which shows the welcome page,
// progress and finish pages instead of a silent /S install.
// Never "start the installer then quit the app": the NSIS install section taskkills the app process tree,
// and the installer is itself a child of the app, so /T kills it too (the 1.12.97
// cloud symptom: download completes, nothing installs, version unchanged, no message).
function scheduleInstaller(target) {
  const logFile = path.join(app.getPath('userData'), 'update.log');
  const cmdFile = path.join(app.getPath('temp'), `cc-install-${process.pid}.cmd`);
  const esc = (s) => String(s).replace(/"/g, '""');
  const lines = [
    '@echo off',
    'ping -n 5 127.0.0.1 >nul',
    `>>"${esc(logFile)}" echo [%~t0] cmd-launch installer="${esc(target)}"`,
    `start "ChainChat Setup" /wait "${esc(target)}"`,
    'set RC=%ERRORLEVEL%',
    `>>"${esc(logFile)}" echo [%~t0] installer-exit=%RC%`,
    'exit /b 0',
  ];
  fs.writeFileSync(cmdFile, lines.join('\r\n') + '\r\n', 'utf8');
  updateLog(`install requested: ${target}`);
  const child = spawn('cmd.exe', ['/c', cmdFile], { detached: true, stdio: 'ignore', windowsHide: true });
  child.unref();
  return { ok: true, log: logFile, visible: true };
}

ipcMain.handle('cc-install-and-quit', async (_evt, { file }) => {
  try {
    const target = String(file || '');
    if (!target) return { ok: false, error: 'empty path' };
    if (!fs.existsSync(target)) return { ok: false, error: 'installer not found' };
    // Only Windows installer extensions are allowed, so an injected renderer cannot run arbitrary executables through this IPC.
    const ext = path.extname(target).toLowerCase();
    if (ext !== '.exe' && ext !== '.msi') {
      return { ok: false, error: 'unsupported installer type' };
    }

    if (win && !win.isDestroyed()) {
      const choice = await dialog.showMessageBox(win, {
        type: 'info',
        buttons: ['Install', 'Cancel'],
        defaultId: 0,
        cancelId: 1,
        title: 'ChainChat update',
        message: 'The old version will exit and the graphical installer will open',
        detail: 'Follow the prompts in the ChainChat installer window; it shows progress and starts the new version when done.',
      });
      if (choice.response === 1) return { ok: false, canceled: true };
    }

    // Close the backend, then quit the app; cmd launches the installer only after all file handles are released.
    quitting = true;
    try { await clearOnClose(); } catch (_) {}
    await stopBackendAndWait();
    const scheduled = scheduleInstaller(target);
    setTimeout(() => { app.quit(); }, 300);
    return scheduled;
  } catch (e) {
    return { ok: false, error: String(e.message || e) };
  }
});

ipcMain.handle('cc-save-file', async (_evt, { name, base64, ask }) => {
  try {
    const safeName = path.basename(String(name || 'chainchat.bin'));
    const data = Buffer.from(String(base64 || ''), 'base64');
    let target;
    if (ask) {
      const r = await dialog.showSaveDialog(win, {
        title: 'Save file',
        defaultPath: path.join(app.getPath('downloads'), safeName),
      });
      if (r.canceled || !r.filePath) return { ok: false, path: '' };
      target = r.filePath;
    } else {
      const dir = app.getPath('downloads');
      target = path.join(dir, safeName);
      let i = 1;
      while (fs.existsSync(target)) {
        const ext = path.extname(safeName);
        target = path.join(dir, `${path.basename(safeName, ext)}-${i++}${ext}`);
      }
    }
    fs.writeFileSync(target, data);
    return { ok: true, path: target };
  } catch (e) {
    return { ok: false, path: '', error: String(e.message || e) };
  }
});

async function loadUIWithRetry() {
  const url = `http://127.0.0.1:${port}/`;
  let last = null;
  for (let i = 1; i <= 5; i += 1) {
    try {
      // System proxies/security software may hijack loopback on Windows; force a direct connection before every load.
      try { await win.webContents.session.setProxy({ mode: 'direct', proxyRules: 'direct://', proxyBypassRules: '<-loopback>' }); } catch (_) {}
      await win.loadURL(url);
      return;
    } catch (e) {
      last = e;
      log(`load attempt ${i} failed: ${e && e.message || e}`);
      await new Promise((r) => setTimeout(r, 1200));
    }
  }
  throw last || new Error('UI failed to load');
}

function escapeHtml(value) {
  return String(value == null ? '' : value)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

// A failed UI load must not leave a black screen: show a readable error page and the log path.
function showStartupError(error) {
  const message = String(error && error.message || error || 'Unknown error');
  const logPath = path.join(app.getPath('userData'), 'app.log');
  const dataFolder = editionOf() === 'client' ? 'ChainChat-Public' : 'ChainChat';
  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8">
<style>html,body{height:100%;margin:0;background:#070a10;color:#cfe0ee;font-family:-apple-system,"Segoe UI","Microsoft YaHei",sans-serif}
body{display:flex;align-items:center;justify-content:center;padding:32px}
.card{max-width:760px;border:1px solid #26384a;border-radius:14px;padding:24px;background:#0c141e}
h1{font-size:20px;margin:0 0 12px} p{line-height:1.7;margin:8px 0;color:#9fb4c6}
pre{white-space:pre-wrap;word-break:break-word;background:#070d14;border:1px solid #1f3040;border-radius:10px;padding:12px;color:#ffb4b4;font-size:13px}
code{color:#7ee0b8}</style></head><body><div class="card">
<h1>ChainChat could not start</h1>
<p>The local interface did not load. This is usually caused by a blocked local port, a leftover process, or a proxy/security tool intercepting 127.0.0.1.</p>
<pre>${escapeHtml(message)}</pre>
<p>Startup log (written automatically): <code>${escapeHtml(logPath)}</code></p>
<p>On Windows, press <b>Win+R</b>, paste <code>%APPDATA%\\${dataFolder}</code> and press Enter, then open <code>app.log</code> and send the last lines. Close other ChainChat copies, then start the app again. If it still fails, send the red text above or <code>app.log</code> for diagnosis.</p>
</div></body></html>`;
  if (win) {
    try { win.show(); } catch (_) {}
    win.loadURL('data:text/html;charset=utf-8,' + encodeURIComponent(html)).catch(() => {});
  }
}

app.whenReady().then(async () => {
  try { await session.defaultSession.setProxy({ mode: 'direct' }); } catch (_) {}
  applyNoMenu();
  createWindow();
  try {
    await startBackend();
    log(`UI ready on ${port}`);
    if (win) {
      if (process.env.CHAINCHAT_SELFTEST) {
        win.webContents.once('did-finish-load', () => {
          console.log('CHAINCHAT_SELFTEST_OK ' + win.webContents.getTitle());
          setTimeout(() => { quitting = true; app.quit(); }, 1500);
        });
      }
      await loadUIWithRetry();
      applyNoMenu();
      if (!process.env.CHAINCHAT_SELFTEST) win.show();
    }
  } catch (e) {
    log('start failed: ' + (e && e.stack || e));
    showStartupError(e);
  }
});

app.on('second-instance', () => {
  if (win) { if (win.isMinimized()) win.restore(); win.show(); win.focus(); }
});

app.on('before-quit', (e) => {
  if (quitting) return;
  quitting = true;
  e.preventDefault();
  clearOnClose().finally(() => {
    stopBackend();
    app.quit();
  });
});
app.on('window-all-closed', () => { app.quit(); });
