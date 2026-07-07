const { app, BrowserWindow, ipcMain, dialog, shell, Menu } = require('electron');
const sec  = require('./security');
const cls  = require('./classifier');
const path = require('path');
const fs   = require('fs');
const os   = require('os');
const crypto = require('crypto');
const store  = require('./db');

// ── Constants ──────────────────────────────────────────────────────────────
const IS_DEV  = process.argv.includes('--dev');
const LEGACY_JSON_PATH = path.join(app.getPath('userData'), 'secdoc.json');

// ── DB ─────────────────────────────────────────────────────────────────────
let db = null;

function initDB() {
  store.migrateFromJSON(LEGACY_JSON_PATH);
  db = store.loadState();
  if (!db || !db.users) {
    // Default admin MFA token: Admin@2026!  (alphanumeric + symbol — user must change)
    const adminMFA  = sec.hashMFAToken('Admin@2026!');
    const viewerMFA = sec.hashMFAToken('View$r#789');
    db = {
      users: [
        { id: 1, username: 'admin',  password: hashPass('admin123'),  role: 'admin',
          mfa_token: adminMFA,  mfa_secret: 'BASE32SECRET',
          duress_pin: hashPass('duress'),  active: true, createdAt: new Date().toISOString() },
        { id: 2, username: 'viewer', password: hashPass('viewer123'), role: 'viewer',
          mfa_token: viewerMFA, mfa_secret: 'BASE32SECRET2',
          duress_pin: hashPass('duress2'), active: true, createdAt: new Date().toISOString() }
      ],
      pending_users: [],          // users awaiting admin approval
      files: [],
      access_log: [],
      sessions: [],
      admin_op_key: null,         // hashed — required for delete/rename/export/approve
      settings: {
        filename_encryption: false,
        filename_key: null,       // master key for filename encryption (plaintext stored — in prod use DPAPI)
        watched_dirs: []          // dirs currently being watched
      }
    };
    saveDB();
  }

  // Migrate older DBs that lack new fields
  if (!db.pending_users)         { db.pending_users = []; saveDB(); }
  if (!db.admin_op_key)          { db.admin_op_key  = null; }
  if (!db.settings)              { db.settings = { filename_encryption: false, filename_key: null, watched_dirs: [] }; saveDB(); }
  if (!db.settings.watched_dirs) { db.settings.watched_dirs = []; saveDB(); }

  // Migrate existing users: add mfa_token if missing
  let migrated = false;
  for (const u of db.users) {
    if (u.active === undefined) { u.active = true; migrated = true; }
    if (!u.mfa_token) {
      u.mfa_token = sec.hashMFAToken(u.username === 'admin' ? 'Admin@2026!' : 'View$r#789');
      migrated = true;
    }
  }
  if (migrated) saveDB();

  // Re-start watchers for previously watched dirs
  if (db.settings.filename_encryption && db.settings.filename_key) {
    for (const dir of db.settings.watched_dirs) {
      if (fs.existsSync(dir)) startWatchingDir(dir);
    }
  }
}

function saveDB() {
  try {
    store.saveState(db);
  } catch (e) { console.error('DB save error:', e); }
}

function hashPass(p) {
  return crypto.createHash('sha256').update(p + 'secdoc_salt_2025').digest('hex');
}

// ── Classifier ────────────────────────────────────────────────────────────
const DOC_EXTENSIONS = new Set([
  '.pdf','.doc','.docx','.xls','.xlsx','.xlsm','.ppt','.pptx','.pps','.ppsx',
  '.odt','.ods','.odp','.odg','.txt','.rtf','.csv','.md','.markdown',
  '.epub','.pages','.numbers','.key'
]);

function classifyFile(filename, folder = '') { return cls.classify(filename, folder); }

// ── Scanner ────────────────────────────────────────────────────────────────
function scanDirectory(dirPath, progressCallback, maxFiles = 50000) {
  const results = [], errors = [];
  let scanned = 0;

  function walkDir(currentPath, depth = 0) {
    if (depth > 15 || results.length >= maxFiles) return;
    let entries;
    try { entries = fs.readdirSync(currentPath, { withFileTypes: true }); } catch { return; }
    for (const entry of entries) {
      if (results.length >= maxFiles) break;
      const fullPath = path.join(currentPath, entry.name);
      if (entry.isDirectory()) {
        const skip = new Set(['node_modules','$recycle.bin','system volume information','windows',
          'program files','program files (x86)','programdata','appdata','$windows.~bt',
          '$windows.~ws','recovery','boot','.git','__pycache__','venv','env','.venv',
          'site-packages','dist-packages']);
        if (skip.has(entry.name.toLowerCase()) || entry.name.startsWith('.')) continue;
        walkDir(fullPath, depth + 1);
      } else if (entry.isFile()) {
        const ext = path.extname(entry.name).toLowerCase();
        if (!DOC_EXTENSIONS.has(ext)) continue;
        // Skip our own encrypted filenames (sdc_*.ext)
        if (entry.name.startsWith('sdc_')) continue;
        scanned++;
        try {
          const stat   = fs.statSync(fullPath);
          const cl     = classifyFile(entry.name,fullPath);
          results.push({
            id: crypto.randomUUID(), original_name: entry.name, full_path: fullPath,
            disk_name: entry.name,  // updated if filename encryption enabled
            dir: path.dirname(fullPath), ext: ext.replace('.','').toUpperCase(),
            size: stat.size, modified: stat.mtime.toISOString(),
            tier: cl.tier, confidence: cl.confidence, matched_keyword: cl.matched_keyword,
            encrypted: false, indexed_at: new Date().toISOString()
          });
          if (progressCallback && scanned % 50 === 0) progressCallback({ scanned, found: results.length, currentPath: fullPath });
        } catch { errors.push(fullPath); }
      }
    }
  }
  walkDir(dirPath);
  return { results, errors, total: results.length };
}

// ── Auto-encrypt new file dropped into watched dir ─────────────────────────
function startWatchingDir(dirPath) {
  sec.watchDir(dirPath, (newFilePath) => {
    const name = path.basename(newFilePath);
    const ext  = path.extname(name).toLowerCase();
    if (!DOC_EXTENSIONS.has(ext) || name.startsWith('sdc_')) return;
    try {
      const key      = db.settings.filename_key;
      const newPath  = sec.renameToEncrypted(newFilePath, key);
      const newName  = path.basename(newPath);
      const stat     = fs.statSync(newPath);
      const cl       = classifyFile(name);
      const existing = db.files.find(f => f.full_path === newFilePath || f.full_path === newPath);
      if (!existing) {
        db.files.push({
          id: crypto.randomUUID(), original_name: name, full_path: newPath,
          disk_name: newName, dir: dirPath, ext: ext.replace('.','').toUpperCase(),
          size: stat.size, modified: stat.mtime.toISOString(),
          tier: cl.tier, confidence: cl.confidence, matched_keyword: cl.matched_keyword,
          encrypted: false, indexed_at: new Date().toISOString(), filename_encrypted: true
        });
        saveDB();
      }
      logAccess(null, null, `AUTO_FNAME_ENC:${name}→${newName}`);
    } catch (e) { console.error('[watcher] rename error:', e.message); }
  });
}

// ── Session management ─────────────────────────────────────────────────────
const activeSessions = new Map();

function createSession(userId, role) {
  const token = crypto.randomBytes(32).toString('hex');
  activeSessions.set(token, { userId, role, createdAt: Date.now(), lastActive: Date.now() });
  return token;
}
function validateSession(token) {
  const s = activeSessions.get(token);
  if (!s) return null;
  s.lastActive = Date.now();
  return s;
}
function destroySession(token) { activeSessions.delete(token); }

// ── Temporary op-key approvals (valid 60s) ────────────────────────────────
const _opApprovals = new Map();  // token → expiry

function grantOpApproval(sessionToken) {
  _opApprovals.set(sessionToken, Date.now() + 60_000);
}
function hasOpApproval(sessionToken) {
  const exp = _opApprovals.get(sessionToken);
  if (!exp) return false;
  if (Date.now() > exp) { _opApprovals.delete(sessionToken); return false; }
  return true;
}
function revokeOpApproval(sessionToken) { _opApprovals.delete(sessionToken); }

// ── IPC Handlers ───────────────────────────────────────────────────────────
function registerIPC() {

  // ── AUTH: LOGIN ───────────────────────────────────────────────────────────
  ipcMain.handle('auth:login', async (_, { username, password, mfaToken }) => {
    const loginAllowed = sec.checkLoginAllowed(username);
    if (!loginAllowed.allowed) return { ok: false, error: loginAllowed.reason };

    const user = db.users.find(u => u.username === username);
    if (!user) { sec.recordLoginFail(username); return { ok: false, error: 'Invalid credentials' }; }

    if (!user.active) return { ok: false, error: 'Account pending admin approval' };

    const passHash = hashPass(password);
    if (passHash !== user.password) {
      if (passHash === user.duress_pin) return { ok: false, error: 'Invalid credentials', duress: true };
      sec.recordLoginFail(username);
      return { ok: false, error: 'Invalid credentials' };
    }

    // MFA token verification (alphanumeric + symbol)
    if (!sec.verifyMFAToken(user.mfa_token, mfaToken)) {
      sec.recordLoginFail(username);
      return { ok: false, error: 'Invalid MFA token. Must match your assigned security token.' };
    }

    sec.recordLoginSuccess(username);
    sec.clearSuspicion(user.id);
    const token = createSession(user.id, user.role);
    logAccess(user.id, null, 'LOGIN');
    return { ok: true, token, role: user.role, username: user.username };
  });

  // ── AUTH: LOGOUT ──────────────────────────────────────────────────────────
  ipcMain.handle('auth:logout', async (_, { token }) => {
    const session = validateSession(token);
    if (session) { logAccess(session.userId, null, 'LOGOUT'); destroySession(token); }
    revokeOpApproval(token);
    return { ok: true };
  });

  // ── AUTH: REGISTER (self-register as pending viewer) ─────────────────────
  ipcMain.handle('auth:register', async (_, { username, password, message }) => {
    if (!username || !password) return { ok: false, error: 'Username and password required' };
    if (username.length < 3)   return { ok: false, error: 'Username min 3 chars' };
    if (password.length < 8)   return { ok: false, error: 'Password min 8 chars' };
    if (db.users.find(u => u.username === username)) return { ok: false, error: 'Username taken' };
    if (db.pending_users.find(u => u.username === username)) return { ok: false, error: 'Registration already pending' };

    db.pending_users.push({
      id: Date.now(), username, password: hashPass(password),
      requested_role: 'viewer', message: message || '',
      createdAt: new Date().toISOString()
    });
    saveDB();
    logAccess(null, null, `REGISTER_REQUEST:${username}`);
    return { ok: true, message: 'Registration submitted. Wait for admin approval.' };
  });

  // ── SESSION: HEARTBEAT ────────────────────────────────────────────────────
  ipcMain.handle('session:heartbeat', async (_, { token }) => {
    const session = validateSession(token);
    if (!session) return { ok: false, expired: true };
    return { ok: true };
  });

  // ── ADMIN: SET OP KEY ─────────────────────────────────────────────────────
  // Admin sets a special operation key (required for delete/rename/export/approve-user)
  ipcMain.handle('admin:setOpKey', async (_, { token, opKey }) => {
    const session = validateSession(token);
    if (!session || session.role !== 'admin') return { ok: false, error: 'Admin only' };
    const strength = sec.validateMFATokenStrength(opKey);
    if (!strength.ok) return { ok: false, error: 'Weak op key: ' + strength.reason };
    db.admin_op_key = sec.hashOpKey(opKey);
    saveDB();
    logAccess(session.userId, null, 'OP_KEY_SET');
    return { ok: true };
  });

  // ── ADMIN: VERIFY OP KEY → grants 60s approval window ────────────────────
  ipcMain.handle('admin:verifyOpKey', async (_, { token, opKey }) => {
    const session = validateSession(token);
    if (!session || session.role !== 'admin') return { ok: false, error: 'Admin only' };
    if (!db.admin_op_key) return { ok: false, error: 'Op key not set. Set it first in Settings.' };
    if (!sec.verifyOpKey(db.admin_op_key, opKey)) {
      logAccess(session.userId, null, 'OP_KEY_FAIL');
      return { ok: false, error: 'Incorrect operation key' };
    }
    grantOpApproval(token);
    logAccess(session.userId, null, 'OP_KEY_VERIFIED');
    return { ok: true };
  });

  // ── FILES: GET ────────────────────────────────────────────────────────────
  ipcMain.handle('files:get', async (_, { token, tier, ext, search }) => {
    if (!validateSession(token)) return { ok: false, error: 'Unauthorized' };
    let files = [...db.files];
    if (tier && tier !== 'ALL') files = files.filter(f => f.tier === tier);
    if (ext) files = files.filter(f => f.ext.toLowerCase() === ext.toLowerCase());
    if (search) {
      const q = search.toLowerCase();
      files = files.filter(f => f.original_name.toLowerCase().includes(q));
    }
    return { ok: true, files, total: db.files.length };
  });

  // ── FILES: SCAN FOLDER ────────────────────────────────────────────────────
  ipcMain.handle('files:scan', async (event, { token, folder_path }) => {
    if (!validateSession(token)) return { ok: false, error: 'Unauthorized' };
    event.sender.send('scan:progress', { status: 'starting', path: folder_path });
    try {
      const { results, total } = scanDirectory(folder_path, (progress) => {
        event.sender.send('scan:progress', { status: 'scanning', ...progress });
      });
      const existing = new Set(db.files.map(f => f.full_path));
      let newFiles   = results.filter(f => !existing.has(f.full_path));

      // Auto-enable filename encryption on first scan if no key set yet
      if (!db.settings.filename_key) {
        db.settings.filename_key = crypto.randomBytes(32).toString('hex');
        db.settings.filename_encryption = true;
        saveDB();
      }

      // Encrypt filenames if enabled
      if (db.settings.filename_encryption && db.settings.filename_key) {
        const key = db.settings.filename_key;
        newFiles = newFiles.map(f => {
          try {
            const newPath = sec.renameToEncrypted(f.full_path, key);
            return { ...f, full_path: newPath, disk_name: path.basename(newPath), filename_encrypted: true };
          } catch { return f; }
        });
        // Also start watching this dir
        if (!db.settings.watched_dirs.includes(folder_path)) {
          db.settings.watched_dirs.push(folder_path);
          startWatchingDir(folder_path);
        }
      }

      db.files = [...db.files, ...newFiles];
      saveDB();
      const session = validateSession(token);
      logAccess(session.userId, null, `SCAN:${folder_path}:added=${newFiles.length}`);
      event.sender.send('scan:progress', { status: 'done', added: newFiles.length, total });
      return { ok: true, added: newFiles.length, total };
    } catch (e) { return { ok: false, error: e.message }; }
  });

  // ── FILES: SCAN WHOLE COMPUTER ────────────────────────────────────────────
  ipcMain.handle('files:scanAll', async (event, { token }) => {
    if (!validateSession(token)) return { ok: false, error: 'Unauthorized' };
    const session = validateSession(token);
    if (session.role !== 'admin') return { ok: false, error: 'Admin only' };
    const roots = [];
    if (process.platform === 'win32') {
      for (let i = 65; i <= 90; i++) {
        const drive = String.fromCharCode(i) + ':\\';
        try { fs.accessSync(drive); roots.push(drive); } catch {}
      }
    } else { roots.push(os.homedir()); }
    event.sender.send('scan:progress', { status: 'starting', path: 'Entire Computer' });
    let totalAdded = 0;
    for (const root of roots) {
      try {
        const { results } = scanDirectory(root, (p) => event.sender.send('scan:progress', { status: 'scanning', ...p }), 100000);
        const existing = new Set(db.files.map(f => f.full_path));
        const newFiles = results.filter(f => !existing.has(f.full_path));
        db.files = [...db.files, ...newFiles];
        totalAdded += newFiles.length;
      } catch {}
    }
    saveDB();
    logAccess(session.userId, null, `FULL_SCAN:added=${totalAdded}`);
    event.sender.send('scan:progress', { status: 'done', added: totalAdded, total: db.files.length });
    return { ok: true, added: totalAdded, total: db.files.length };
  });

  // ── FILES: OPEN SECURE (honeypot-aware) ───────────────────────────────────
  ipcMain.handle('files:openSecure', async (_, { token, fileId }) => {
    const session = validateSession(token);
    if (!session) return { ok: false, error: 'Unauthorized' };
    const file = db.files.find(f => f.id === fileId);
    if (!file) return { ok: false, error: 'File not found' };
    logAccess(session.userId, fileId, `OPEN:${file.original_name}:${file.tier}`);
    if (file.is_decoy) {
      const result = sec.triggerHoneypot(file.original_name, file.tier, session.userId, session.username || 'unknown', logAccess);
      destroySession(token);
      return { ok: false, honeypot: true, ...result };
    }
    const suspicion = sec.evaluateSuspicion(session.userId, false);
    if (suspicion.lock) {
      destroySession(token);
      logAccess(session.userId, null, `AUTO_LOCK:reason=${suspicion.reason}`);
      return { ok: false, autoLocked: true, reason: suspicion.reason };
    }
    return { ok: true, file };
  });

  // ── FILES: OPEN IN SYSTEM ─────────────────────────────────────────────────
  ipcMain.handle('files:openInSystem', async (_, { token, filePath }) => {
    if (!validateSession(token)) return { ok: false, error: 'Unauthorized' };
    try { await shell.openPath(filePath); return { ok: true }; }
    catch (e) { return { ok: false, error: e.message }; }
  });

  // ── FILES: SHOW IN EXPLORER ───────────────────────────────────────────────
  ipcMain.handle('files:showInExplorer', async (_, { token, filePath }) => {
    if (!validateSession(token)) return { ok: false, error: 'Unauthorized' };
    shell.showItemInFolder(filePath);
    return { ok: true };
  });

  // ── FILES: RENAME (requires admin op key) ─────────────────────────────────
  ipcMain.handle('files:rename', async (_, { token, fileId, newName }) => {
    const session = validateSession(token);
    if (!session || session.role !== 'admin') return { ok: false, error: 'Admin only' };
    if (!hasOpApproval(token)) return { ok: false, needOpKey: true, error: 'Operation key required' };

    const file = db.files.find(f => f.id === fileId);
    if (!file) return { ok: false, error: 'File not found' };

    try {
      const dir     = path.dirname(file.full_path);
      const newPath = path.join(dir, newName);
      fs.renameSync(file.full_path, newPath);
      file.original_name = newName;
      file.full_path     = newPath;
      file.disk_name     = newName;
      saveDB();
      revokeOpApproval(token);
      logAccess(session.userId, fileId, `RENAME:${newName}`);
      return { ok: true };
    } catch (e) { return { ok: false, error: e.message }; }
  });

  // ── FILES: DELETE FROM DISK (requires admin op key) ───────────────────────
  ipcMain.handle('files:delete', async (_, { token, fileId }) => {
    const session = validateSession(token);
    if (!session || session.role !== 'admin') return { ok: false, error: 'Admin only' };
    if (!hasOpApproval(token)) return { ok: false, needOpKey: true, error: 'Operation key required' };

    const file = db.files.find(f => f.id === fileId);
    if (!file) return { ok: false, error: 'File not found' };

    try {
      if (fs.existsSync(file.full_path)) fs.unlinkSync(file.full_path);
      db.files = db.files.filter(f => f.id !== fileId);
      saveDB();
      revokeOpApproval(token);
      logAccess(session.userId, fileId, `DELETE_DISK:${file.original_name}`);
      return { ok: true };
    } catch (e) { return { ok: false, error: e.message }; }
  });

  // ── FILES: EXPORT / COPY TO EXTERNAL (requires admin op key) ─────────────
  ipcMain.handle('files:export', async (_, { token, fileId, destDir }) => {
    const session = validateSession(token);
    if (!session || session.role !== 'admin') return { ok: false, error: 'Admin only' };
    if (!hasOpApproval(token)) return { ok: false, needOpKey: true, error: 'Operation key required' };

    const file = db.files.find(f => f.id === fileId);
    if (!file) return { ok: false, error: 'File not found' };

    try {
      const dest = path.join(destDir, file.original_name);
      fs.copyFileSync(file.full_path, dest);
      revokeOpApproval(token);
      logAccess(session.userId, fileId, `EXPORT:${file.original_name}→${destDir}`);
      return { ok: true, dest };
    } catch (e) { return { ok: false, error: e.message }; }
  });

  // ── FILES: REMOVE FROM INDEX (admin, requires op key) ────────────────────
  ipcMain.handle('files:removeFromIndex', async (_, { token, fileId }) => {
    const session = validateSession(token);
    if (!session || session.role !== 'admin') return { ok: false, error: 'Admin only' };
    if (!hasOpApproval(token)) return { ok: false, needOpKey: true, error: 'Operation key required' };
    db.files = db.files.filter(f => f.id !== fileId);
    saveDB();
    revokeOpApproval(token);
    return { ok: true };
  });

  // ── FILES: RECLASSIFY ─────────────────────────────────────────────────────
  ipcMain.handle('files:reclassify', async (_, { token, fileId, newTier }) => {
    const session = validateSession(token);
    if (!session || session.role !== 'admin') return { ok: false, error: 'Admin only' };
    const file = db.files.find(f => f.id === fileId);
    if (!file) return { ok: false, error: 'File not found' };
    const old = file.tier;
    file.tier = newTier;
    saveDB();
    logAccess(session.userId, fileId, `RECLASSIFY:${old}→${newTier}`);
    return { ok: true };
  });

  // ── FILES: STATS ──────────────────────────────────────────────────────────
  ipcMain.handle('files:stats', async (_, { token }) => {
    if (!validateSession(token)) return { ok: false, error: 'Unauthorized' };
    const tiers = { TOP_SECRET: 0, SECRET: 0, CONFIDENTIAL: 0, RESTRICTED: 0 };
    const exts  = {};
    for (const f of db.files) {
      tiers[f.tier] = (tiers[f.tier] || 0) + 1;
      exts[f.ext]   = (exts[f.ext]   || 0) + 1;
    }
    return { ok: true, tiers, exts, total: db.files.length };
  });

  // ── FILES: CLEAR ALL INDEX ────────────────────────────────────────────────
  ipcMain.handle('files:clearAll', async (_, { token }) => {
    const session = validateSession(token);
    if (!session || session.role !== 'admin') return { ok: false, error: 'Admin only' };
    db.files = [];
    saveDB();
    logAccess(session.userId, null, 'CLEAR_INDEX');
    return { ok: true };
  });

  // ── FILES: ENCRYPT ────────────────────────────────────────────────────────
  ipcMain.handle('files:encrypt', async (_, { token, fileId, passphrase }) => {
    const session = validateSession(token);
    if (!session || session.role !== 'admin') return { ok: false, error: 'Admin only' };
    const file = db.files.find(f => f.id === fileId);
    if (!file) return { ok: false, error: 'File not found' };
    if (file.encrypted) return { ok: true, message: 'Already encrypted' };
    const result = sec.encryptFile(file.full_path, passphrase || 'secdoc-default-key-change-me');
    if (result.ok) { file.encrypted = true; saveDB(); logAccess(session.userId, fileId, `ENCRYPTED:${file.original_name}`); }
    return result;
  });

  ipcMain.handle('files:bulkEncrypt', async (_, { token, tier, passphrase }) => {
    const session = validateSession(token);
    if (!session || session.role !== 'admin') return { ok: false, error: 'Admin only' };
    const targets = db.files.filter(f => !f.encrypted && (!tier || f.tier === tier));
    let done = 0, failed = 0;
    for (const file of targets) {
      const r = sec.encryptFile(file.full_path, passphrase || 'secdoc-default-key-change-me');
      if (r.ok) { file.encrypted = true; done++; } else { failed++; }
    }
    saveDB();
    logAccess(session.userId, null, `BULK_ENCRYPT:tier=${tier||'ALL'}:done=${done}:failed=${failed}`);
    return { ok: true, done, failed };
  });

  ipcMain.handle('files:encryptStats', async (_, { token }) => {
    if (!validateSession(token)) return { ok: false, error: 'Unauthorized' };
    const total     = db.files.filter(f => !f.is_decoy).length;
    const encrypted = db.files.filter(f => !f.is_decoy && f.encrypted).length;
    const decoys    = db.files.filter(f => f.is_decoy).length;
    return { ok: true, total, encrypted, unencrypted: total - encrypted, decoys };
  });

  // ── FILENAME ENCRYPTION: ENABLE / DISABLE ─────────────────────────────────
  ipcMain.handle('files:setFilenameEncryption', async (_, { token, enabled, masterKey }) => {
    const session = validateSession(token);
    if (!session || session.role !== 'admin') return { ok: false, error: 'Admin only' };
    if (!hasOpApproval(token)) return { ok: false, needOpKey: true, error: 'Operation key required' };

    if (enabled && !masterKey) return { ok: false, error: 'Master key required to enable filename encryption' };

    db.settings.filename_encryption = enabled;
    if (enabled) db.settings.filename_key = masterKey;

    if (!enabled) {
      // Stop all watchers
      sec.unwatchAll();
      db.settings.watched_dirs = [];
    }
    saveDB();
    revokeOpApproval(token);
    logAccess(session.userId, null, `FNAME_ENC_${enabled ? 'ON' : 'OFF'}`);
    return { ok: true };
  });

  // ── FILENAME ENCRYPTION: ENCRYPT ALL EXISTING ─────────────────────────────
  ipcMain.handle('files:encryptAllFilenames', async (_, { token }) => {
    const session = validateSession(token);
    if (!session || session.role !== 'admin') return { ok: false, error: 'Admin only' };
    if (!hasOpApproval(token)) return { ok: false, needOpKey: true, error: 'Operation key required' };
    if (!db.settings.filename_encryption || !db.settings.filename_key)
      return { ok: false, error: 'Enable filename encryption first' };

    const key = db.settings.filename_key;
    let done = 0, failed = 0;
    for (const f of db.files) {
      if (f.filename_encrypted || f.is_decoy) continue;
      try {
        const newPath = sec.renameToEncrypted(f.full_path, key);
        f.full_path        = newPath;
        f.disk_name        = path.basename(newPath);
        f.filename_encrypted = true;
        done++;
      } catch { failed++; }
    }
    saveDB();
    revokeOpApproval(token);
    logAccess(session.userId, null, `BULK_FNAME_ENC:done=${done}:failed=${failed}`);
    return { ok: true, done, failed };
  });

  // ── USERS: LIST ───────────────────────────────────────────────────────────
  ipcMain.handle('users:list', async (_, { token }) => {
    const session = validateSession(token);
    if (!session || session.role !== 'admin') return { ok: false, error: 'Admin only' };
    return { ok: true, users: db.users.map(u => ({
      id: u.id, username: u.username, role: u.role, active: u.active, createdAt: u.createdAt
    }))};
  });

  // ── USERS: PENDING ────────────────────────────────────────────────────────
  ipcMain.handle('users:pending', async (_, { token }) => {
    const session = validateSession(token);
    if (!session || session.role !== 'admin') return { ok: false, error: 'Admin only' };
    return { ok: true, pending: db.pending_users };
  });

  // ── USERS: APPROVE (requires op key, admin sets MFA token for new user) ───
  ipcMain.handle('users:approve', async (_, { token, pendingId, newUserMFAToken, role }) => {
    const session = validateSession(token);
    if (!session || session.role !== 'admin') return { ok: false, error: 'Admin only' };
    if (!hasOpApproval(token)) return { ok: false, needOpKey: true, error: 'Operation key required' };

    const pending = db.pending_users.find(u => u.id === pendingId);
    if (!pending) return { ok: false, error: 'Pending user not found' };

    // Validate MFA token strength
    const strength = sec.validateMFATokenStrength(newUserMFAToken);
    if (!strength.ok) return { ok: false, error: 'MFA token too weak: ' + strength.reason };

    const newUser = {
      id: Date.now(), username: pending.username, password: pending.password,
      role: role || pending.requested_role || 'viewer',
      mfa_token: sec.hashMFAToken(newUserMFAToken),
      mfa_secret: 'BASE32SECRET' + Math.random().toString(36).slice(2,8).toUpperCase(),
      duress_pin: crypto.createHash('sha256').update('duress_' + pending.username).digest('hex'),
      active: true, createdAt: new Date().toISOString(), approvedBy: session.userId
    };
    db.users.push(newUser);
    db.pending_users = db.pending_users.filter(u => u.id !== pendingId);
    saveDB();
    revokeOpApproval(token);
    logAccess(session.userId, null, `USER_APPROVED:${pending.username}:role=${newUser.role}`);
    return { ok: true, mfaTokenForUser: newUserMFAToken };  // return plaintext once so admin can share it
  });

  // ── USERS: REJECT ─────────────────────────────────────────────────────────
  ipcMain.handle('users:reject', async (_, { token, pendingId }) => {
    const session = validateSession(token);
    if (!session || session.role !== 'admin') return { ok: false, error: 'Admin only' };
    const pending = db.pending_users.find(u => u.id === pendingId);
    if (!pending) return { ok: false, error: 'Not found' };
    db.pending_users = db.pending_users.filter(u => u.id !== pendingId);
    saveDB();
    logAccess(session.userId, null, `USER_REJECTED:${pending.username}`);
    return { ok: true };
  });

  // ── USERS: ADD DIRECTLY (admin, requires op key) ──────────────────────────
  ipcMain.handle('users:add', async (_, { token, username, password, role, mfaToken }) => {
    const session = validateSession(token);
    if (!session || session.role !== 'admin') return { ok: false, error: 'Admin only' };
    if (!hasOpApproval(token)) return { ok: false, needOpKey: true, error: 'Operation key required' };
    if (db.users.find(u => u.username === username)) return { ok: false, error: 'Username exists' };

    const strength = sec.validateMFATokenStrength(mfaToken);
    if (!strength.ok) return { ok: false, error: 'Weak MFA token: ' + strength.reason };

    const newUser = {
      id: Date.now(), username, password: hashPass(password), role: role || 'viewer',
      mfa_token: sec.hashMFAToken(mfaToken),
      mfa_secret: 'BASE32SECRET' + Math.random().toString(36).slice(2,8).toUpperCase(),
      duress_pin: crypto.createHash('sha256').update('duress_' + username).digest('hex'),
      active: true, createdAt: new Date().toISOString()
    };
    db.users.push(newUser);
    saveDB();
    revokeOpApproval(token);
    logAccess(session.userId, null, `USER_CREATED:${username}:${role}`);
    return { ok: true, user: { id: newUser.id, username, role } };
  });

  // ── USERS: REMOVE (requires op key) ──────────────────────────────────────
  ipcMain.handle('users:remove', async (_, { token, userId }) => {
    const session = validateSession(token);
    if (!session || session.role !== 'admin') return { ok: false, error: 'Admin only' };
    if (!hasOpApproval(token)) return { ok: false, needOpKey: true, error: 'Operation key required' };
    if (session.userId === userId) return { ok: false, error: 'Cannot delete yourself' };
    const idx = db.users.findIndex(u => u.id === userId);
    if (idx === -1) return { ok: false, error: 'User not found' };
    const removed = db.users.splice(idx, 1)[0];
    saveDB();
    revokeOpApproval(token);
    logAccess(session.userId, null, `USER_DELETED:${removed.username}`);
    return { ok: true };
  });

  // ── USERS: CHANGE ROLE ────────────────────────────────────────────────────
  ipcMain.handle('users:changeRole', async (_, { token, userId, newRole }) => {
    const session = validateSession(token);
    if (!session || session.role !== 'admin') return { ok: false, error: 'Admin only' };
    const user = db.users.find(u => u.id === userId);
    if (!user) return { ok: false, error: 'User not found' };
    const old = user.role;
    user.role = newRole;
    saveDB();
    logAccess(session.userId, null, `ROLE_CHANGED:${user.username}:${old}→${newRole}`);
    return { ok: true };
  });

  // ── USERS: RESET MFA TOKEN (admin sets new token for any user) ────────────
  ipcMain.handle('users:resetMFA', async (_, { token, userId, newMFAToken }) => {
    const session = validateSession(token);
    if (!session || session.role !== 'admin') return { ok: false, error: 'Admin only' };
    if (!hasOpApproval(token)) return { ok: false, needOpKey: true, error: 'Operation key required' };
    const strength = sec.validateMFATokenStrength(newMFAToken);
    if (!strength.ok) return { ok: false, error: 'Weak token: ' + strength.reason };
    const user = db.users.find(u => u.id === userId);
    if (!user) return { ok: false, error: 'User not found' };
    user.mfa_token = sec.hashMFAToken(newMFAToken);
    saveDB();
    revokeOpApproval(token);
    logAccess(session.userId, null, `MFA_RESET:${user.username}`);
    return { ok: true };
  });

  // ── USERS: GENERATE MFA TOKEN (admin utility) ─────────────────────────────
  ipcMain.handle('users:generateMFAToken', async (_, { token }) => {
    if (!validateSession(token)) return { ok: false, error: 'Unauthorized' };
    return { ok: true, token: sec.generateMFAToken() };
  });

  // ── HONEYPOT: SEED ────────────────────────────────────────────────────────
  ipcMain.handle('honeypot:seed', async (_, { token, vaultPath }) => {
    const session = validateSession(token);
    if (!session || session.role !== 'admin') return { ok: false, error: 'Admin only' };
    const created = sec.seedDecoys(vaultPath, db, classifyFile);
    saveDB();
    logAccess(session.userId, null, `HONEYPOT_SEEDED:count=${created.length}:path=${vaultPath}`);
    return { ok: true, created };
  });

  // ── AUDIT: GET ────────────────────────────────────────────────────────────
  ipcMain.handle('audit:get', async (_, { token }) => {
    if (!validateSession(token)) return { ok: false, error: 'Unauthorized' };
    return { ok: true, logs: db.access_log.slice(-500).reverse() };
  });

  // ── SETTINGS: GET ─────────────────────────────────────────────────────────
  ipcMain.handle('settings:get', async (_, { token }) => {
    if (!validateSession(token)) return { ok: false, error: 'Unauthorized' };
    return { ok: true, settings: {
      filename_encryption: db.settings.filename_encryption,
      admin_op_key_set: !!db.admin_op_key,
      watched_dirs: db.settings.watched_dirs
    }};
  });

  // ── DIALOG ────────────────────────────────────────────────────────────────
  ipcMain.handle('dialog:openFolder', async () => {
    const result = await dialog.showOpenDialog({ properties: ['openDirectory'] });
    if (result.canceled) return null;
    return result.filePaths[0];
  });

  // ── WINDOW CONTROLS ───────────────────────────────────────────────────────
  ipcMain.handle('window:minimize',    () => mainWindow.minimize());
  ipcMain.handle('window:maximize',    () => mainWindow.isMaximized() ? mainWindow.unmaximize() : mainWindow.maximize());
  ipcMain.handle('window:close',       () => mainWindow.close());
  ipcMain.handle('window:isMaximized', () => mainWindow.isMaximized());
}

function logAccess(userId, fileId, action) {
  const entry = { id: crypto.randomUUID(), user_id: userId, file_id: fileId, action, ts: new Date().toISOString() };
  db.access_log.push(entry);
  if (db.access_log.length > 2000) db.access_log = db.access_log.slice(-2000);
  saveDB();
}

// ── Window ─────────────────────────────────────────────────────────────────
let mainWindow = null;

function createWindow() {
  Menu.setApplicationMenu(null);
  mainWindow = new BrowserWindow({
    width: 1280, height: 800, minWidth: 1100, minHeight: 680,
    frame: false, titleBarStyle: 'hidden', backgroundColor: '#0f0f1a',
    webPreferences: { nodeIntegration: false, contextIsolation: true, preload: path.join(__dirname, 'preload.js'), sandbox: false },
    icon: path.join(__dirname, '..', 'assets', 'icon.ico'), show: false
  });
  mainWindow.loadFile(path.join(__dirname, 'login.html'));
  mainWindow.once('ready-to-show', () => { mainWindow.show(); if (IS_DEV) mainWindow.webContents.openDevTools(); });
}

app.whenReady().then(() => { initDB(); registerIPC(); createWindow(); });
app.on('window-all-closed', () => { if (process.platform !== 'darwin') { sec.unwatchAll(); app.quit(); } });
app.on('before-quit', () => { try { store.close(); } catch {} });
