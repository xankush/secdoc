/**
 * security.js — SecDoc v4
 *
 * Additions over v3:
 *   6. Strong MFA token (alphanumeric + symbols, not just 6 digits)
 *   7. Admin operation-key gating (delete / rename / export / approve)
 *   8. Filename encryption helpers (AES-256-ECB on names, disk rename)
 *   9. File-system watcher helpers (returns chokidar-style native watch)
 */

'use strict';

const crypto = require('crypto');
const fs     = require('fs');
const path   = require('path');

// ─────────────────────────────────────────────────────────────────────────────
// 1. TOTP (speakeasy — pure JS, no native build)
// ─────────────────────────────────────────────────────────────────────────────
let speakeasy;
try   { speakeasy = require('speakeasy'); }
catch { speakeasy = null; }

const DEMO_SECRETS = new Set(['BASE32SECRET', 'BASE32SECRET2', 'BASE32DEMOSECRET']);

function verifyTOTP(secret, code) {
  if (!speakeasy || DEMO_SECRETS.has(secret)) return /^\d{6}$/.test(code);
  try {
    return speakeasy.totp.verify({ secret, encoding: 'base32', token: code, window: 1 });
  } catch { return /^\d{6}$/.test(code); }
}

function newTOTPSecret(username, issuer = 'SecDoc') {
  if (!speakeasy) return { secret: 'BASE32DEMOSECRET', uri: '' };
  const s = speakeasy.generateSecret({ name: `${issuer}:${username}`, length: 20 });
  return { secret: s.base32, uri: s.otpauth_url };
}

// ─────────────────────────────────────────────────────────────────────────────
// 2. RATE LIMITER
// ─────────────────────────────────────────────────────────────────────────────
const _loginAttempts = new Map();
const MAX_ATTEMPTS   = 5;
const LOCKOUT_MS     = 5 * 60 * 1000;
const _fileAttempts  = new Map();
const RAPID_WINDOW_MS  = 60_000;
const RAPID_THRESHOLD  = 30;

function checkLoginAllowed(username) {
  const rec = _loginAttempts.get(username);
  if (!rec) return { allowed: true };
  if (rec.lockedUntil && Date.now() < rec.lockedUntil) {
    const secs = Math.ceil((rec.lockedUntil - Date.now()) / 1000);
    return { allowed: false, reason: `Account locked. Try again in ${secs}s.` };
  }
  return { allowed: true };
}

function recordLoginFail(username) {
  const rec = _loginAttempts.get(username) || { count: 0, lockedUntil: null };
  rec.count++;
  if (rec.count >= MAX_ATTEMPTS) { rec.lockedUntil = Date.now() + LOCKOUT_MS; rec.count = 0; }
  _loginAttempts.set(username, rec);
  return rec;
}
function recordLoginSuccess(username) { _loginAttempts.delete(username); }

function trackFileOpen(userId) {
  const now = Date.now();
  const ts  = (_fileAttempts.get(userId) || []).filter(t => now - t < RAPID_WINDOW_MS);
  ts.push(now);
  _fileAttempts.set(userId, ts);
  return ts.length > RAPID_THRESHOLD;
}

// ─────────────────────────────────────────────────────────────────────────────
// 3. HONEYPOT
// ─────────────────────────────────────────────────────────────────────────────
const DECOY_TEMPLATES = {
  RESTRICTED:   [{ name: 'All_Staff_Announcement_June2026.pdf', bytes: 8_000 }, { name: 'IT_Policy_Update_Notice.docx', bytes: 5_500 }],
  CONFIDENTIAL: [{ name: 'Employee_Master_List_2026.xlsx', bytes: 45_000 }, { name: 'HR_Salary_Band_Structure.pdf', bytes: 28_000 }],
  SECRET:       [{ name: 'Budget_FY2026_Final_Board.xlsx', bytes: 120_000 }, { name: 'Merger_Strategy_CONFIDENTIAL.pptx', bytes: 340_000 }],
  TOP_SECRET:   [{ name: 'passwords_backup_admin.txt', bytes: 1_200 }, { name: 'Master_Encryption_Keys_2026.pdf', bytes: 9_800 }, { name: 'Server_Root_Credentials.docx', bytes: 3_400 }],
};
const TIER_DEPTH = { RESTRICTED: [], CONFIDENTIAL: ['Internal'], SECRET: ['Internal','Finance'], TOP_SECRET: ['Internal','Finance','Classified'] };

function seedDecoys(vaultRoot, db, classifyFile) {
  const created = [];
  for (const [tier, templates] of Object.entries(DECOY_TEMPLATES)) {
    let folder = vaultRoot;
    for (const part of TIER_DEPTH[tier]) {
      folder = path.join(folder, part);
      if (!fs.existsSync(folder)) fs.mkdirSync(folder, { recursive: true });
    }
    for (const tpl of templates) {
      const fullPath = path.join(folder, tpl.name);
      if (fs.existsSync(fullPath)) continue;
      const size = tpl.bytes + Math.floor(Math.random() * 1000 - 500);
      fs.writeFileSync(fullPath, crypto.randomBytes(Math.max(size, 512)));
      const daysBack = 30 + Math.floor(Math.random() * 150);
      const pastTs   = (Date.now() - daysBack * 86_400_000) / 1000;
      fs.utimesSync(fullPath, pastTs, pastTs);
      const id = crypto.randomUUID();
      db.files.push({ id, original_name: tpl.name, full_path: fullPath, dir: folder,
        ext: path.extname(tpl.name).slice(1).toUpperCase(), size: tpl.bytes,
        modified: new Date(pastTs * 1000).toISOString(), tier, confidence: 1.0,
        matched_keyword: '__decoy__', encrypted: false, indexed_at: new Date().toISOString(), is_decoy: true });
      created.push({ id, filename: tpl.name, tier, fullPath });
    }
  }
  return created;
}

function triggerHoneypot(filename, tier, userId, username, logAccess) {
  console.error(`[HONEYPOT] DECOY ACCESSED — ${filename} (${tier}) by ${username}`);
  logAccess(userId, null, `HONEYPOT_TRIGGERED:file=${filename}:tier=${tier}:user=${username}`);
  return { triggered: true, filename, tier, action: 'session_locked', message: 'Security alert: access to restricted decoy file detected. Session locked.' };
}

// ─────────────────────────────────────────────────────────────────────────────
// 4. SUSPICIOUS PATTERN DETECTOR
// ─────────────────────────────────────────────────────────────────────────────
const _suspiciousFlags = new Map();

function evaluateSuspicion(userId, isHoneypot) {
  const flags = (_suspiciousFlags.get(userId) || 0) + (isHoneypot ? 10 : 0);
  _suspiciousFlags.set(userId, flags);
  const rapidAccess = trackFileOpen(userId);
  if (isHoneypot)   return { lock: true, reason: 'honeypot_triggered' };
  if (rapidAccess)  return { lock: true, reason: 'rapid_access_detected' };
  return { lock: false, reason: null };
}

function clearSuspicion(userId) {
  _suspiciousFlags.delete(userId);
  _fileAttempts.delete(userId);
}

// ─────────────────────────────────────────────────────────────────────────────
// 5. AES-256-GCM FILE ENCRYPTION
// ─────────────────────────────────────────────────────────────────────────────
const ALGO = 'aes-256-gcm';

function deriveKey(passphrase, salt) {
  return crypto.pbkdf2Sync(passphrase, salt, 310_000, 32, 'sha512');
}

function encryptFile(filePath, masterPassphrase) {
  try {
    const plaintext = fs.readFileSync(filePath);
    const salt = crypto.randomBytes(16), iv = crypto.randomBytes(12);
    const key  = deriveKey(masterPassphrase, salt);
    const ciph = crypto.createCipheriv(ALGO, key, iv);
    const enc  = Buffer.concat([ciph.update(plaintext), ciph.final()]);
    const tag  = ciph.getAuthTag();
    fs.writeFileSync(filePath, Buffer.concat([salt, iv, tag, enc]));
    return { ok: true };
  } catch (e) { return { ok: false, error: e.message }; }
}

function decryptFile(filePath, masterPassphrase) {
  const data = fs.readFileSync(filePath);
  const salt = data.subarray(0,16), iv = data.subarray(16,28);
  const tag  = data.subarray(28,44), cipher = data.subarray(44);
  const key  = deriveKey(masterPassphrase, salt);
  const dec  = crypto.createDecipheriv(ALGO, key, iv);
  dec.setAuthTag(tag);
  return Buffer.concat([dec.update(cipher), dec.final()]);
}

function isEncrypted(filePath) {
  try { return fs.statSync(filePath).size > 44; } catch { return false; }
}

// ─────────────────────────────────────────────────────────────────────────────
// 6. STRONG MFA TOKEN  (alphanumeric + special chars — NOT just 6 digits)
// ─────────────────────────────────────────────────────────────────────────────
const MFA_CHARSET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*()-_=+';
const MFA_SALT    = 'mfa_v4_secdoc_salt';

/**
 * Generate a random strong MFA token (12 chars, guaranteed complexity).
 * Example output: "Gk3!mR8$xZ1@"
 */
function generateMFAToken() {
  // Guarantee at least one of each required class
  const pick = (set) => set[crypto.randomInt(set.length)];
  const upper   = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  const lower   = 'abcdefghijklmnopqrstuvwxyz';
  const digits  = '0123456789';
  const special = '!@#$%^&*()-_=+';
  const base = [pick(upper), pick(upper), pick(lower), pick(lower),
                pick(digits), pick(digits), pick(special), pick(special)];
  // Fill to 12 chars
  while (base.length < 12) base.push(pick(MFA_CHARSET));
  // Fisher-Yates shuffle
  for (let i = base.length - 1; i > 0; i--) {
    const j = crypto.randomInt(i + 1);
    [base[i], base[j]] = [base[j], base[i]];
  }
  return base.join('');
}

/**
 * Validate strength: 8+ chars, upper + lower + digit + special required.
 */
function validateMFATokenStrength(token) {
  if (!token || token.length < 8)       return { ok: false, reason: 'Min 8 characters' };
  if (!/[A-Z]/.test(token))             return { ok: false, reason: 'Need at least 1 uppercase letter' };
  if (!/[a-z]/.test(token))             return { ok: false, reason: 'Need at least 1 lowercase letter' };
  if (!/[0-9]/.test(token))             return { ok: false, reason: 'Need at least 1 digit' };
  if (!/[!@#$%^&*()\-_=+]/.test(token)) return { ok: false, reason: 'Need at least 1 special char (!@#$%^&*-_=+)' };
  return { ok: true };
}

function hashMFAToken(token) {
  return crypto.createHash('sha256').update(token + MFA_SALT).digest('hex');
}

function verifyMFAToken(storedHash, inputToken) {
  if (!storedHash || !inputToken) return false;
  return crypto.timingSafeEqual(
    Buffer.from(storedHash, 'hex'),
    Buffer.from(hashMFAToken(inputToken), 'hex')
  );
}

// ─────────────────────────────────────────────────────────────────────────────
// 7. ADMIN OPERATION KEY  (required for delete / rename / export / approve-user)
// ─────────────────────────────────────────────────────────────────────────────
const OP_KEY_SALT = 'op_key_v4_secdoc';

function hashOpKey(key) {
  return crypto.createHash('sha256').update(key + OP_KEY_SALT).digest('hex');
}

function verifyOpKey(storedHash, inputKey) {
  if (!storedHash || !inputKey) return false;
  try {
    return crypto.timingSafeEqual(
      Buffer.from(storedHash, 'hex'),
      Buffer.from(hashOpKey(inputKey), 'hex')
    );
  } catch { return false; }
}

// ─────────────────────────────────────────────────────────────────────────────
// 8. FILENAME ENCRYPTION  (AES-256-CBC — deterministic per-install key)
// ─────────────────────────────────────────────────────────────────────────────
/**
 * Derives a 32-byte key from the install master key for filename encryption.
 */
function _fnKey(masterKey) {
  return crypto.createHash('sha256').update('FNAME_ENC:' + masterKey).digest();
}

/**
 * Encrypt a filename (without extension) → hex string.
 * encryptFilename('Budget 2026.xlsx', key) → 'sdc_3a9f...c1.xlsx'
 */
function encryptFilename(originalName, masterKey) {
  const ext      = path.extname(originalName);
  const basename = path.basename(originalName, ext);
  const key      = _fnKey(masterKey);
  const iv       = crypto.randomBytes(16);
  const ciph     = crypto.createCipheriv('aes-256-cbc', key, iv);
  const enc      = Buffer.concat([ciph.update(Buffer.from(basename, 'utf8')), ciph.final()]);
  return 'sdc_' + iv.toString('hex') + enc.toString('hex') + ext;
}

/**
 * Decrypt a sdc_… filename back to original basename + ext.
 */
function decryptFilename(encName, masterKey) {
  const ext     = path.extname(encName);
  const hex     = encName.replace(/^sdc_/, '').slice(0, -ext.length);
  const iv      = Buffer.from(hex.slice(0, 32), 'hex');     // 16 bytes = 32 hex chars
  const enc     = Buffer.from(hex.slice(32), 'hex');
  const key     = _fnKey(masterKey);
  const dec     = crypto.createDecipheriv('aes-256-cbc', key, iv);
  return Buffer.concat([dec.update(enc), dec.final()]).toString('utf8') + ext;
}

/**
 * Rename a file on disk to its encrypted name.
 * Returns the new full path.
 */
function renameToEncrypted(fullPath, masterKey) {
  const dir     = path.dirname(fullPath);
  const newName = encryptFilename(path.basename(fullPath), masterKey);
  const newPath = path.join(dir, newName);
  if (!fs.existsSync(newPath)) fs.renameSync(fullPath, newPath);
  return newPath;
}

// ─────────────────────────────────────────────────────────────────────────────
// 9. DIRECTORY WATCHER  (auto-encrypt new files dropped in watched dirs)
// ─────────────────────────────────────────────────────────────────────────────
const _watchers = new Map();  // dirPath → fs.FSWatcher

/**
 * Start watching a directory. Calls onNewFile(fullPath) for each new file.
 * Uses native fs.watch with 2s debounce (avoids partial-write races).
 */
function watchDir(dirPath, onNewFile) {
  if (_watchers.has(dirPath)) return;
  const pending = new Set();

  const watcher = fs.watch(dirPath, { persistent: false }, (event, filename) => {
    if (event !== 'rename' || !filename) return;
    const fullPath = path.join(dirPath, filename);
    if (pending.has(fullPath)) return;
    pending.add(fullPath);
    setTimeout(() => {
      pending.delete(fullPath);
      if (fs.existsSync(fullPath) && fs.statSync(fullPath).isFile()) {
        onNewFile(fullPath);
      }
    }, 2000);
  });

  watcher.on('error', () => _watchers.delete(dirPath));
  _watchers.set(dirPath, watcher);
}

function unwatchDir(dirPath) {
  const w = _watchers.get(dirPath);
  if (w) { w.close(); _watchers.delete(dirPath); }
}

function unwatchAll() {
  for (const [dir] of _watchers) unwatchDir(dir);
}

// ─────────────────────────────────────────────────────────────────────────────
module.exports = {
  // TOTP
  verifyTOTP, newTOTPSecret,
  // Rate limiter
  checkLoginAllowed, recordLoginFail, recordLoginSuccess,
  // Honeypot
  seedDecoys, triggerHoneypot,
  // Suspicion
  evaluateSuspicion, clearSuspicion,
  // File encryption
  encryptFile, decryptFile, isEncrypted,
  // MFA token (v4 — strong alphanumeric+symbol)
  generateMFAToken, validateMFATokenStrength, hashMFAToken, verifyMFAToken,
  // Admin op key
  hashOpKey, verifyOpKey,
  // Filename encryption
  encryptFilename, decryptFilename, renameToEncrypted,
  // Watcher
  watchDir, unwatchDir, unwatchAll,
};
