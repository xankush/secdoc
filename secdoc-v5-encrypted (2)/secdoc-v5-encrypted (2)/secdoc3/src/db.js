/**
 * db.js — AES-256-GCM encrypted storage for SecDoc
 *
 * Replaces plaintext secdoc.json with an encrypted blob file.
 * No native modules, no compiler needed — Node's built-in `crypto` only.
 * Same call shape (loadState/saveState) so main.js stays untouched from here.
 *
 * Key handling:
 *  - Random 256-bit key generated once, encrypted at rest via Electron's
 *    OS-backed safeStorage (DPAPI on Windows, Keychain on macOS).
 *  - Encrypted key blob lives in userData/secdoc.key.
 *  - Data file (secdoc.enc) is [12-byte IV][16-byte auth tag][ciphertext].
 *    Useless without the key file + OS user/session that created it.
 */

'use strict';

const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const { app, safeStorage } = require('electron');

const KEY_PATH = path.join(app.getPath('userData'), 'secdoc.key');
const DATA_PATH = path.join(app.getPath('userData'), 'secdoc.enc');

const ALGO = 'aes-256-gcm';
const IV_LEN = 12;
const TAG_LEN = 16;

function getOrCreateKey() {
  if (!safeStorage.isEncryptionAvailable()) {
    throw new Error('OS secure storage unavailable — cannot protect encryption key.');
  }
  if (fs.existsSync(KEY_PATH)) {
    try {
      const decoded = safeStorage.decryptString(fs.readFileSync(KEY_PATH));
      const buf = Buffer.from(decoded, 'base64');
      if (buf.length === 32) return decoded;
      console.error('secdoc.key invalid length — regenerating (existing secdoc.enc becomes unreadable).');
      if (fs.existsSync(DATA_PATH)) fs.unlinkSync(DATA_PATH);
    } catch {
      console.error('secdoc.key unreadable — regenerating (existing secdoc.enc becomes unreadable).');
      if (fs.existsSync(DATA_PATH)) fs.unlinkSync(DATA_PATH);
    }
  }
  const key = crypto.randomBytes(32); // AES-256
  const enc = safeStorage.encryptString(key.toString('base64'));
  fs.mkdirSync(path.dirname(KEY_PATH), { recursive: true });
  fs.writeFileSync(KEY_PATH, enc, { mode: 0o600 });
  return key.toString('base64');
}

function getKeyBuffer() {
  return Buffer.from(getOrCreateKey(), 'base64');
}

/** Returns the parsed state object, or null if none saved yet. */
function loadState() {
  if (!fs.existsSync(DATA_PATH)) return null;
  const key = getKeyBuffer();
  const raw = fs.readFileSync(DATA_PATH);
  const iv = raw.subarray(0, IV_LEN);
  const tag = raw.subarray(IV_LEN, IV_LEN + TAG_LEN);
  const ciphertext = raw.subarray(IV_LEN + TAG_LEN);
  try {
    const decipher = crypto.createDecipheriv(ALGO, key, iv);
    decipher.setAuthTag(tag);
    const json = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
    return JSON.parse(json);
  } catch {
    throw new Error('Failed to decrypt database — wrong key or corrupted file.');
  }
}

/** Persists the state object as one encrypted file (atomic write). */
function saveState(obj) {
  const key = getKeyBuffer();
  const iv = crypto.randomBytes(IV_LEN);
  const cipher = crypto.createCipheriv(ALGO, key, iv);
  const json = JSON.stringify(obj);
  const ciphertext = Buffer.concat([cipher.update(json, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  const blob = Buffer.concat([iv, tag, ciphertext]);

  fs.mkdirSync(path.dirname(DATA_PATH), { recursive: true });
  const tmpPath = DATA_PATH + '.tmp';
  fs.writeFileSync(tmpPath, blob, { mode: 0o600 });
  fs.renameSync(tmpPath, DATA_PATH); // atomic on same volume
}

/** One-time migration from legacy plaintext secdoc.json, if present. */
function migrateFromJSON(jsonPath) {
  if (!fs.existsSync(jsonPath)) return false;
  if (fs.existsSync(DATA_PATH)) return false; // already migrated
  const raw = JSON.parse(fs.readFileSync(jsonPath, 'utf8'));
  saveState(raw);
  fs.renameSync(jsonPath, jsonPath + '.migrated.bak');
  return true;
}

function close() {
  // no persistent handle to close — kept for API parity
}

module.exports = { loadState, saveState, migrateFromJSON, close, DATA_PATH, KEY_PATH };
