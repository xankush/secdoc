const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('secdoc', {
  // ── Auth ──────────────────────────────────────────────────────────────────
  login:     (d) => ipcRenderer.invoke('auth:login', d),
  logout:    (d) => ipcRenderer.invoke('auth:logout', d),
  register:  (d) => ipcRenderer.invoke('auth:register', d),   // self-registration

  // ── Session ───────────────────────────────────────────────────────────────
  heartbeat: (d) => ipcRenderer.invoke('session:heartbeat', d),

  // ── Admin operation key ───────────────────────────────────────────────────
  setOpKey:    (d) => ipcRenderer.invoke('admin:setOpKey', d),
  verifyOpKey: (d) => ipcRenderer.invoke('admin:verifyOpKey', d),

  // ── Files ─────────────────────────────────────────────────────────────────
  getFiles:         (d) => ipcRenderer.invoke('files:get', d),
  scanFolder:       (d) => ipcRenderer.invoke('files:scan', d),
  scanAll:          (d) => ipcRenderer.invoke('files:scanAll', d),
  openSecure:       (d) => ipcRenderer.invoke('files:openSecure', d),
  openInSystem:     (d) => ipcRenderer.invoke('files:openInSystem', d),
  showInExplorer:   (d) => ipcRenderer.invoke('files:showInExplorer', d),
  reclassify:       (d) => ipcRenderer.invoke('files:reclassify', d),
  removeFromIndex:  (d) => ipcRenderer.invoke('files:removeFromIndex', d),
  getStats:         (d) => ipcRenderer.invoke('files:stats', d),
  clearAll:         (d) => ipcRenderer.invoke('files:clearAll', d),

  // delete / rename / export — all require op-key approval window
  deleteFile:   (d) => ipcRenderer.invoke('files:delete', d),
  renameFile:   (d) => ipcRenderer.invoke('files:rename', d),
  exportFile:   (d) => ipcRenderer.invoke('files:export', d),

  // Filename encryption (auto-rename on disk to sdc_<hash>.ext)
  setFilenameEncryption:  (d) => ipcRenderer.invoke('files:setFilenameEncryption', d),
  encryptAllFilenames:    (d) => ipcRenderer.invoke('files:encryptAllFilenames', d),

  // Content encryption
  encryptFile:    (d) => ipcRenderer.invoke('files:encrypt', d),
  bulkEncrypt:    (d) => ipcRenderer.invoke('files:bulkEncrypt', d),
  encryptStats:   (d) => ipcRenderer.invoke('files:encryptStats', d),

  // ── Honeypot ──────────────────────────────────────────────────────────────
  seedDecoys: (d) => ipcRenderer.invoke('honeypot:seed', d),

  // ── Users ─────────────────────────────────────────────────────────────────
  listUsers:          (d) => ipcRenderer.invoke('users:list', d),
  getPendingUsers:    (d) => ipcRenderer.invoke('users:pending', d),
  approveUser:        (d) => ipcRenderer.invoke('users:approve', d),
  rejectUser:         (d) => ipcRenderer.invoke('users:reject', d),
  addUser:            (d) => ipcRenderer.invoke('users:add', d),
  removeUser:         (d) => ipcRenderer.invoke('users:remove', d),
  changeRole:         (d) => ipcRenderer.invoke('users:changeRole', d),
  resetMFA:           (d) => ipcRenderer.invoke('users:resetMFA', d),
  generateMFAToken:   (d) => ipcRenderer.invoke('users:generateMFAToken', d),

  // ── Audit ─────────────────────────────────────────────────────────────────
  getAuditLog: (d) => ipcRenderer.invoke('audit:get', d),

  // ── Settings ──────────────────────────────────────────────────────────────
  getSettings: (d) => ipcRenderer.invoke('settings:get', d),

  // ── Dialog ────────────────────────────────────────────────────────────────
  openFolderDialog: () => ipcRenderer.invoke('dialog:openFolder'),

  // ── Window controls ───────────────────────────────────────────────────────
  minimize:    () => ipcRenderer.invoke('window:minimize'),
  maximize:    () => ipcRenderer.invoke('window:maximize'),
  close:       () => ipcRenderer.invoke('window:close'),
  isMaximized: () => ipcRenderer.invoke('window:isMaximized'),

  // ── Main-process events ───────────────────────────────────────────────────
  onScanProgress:  (cb) => ipcRenderer.on('scan:progress', (_, d) => cb(d)),
  offScanProgress: ()   => ipcRenderer.removeAllListeners('scan:progress'),
});
