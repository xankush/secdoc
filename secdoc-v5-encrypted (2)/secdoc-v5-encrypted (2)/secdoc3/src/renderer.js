// ── State ─────────────────────────────────────────────────────────────────
const State = {
  token: window.__SECDOC_TOKEN__ || null,
  role:  window.__SECDOC_ROLE__  || null,
  username: window.__SECDOC_USER__ || null,
  files: [],
  filteredFiles: [],
  selectedIds: new Set(),
  currentTier: 'ALL',
  currentExt: null,
  searchQuery: '',
  sortKey: 'original_name',
  sortAsc: true,
  view: 'list',
  stats: { TOP_SECRET: 0, SECRET: 0, CONFIDENTIAL: 0, RESTRICTED: 0 },
  idleSeconds: 0,
  idleWarning: false,
  idleCountdown: 30,
  reclassifyTarget: null,
};

// ── Constants ─────────────────────────────────────────────────────────────
const TIER_LABELS   = { TOP_SECRET: 'TOP SECRET', SECRET: 'SECRET', CONFIDENTIAL: 'CONFIDENTIAL', RESTRICTED: 'RESTRICTED' };
const TIER_COLORS   = { TOP_SECRET: '#b91c1c', SECRET: '#c2410c', CONFIDENTIAL: '#1d4ed8', RESTRICTED: '#15803d' };
const EXT_ICONS     = {
  PDF: '📄', DOCX: '📝', DOC: '📝', PPTX: '📊', PPT: '📊',
  XLSX: '📈', XLS: '📈', TXT: '📃', MD: '📃', RTF: '📃',
  CSV: '📊', ODT: '📝', ODS: '📈', ODP: '📊', EPUB: '📚',
  PAGES: '📝', NUMBERS: '📈', KEY: '🔑',
};
const DEFAULT_ICON = '📄';

// ── DOM references ────────────────────────────────────────────────────────
const $ = id => document.getElementById(id);
const $$ = sel => document.querySelectorAll(sel);

// ── Boot ──────────────────────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', async () => {
  buildUI();
  // Session comes from login.html redirect via URL params (index.html bootstraps __SECDOC_TOKEN__ etc)
  if (State.token) {
    // Valid session — show main app immediately
    document.getElementById('screen-main').classList.remove('hidden');
    document.getElementById('tb-username').textContent = State.username;
    const badge = document.getElementById('tb-role-badge');
    badge.textContent = State.role.toUpperCase();
    badge.className = `tb-role-badge ${State.role}`;
    if (State.role !== 'admin') {
      document.querySelectorAll('.admin-only').forEach(el => el.style.display = 'none');
    }
    startIdleTimer();
    await loadFiles();
    toast('Session started. Welcome, ' + State.username + '.', 'success');
  } else {
    // No token — redirect back to login
    window.location.href = 'login.html';
  }
  setupWindowControls();
});

// ═══════════════════════════════════════════════════════════════════════════
// UI BUILD
// ═══════════════════════════════════════════════════════════════════════════
function buildUI() {
  document.getElementById('root').innerHTML = `
    <!-- MAIN APP -->
    <div id="screen-main" class="screen hidden">
      <!-- Title bar -->
      <div class="titlebar">
        <span class="tb-app-icon">🔒</span>
        <span class="tb-app-name">SECDOC</span>
        <div class="tb-divider"></div>
        <span class="tb-breadcrumb" id="tb-breadcrumb">All Documents</span>
        <div class="tb-spacer"></div>
        <button class="tb-btn scan-btn" id="btn-scan-folder" onclick="promptScanFolder()">
          📂 Scan Folder
        </button>
        <button class="tb-btn" id="btn-scan-all" onclick="doScanAll()">
          🖥 Scan Computer
        </button>
        <div class="tb-user-chip" id="user-chip">
          <span class="tb-username" id="tb-username">—</span>
          <span class="tb-role-badge" id="tb-role-badge">—</span>
        </div>
        <button class="tb-logout" onclick="doLogout()">Sign Out</button>
        <button class="wc-btn" onclick="window.secdoc.minimize()">—</button>
        <button class="wc-btn" onclick="window.secdoc.maximize()">□</button>
        <button class="wc-btn close-btn" onclick="window.secdoc.close()">✕</button>
      </div>

      <!-- Command bar -->
      <div class="cmdbar">
        <button class="cmd-btn" onclick="doRefresh()" title="Refresh">
          <span class="cmd-icon">🔄</span>
          <span class="cmd-label">Refresh</span>
        </button>
        <button class="cmd-btn" id="cmd-open" onclick="openSelected()" title="Open in system">
          <span class="cmd-icon">↗️</span>
          <span class="cmd-label">Open</span>
        </button>
        <button class="cmd-btn" id="cmd-locate" onclick="locateSelected()" title="Show in Explorer">
          <span class="cmd-icon">📂</span>
          <span class="cmd-label">Locate</span>
        </button>
        <div class="cmd-sep"></div>
        <button class="cmd-btn admin-only" id="cmd-reclassify" onclick="reclassifySelected()">
          <span class="cmd-icon">🏷️</span>
          <span class="cmd-label">Reclassify</span>
        </button>
        <button class="cmd-btn admin-only" id="cmd-remove" onclick="removeSelected()">
          <span class="cmd-icon">🗑️</span>
          <span class="cmd-label">Remove</span>
        </button>
        <div class="cmd-sep"></div>
        <button class="cmd-btn admin-only" id="cmd-audit" onclick="showAuditTab()">
          <span class="cmd-icon">📋</span>
          <span class="cmd-label">Audit Log</span>
        </button>
        <button class="cmd-btn admin-only" onclick="doClearAll()">
          <span class="cmd-icon">🧹</span>
          <span class="cmd-label">Clear Index</span>
        </button>
        <div class="cmd-spacer"></div>
        <!-- Stats mini -->
        <div id="cmd-stats" style="display:flex;gap:12px;align-items:center;padding-right:8px;font-size:11px;color:#6b7280;">
          <span><span style="color:#b91c1c;font-weight:600" id="stat-ts">0</span> TS</span>
          <span><span style="color:#c2410c;font-weight:600" id="stat-s">0</span> S</span>
          <span><span style="color:#1d4ed8;font-weight:600" id="stat-c">0</span> C</span>
          <span><span style="color:#15803d;font-weight:600" id="stat-r">0</span> R</span>
        </div>
      </div>

      <!-- Explorer body -->
      <div class="explorer-body">
        <!-- Sidebar -->
        <div class="sidebar" id="sidebar">
          <div class="sb-section">
            <div class="sb-section-label">Documents</div>
            <div class="sb-item active" data-tier="ALL" onclick="filterTier('ALL',this)">
              <span class="sb-icon">🗂️</span>
              <span class="sb-label">All Documents</span>
              <span class="sb-count" id="sb-cnt-ALL">0</span>
            </div>
          </div>
          <div class="sb-section">
            <div class="sb-section-label">Classification</div>
            <div class="sb-item" data-tier="TOP_SECRET" onclick="filterTier('TOP_SECRET',this)">
              <div class="tier-dot" style="background:#b91c1c"></div>
              <span class="sb-label">Top Secret</span>
              <span class="sb-count" id="sb-cnt-TOP_SECRET">0</span>
            </div>
            <div class="sb-item" data-tier="SECRET" onclick="filterTier('SECRET',this)">
              <div class="tier-dot" style="background:#c2410c"></div>
              <span class="sb-label">Secret</span>
              <span class="sb-count" id="sb-cnt-SECRET">0</span>
            </div>
            <div class="sb-item" data-tier="CONFIDENTIAL" onclick="filterTier('CONFIDENTIAL',this)">
              <div class="tier-dot" style="background:#1d4ed8"></div>
              <span class="sb-label">Confidential</span>
              <span class="sb-count" id="sb-cnt-CONFIDENTIAL">0</span>
            </div>
            <div class="sb-item" data-tier="RESTRICTED" onclick="filterTier('RESTRICTED',this)">
              <div class="tier-dot" style="background:#15803d"></div>
              <span class="sb-label">Restricted</span>
              <span class="sb-count" id="sb-cnt-RESTRICTED">0</span>
            </div>
          </div>
          <div class="sb-section">
            <div class="sb-section-label">File Type</div>
            ${['PDF','DOCX','PPTX','XLSX','TXT','CSV','RTF','MD'].map(e =>
              `<div class="sb-item" data-ext="${e}" onclick="filterExt('${e}',this)">
                <span class="sb-icon" style="font-size:13px">${EXT_ICONS[e]||DEFAULT_ICON}</span>
                <span class="sb-label">${e}</span>
              </div>`
            ).join('')}
          </div>
        </div>

        <!-- Content pane -->
        <div class="content-pane">
          <!-- Address bar -->
          <div class="addrbar">
            <div class="addr-nav">
              <button class="addr-nav-btn" title="Back" disabled>◀</button>
              <button class="addr-nav-btn" title="Forward" disabled>▶</button>
              <button class="addr-nav-btn" title="Up" style="font-size:12px">↑</button>
            </div>
            <input class="addr-path-field" id="addr-path" value="SecDoc" readonly/>
            <div class="search-field-wrap">
              <span>🔍</span>
              <input class="search-field" id="search-input" type="text" placeholder="Search documents..." oninput="doSearch(this.value)"/>
            </div>
          </div>

          <!-- Toolbar -->
          <div class="file-toolbar">
            <span class="ft-count" id="ft-count">0 items</span>
            <div class="sort-controls">
              <span class="sort-label">Sort:</span>
              <button class="sort-btn active" data-sort="original_name" onclick="doSort('original_name',this)">Name</button>
              <button class="sort-btn" data-sort="tier" onclick="doSort('tier',this)">Tier</button>
              <button class="sort-btn" data-sort="ext" onclick="doSort('ext',this)">Type</button>
              <button class="sort-btn" data-sort="size" onclick="doSort('size',this)">Size</button>
              <button class="sort-btn" data-sort="modified" onclick="doSort('modified',this)">Modified</button>
            </div>
            <div class="view-toggle-group">
              <button class="view-btn active" id="vbtn-list" title="List view" onclick="setView('list')">☰</button>
              <button class="view-btn" id="vbtn-grid" title="Grid view" onclick="setView('grid')">⊞</button>
            </div>
          </div>

          <!-- File area -->
          <div class="file-area" id="file-area" oncontextmenu="handleAreaCtxMenu(event)"></div>
        </div>
      </div>

      <!-- Status bar -->
      <div class="statusbar">
        <div class="sb-status-item" id="status-sel">No selection</div>
        <div class="sb-status-sep"></div>
        <div class="sb-status-item" id="status-total">0 documents</div>
        <div class="sb-status-sep"></div>
        <div class="sb-status-item">✅ Audit chain intact</div>
        <div class="sb-status-sep"></div>
        <div class="sb-status-item" id="status-idle">Session active</div>
      </div>
    </div>

    <!-- SCAN PROGRESS OVERLAY -->
    <div id="scan-overlay" class="hidden">
      <div class="scan-card">
        <div class="scan-card-title">📂 Scanning for Documents...</div>
        <div class="scan-card-sub" id="scan-subtitle">Searching your computer for document files</div>
        <div class="scan-stats">
          <div class="scan-stat">
            <div class="scan-stat-val" id="scan-found">0</div>
            <div class="scan-stat-label">Documents found</div>
          </div>
          <div class="scan-stat">
            <div class="scan-stat-val" id="scan-scanned">0</div>
            <div class="scan-stat-label">Files scanned</div>
          </div>
          <div class="scan-stat">
            <div class="scan-stat-val" id="scan-added">—</div>
            <div class="scan-stat-label">Added to index</div>
          </div>
        </div>
        <div class="scan-progress-bar-wrap">
          <div class="scan-progress-bar indeterminate" id="scan-bar"></div>
        </div>
        <div class="scan-current-path" id="scan-path">Initializing...</div>
      </div>
    </div>

    <!-- RECLASSIFY MODAL -->
    <div id="reclassify-modal" class="modal-overlay hidden">
      <div class="modal-card">
        <div class="modal-title">Reclassify Document</div>
        <div class="modal-sub">Change the security classification of this file</div>
        <div class="modal-filename" id="modal-filename">—</div>
        <div id="tier-options">
          ${[['TOP_SECRET','#b91c1c','Highest clearance required'],
             ['SECRET','#c2410c','Sensitive operational data'],
             ['CONFIDENTIAL','#1d4ed8','Internal use, restricted access'],
             ['RESTRICTED','#15803d','General internal access']].map(([tier,color,desc]) =>
            `<div class="tier-option" data-tier="${tier}" onclick="selectTierOption('${tier}')">
              <div class="tier-option-dot" style="background:${color}"></div>
              <div>
                <div class="tier-option-label">${TIER_LABELS[tier]}</div>
                <div class="tier-option-desc">${desc}</div>
              </div>
            </div>`
          ).join('')}
        </div>
        <div class="modal-actions">
          <button class="modal-btn secondary" onclick="closeModal('reclassify-modal')">Cancel</button>
          <button class="modal-btn primary" onclick="confirmReclassify()">Apply Classification</button>
        </div>
      </div>
    </div>

    <!-- AUDIT LOG MODAL -->
    <div id="audit-modal" class="modal-overlay hidden">
      <div class="modal-card" style="width:620px;max-height:500px;overflow:hidden;display:flex;flex-direction:column;">
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:16px;">
          <div class="modal-title" style="margin:0">📋 Audit Log</div>
          <button class="modal-btn secondary" style="padding:6px 14px" onclick="closeModal('audit-modal')">Close</button>
        </div>
        <div id="audit-log-content" style="overflow-y:auto;flex:1;font-size:12px;"></div>
      </div>
    </div>

    <!-- IDLE OVERLAY -->
    
    <!-- Security Alert Modal (honeypot / auto-lock) -->
    <div id="security-alert" style="
      position:fixed;inset:0;z-index:9999;
      background:rgba(0,0,0,0.85);backdrop-filter:blur(16px);
      display:none;align-items:center;justify-content:center;">
      <div style="
        background:#1a0a0a;border:2px solid #dc2626;border-radius:16px;
        padding:36px;max-width:420px;text-align:center;
        box-shadow:0 0 60px rgba(220,38,38,0.4);">
        <div id="sec-alert-icon" style="font-size:48px;margin-bottom:16px;">⛔</div>
        <div id="sec-alert-title" style="font-size:20px;font-weight:700;color:#ef4444;margin-bottom:10px;"></div>
        <div id="sec-alert-body" style="font-size:14px;color:rgba(255,255,255,0.7);line-height:1.6;"></div>
        <div style="font-size:12px;color:rgba(255,255,255,0.35);margin-top:16px;">Logging out in 3 seconds…</div>
      </div>
    </div>

    <div id="idle-overlay" class="hidden">
      <div class="idle-card">
        <div class="idle-icon">🔐</div>
        <div class="idle-title">Session Timeout Warning</div>
        <div class="idle-sub">No activity detected. Sign out in:</div>
        <div class="idle-counter" id="idle-counter">30</div>
        <button class="idle-btn" onclick="resetIdle()">I'm Still Here</button>
      </div>
    </div>

    <!-- CONTEXT MENU -->
    <div id="ctx-menu" class="ctx-menu" style="display:none;"></div>

    <!-- TOAST CONTAINER -->
    <div id="toast-container"></div>
  `;

}

// ═══════════════════════════════════════════════════════════════════════════
// SESSION / AUTH
// ═══════════════════════════════════════════════════════════════════════════
async function doLogout() {
  if (State.token) {
    try { await window.secdoc.logout({ token: State.token }); } catch(e) {}
  }
  State.token = null; State.role = null; State.username = null;
  State.files = []; State.filteredFiles = [];
  stopIdleTimer();
  window.location.href = 'login.html';
}

function showSecurityAlert(title, body, type = 'critical') {
  const el = document.getElementById('security-alert');
  if (!el) return;
  document.getElementById('sec-alert-title').textContent = title;
  document.getElementById('sec-alert-body').innerHTML = body;
  document.getElementById('sec-alert-icon').textContent = type === 'critical' ? '🍯' : '⚠️';
  el.style.display = 'flex';
  setTimeout(async () => {
    el.style.display = 'none';
    await doLogout();
  }, 3000);
}

// ═══════════════════════════════════════════════════════════════════════════
// FILE LOADING & DISPLAY
// ═══════════════════════════════════════════════════════════════════════════
async function loadFiles() {
  try {
    const res = await window.secdoc.getFiles({
      token: State.token,
      tier: State.currentTier === 'ALL' ? null : State.currentTier,
      ext: State.currentExt,
      search: State.searchQuery || null
    });
    if (res.ok) {
      State.files = res.files;
      applySort();
      renderFiles();
      await refreshStats();
    }
  } catch (e) { toast('Failed to load files: ' + e.message, 'error'); }
}

async function refreshStats() {
  const res = await window.secdoc.getStats({ token: State.token });
  if (res.ok) {
    State.stats = res.tiers;
    const total = res.total;
    document.getElementById('sb-cnt-ALL').textContent = total;
    for (const [tier, count] of Object.entries(res.tiers)) {
      const el = document.getElementById('sb-cnt-' + tier);
      if (el) el.textContent = count;
    }
    document.getElementById('stat-ts').textContent = res.tiers.TOP_SECRET || 0;
    document.getElementById('stat-s').textContent  = res.tiers.SECRET || 0;
    document.getElementById('stat-c').textContent  = res.tiers.CONFIDENTIAL || 0;
    document.getElementById('stat-r').textContent  = res.tiers.RESTRICTED || 0;
    document.getElementById('status-total').textContent = total + ' documents indexed';
  }
}

function applySort() {
  const { sortKey, sortAsc } = State;
  State.filteredFiles = [...State.files].sort((a, b) => {
    let va = a[sortKey] ?? '', vb = b[sortKey] ?? '';
    if (sortKey === 'size') { va = Number(va); vb = Number(vb); }
    if (sortKey === 'tier') {
      const order = { TOP_SECRET: 0, SECRET: 1, CONFIDENTIAL: 2, RESTRICTED: 3 };
      va = order[va] ?? 4; vb = order[vb] ?? 4;
    }
    if (va < vb) return sortAsc ? -1 : 1;
    if (va > vb) return sortAsc ? 1 : -1;
    return 0;
  });
}

function renderFiles() {
  const area = document.getElementById('file-area');
  const files = State.filteredFiles;
  const count = files.length;

  document.getElementById('ft-count').textContent = count + ' item' + (count !== 1 ? 's' : '');

  if (count === 0) {
    area.innerHTML = `<div class="empty-state">
      <div class="empty-icon">📂</div>
      <div class="empty-title">No documents found</div>
      <div class="empty-sub">
        ${State.files.length === 0
          ? 'No documents indexed yet. Use "Scan Folder" or "Scan Computer" to find documents.'
          : 'No documents match your current filter. Try adjusting the search or classification filter.'
        }
      </div>
    </div>`;
    return;
  }

  if (State.view === 'list') renderListView(area, files);
  else renderGridView(area, files);
}

function renderListView(area, files) {
  const rows = files.map(f => {
    const sel = State.selectedIds.has(f.id) ? 'selected' : '';
    const icon = EXT_ICONS[f.ext] || DEFAULT_ICON;
    const sizeStr = formatSize(f.size);
    const dateStr = formatDate(f.modified);
    return `<tr class="${sel}" data-id="${f.id}"
      onclick="selectFile('${f.id}', event)"
      ondblclick="openFile('${f.id}')"
      oncontextmenu="showCtxMenu(event,'${f.id}')">
      <td>
        <div class="file-name-cell">
          <span class="file-type-icon">${icon}</span>
          <div>
            <div class="file-name-text">${esc(f.original_name)}</div>
            <div class="file-path-text" title="${esc(f.dir)}">${esc(f.dir)}</div>
          </div>
        </div>
      </td>
      <td><span class="ext-badge ext-${f.ext || 'DEFAULT'}">${f.ext || '—'}</span></td>
      <td><span class="tier-badge ${f.tier}">${TIER_LABELS[f.tier] || f.tier}</span></td>
      <td class="size-text">${sizeStr}</td>
      <td class="date-text">${dateStr}</td>
    </tr>`;
  }).join('');

  area.innerHTML = `<div class="file-table-wrap"><table class="file-table">
    <thead><tr>
      <th data-sort="original_name" onclick="doSort('original_name',this)">Name ↕</th>
      <th data-sort="ext" onclick="doSort('ext',this)">Type</th>
      <th data-sort="tier" onclick="doSort('tier',this)">Classification</th>
      <th data-sort="size" onclick="doSort('size',this)">Size</th>
      <th data-sort="modified" onclick="doSort('modified',this)">Modified</th>
    </tr></thead>
    <tbody>${rows}</tbody>
  </table></div>`;

  // Highlight active sort column
  area.querySelectorAll('th').forEach(th => {
    if (th.dataset.sort === State.sortKey) th.classList.add('sorted');
  });
}

function renderGridView(area, files) {
  const cards = files.map(f => {
    const sel = State.selectedIds.has(f.id) ? 'selected' : '';
    const icon = EXT_ICONS[f.ext] || DEFAULT_ICON;
    return `<div class="grid-card ${f.tier} ${sel}" data-id="${f.id}"
      onclick="selectFile('${f.id}', event)"
      ondblclick="openFile('${f.id}')"
      oncontextmenu="showCtxMenu(event,'${f.id}')">
      <div class="grid-icon">${icon}</div>
      <div class="grid-name" title="${esc(f.original_name)}">${esc(f.original_name)}</div>
      <div class="grid-meta">
        <span class="tier-badge ${f.tier}" style="font-size:9px;padding:1px 6px">${f.tier.replace('_',' ')}</span>
        <span class="ext-badge ext-${f.ext||'DEFAULT'}" style="font-size:9px">${f.ext||'?'}</span>
      </div>
    </div>`;
  }).join('');

  area.innerHTML = `<div class="file-grid">${cards}</div>`;
}

// ═══════════════════════════════════════════════════════════════════════════
// INTERACTION
// ═══════════════════════════════════════════════════════════════════════════
function selectFile(id, event) {
  if (event && event.ctrlKey) {
    if (State.selectedIds.has(id)) State.selectedIds.delete(id);
    else State.selectedIds.add(id);
  } else {
    State.selectedIds.clear();
    State.selectedIds.add(id);
  }
  const f = State.files.find(x => x.id === id);
  if (f) {
    document.getElementById('status-sel').textContent =
      `${f.original_name} · ${TIER_LABELS[f.tier]} · ${formatSize(f.size)}`;
  }
  renderFiles();
}

async function openFile(id) {
  const f = State.files.find(x => x.id === id);
  if (!f) return;
  const res = await window.secdoc.openSecure({ token: State.token, fileId: f.id });
  if (res.ok) {
    await window.secdoc.openInSystem({ token: State.token, filePath: res.file.full_path });
    toast('Opening: ' + f.original_name, 'success');
  } else if (res.honeypot) {
    showSecurityAlert('Honeypot Triggered', res.message || 'Access to decoy file detected. Session terminated.');
  } else if (res.autoLocked) {
    showSecurityAlert('Session Auto-Locked', 'Suspicious access pattern: ' + (res.reason || 'unknown'), 'warn');
  } else {
    toast('Could not open file: ' + (res.error || 'Unknown error'), 'error');
  }
}

async function locateSelected() {
  const id = [...State.selectedIds][0];
  if (!id) { toast('Select a file first', 'warn'); return; }
  const f = State.files.find(x => x.id === id);
  if (!f) return;
  await window.secdoc.showInExplorer({ token: State.token, filePath: f.full_path });
}

async function openSelected() {
  const id = [...State.selectedIds][0];
  if (!id) { toast('Select a file first', 'warn'); return; }
  openFile(id);
}

function reclassifySelected() {
  if (State.role !== 'admin') {
    toast('File reclassification is restricted to Admin accounts', 'error');
    return;
  }

  const id = [...State.selectedIds][0];
  if (!id) { toast('Select a file first', 'warn'); return; }
  const f = State.files.find(x => x.id === id);
  if (!f) return;
  State.reclassifyTarget = f;
  document.getElementById('modal-filename').textContent = f.original_name;
  document.querySelectorAll('.tier-option').forEach(el => {
    el.classList.toggle('selected', el.dataset.tier === f.tier);
  });
  document.getElementById('reclassify-modal').classList.remove('hidden');
}

function selectTierOption(tier) {
  document.querySelectorAll('.tier-option').forEach(el => {
    el.classList.toggle('selected', el.dataset.tier === tier);
  });
  State.reclassifyTarget._pendingTier = tier;
}

async function confirmReclassify() {
  const f = State.reclassifyTarget;
  const selected = document.querySelector('.tier-option.selected');
  if (!f || !selected) return;
  const newTier = selected.dataset.tier;
  const res = await window.secdoc.reclassify({ token: State.token, fileId: f.id, newTier });
  if (res.ok) {
    closeModal('reclassify-modal');
    toast(`Reclassified → ${TIER_LABELS[newTier]}`, 'success');
    await loadFiles();
  } else { toast('Reclassify failed: ' + res.error, 'error'); }
}

async function removeSelected() {
  const id = [...State.selectedIds][0];
  if (!id) { toast('Select a file first', 'warn'); return; }
  const f = State.files.find(x => x.id === id);
  if (!f) return;
  if (!confirm(`Remove "${f.original_name}" from the index?\n\nThe actual file will NOT be deleted.`)) return;
  const res = await window.secdoc.removeFromIndex({ token: State.token, fileId: id });
  if (res.ok) {
    State.selectedIds.clear();
    toast('Removed from index', 'warn');
    await loadFiles();
  } else { toast(res.error, 'error'); }
}

// ═══════════════════════════════════════════════════════════════════════════
// FILTERS, SORT, SEARCH, VIEW
// ═══════════════════════════════════════════════════════════════════════════
function filterTier(tier, el) {
  State.currentTier = tier; State.currentExt = null; State.selectedIds.clear();
  document.querySelectorAll('.sb-item').forEach(x => x.classList.remove('active'));
  el.classList.add('active');
  const labels = { ALL: 'All Documents', TOP_SECRET: 'Top Secret', SECRET: 'Secret', CONFIDENTIAL: 'Confidential', RESTRICTED: 'Restricted' };
  document.getElementById('addr-path').value = 'SecDoc › ' + (labels[tier] || tier);
  document.getElementById('tb-breadcrumb').textContent = labels[tier] || tier;
  loadFiles();
}

function filterExt(ext, el) {
  if (State.currentExt === ext) {
    State.currentExt = null;
    el.classList.remove('active');
  } else {
    State.currentExt = ext;
    document.querySelectorAll('.sb-item[data-ext]').forEach(x => x.classList.remove('active'));
    el.classList.add('active');
  }
  State.currentTier = 'ALL';
  document.querySelectorAll('.sb-item[data-tier]').forEach(x => x.classList.remove('active'));
  document.querySelector('.sb-item[data-tier="ALL"]')?.classList.add('active');
  loadFiles();
}

function doSort(key, el) {
  if (State.sortKey === key) State.sortAsc = !State.sortAsc;
  else { State.sortKey = key; State.sortAsc = true; }
  document.querySelectorAll('.sort-btn').forEach(x => x.classList.remove('active'));
  if (el) el.classList.add('active');
  applySort(); renderFiles();
}

function doSearch(q) {
  State.searchQuery = q;
  loadFiles();
}

function setView(v) {
  State.view = v;
  document.getElementById('vbtn-list').classList.toggle('active', v === 'list');
  document.getElementById('vbtn-grid').classList.toggle('active', v === 'grid');
  renderFiles();
}

function doRefresh() { loadFiles(); toast('Refreshed', 'success'); }

// ═══════════════════════════════════════════════════════════════════════════
// SCAN
// ═══════════════════════════════════════════════════════════════════════════
async function promptScanFolder() {
  const folderPath = await window.secdoc.openFolderDialog();
  if (!folderPath) return;
  startScan(() => window.secdoc.scanFolder({ token: State.token, folder_path: folderPath }));
}

async function doScanAll() {
  if (!confirm('Scan the entire computer for documents?\n\nThis may take a few minutes. Admin drives will be searched for: PDF, DOCX, PPTX, XLSX, TXT and more.')) return;
  startScan(() => window.secdoc.scanAll({ token: State.token }));
}

async function doClearAll() {
  if (!confirm('Remove ALL documents from the index?\n\nActual files will NOT be deleted. Only the index will be cleared.')) return;
  const res = await window.secdoc.clearAll({ token: State.token });
  if (res.ok) { await loadFiles(); toast('Index cleared', 'warn'); }
}

function startScan(scanFn) {
  const overlay = document.getElementById('scan-overlay');
  overlay.classList.remove('hidden');
  document.getElementById('scan-found').textContent = '0';
  document.getElementById('scan-scanned').textContent = '0';
  document.getElementById('scan-added').textContent = '—';
  document.getElementById('scan-bar').className = 'scan-progress-bar indeterminate';

  window.secdoc.onScanProgress(data => {
    if (data.status === 'scanning') {
      document.getElementById('scan-found').textContent = data.found || '0';
      document.getElementById('scan-scanned').textContent = data.scanned || '0';
      const p = data.currentPath || '';
      document.getElementById('scan-path').textContent = p.length > 70 ? '...' + p.slice(-67) : p;
    } else if (data.status === 'done') {
      document.getElementById('scan-added').textContent = data.added;
      document.getElementById('scan-bar').className = 'scan-progress-bar';
      document.getElementById('scan-bar').style.width = '100%';
      document.getElementById('scan-path').textContent = '✅ Scan complete';
      setTimeout(() => {
        overlay.classList.add('hidden');
        window.secdoc.offScanProgress();
        loadFiles();
        toast(`Scan complete — ${data.added} new documents added`, 'success');
      }, 1200);
    }
  });

  scanFn().catch(e => {
    overlay.classList.add('hidden');
    toast('Scan error: ' + e.message, 'error');
  });
}

// ═══════════════════════════════════════════════════════════════════════════
// AUDIT LOG
// ═══════════════════════════════════════════════════════════════════════════
async function showAuditTab() {
  const res = await window.secdoc.getAuditLog({ token: State.token });
  const modal = document.getElementById('audit-modal');
  const content = document.getElementById('audit-log-content');
  if (!res.ok) { toast('Audit log unavailable', 'error'); return; }
  const logs = res.logs;
  if (logs.length === 0) {
    content.innerHTML = '<div style="padding:20px;color:#6b7280;text-align:center">No audit entries yet</div>';
  } else {
    content.innerHTML = `<table style="width:100%;border-collapse:collapse">
      <thead><tr style="background:#f9fafb">
        <th style="padding:7px 12px;text-align:left;font-size:11px;color:#6b7280;border-bottom:1px solid #e5e7eb">Time</th>
        <th style="padding:7px 12px;text-align:left;font-size:11px;color:#6b7280;border-bottom:1px solid #e5e7eb">User</th>
        <th style="padding:7px 12px;text-align:left;font-size:11px;color:#6b7280;border-bottom:1px solid #e5e7eb">Action</th>
      </tr></thead>
      <tbody>${logs.map(l => `<tr>
        <td style="padding:6px 12px;font-family:monospace;font-size:11px;color:#6b7280;border-bottom:1px solid #f3f4f6">${l.ts}</td>
        <td style="padding:6px 12px;font-size:12px;border-bottom:1px solid #f3f4f6">User #${l.user_id}</td>
        <td style="padding:6px 12px;font-family:monospace;font-size:11px;border-bottom:1px solid #f3f4f6">${esc(l.action)}</td>
      </tr>`).join('')}</tbody>
    </table>`;
  }
  modal.classList.remove('hidden');
}

// ═══════════════════════════════════════════════════════════════════════════
// CONTEXT MENU
// ═══════════════════════════════════════════════════════════════════════════
function showCtxMenu(event, fileId) {
  event.preventDefault(); event.stopPropagation();
  selectFile(fileId, event);
  const menu = document.getElementById('ctx-menu');
  const f = State.files.find(x => x.id === fileId);
  const isAdmin = State.role === 'admin';
  menu.innerHTML = `
    <div class="ctx-item" onclick="openFile('${fileId}');closeCtxMenu()"><span class="ctx-icon">↗️</span> Open in system</div>
    <div class="ctx-item" onclick="locateSelected();closeCtxMenu()"><span class="ctx-icon">📂</span> Show in Explorer</div>
    ${isAdmin ? `
    <div class="ctx-sep"></div>
    <div class="ctx-item" onclick="reclassifySelected();closeCtxMenu()"><span class="ctx-icon">🏷️</span> Reclassify</div>
    <div class="ctx-item danger" onclick="removeSelected();closeCtxMenu()"><span class="ctx-icon">🗑️</span> Remove from index</div>
    ` : ''}
    <div class="ctx-sep"></div>
    <div class="ctx-item" onclick="copyPath('${fileId}');closeCtxMenu()"><span class="ctx-icon">📋</span> Copy path</div>
  `;
  menu.style.display = 'block';
  const { pageX: x, pageY: y } = event;
  const w = 190, h = menu.offsetHeight || 140;
  const winW = window.innerWidth, winH = window.innerHeight;
  menu.style.left = (x + w > winW ? x - w : x) + 'px';
  menu.style.top  = (y + h > winH ? y - h : y) + 'px';
  setTimeout(() => document.addEventListener('click', closeCtxMenu, { once: true }), 0);
}

function closeCtxMenu() { document.getElementById('ctx-menu').style.display = 'none'; }
function handleAreaCtxMenu(e) { e.preventDefault(); }

function copyPath(fileId) {
  const f = State.files.find(x => x.id === fileId);
  if (!f) return;
  navigator.clipboard?.writeText(f.full_path).then(() => toast('Path copied', 'success'));
}

// ═══════════════════════════════════════════════════════════════════════════
// MODALS
// ═══════════════════════════════════════════════════════════════════════════
function closeModal(id) { document.getElementById(id)?.classList.add('hidden'); }
document.addEventListener('click', e => {
  if (e.target.classList.contains('modal-overlay')) closeModal(e.target.id);
});

// ═══════════════════════════════════════════════════════════════════════════
// IDLE TIMEOUT
// ═══════════════════════════════════════════════════════════════════════════
let idleInterval = null;
let idleCountdownInterval = null;


function applyRoleUI() {
  const isAdmin = State.role === 'admin';
  // Show/hide admin-only elements
  document.querySelectorAll('[data-admin-only]').forEach(el => {
    el.style.display = isAdmin ? '' : 'none';
  });
  // Update user chip
  const chip = document.getElementById('user-role-chip');
  if (chip) {
    chip.textContent = State.role.toUpperCase();
    chip.className = 'role-chip role-' + State.role;
  }
  const uname = document.getElementById('current-username');
  if (uname) uname.textContent = State.username;
}

function startIdleTimer() {
  State.idleSeconds = 0; State.idleWarning = false;
  stopIdleTimer();
  idleInterval = setInterval(() => {
    State.idleSeconds++;
    const st = document.getElementById('status-idle');
    if (st) st.textContent = State.idleSeconds > 10 ? `Idle: ${State.idleSeconds}s` : 'Session active';
    if (State.idleSeconds >= 60 && !State.idleWarning) {
      State.idleWarning = true; showIdleWarning();
    }
  }, 1000);
  ['mousemove','keydown','click','scroll'].forEach(ev => {
    window.addEventListener(ev, onUserActivity, { passive: true });
  });
}

function stopIdleTimer() {
  clearInterval(idleInterval); clearInterval(idleCountdownInterval);
  ['mousemove','keydown','click','scroll'].forEach(ev => {
    window.removeEventListener(ev, onUserActivity);
  });
}

function onUserActivity() {
  if (!State.token) return;
  resetIdle();
  window.secdoc.heartbeat({ token: State.token }).catch(() => {});
}

function showIdleWarning() {
  State.idleCountdown = 30;
  document.getElementById('idle-overlay').classList.remove('hidden');
  document.getElementById('idle-counter').textContent = 30;
  clearInterval(idleCountdownInterval);
  idleCountdownInterval = setInterval(() => {
    State.idleCountdown--;
    const el = document.getElementById('idle-counter');
    if (el) el.textContent = State.idleCountdown;
    if (State.idleCountdown <= 0) {
      clearInterval(idleCountdownInterval);
      document.getElementById('idle-overlay').classList.add('hidden');
      doLogout();
      toast('Session expired due to inactivity', 'warn');
    }
  }, 1000);
}

function resetIdle() {
  State.idleSeconds = 0; State.idleWarning = false;
  clearInterval(idleCountdownInterval);
  document.getElementById('idle-overlay')?.classList.add('hidden');
  const st = document.getElementById('status-idle');
  if (st) st.textContent = 'Session active';
}

// ═══════════════════════════════════════════════════════════════════════════
// WINDOW CONTROLS
// ═══════════════════════════════════════════════════════════════════════════
function setupWindowControls() {
  // Handled via inline onclick in HTML, wired to preload.js
}

// ═══════════════════════════════════════════════════════════════════════════
// TOAST
// ═══════════════════════════════════════════════════════════════════════════
function toast(msg, type = '') {
  const container = document.getElementById('toast-container');
  if (!container) return;
  const el = document.createElement('div');
  el.className = `toast ${type}`;
  el.innerHTML = `<span>${type === 'success' ? '✅' : type === 'error' ? '❌' : type === 'warn' ? '⚠️' : 'ℹ️'}</span> ${esc(msg)}`;
  container.appendChild(el);
  setTimeout(() => { el.style.opacity = '0'; el.style.transition = 'opacity 0.3s'; setTimeout(() => el.remove(), 300); }, 3200);
}

// ═══════════════════════════════════════════════════════════════════════════
// HELPERS
// ═══════════════════════════════════════════════════════════════════════════
function esc(s) {
  return String(s || '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

function formatSize(bytes) {
  if (!bytes) return '—';
  if (bytes < 1024) return bytes + ' B';
  if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
  if (bytes < 1024 * 1024 * 1024) return (bytes / 1024 / 1024).toFixed(1) + ' MB';
  return (bytes / 1024 / 1024 / 1024).toFixed(2) + ' GB';
}

function formatDate(iso) {
  if (!iso) return '—';
  try {
    const d = new Date(iso);
    return d.toLocaleDateString('en-IN', { day: '2-digit', month: 'short', year: 'numeric' });
  } catch { return iso; }
}


