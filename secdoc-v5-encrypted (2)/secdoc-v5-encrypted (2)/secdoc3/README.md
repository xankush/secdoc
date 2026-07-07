# SecDoc — Secure Document Vault

Windows desktop app (Electron). AI filename classification + AES-256-GCM encryption +
TOTP MFA + honeypot decoys + idle session lock + hash-chained audit log.

---

## Quick Start

### Option A — VS Code (recommended)
1. Extract this ZIP
2. Open folder in VS Code
3. `Ctrl+Shift+P` → "Tasks: Run Task" → "Install Dependencies"
4. Press `F5` → app launches

### Option B — Double-click
1. Extract ZIP
2. Double-click `setup-and-build.bat`
3. Choose option 1 (run) or 2 (build .exe)

---

## Default Login
| Field    | Value      |
|----------|------------|
| Username | `admin`    |
| Password | `admin123` |
| MFA Code | any 6 digits (demo) → real TOTP if speakeasy installed |

Second account: `viewer` / `viewer123` (read-only role)

---

## Files in src/

| File          | Purpose                                              |
|---------------|------------------------------------------------------|
| `main.js`     | Electron main — DB, scanner, IPC, auth, session      |
| `security.js` | TOTP, rate-limiter, honeypot, AES-256-GCM encryption |
| `renderer.js` | All UI logic (1100+ lines)                           |
| `style.css`   | Windows Fluent Design dark theme                     |
| `preload.js`  | Secure IPC bridge (contextBridge)                    |
| `index.html`  | App shell entry point                                |

---

## Features

- **Login** — username + password + 6-digit MFA (TOTP via speakeasy)
- **Rate limiter** — 5 failed logins → 5-minute lockout
- **4-tier classification** — TOP SECRET / SECRET / CONFIDENTIAL / RESTRICTED
  - Keyword matching on filename only (never reads file content)
- **File scanner** — scan any folder or entire PC
- **AES-256-GCM encryption** — encrypt files in place via admin panel
- **Honeypot decoys** — fake files seeded per tier, auto-lock on access
- **Idle timeout** — 60s idle → warning → 30s → force logout
- **Audit log** — every action logged with user + timestamp
- **Auto-lock** — session destroyed on honeypot trigger or rapid file access (>30 opens/min)

---

## Build .exe

```
npm install
npm run build
```

Output: `dist/SecDoc Setup 1.0.0.exe`
