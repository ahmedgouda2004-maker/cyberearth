# CyberEarth — Local Deployment Test Report

**Date:** 2026-12-10 · **Host:** Windows 10 laptop (i7-1185G7, 16 GB), Docker Desktop 4.65.0 / Engine 29.2.1 / Compose v5.1.0 (WSL2)
**Location:** `C:\Users\Administrator\CyberEarth\cyberearth` · **Address:** http://localhost:8080

## Result: 37 of 37 checks passed (after fixes listed below)

### 1. Live API integrations (from inside the backend container, real requests)

| Service | Auth | HTTP | Time | Records | Rate limit | Result |
| --- | --- | --- | --- | --- | --- | --- |
| Cloudflare Radar | Accepted | 200 | 487 ms | 20 country pairs | — | PASS |
| abuse.ch ThreatFox | Accepted | 200 | 385 ms | 2,372 IOCs | 99,995 / 100,000 left | PASS |
| abuse.ch URLhaus | Accepted | 200 | 444 ms | 100 URLs | 99,995 / 100,000 left | PASS |
| abuse.ch Feodo Tracker | Not required | 200 | 2,341 ms | 5 C2 servers | — | PASS |
| AbuseIPDB (check endpoint) | Accepted | 200 | 825 ms | 1 | 999 / 1,000 left | PASS |
| AlienVault OTX | Accepted | 200 | 767 ms | 5 of 9,562 pulses | — | PASS |
| CISA KEV | Not required | 200 | 469 ms | 1,821 | — | PASS |
| MaxMind GeoLite2 download | Accepted | 200 | 814 ms | available | — | PASS |
| MaxMind local lookup | Accepted | — | 99 ms | 3/3 IPs located | — | PASS |

AbuseIPDB's blacklist (5 calls/day) was not spent on testing; the collector uses it once a day.

### 2. Gateway, dashboard and data (scripts\smoke-test.ps1, no API quota used): 19/19 PASS

Dashboard page, globe textures, security headers (CSP, nosniff), health (GeoLite2 City + ASN loaded),
statistics 24 h (12,971 events) and 7 d (12,994), events list, event detail, 1,440 map points, 53 attack arcs,
25 KEV entries, filters by type / feed / country, all 7 feeds healthy, live Socket.IO, admin API closed without token,
invalid input rejected (400), internal ports 3000/4000 not reachable from Windows.

### 3. Browser test through http://localhost:8080: PASS

Globe, arcs, statistics, live feed, KEV ticker, time-window / feed / type filters, event detail drawer
(source link goes to the feed's own record page, opened with noopener), WebSocket live connection — no console errors under the CSP.

### 4. Operations

| Check | Result |
| --- | --- |
| Containers healthy (backend, web, caddy) | PASS |
| Single data collector (1 backend container, no host processes) | PASS |
| Data kept across rebuild and move (volume `cyberearth_cyberearth-data`) | PASS — 12,994 events |
| Backup written to `backups\` on Windows | PASS — 6.9 MB |
| Crash recovery: backend process stopped → Docker restarted it, data intact | PASS |
| Corrupted database → newest backup restored automatically (tested earlier) | PASS |
| Start at Windows sign-in (task "CyberEarth"), run as a test | PASS — result 0 |
| Wi-Fi / tunnel entrance without password | PASS — 401 |
| Port 8443 bound to this laptop only until `enable-lan.ps1` is run | PASS |
| API keys only in `.env` (git-ignored); never printed or sent to the browser | PASS |
| Old "pharmacy" project containers and volume | untouched |

### 5. Measured resource use (idle between collections)

| Container | CPU | RAM used / limit |
| --- | --- | --- |
| backend | 0.0 % | 93 MB / 512 MB |
| web | 0.0 % | 45 MB / 384 MB |
| caddy | 0.0 % | 15 MB / 128 MB |
| **Total** | ~0 % | **~155 MB** |

Storage: database volume 64 MB (incl. GeoLite2 files), backups 6.9 MB each (7 kept), 111 GB free on C:.

## Fixed during deployment

1. Docker could not read files in the Claude app's private folder → project moved to `C:\Users\Administrator\CyberEarth`.
2. Backend tolerates an unreadable `.env` mount (keys still come from `env_file`).
3. Scripts failed under Windows PowerShell 5.1 because Docker writes progress to stderr → shared helper fixed.
4. `status.ps1` needed an image that was not installed (`alpine`) → uses `caddy:2`.
5. Feed table in `status.ps1` was empty (array handling) → fixed.

## Remaining items (not failures)

- Docker Desktop shows an update notice. Update from Settings → Software updates at a quiet time; the containers restart by themselves.
- Docker Desktop's own "Start when you sign in" is off; the "CyberEarth" scheduled task starts it instead. Turning the setting on as well is optional.
- Windows sleep settings are not changed yet (see README → Running 24/7). Until they are, CyberEarth pauses when the laptop sleeps and resumes on wake.
- Wi-Fi access, dashboard password and Cloudflare tunnel are ready but not turned on.
- Feodo Tracker currently publishes only 5 old entries; that is the feed's real state.
- `.env` still has an empty `DOMAIN=` line from the old cloud plan; it is unused and harmless.

---

# Update 2026-12-10 — CyberEarth sign-in replaces the Cloudflare email step

**Result: 38/38 security tests on an isolated copy + 23/23 smoke checks on the live stack + 16 external checks, all PASS.**

How it was tested:
- **Isolated copy** (separate Compose project `cyberearth-authtest`, copy of the newest backup, throwaway test account,
  no API keys and `COLLECTION_ENABLED=false`, so no feed APIs were called). It was removed afterwards; the real volumes were untouched.
- **Live stack:** `scripts\smoke-test.ps1` (local API only, no quota).
- **External link:** only checks without signing in. The real account was **not** used by the assistant. **2026-12-10: the owner signed in with the real account through the external link — confirmed working.**

| Area | Test | Result |
| --- | --- | --- |
| Public | `/login` loads without a session; `/` and deep links redirect to `/login?next=…` | PASS |
| Closed | stats, events, event detail, points, arcs, vulns, feeds → 401; globe textures → 401 | PASS |
| Closed | Socket.IO polling handshake 403; WebSocket upgrade refused | PASS |
| Closed | `/api/health` shows only `{"ok":true}`; admin 404 on tunnel even with a token; ports 3000/4000 closed | PASS |
| Bypass | `/login/../api/stats`, `/_next/static/../../api/stats`, `%2e%2e`, forged cookie, forged `X-Client-IP` / `CF-Connecting-IP` | PASS |
| Sign-in | wrong password / wrong user → same generic 401; correct → 200; body has no token or hash | PASS |
| Cookie | `HttpOnly; SameSite=Lax`; over HTTPS `__Host-` + `Secure`; `document.cookie` empty; localStorage empty | PASS |
| CSRF | missing header 403; `Sec-Fetch-Site: cross-site` 403; form-encoded 415 | PASS |
| Fixation | new token on each sign-in; previous token stops working | PASS |
| Sign-out | 204, cookie cleared, API 401 and socket 403 afterwards; back button does not reopen the dashboard | PASS |
| Brute force | 5 failures → 429 + `Retry-After`; correct password also refused while locked; other addresses unaffected | PASS |
| Expiry | idle session (1-minute test setting) → API 401, page redirects to `/login` | PASS |
| Browser (test account, localhost) | sign-in page, show/hide password, error message, dashboard with LIVE socket, globe, stats, feed, KEV ticker, sign-out | PASS |
| Layout | 375×812 mobile and desktop: no horizontal scroll, card above the animated globe | PASS |
| Existing account | `DASHBOARD_PASSWORD_HASH` in `.env` is compatible (bcrypt cost 14) — not reset, not printed | PASS |
| Data | 13,251 events (24 h) preserved; 7 feeds healthy; no duplicate collectors (one backend scheduler) | PASS |
| Tunnel | `tunnel.ps1 start` refused to open while its check failed, then opened after the checks passed; no Cloudflare email page | PASS |

Changed files: `backend/src/{auth.ts (new), config.ts, index.ts, queries.ts, scheduler.ts}`, `backend/package.json` (bcryptjs),
`web/app/login/page.tsx` (new), `web/components/{LoginView.tsx, Logo.tsx} (new)`, `web/components/Dashboard.tsx`, `web/lib/api.ts`,
`web/app/{layout.tsx, globals.css}`, `Caddyfile`, `docker-compose.yml`, `scripts/{tunnel.ps1, set-dashboard-password.ps1,
status.ps1, smoke-test.ps1, revoke-sessions.ps1 (new)}`, `.env.example`, `README.md`, `LOCAL_HOSTING_ROLLBACK.md`, this report.