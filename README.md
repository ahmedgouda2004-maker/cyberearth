# CyberEarth — Global Cyber Threat Observatory

A live 3D globe of real-world cyber threat activity, built only on free public threat-intelligence feeds,
self-hosted 24/7 on a Windows laptop with Docker Desktop (WSL2). No cloud hosting, domain, port forwarding or payment.

| Part | Technology |
| --- | --- |
| Dashboard (`web/`) | Next.js, React, Tailwind, globe.gl, Recharts |
| Backend (`backend/`) | Node.js 24, Fastify, Socket.IO, scheduled feed collectors |
| Database | SQLite (WAL mode), indexed and de-duplicated, daily backups |
| Geolocation | MaxMind GeoLite2 City + ASN (local files, refreshed weekly) |
| Gateway | Caddy: localhost, Wi-Fi HTTPS with password, optional Cloudflare quick tunnel |

## Data sources (all free)

| Feed | `.env` key | Default interval | Gives |
| --- | --- | --- | --- |
| Cloudflare Radar | `CLOUDFLARE_API_TOKEN` | 30 min | Attack origin → target country pairs (the arcs) |
| abuse.ch ThreatFox | `ABUSECH_AUTH_KEY` | 15 min | Malware and botnet IOCs |
| abuse.ch URLhaus | `ABUSECH_AUTH_KEY` | 15 min | Malware distribution URLs |
| abuse.ch Feodo Tracker | none | 60 min | Botnet C2 servers |
| AbuseIPDB | `ABUSEIPDB_API_KEY` | 24 h | Top 10,000 reported malicious IPs (free tier: 5 blacklist calls/day) |
| AlienVault OTX | `OTX_API_KEY` | 30 min | Community threat pulses |
| CISA KEV | none | 6 h | Exploited vulnerabilities (ticker) |
| MaxMind GeoLite2 | `MAXMIND_ACCOUNT_ID`, `MAXMIND_LICENSE_KEY` | weekly | IP → location and ASN |

Change an interval with `FEED_INTERVAL_<FEED>=<minutes>` in `.env` (see `.env.example`).
Free-tier terms are non-commercial use with attribution; the dashboard footer carries the credits.

## Run it

```powershell
cd cyberearth
docker compose up -d --build        # first build takes 3-6 minutes
```

Open **http://localhost:8080**. Check everything with `.\scripts\status.ps1`.

## Access

Every entrance shows the CyberEarth sign-in page (`/login`) and uses the same account
(`DASHBOARD_USER` / `DASHBOARD_PASSWORD_HASH` in `.env`, set with `scripts\set-dashboard-password.ps1`).

| From | Address | How to turn on |
| --- | --- | --- |
| This laptop | http://localhost:8080 | always on |
| Phone / PC on the same Wi-Fi | https://&lt;laptop-ip&gt;:8443 | `scripts\enable-lan.ps1` (admin PowerShell) |
| Anywhere, private (recommended) | Tailscale (free): open https://&lt;tailscale-ip&gt;:8443 | install Tailscale, then the Wi-Fi step above |
| Client demo (temporary) | https://&lt;random&gt;.trycloudflare.com | `scripts\tunnel.ps1 start` — see LOCAL_HOSTING_ROLLBACK.md |

Nothing is port-forwarded on the router. The Wi-Fi HTTPS certificate is Caddy's own, so each device shows a one-time warning.
The Cloudflare quick-tunnel link needs no account and changes every time the tunnel is recreated; `scripts\tunnel.ps1 stop` closes it.

### Sign-in and security
- **Only public paths:** `/login`, its static files (`/_next/static/*`, `/favicon.ico`), `/healthz` and `/api/health` (answers only `{"ok":true}`).
  Everything else — dashboard, API, globe textures, Socket.IO (polling and WebSocket) — needs a session.
  Pages redirect to `/login`; API calls get 401; Socket.IO handshakes are refused.
- **Sessions:** random 256-bit token in an `HttpOnly`, `SameSite=Lax` cookie (`__Host-` + `Secure` over HTTPS); only its SHA-256 is stored
  (SQLite, survives restarts). A new token on every sign-in (no session fixation). Ends after `SESSION_HOURS` (8) or
  `SESSION_IDLE_MINUTES` (120) without activity, on sign-out, on a password change, or with `scripts\revoke-sessions.ps1`.
  Open dashboards return to the sign-in page within a minute (live connections are re-checked every 60 s). Nothing in localStorage.
- **Brute force:** bcrypt (cost 14), at most 4 checks at a time, 300–600 ms delay on failure, same message for wrong user or password;
  `LOGIN_MAX_FAILURES` (5) per address → locked `LOGIN_LOCK_MINUTES` (15); 10× that from everywhere → all sign-ins paused 5 minutes.
  The client address comes from Caddy (`CF-Connecting-IP` on the tunnel), so visitors cannot fake it.
- **CSRF:** sign-in / sign-out accept only JSON with the `x-cyberearth-csrf` header from same-origin pages (`Sec-Fetch-Site`); CSP `form-action 'none'`.
- **Admin:** `/api/admin/*` needs `ADMIN_TOKEN` and is 404 on the Wi-Fi and tunnel entrances, where the `Authorization` header is also removed.
  Local scripts (`status.ps1`, `smoke-test.ps1`) use that token on http://localhost:8080.
- Backend (4000), web (3000) and the database have no port on the host; `.env` and `backups\` are never served.

### Feed licensing (summary, not legal advice)
| Feed | Terms (checked 2026-12) | Private client demo |
| --- | --- | --- |
| Cloudflare Radar | CC BY-NC 4.0 (non-commercial, attribution) | OK for an evaluation demo; commercial production needs Cloudflare's permission |
| abuse.ch ThreatFox / URLhaus | free; commercial use may need a Spamhaus subscription | OK for a demo; check before commercial production |
| abuse.ch Feodo Tracker | CC0 | OK |
| AlienVault OTX | EULA: free for non-commercial use | OK for a demo; check before commercial production |
| AbuseIPDB | free API tier; no demo restriction found in its published terms | OK |
| CISA KEV | US government public data | OK |
| MaxMind GeoLite2 | EULA, attribution (in the footer) | OK |

To drop a feed (not collected, hidden from every view, including data already stored): `DISABLED_FEEDS=radar,otx` in `.env`, then
`docker compose up -d backend`. Remove it from the list to bring the feed back.

## Running 24/7

- **Restart and recovery:** every container has `restart: unless-stopped` and a health check. Feeds that fail (internet down, API error)
  retry with back-off (2, 4, 8 … minutes) and resume on their own. The database checks itself on start-up and restores the newest backup if it is damaged.
- **Start after sign-in:** Docker Desktop → Settings → General → *Start Docker Desktop when you sign in*. As a backup,
  `scripts\install-autostart.ps1` registers a task that starts Docker Desktop and the containers one minute after sign-in.
- **No sleep, screen off** (plugged in only; on battery Windows still sleeps normally):
  ```powershell
  powercfg /change standby-timeout-ac 0      # never sleep on AC power
  powercfg /change hibernate-timeout-ac 0    # never hibernate on AC power
  powercfg /change monitor-timeout-ac 10     # screen off after 10 minutes
  ```
  Optional, keep running with the lid closed on AC (needs ventilation):
  ```powershell
  powercfg /setacvalueindex SCHEME_CURRENT SUB_BUTTONS LIDACTION 0
  powercfg /setactive SCHEME_CURRENT
  ```

## Resource use

| Container | CPU limit | RAM limit |
| --- | --- | --- |
| backend | 1 core | 512 MB |
| web | 0.5 core | 384 MB |
| caddy | 0.5 core | 128 MB |
| tunnel (optional) | 0.25 core | 128 MB |

Feeds run one at a time, API responses are cached (`CACHE_SECONDS`, default 20) and dropped as soon as new events arrive.
Logs rotate at 3 × 10 MB per container. Events older than `RETENTION_DAYS` (default 30) are deleted daily, and old backups beyond `BACKUP_KEEP` (default 7) too.
To cap Docker's whole virtual machine, copy `deploy\wslconfig.example` to `%UserProfile%\.wslconfig` and run `wsl --shutdown`.

## Everyday commands

Run them in PowerShell from the project folder (`cd C:\Users\Administrator\CyberEarth\cyberearth`):

| Task | Command |
| --- | --- |
| Start (also starts Docker Desktop if needed) | `.\scripts\start.ps1` |
| Stop (data is kept) | `docker compose stop` |
| Restart everything | `docker compose restart` |
| Restart one part | `docker compose restart backend` (or `web`, `caddy`) |
| Status, CPU/RAM, storage, feeds | `.\scripts\status.ps1` |
| End-to-end check (no API quota used) | `.\scripts\smoke-test.ps1` |
| Live logs | `docker compose logs -f --tail 50 backend` |
| Live CPU / RAM | `docker stats` |

`.\scripts\start.ps1` runs automatically 1 minute after you sign in to Windows (task "CyberEarth" in Task Scheduler).
Remove that with `Unregister-ScheduledTask -TaskName CyberEarth -Confirm:$false`.

## Maintenance

| Task | Command |
| --- | --- |
| Status, CPU/RAM, storage, feeds | `.\scripts\status.ps1` |
| Live logs | `docker compose logs -f backend` |
| Test every API with real requests | `.\scripts\validate-apis.ps1` (report in `backups\api-validation-report.md`) |
| Backups | automatic daily at 03:00 UTC into `backups\` |
| Restore a backup | `docker compose stop backend`, copy the backup over the database in the `cyberearth_cyberearth-data` volume (see below), `docker compose start backend` |
| Update after code changes | `docker compose up -d --build` |
| Stop everything | `docker compose down` (data stays in the volumes) |

Restore example:
```powershell
docker compose stop backend
docker run --rm -v cyberearth_cyberearth-data:/data -v "${PWD}\backups:/b" --entrypoint sh caddy:2 -c "cp /b/<backup-file>.db /data/cyberearth.db && rm -f /data/cyberearth.db-wal /data/cyberearth.db-shm && chown 1000:1000 /data/cyberearth.db"
docker compose start backend
```

## Security

- API keys live only in `.env` (git-ignored, mounted read-only into the backend). They are never sent to the browser, never logged,
  and are scrubbed from any error message.
- Only Caddy publishes ports: `127.0.0.1:8080` (this laptop) and, only after `enable-lan.ps1`, `8443` with HTTPS + password on Private networks.
  The backend, dashboard server and database have no published ports.
- `/api/admin/*` needs `ADMIN_TOKEN` (`scripts\set-admin-token.ps1`) and is blocked entirely for Wi-Fi and tunnel visitors.
- Feed data is treated as untrusted: fields are validated and size-limited, country codes checked, reference links limited to the feeds' own sites,
  tooltips HTML-escaped. URLs and domains are shown defanged (`hxxp`, `[.]`) and CyberEarth never connects to them.
- Containers run as non-root (backend, web), with all Linux capabilities dropped, `no-new-privileges`, and a read-only filesystem for the backend.
  Caddy sends a strict Content-Security-Policy and other security headers.

## API

| Endpoint | Returns |
| --- | --- |
| `GET /api/health` | Status, uptime, GeoLite2 loaded, last feed success |
| `GET /api/events?window=24h&feed=&type=&country=&limit=100` | Latest events |
| `GET /api/events/:id` | One event with its raw feed record |
| `GET /api/stats?window=24h` | Totals, by type, top countries, families, trend |
| `GET /api/points?window=24h` | Events aggregated into map points |
| `GET /api/arcs` | Latest Cloudflare Radar country pairs |
| `GET /api/vulns` | Latest CISA KEV entries |
| `GET /api/feeds` | Health and interval of each feed |
| `GET /api/admin/system` (token) | Memory, storage, event counts |
| `POST /api/admin/feeds/:id/run` (token) | Run one feed now |
| `POST /api/admin/backup` (token) | Back up the database now |
| Socket.IO `events` | New events as they are ingested |

`window`: `1h`, `24h`, `7d`, `30d`. Types: `malware`, `botnet_c2`, `phishing`, `abusive_ip`, `ddos`.

## Development without Docker

```powershell
cd backend; npm install; npm run dev     # API on http://localhost:4000
cd web; npm install; npm run dev         # dashboard on http://localhost:3000
```
