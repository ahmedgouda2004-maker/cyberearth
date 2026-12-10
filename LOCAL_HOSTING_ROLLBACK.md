# CyberEarth — External Access, Sign-in and Rollback

How the temporary external link works, how to give and take away access, how to move to the dedicated server,
and how to remove everything the laptop setup added. All commands run in PowerShell from:

```powershell
cd C:\Users\Administrator\CyberEarth\cyberearth
```

## 1. How access is protected

```
Client browser ──HTTPS──> https://<random>.trycloudflare.com   (Cloudflare quick tunnel: free, no account, no domain)
                          ▼
                cloudflared container ──> caddy:8081 (inside Docker only, no host port)
                          │  /api/admin/* → 404; Authorization header removed; client IP = CF-Connecting-IP
                          ▼
                CyberEarth sign-in (backend): no session → pages redirect to /login, API 401, Socket.IO refused
                          ▼
                dashboard (web) + read-only API + live updates (Socket.IO)
```

- No Cloudflare email step, no browser password pop-up: visitors see the CyberEarth sign-in page and use the
  dashboard username and password. The same sign-in protects http://localhost:8080 and the Wi-Fi address.
- No router port forwarding: cloudflared only makes an outbound connection.
- Never reachable through the link: API keys (`.env`), the database (no port at all), backups (`backups\`),
  admin endpoints (404), the backend/web ports, the laptop's other services.
- `tunnel.ps1 start` refuses to open the link unless an account is set and a live check shows that the dashboard,
  API and live updates are closed without signing in.
- Live updates use Socket.IO (WebSocket with HTTP polling fallback), not Server-Sent Events, so they work through quick tunnels.

## 2. Give the client access

1. The account is already in `.env` (`DASHBOARD_USER`, `DASHBOARD_PASSWORD_HASH`). To set or change it:
   ```powershell
   .\scripts\set-dashboard-password.ps1      # asks for username + password locally; stores only a bcrypt hash
   ```
2. Open the link:
   ```powershell
   .\scripts\tunnel.ps1 start
   ```
   It prints `Client link: https://<random>.trycloudflare.com`.
3. Send the link, and send the username and password **through a different channel** (e.g. link by email, password by
   phone call or a self-destructing note). Never put the password in the same message as the link.
4. The client opens the link → CyberEarth sign-in page → username + password → dashboard → **Sign out** (top right) when done.

| Task | Command |
| --- | --- |
| Show the current link | `.\scripts\tunnel.ps1 url` |
| Tunnel state and log | `.\scripts\tunnel.ps1 status` |
| Health of everything | `.\scripts\status.ps1` and `.\scripts\smoke-test.ps1` |
| Sign everyone out now | `.\scripts\revoke-sessions.ps1` |
| Change username / password (also signs everyone out) | `.\scripts\set-dashboard-password.ps1` |
| Stop the link for everyone | `.\scripts\tunnel.ps1 stop` |

**Revoking access:** to cut off the client, change the password (`set-dashboard-password.ps1`) — every session ends and the
old password stops working; or stop the link (`tunnel.ps1 stop`). `revoke-sessions.ps1` only signs people out (they can sign in
again with the same password).

**The link changes** every time the tunnel is recreated (stop/start, Docker or Windows restart).
While the demo runs, `start.ps1` brings the tunnel back after a reboot; run `.\scripts\tunnel.ps1 url` and send the new link.

Quick-tunnel limits (Cloudflare): no uptime guarantee, up to 200 simultaneous requests, meant for testing and demos —
fine for a short client demo, not for production.

## 3. Disable the tunnel completely (end of the demo)

```powershell
.\scripts\tunnel.ps1 stop
```
This removes the tunnel container and sets `ENABLE_TUNNEL=false`, so it will not come back after a reboot.

Optional clean-up:
```powershell
docker image rm cloudflare/cloudflared:2026.12.0     # remove the cloudflared image (~60 MB)
```
`TUNNEL_ALLOWED_EMAILS` (from the earlier email-based setup) is no longer used; you may delete that line from `.env` in Notepad.

Check that nothing is left:
```powershell
docker ps -a --filter name=cyberearth-tunnel           # expected: no rows
Select-String .env -Pattern '^ENABLE_TUNNEL'           # expected: ENABLE_TUNNEL=false (or nothing)
```
The old link stops working the moment the tunnel container stops; nothing remains registered at Cloudflare (no account was used).

### 3.1 Roll back the sign-in upgrade (not recommended)
The previous version used Caddy basic auth. Going back means restoring the earlier `Caddyfile`, `docker-compose.yml`,
`backend/src` and `web/` from a copy and running `docker compose up -d --build`. The data volume is not affected either way
(the upgrade only added an `auth_session` table). Keep the tunnel stopped while doing this.

## 3.2 Moving to the dedicated server

The sign-in is part of the app, so it works the same on the server: copy the project folder and `.env` (securely — it holds the
API keys and the password hash), restore the newest database backup (section 4.1), then `docker compose up -d --build` and
`.\scripts\smoke-test.ps1` (or the same `curl` checks on Linux). No laptop paths are used in the app.
On a server with a real domain, use a named Cloudflare Tunnel or Caddy with the domain (`DOMAIN` in `.env`) instead of a quick tunnel;
the cookie becomes `__Host-ce_session` with `Secure` automatically over HTTPS. Keep `ADMIN_TOKEN` and the dashboard password the same or
set new ones with the scripts on the server.
## 4. Roll back the laptop hosting after migration to the dedicated server

Do this only after the new server is running and its data has been copied (step 4.1).

### 4.1 Export the data first
```powershell
.\scripts\status.ps1                        # note the event count
. .\scripts\_common.ps1; Invoke-RestMethod -Method Post http://localhost:8080/api/admin/backup -Headers @{ Authorization = "Bearer $(Get-EnvValue 'ADMIN_TOKEN')" }
Get-ChildItem backups\cyberearth-*.db | Sort-Object Name | Select-Object -Last 1     # the fresh export
```
Copy that newest `backups\cyberearth-<date>.db`, the project folder and `.env` (securely) to the new server.
On the server, put it in place as the database before the first start (see README → Maintenance → Restore).

### 4.2 Stop and remove CyberEarth from the laptop
```powershell
.\scripts\tunnel.ps1 stop
Unregister-ScheduledTask -TaskName CyberEarth -Confirm:$false     # remove the start-at-sign-in task
docker compose --profile tunnel down                              # stop and remove containers + network, keeps the data volume
```
Only when you are sure the server has all the data (this deletes the collected data on the laptop permanently):
```powershell
docker volume rm cyberearth_cyberearth-data cyberearth_caddy-data cyberearth_caddy-config
docker image rm cyberearth-backend:local cyberearth-web:local
```
These commands touch only CyberEarth's own containers, volumes and images; other Docker projects are not affected.

### 4.3 Undo Windows changes (only those you made)
- Wi-Fi access, if it was ever enabled: `.\scripts\enable-lan.ps1 -Disable` (Administrator PowerShell).
- Power plan: the laptop uses the "CyberEarth Server" plan. To go back, run `powercfg /list`, then `powercfg /setactive <GUID of "Balanced">` (no "High performance" plan exists on this laptop), and optionally `powercfg /delete <GUID of "CyberEarth Server">`.
- `%UserProfile%\.wslconfig`, if copied from `deploy\wslconfig.example`: delete it, then `wsl --shutdown`.
- Keep or delete the `C:\Users\Administrator\CyberEarth` folder (it holds `.env` with the API keys and the `backups\` folder).
- Rotate the API keys used on the laptop if the laptop is handed over or no longer trusted.
