import { config as loadEnv, parse } from 'dotenv';
import fs from 'node:fs';
import path from 'node:path';

// A missing or unreadable .env (e.g. a bind mount Docker could not resolve) is not an error:
// keys then come from the container environment (env_file).
function isFile(p: string): boolean {
  try { return fs.statSync(p).isFile(); } catch { return false; }
}

// Load .env from the backend folder or the project root (first value found wins).
const ENV_FILES = [path.resolve(process.cwd(), '.env'), path.resolve(process.cwd(), '../.env')];
for (const p of ENV_FILES) {
  if (isFile(p)) loadEnv({ path: p, quiet: true });
}

const s = (k: string) => (process.env[k] ?? '').trim();
/** numeric setting with a default and safe bounds */
function num(k: string, def: number, min: number, max: number): number {
  const n = Number(process.env[k]);
  return Number.isFinite(n) && n > 0 ? Math.min(max, Math.max(min, n)) : def;
}

/** Minutes between runs of a feed: FEED_INTERVAL_<ID> overrides the feed's default (min 5, max 1 week). */
export function feedInterval(id: string, def: number): number {
  return num(`FEED_INTERVAL_${id.toUpperCase()}`, def, 5, 10080);
}

export const config = {
  port: Number(process.env.PORT ?? 4000),
  host: process.env.HOST ?? '0.0.0.0',
  dbPath: process.env.DB_PATH ?? path.resolve(process.cwd(), 'data/cyberearth.db'),
  geoDir: process.env.GEO_DIR ?? path.resolve(process.cwd(), 'data/geo'),
  /** comma-separated origins allowed to call the API cross-origin; empty = same origin only (Docker + Caddy) */
  corsOrigin: process.env.CORS_ORIGIN ?? 'http://localhost:3000',
  retentionDays: num('RETENTION_DAYS', 30, 1, 365),
  backupDir: process.env.BACKUP_DIR ?? path.resolve(process.cwd(), 'data/backups'),
  backupKeep: num('BACKUP_KEEP', 7, 1, 60),
  /** seconds API responses are cached; cleared whenever new events arrive */
  cacheSeconds: num('CACHE_SECONDS', 20, 0, 600),
  /** protects /api/admin/*; admin endpoints are disabled while it is empty */
  adminToken: s('ADMIN_TOKEN'),
  /** feeds neither collected nor shown, e.g. DISABLED_FEEDS=radar,otx (licensing or quota reasons) */
  disabledFeeds: s('DISABLED_FEEDS').toLowerCase().split(/[\s,]+/).filter(Boolean),
  /** COLLECTION_ENABLED=false: serve the existing data but call no feed APIs (test copies, read-only replicas) */
  collectionEnabled: s('COLLECTION_ENABLED').toLowerCase() !== 'false',
  /** dashboard sign-in: one account, bcrypt hash (plain or base64) from scripts/set-dashboard-password.ps1 */
  auth: {
    user: s('DASHBOARD_USER'),
    passwordHash: s('DASHBOARD_PASSWORD_HASH'),
    /** absolute session lifetime */
    sessionHours: num('SESSION_HOURS', 8, 1, 168),
    /** sign out after this long without any request (an open dashboard refreshes every 30 s) */
    idleMinutes: num('SESSION_IDLE_MINUTES', 120, 1, 10080),
    /** failed sign-ins from one address before it is locked out */
    maxFailures: num('LOGIN_MAX_FAILURES', 5, 1, 100),
    lockMinutes: num('LOGIN_LOCK_MINUTES', 15, 1, 1440),
  },
  keys: {
    cloudflare: s('CLOUDFLARE_API_TOKEN'),
    abusech: s('ABUSECH_AUTH_KEY'),
    abuseipdb: s('ABUSEIPDB_API_KEY'),
    otx: s('OTX_API_KEY'),
    maxmindAccount: s('MAXMIND_ACCOUNT_ID'),
    maxmindLicense: s('MAXMIND_LICENSE_KEY'),
  },
};

const KEY_ENV: Record<keyof typeof config.keys, string> = {
  cloudflare: 'CLOUDFLARE_API_TOKEN',
  abusech: 'ABUSECH_AUTH_KEY',
  abuseipdb: 'ABUSEIPDB_API_KEY',
  otx: 'OTX_API_KEY',
  maxmindAccount: 'MAXMIND_ACCOUNT_ID',
  maxmindLicense: 'MAXMIND_LICENSE_KEY',
};

/** Replace any configured credential that appears in a string (error messages, logs). */
export function redact(text: string): string {
  let out = text;
  for (const val of [...Object.values(config.keys), config.adminToken, config.auth.passwordHash]) {
    if (val && val.length >= 6) out = out.split(val).join('[REDACTED]');
  }
  return out;
}

/**
 * Re-read API keys from the .env file so keys added while the server runs
 * are picked up on the next feed run, without a restart.
 * Returns the names of keys that changed.
 */
export function reloadKeys(): string[] {
  const file = ENV_FILES.find(isFile);
  if (!file) return [];
  const parsed = parse(fs.readFileSync(file));
  const changed: string[] = [];
  for (const [k, env] of Object.entries(KEY_ENV) as [keyof typeof config.keys, string][]) {
    const val = (parsed[env] ?? process.env[env] ?? '').trim();
    if (val !== config.keys[k]) {
      config.keys[k] = val;
      changed.push(env);
    }
  }
  // Dashboard credentials: a new password takes effect within a minute and signs out every session.
  for (const [k, env] of [['user', 'DASHBOARD_USER'], ['passwordHash', 'DASHBOARD_PASSWORD_HASH']] as const) {
    const val = (parsed[env] ?? process.env[env] ?? '').trim();
    if (val !== config.auth[k]) { config.auth[k] = val; changed.push(env); }
  }
  return changed;
}
