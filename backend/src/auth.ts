/**
 * Dashboard sign-in: one account (DASHBOARD_USER + bcrypt DASHBOARD_PASSWORD_HASH from .env),
 * server-side sessions in SQLite, HttpOnly cookies, per-address and global brute-force throttling.
 *
 * The browser only ever holds a random session token in an HttpOnly cookie; the database stores
 * its SHA-256, so a copied database or backup cannot be used to sign in.
 */
import crypto from 'node:crypto';
import type { IncomingMessage } from 'node:http';
import bcrypt from 'bcryptjs';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { config } from './config.js';
import { db } from './db.js';

db.exec(`
CREATE TABLE IF NOT EXISTS auth_session (
  token_hash   TEXT PRIMARY KEY,
  username     TEXT NOT NULL,
  cred_fp      TEXT NOT NULL,      -- fingerprint of the credentials; a new password ends old sessions
  created_at   INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  expires_at   INTEGER NOT NULL,
  ip           TEXT,
  user_agent   TEXT
);
CREATE INDEX IF NOT EXISTS idx_session_expires ON auth_session (expires_at);
`);

const COOKIE_SECURE = '__Host-ce_session'; // __Host-: HTTPS only, this host only, path / (no cookie tossing from sibling hosts)
const COOKIE_PLAIN = 'ce_session';         // plain http://localhost:8080 on the laptop
const CSRF_HEADER = 'x-cyberearth-csrf';
const sha256 = (s: string) => crypto.createHash('sha256').update(s).digest('hex');

// ---------- credentials ----------

interface Creds { user: string; hash: string; fp: string }

/** The configured account, or null when none is set (then nobody can sign in). */
function credentials(): Creds | null {
  const user = config.auth.user;
  let hash = config.auth.passwordHash;
  if (!user || !hash) return null;
  if (!hash.startsWith('$2')) {
    try { hash = Buffer.from(hash, 'base64').toString('utf8').trim(); } catch { return null; }
  }
  if (!/^\$2[aby]\$\d\d\$[./A-Za-z0-9]{53}$/.test(hash)) return null;
  return { user, hash, fp: sha256(`${user}\0${hash}`).slice(0, 32) };
}

// Compared against when no account is configured, so a sign-in attempt always costs one full bcrypt check.
const dummyHash: Promise<string> = bcrypt.hash(crypto.randomBytes(24).toString('hex'), 14);

function safeEqual(a: string, b: string): boolean {
  const x = Buffer.from(sha256(a)), y = Buffer.from(sha256(b));
  return crypto.timingSafeEqual(x, y);
}

// ---------- request helpers ----------

/** Real client address. Caddy overwrites X-Client-IP (Cloudflare's CF-Connecting-IP through the tunnel). */
export function clientIp(req: IncomingMessage | FastifyRequest): string {
  const h = String((req.headers as Record<string, unknown>)['x-client-ip'] ?? '').trim();
  if (/^[0-9a-fA-F:.]{2,45}$/.test(h)) return h;
  const raw = 'raw' in req ? req.raw : req;
  return raw.socket?.remoteAddress ?? 'unknown';
}

function isHttps(req: FastifyRequest): boolean {
  return String(req.headers['x-forwarded-proto'] ?? '').split(',')[0].trim() === 'https';
}

function parseCookies(header: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  for (const part of (header ?? '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

function tokenFrom(cookieHeader: string | undefined): string | null {
  const c = parseCookies(cookieHeader);
  const t = c[COOKIE_SECURE] ?? c[COOKIE_PLAIN];
  return t && /^[A-Za-z0-9_-]{43}$/.test(t) ? t : null;
}

function setSessionCookie(req: FastifyRequest, reply: FastifyReply, token: string, maxAgeSeconds: number) {
  const secure = isHttps(req);
  const name = secure ? COOKIE_SECURE : COOKIE_PLAIN;
  reply.header('Set-Cookie', `${name}=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAgeSeconds}${secure ? '; Secure' : ''}`);
}

function clearSessionCookies(reply: FastifyReply) {
  reply.header('Set-Cookie', [
    `${COOKIE_SECURE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0; Secure`,
    `${COOKIE_PLAIN}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`,
  ]);
}

// ---------- sessions ----------

export interface Session { username: string; expiresAt: number }

const touchStmt = db.prepare('UPDATE auth_session SET last_seen_at = ? WHERE token_hash = ?');
const getStmt = db.prepare('SELECT username, cred_fp, last_seen_at, expires_at FROM auth_session WHERE token_hash = ?');

/** Validates a session token; refreshes its idle timer at most once a minute. */
function validate(token: string | null, touch = true): Session | null {
  if (!token) return null;
  const creds = credentials();
  const tokenHash = sha256(token);
  const row = getStmt.get(tokenHash) as { username: string; cred_fp: string; last_seen_at: number; expires_at: number } | undefined;
  if (!row) return null;
  const now = Date.now();
  const idleLimit = row.last_seen_at + config.auth.idleMinutes * 60_000;
  if (!creds || row.cred_fp !== creds.fp || row.username !== creds.user || now >= row.expires_at || now >= idleLimit) {
    db.prepare('DELETE FROM auth_session WHERE token_hash = ?').run(tokenHash);
    return null;
  }
  if (touch && now - row.last_seen_at > 60_000) touchStmt.run(now, tokenHash);
  return { username: row.username, expiresAt: Math.min(row.expires_at, (touch ? now : row.last_seen_at) + config.auth.idleMinutes * 60_000) };
}

export function sessionFromRequest(req: FastifyRequest): Session | null {
  return validate(tokenFrom(req.headers.cookie));
}

/** For Socket.IO handshakes (WebSocket and polling). */
export function sessionFromRaw(req: IncomingMessage, touch = true): Session | null {
  return validate(tokenFrom(req.headers.cookie), touch);
}

/** Admin token (local scripts); Caddy removes the Authorization header on Wi-Fi and tunnel entrances. */
export function hasAdminToken(req: FastifyRequest): boolean {
  if (!config.adminToken) return false;
  const given = String(req.headers.authorization ?? '').replace(/^Bearer\s+/i, '');
  return given.length > 0 && safeEqual(given, config.adminToken);
}

export function revokeAllSessions(): number {
  return Number(db.prepare('DELETE FROM auth_session').run().changes);
}

setInterval(() => { db.prepare('DELETE FROM auth_session WHERE expires_at < ?').run(Date.now()); }, 3600_000).unref();

// ---------- brute-force protection ----------

const WINDOW_MS = () => config.auth.lockMinutes * 60_000;
const perIp = new Map<string, { fails: number[]; lockedUntil: number }>();
let globalFails: number[] = [];
let globalLockedUntil = 0;
let inFlight = 0; // bcrypt is CPU heavy: cap concurrent checks

function lockRemaining(ip: string): number {
  const now = Date.now();
  const rec = perIp.get(ip);
  return Math.max(rec?.lockedUntil ?? 0, globalLockedUntil) - now;
}

function recordFailure(ip: string) {
  const now = Date.now(), win = WINDOW_MS();
  const rec = perIp.get(ip) ?? { fails: [], lockedUntil: 0 };
  rec.fails = rec.fails.filter((t) => now - t < win);
  rec.fails.push(now);
  if (rec.fails.length >= config.auth.maxFailures) { rec.lockedUntil = now + win; rec.fails = []; }
  perIp.set(ip, rec);
  // Many failures from many addresses: slow everybody down for a while.
  globalFails = globalFails.filter((t) => now - t < win);
  globalFails.push(now);
  if (globalFails.length >= config.auth.maxFailures * 10) { globalLockedUntil = now + 5 * 60_000; globalFails = []; }
  if (perIp.size > 10_000) perIp.clear();
}

// ---------- CSRF: state-changing auth calls must come from our own page ----------

function sameOriginWrite(req: FastifyRequest): boolean {
  if (req.headers[CSRF_HEADER] !== '1') return false; // custom header: cross-site forms cannot send it
  const site = req.headers['sec-fetch-site'];
  if (site && site !== 'same-origin' && site !== 'none') return false;
  return true;
}

// ---------- routes and guards ----------

const PUBLIC_API = new Set(['/api/auth/login', '/api/auth/logout', '/api/auth/session', '/api/auth/check', '/api/health']);

function wantsHtml(req: FastifyRequest): boolean {
  return /text\/html/.test(String(req.headers.accept ?? ''));
}

function safeNext(uri: string): string {
  return uri.startsWith('/') && !uri.startsWith('//') && !uri.startsWith('/\\') && !uri.startsWith('/login') ? uri : '/';
}

export function registerAuth(app: FastifyInstance) {
  // Every API route needs a session (or the local admin token) unless listed above; admin routes check their own token.
  app.addHook('onRequest', async (req, reply) => {
    const path = req.url.split('?')[0];
    if (!path.startsWith('/api/') || PUBLIC_API.has(path) || path.startsWith('/api/admin/')) return;
    if (sessionFromRequest(req) || hasAdminToken(req)) return;
    return reply.code(401).send({ error: 'authentication required' });
  });

  app.post<{ Body: { username?: unknown; password?: unknown } }>('/api/auth/login', async (req, reply) => {
    if (!sameOriginWrite(req)) return reply.code(403).send({ error: 'Request blocked.' });
    const ip = clientIp(req);
    const wait = lockRemaining(ip);
    if (wait > 0) {
      const s = Math.ceil(wait / 1000);
      reply.header('Retry-After', String(s));
      return reply.code(429).send({ error: `Too many failed attempts. Try again in ${Math.ceil(s / 60)} minute(s).`, retryAfterSeconds: s });
    }
    const { username, password } = req.body ?? {};
    if (typeof username !== 'string' || typeof password !== 'string' || !username || !password ||
        username.length > 64 || password.length > 256) {
      return reply.code(400).send({ error: 'Enter your username and password.' });
    }
    if (inFlight >= 4) return reply.code(429).send({ error: 'The server is busy. Try again in a moment.', retryAfterSeconds: 5 });

    inFlight++;
    let ok = false;
    const creds = credentials();
    try {
      const userOk = !!creds && safeEqual(username, creds.user);
      // The password is always checked (even for a wrong username), so timing does not reveal which part was wrong.
      const passOk = await bcrypt.compare(password, creds?.hash ?? await dummyHash);
      ok = userOk && passOk && !!creds;
    } finally { inFlight--; }

    if (!ok || !creds) {
      recordFailure(ip);
      console.warn(`[auth] failed sign-in from ${ip}`);
      await new Promise((r) => setTimeout(r, 300 + Math.random() * 300));
      return reply.code(401).send({ error: 'Invalid username or password.' });
    }

    perIp.delete(ip);
    // New random token on every sign-in (no session fixation); any session the browser already had is ended.
    const old = tokenFrom(req.headers.cookie);
    if (old) db.prepare('DELETE FROM auth_session WHERE token_hash = ?').run(sha256(old));
    const token = crypto.randomBytes(32).toString('base64url');
    const now = Date.now();
    const expiresAt = now + config.auth.sessionHours * 3600_000;
    db.prepare(`INSERT INTO auth_session (token_hash, username, cred_fp, created_at, last_seen_at, expires_at, ip, user_agent)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)`).run(sha256(token), creds.user, creds.fp, now, now, expiresAt, ip,
      String(req.headers['user-agent'] ?? '').slice(0, 200));
    setSessionCookie(req, reply, token, config.auth.sessionHours * 3600);
    console.log(`[auth] signed in from ${ip}`);
    return { ok: true, username: creds.user, expiresAt: Math.min(expiresAt, now + config.auth.idleMinutes * 60_000) };
  });

  app.post('/api/auth/logout', async (req, reply) => {
    if (!sameOriginWrite(req)) return reply.code(403).send({ error: 'Request blocked.' });
    const token = tokenFrom(req.headers.cookie);
    if (token) db.prepare('DELETE FROM auth_session WHERE token_hash = ?').run(sha256(token));
    clearSessionCookies(reply);
    return reply.code(204).send();
  });

  app.get('/api/auth/session', async (req, reply) => {
    const s = sessionFromRequest(req);
    if (!s) return reply.code(401).send({ authenticated: false });
    return { authenticated: true, username: s.username, expiresAt: s.expiresAt, idleMinutes: config.auth.idleMinutes };
  });

  // Caddy forward_auth for dashboard pages: 204 = let through; otherwise send browsers to the sign-in page.
  app.get('/api/auth/check', async (req, reply) => {
    if (sessionFromRequest(req)) return reply.code(204).send();
    if (wantsHtml(req)) {
      const next = safeNext(String(req.headers['x-forwarded-uri'] ?? '/'));
      return reply.code(302).header('Location', next === '/' ? '/login' : `/login?next=${encodeURIComponent(next)}`).send();
    }
    return reply.code(401).send({ error: 'authentication required' });
  });
}
