import os from 'node:os';
import Fastify, { type FastifyReply, type FastifyRequest } from 'fastify';
import cors from '@fastify/cors';
import rateLimit from '@fastify/rate-limit';
import { Server as IOServer } from 'socket.io';
import { hasAdminToken, registerAuth, revokeAllSessions, sessionFromRaw, sessionFromRequest } from './auth.js';
import { config } from './config.js';
import { backupDatabase, db, storageUsage } from './db.js';
import { geoStatus, initGeo } from './geo/index.js';
import { bus, type StoredEvent } from './ingest.js';
import { getArcs, getEvent, getFeedStatus, getPoints, getStats, getVulns, listEvents, type Filters } from './queries.js';
import { FEEDS, intervalOf, runFeed, startScheduler } from './scheduler.js';

const startedAt = Date.now();
// trustProxy: requests arrive through Caddy, so rate limits must key on the real client address.
const app = Fastify({ logger: { level: 'warn' }, trustProxy: true, bodyLimit: 16 * 1024 });

const origins = config.corsOrigin.split(',').map((o) => o.trim()).filter(Boolean);
// Only for development (dashboard on :3000, API on :4000); behind Caddy everything is same-origin.
if (origins.length) {
  await app.register(cors, { origin: origins, methods: ['GET', 'POST'], credentials: true, allowedHeaders: ['content-type', 'x-cyberearth-csrf'] });
}
await app.register(rateLimit, { max: 300, timeWindow: '1 minute' });

app.addHook('onSend', async (_req, reply) => {
  reply.header('X-Content-Type-Options', 'nosniff');
  reply.header('Cache-Control', 'no-store');
});

// ---------- response cache: identical requests within CACHE_SECONDS share one database query ----------
const cache = new Map<string, { at: number; body: unknown }>();
bus.on('events', () => cache.clear());
function cached<T>(key: string, compute: () => T): T {
  if (config.cacheSeconds <= 0) return compute();
  const hit = cache.get(key);
  if (hit && Date.now() - hit.at < config.cacheSeconds * 1000) return hit.body as T;
  const body = compute();
  if (cache.size > 500) cache.clear();
  cache.set(key, { at: Date.now(), body });
  return body;
}

type Q = { Querystring: Filters & { limit?: string } };
const filters = (q: Filters): Filters => ({ window: q.window, feed: q.feed, type: q.type, country: q.country });
const key = (req: FastifyRequest) => req.url;

// ---------- sign-in, sessions, and the guard that protects every other /api route ----------
registerAuth(app);

// ---------- read-only API (needs a session or the local admin token) ----------
app.get('/api/health', async (req, reply) => {
  let dbOk = false;
  try { db.prepare('SELECT 1').get(); dbOk = true; } catch { /* reported below */ }
  reply.code(dbOk ? 200 : 503);
  // Health checks without a session only learn up/down.
  if (!sessionFromRequest(req) && !hasAdminToken(req)) return { ok: dbOk };
  const feeds = getFeedStatus() as { last_success_at: string | null }[];
  const lastSuccess = feeds.map((f) => f.last_success_at).filter(Boolean).sort().at(-1) ?? null;
  return { ok: dbOk, uptimeSeconds: Math.round((Date.now() - startedAt) / 1000), geo: geoStatus(), lastFeedSuccess: lastSuccess };
});
app.get<Q>('/api/events', async (req) => cached(key(req), () => listEvents(filters(req.query), Number(req.query.limit ?? 100))));
app.get<{ Params: { id: string } }>('/api/events/:id', async (req, reply) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id < 1) return reply.code(400).send({ error: 'bad id' });
  return getEvent(id) ?? reply.code(404).send({ error: 'not found' });
});
app.get<Q>('/api/stats', async (req) => cached(key(req), () => getStats(filters(req.query))));
app.get<Q>('/api/points', async (req) => cached(key(req), () => getPoints(filters(req.query))));
app.get('/api/arcs', async (req) => cached(key(req), () => getArcs()));
app.get<Q>('/api/vulns', async (req) => cached(key(req), () => getVulns(Number(req.query.limit ?? 25))));
app.get('/api/feeds', async () => {
  const rows = getFeedStatus() as { source_feed: string }[];
  return FEEDS.filter((f) => !config.disabledFeeds.includes(f.id)).map((f) => ({
    id: f.id, label: f.label, keyEnv: f.keyEnv ?? null, intervalMinutes: intervalOf(f),
    ...(rows.find((r) => r.source_feed === f.id) ?? {}),
  }));
});

// ---------- admin API: needs ADMIN_TOKEN; Caddy also blocks it for LAN / tunnel visitors ----------
function requireAdmin(req: FastifyRequest, reply: FastifyReply): boolean {
  if (!config.adminToken) { reply.code(403).send({ error: 'admin API disabled: set ADMIN_TOKEN in .env' }); return false; }
  if (!hasAdminToken(req)) {
    reply.code(401).send({ error: 'unauthorized' });
    return false;
  }
  return true;
}

app.register(async (admin) => {
  admin.addHook('onRequest', async (req, reply) => { if (!requireAdmin(req, reply)) return reply; });
  // Admin actions take no body: accept any content type and ignore what is sent.
  admin.removeAllContentTypeParsers();
  admin.addContentTypeParser('*', (_req, _payload, done) => done(null, undefined));
  admin.get('/api/admin/system', async () => {
    const mem = process.memoryUsage();
    const counts = db.prepare('SELECT COUNT(*) AS events, MIN(observed_at) AS oldest, MAX(observed_at) AS newest FROM threat_event').get();
    return {
      uptimeSeconds: Math.round((Date.now() - startedAt) / 1000),
      memoryMB: { rss: Math.round(mem.rss / 1048576), heapUsed: Math.round(mem.heapUsed / 1048576) },
      loadAverage: os.loadavg(),
      storage: storageUsage(),
      events: counts,
      feeds: getFeedStatus(),
    };
  });
  admin.post<{ Params: { id: string } }>('/api/admin/feeds/:id/run', async (req, reply) => {
    const feed = FEEDS.find((f) => f.id === req.params.id);
    if (!feed) return reply.code(404).send({ error: 'unknown feed' });
    return runFeed(feed, true);
  });
  admin.post('/api/admin/backup', async () => ({ file: backupDatabase() }));
  // Signs everybody out of the dashboard (revoke client access without changing the password).
  admin.post('/api/admin/sessions/revoke', async () => ({ revoked: revokeAllSessions() }));
}, { prefix: '' });

await initGeo();
await app.listen({ port: config.port, host: config.host });

const io = new IOServer(app.server, {
  cors: origins.length ? { origin: origins, methods: ['GET'], credentials: true } : undefined,
  serveClient: false,
  maxHttpBufferSize: 1e4, // clients only listen; they never need to send data
  // Every handshake (WebSocket and HTTP polling) needs a valid dashboard session.
  allowRequest: (req, cb) => cb(null, !!sessionFromRaw(req)),
});
bus.on('events', (events: StoredEvent[]) => {
  const visible = events.filter((e) => !config.disabledFeeds.includes(e.source_feed));
  if (visible.length) io.emit('events', visible);
});
// Connected sockets are re-checked every minute: sign-out, expiry or a new password closes them.
setInterval(() => {
  for (const socket of io.sockets.sockets.values()) {
    if (!sessionFromRaw(socket.request, false)) { socket.emit('auth_expired'); socket.disconnect(true); }
  }
}, 60_000).unref();

console.log(`[cyberearth] API on http://localhost:${config.port}`);
startScheduler();

// Clean shutdown (docker stop, Windows shutdown): flush the database before exiting.
for (const sig of ['SIGTERM', 'SIGINT'] as const) {
  process.once(sig, async () => {
    console.log(`[cyberearth] ${sig} received, shutting down`);
    io.close();
    await app.close().catch(() => undefined);
    try { db.exec('PRAGMA wal_checkpoint(TRUNCATE)'); db.close(); } catch { /* already closed */ }
    process.exit(0);
  });
}
process.on('unhandledRejection', (err) => console.error('[cyberearth] unhandled rejection:', (err as Error)?.message ?? err));
