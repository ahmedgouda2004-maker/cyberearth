import cron from 'node-cron';
import { config, feedInterval, redact, reloadKeys } from './config.js';
import { backupDatabase, db, latestBackup } from './db.js';
import { feodo, threatfox, urlhaus } from './feeds/abusech.js';
import { abuseipdb, kev, otx, radar } from './feeds/others.js';
import type { Feed } from './feeds/types.js';
import { initGeo } from './geo/index.js';

export const FEEDS: Feed[] = [radar, threatfox, urlhaus, feodo, abuseipdb, otx, kev];

interface StatusRow {
  source_feed: string;
  enabled: number;
  last_run_at: string | null;
  last_success_at: string | null;
  last_error: string | null;
  events_last_run: number | null;
  consecutive_failures: number;
}

const getStatus = db.prepare('SELECT * FROM feed_status WHERE source_feed = ?');
const upsert = db.prepare(`
  INSERT INTO feed_status (source_feed, enabled, last_run_at, last_success_at, last_error, events_last_run, consecutive_failures)
  VALUES (?, ?, ?, ?, ?, ?, ?)
  ON CONFLICT (source_feed) DO UPDATE SET
    enabled = excluded.enabled,
    last_run_at = excluded.last_run_at,
    last_success_at = COALESCE(excluded.last_success_at, feed_status.last_success_at),
    last_error = excluded.last_error,
    events_last_run = COALESCE(excluded.events_last_run, feed_status.events_last_run),
    consecutive_failures = excluded.consecutive_failures`);

export const intervalOf = (f: Feed) => feedInterval(f.id, f.defaultIntervalMinutes);

/**
 * Is a feed due? Successful feeds wait their full interval (counted from the stored
 * last success, so restarts never cause extra calls against free quotas).
 * Failing feeds retry with exponential back-off: 2, 4, 8 … minutes, capped at the interval.
 */
function isDue(f: Feed, s: StatusRow | undefined, now: number): boolean {
  if (!s || !s.last_run_at) return true;
  const interval = intervalOf(f) * 60_000;
  if (s.consecutive_failures > 0) {
    const backoff = Math.min(interval, 2 ** Math.min(s.consecutive_failures, 6) * 60_000);
    return now - Date.parse(s.last_run_at) >= backoff;
  }
  return !s.last_success_at || now - Date.parse(s.last_success_at) >= interval;
}

export async function runFeed(feed: Feed, force = false): Promise<{ ran: boolean; added?: number; error?: string }> {
  const now = new Date().toISOString();
  const status = getStatus.get(feed.id) as StatusRow | undefined;
  if (!feed.hasKey()) {
    upsert.run(feed.id, 0, now, null, `No API key: set ${feed.keyEnv} in .env`, null, 0);
    return { ran: false, error: 'no key' };
  }
  if (!force && !isDue(feed, status, Date.now())) return { ran: false };
  try {
    const n = await feed.run();
    upsert.run(feed.id, 1, now, new Date().toISOString(), null, n, 0);
    console.log(`[feed] ${feed.id}: ${n} new`);
    return { ran: true, added: n };
  } catch (err) {
    const msg = redact((err as Error).message).slice(0, 300);
    const failures = (status?.consecutive_failures ?? 0) + 1;
    upsert.run(feed.id, 1, now, null, msg, null, failures);
    console.warn(`[feed] ${feed.id} failed (${failures} in a row): ${msg}`);
    return { ran: true, error: msg };
  }
}

// One feed at a time: keeps CPU and network use low and avoids bursts against the APIs.
let ticking = false;
async function tick() {
  if (ticking) return;
  ticking = true;
  try {
    const changed = reloadKeys(); // keys added to .env start working without a restart
    if (changed.some((k) => k.startsWith('MAXMIND'))) await initGeo(true);
    if (!config.collectionEnabled) return; // e.g. a test copy that must not call the APIs
    for (const f of FEEDS) if (!config.disabledFeeds.includes(f.id)) await runFeed(f);
  } finally {
    ticking = false;
  }
}

export function pruneOldData() {
  const cutoff = new Date(Date.now() - config.retentionDays * 86_400_000).toISOString();
  const a = db.prepare('DELETE FROM threat_event WHERE observed_at < ?').run(cutoff).changes;
  const b = db.prepare('DELETE FROM country_pair_stat WHERE window_start < ?').run(cutoff).changes;
  if (a || b) db.exec('PRAGMA optimize');
  console.log(`[prune] removed ${a} events and ${b} arc snapshots older than ${config.retentionDays} days`);
}

function runBackup() {
  try {
    const file = backupDatabase();
    console.log(`[backup] wrote ${file}`);
  } catch (err) {
    console.warn(`[backup] failed: ${(err as Error).message}`);
  }
}

export function startScheduler() {
  cron.schedule('* * * * *', () => void tick());       // check which feeds are due, every minute
  cron.schedule('30 4 * * *', pruneOldData);             // retention, daily
  cron.schedule('0 3 * * *', runBackup);                 // backup, daily
  cron.schedule('0 */6 * * *', () => db.exec('PRAGMA wal_checkpoint(TRUNCATE)')); // keep the WAL file small
  cron.schedule('0 5 * * 1', () => void initGeo(true)); // weekly GeoLite2 refresh
  pruneOldData();
  if (!latestBackup()) setTimeout(runBackup, 10 * 60_000); // first backup ten minutes after a fresh install
  setTimeout(() => void tick(), 2000);
  console.log('[scheduler] intervals (min): ' + FEEDS.map((f) => `${f.id}=${intervalOf(f)}`).join(', '));
}
