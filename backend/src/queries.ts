import { config } from './config.js';
import { db } from './db.js';
import { centroid } from './geo/centroids.js';

/** Feeds switched off with DISABLED_FEEDS are hidden everywhere, including data collected before. */
const off = (id: string) => config.disabledFeeds.includes(id);

export interface Filters { window?: string; feed?: string; type?: string; country?: string }

const WINDOWS: Record<string, number> = { '1h': 1, '24h': 24, '7d': 168, '30d': 720 };
const FEED_RE = /^[a-z]{2,20}$/;
const TYPE_RE = /^(malware|botnet_c2|phishing|abusive_ip|ddos)$/;
const COUNTRY_RE = /^[A-Z]{2}$/;

function where(f: Filters): { sql: string; args: (string | number)[] } {
  const hours = WINDOWS[f.window ?? '24h'] ?? 24;
  const parts = ['observed_at >= ?'];
  const args: (string | number)[] = [new Date(Date.now() - hours * 3600_000).toISOString()];
  if (f.feed && FEED_RE.test(f.feed)) { parts.push('source_feed = ?'); args.push(f.feed); }
  if (f.type && TYPE_RE.test(f.type)) { parts.push('threat_type = ?'); args.push(f.type); }
  if (f.country && COUNTRY_RE.test(f.country)) { parts.push('src_country = ?'); args.push(f.country); }
  for (const id of config.disabledFeeds) if (FEED_RE.test(id)) { parts.push('source_feed <> ?'); args.push(id); }
  return { sql: parts.join(' AND '), args };
}

const LIST_COLS = `id, observed_at, source_feed, threat_type, indicator, indicator_type, malware_family, confidence,
  src_country, src_lat, src_lon, src_asn, src_org, reference`;

export function listEvents(f: Filters, limit = 100) {
  const w = where(f);
  return db.prepare(`SELECT ${LIST_COLS} FROM threat_event WHERE ${w.sql} ORDER BY observed_at DESC, id DESC LIMIT ?`)
    .all(...w.args, Math.min(Math.max(limit, 1), 500));
}

export function getEvent(id: number) {
  const row = db.prepare(`SELECT ${LIST_COLS}, raw FROM threat_event WHERE id = ?`).get(id) as Record<string, unknown> | undefined;
  if (!row || off(String(row.source_feed))) return null;
  try { row.raw = row.raw ? JSON.parse(String(row.raw)) : null; } catch { /* keep string */ }
  return row;
}

export function getStats(f: Filters) {
  const w = where(f);
  const total = (db.prepare(`SELECT COUNT(*) AS n FROM threat_event WHERE ${w.sql}`).get(...w.args) as { n: number }).n;
  const byType = db.prepare(`SELECT threat_type AS key, COUNT(*) AS n FROM threat_event WHERE ${w.sql} GROUP BY 1 ORDER BY 2 DESC`).all(...w.args);
  const byFeed = db.prepare(`SELECT source_feed AS key, COUNT(*) AS n FROM threat_event WHERE ${w.sql} GROUP BY 1 ORDER BY 2 DESC`).all(...w.args);
  const topSources = db.prepare(`SELECT src_country AS key, COUNT(*) AS n FROM threat_event WHERE ${w.sql} AND src_country IS NOT NULL
    GROUP BY 1 ORDER BY 2 DESC LIMIT 10`).all(...w.args);
  const topFamilies = db.prepare(`SELECT malware_family AS key, COUNT(*) AS n FROM threat_event WHERE ${w.sql} AND malware_family IS NOT NULL
    AND lower(malware_family) NOT IN ('unknown malware', 'unknown', 'none', 'malware_download')
    GROUP BY 1 ORDER BY 2 DESC LIMIT 8`).all(...w.args);
  // Hourly buckets for windows up to 7 days; daily beyond.
  const bucketLen = (f.window === '30d') ? 10 : 13;
  const trend = db.prepare(`SELECT substr(observed_at, 1, ${bucketLen}) AS t, COUNT(*) AS n FROM threat_event WHERE ${w.sql}
    GROUP BY 1 ORDER BY 1`).all(...w.args);
  const topTargets = off('radar') ? [] : db.prepare(`SELECT dst_country AS key, ROUND(SUM(attack_share), 2) AS n FROM country_pair_stat
    WHERE window_start = (SELECT MAX(window_start) FROM country_pair_stat) GROUP BY 1 ORDER BY 2 DESC LIMIT 10`).all();
  return { total, byType, byFeed, topSources, topTargets, topFamilies, trend };
}

/** Events aggregated into map points (rounded to ~10 km), biggest first. */
export function getPoints(f: Filters) {
  const w = where(f);
  return db.prepare(`SELECT ROUND(src_lat, 1) AS lat, ROUND(src_lon, 1) AS lng, threat_type AS type, COUNT(*) AS n,
      MAX(src_country) AS country
    FROM threat_event WHERE ${w.sql} AND src_lat IS NOT NULL
    GROUP BY 1, 2, 3 ORDER BY n DESC LIMIT 4000`).all(...w.args);
}

/** Latest Cloudflare Radar snapshot as drawable arcs. */
export function getArcs() {
  if (off('radar')) return [];
  const rows = db.prepare(`SELECT window_start, src_country, dst_country, attack_share FROM country_pair_stat
    WHERE window_start = (SELECT MAX(window_start) FROM country_pair_stat) ORDER BY attack_share DESC`).all() as
    { window_start: string; src_country: string; dst_country: string; attack_share: number }[];
  return rows.flatMap((r) => {
    const a = centroid(r.src_country), b = centroid(r.dst_country);
    if (!a || !b || r.src_country === r.dst_country) return [];
    return [{ ...r, startLat: a[0], startLng: a[1], endLat: b[0], endLng: b[1] }];
  });
}

export function getVulns(limit = 25) {
  if (off('kev')) return [];
  return db.prepare('SELECT * FROM vulnerability ORDER BY date_added DESC, cve_id DESC LIMIT ?').all(Math.min(limit, 100));
}

export function getFeedStatus() {
  return db.prepare('SELECT * FROM feed_status').all();
}
