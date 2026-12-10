import { EventEmitter } from 'node:events';
import { config } from './config.js';
import { db, v } from './db.js';
import { locate } from './geo/index.js';

export type ThreatType = 'malware' | 'botnet_c2' | 'phishing' | 'abusive_ip' | 'ddos';
export type IndicatorType = 'ip' | 'domain' | 'url';

export interface RawEvent {
  observed_at: string;
  source_feed: string;
  threat_type: ThreatType;
  indicator: string;
  indicator_type: IndicatorType;
  malware_family?: string | null;
  confidence?: number | null;
  src_ip?: string | null;
  src_country?: string | null;
  reference?: string | null;
  raw?: unknown;
}

export interface StoredEvent {
  id: number;
  observed_at: string;
  source_feed: string;
  threat_type: ThreatType;
  indicator: string;
  indicator_type: IndicatorType;
  malware_family: string | null;
  confidence: number | null;
  src_country: string | null;
  src_lat: number | null;
  src_lon: number | null;
  src_asn: number | null;
  src_org: string | null;
  reference: string | null;
}

/** New events are emitted here; the server pushes them to browsers. */
export const bus = new EventEmitter();

/** Parse the timestamp formats the feeds use into ISO-8601 UTC. */
export function toIso(s: string | null | undefined): string {
  if (!s) return new Date().toISOString();
  let t = s.trim().replace(' UTC', '');
  if (/^\d{4}-\d{2}-\d{2}$/.test(t)) t += 'T00:00:00Z';
  else if (/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}(:\d{2})?$/.test(t)) t = t.replace(' ', 'T') + 'Z';
  const d = new Date(t);
  return Number.isNaN(d.getTime()) ? new Date().toISOString() : d.toISOString();
}

// ---------- feed data is untrusted: validate and bound everything before storing ----------
const TRUSTED_REF_HOSTS = new Set([
  'threatfox.abuse.ch', 'urlhaus.abuse.ch', 'feodotracker.abuse.ch', 'www.abuseipdb.com', 'otx.alienvault.com',
]);
const TYPES = new Set<ThreatType>(['malware', 'botnet_c2', 'phishing', 'abusive_ip', 'ddos']);
const cleanText = (s: string | null | undefined, max: number) =>
  s ? s.replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, max) || null : null;
const cleanCountry = (c: string | null | undefined) => (c && /^[A-Za-z]{2}$/.test(c) ? c.toUpperCase() : null);
function cleanRef(u: string | null | undefined): string | null {
  if (!u) return null;
  try {
    const url = new URL(u);
    return url.protocol === 'https:' && TRUSTED_REF_HOSTS.has(url.hostname) ? url.toString() : null;
  } catch { return null; }
}
const clampConfidence = (n: number | null | undefined) =>
  typeof n === 'number' && Number.isFinite(n) ? Math.max(0, Math.min(100, Math.round(n))) : null;

const insert = db.prepare(`
  INSERT OR IGNORE INTO threat_event
    (observed_at, ingested_at, day, source_feed, threat_type, indicator, indicator_type, malware_family,
     confidence, src_country, src_lat, src_lon, src_asn, src_org, reference, raw)
  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`);

/** Normalise, de-duplicate, enrich and store events. Returns how many were new. */
export function ingest(events: RawEvent[]): number {
  const now = new Date().toISOString();
  const fresh: StoredEvent[] = [];
  db.exec('BEGIN');
  try {
    const nowMs = Date.now();
    for (const e of events) {
      const indicator = cleanText(e.indicator, 2048);
      if (!indicator || !TYPES.has(e.threat_type)) continue;
      let observed = toIso(e.observed_at);
      if (Date.parse(observed) > nowMs + 3600_000) observed = now; // no events from the future
      if (Date.parse(observed) < nowMs - config.retentionDays * 86_400_000) continue; // older than retention: skip
      const geo = locate(e.indicator_type === 'ip' ? e.src_ip : cleanText(e.src_ip, 64), cleanCountry(e.src_country));
      const family = cleanText(e.malware_family, 80);
      const confidence = clampConfidence(e.confidence);
      const reference = cleanRef(e.reference);
      const org = cleanText(geo.org, 120);
      const raw = e.raw === undefined ? null : JSON.stringify(e.raw).slice(0, 8000);
      const r = insert.run(
        observed, now, observed.slice(0, 10), e.source_feed, e.threat_type, indicator, e.indicator_type,
        v(family), v(confidence), v(cleanCountry(geo.country)), v(geo.lat), v(geo.lon), v(geo.asn), v(org),
        v(reference), raw,
      );
      if (r.changes) {
        fresh.push({
          id: Number(r.lastInsertRowid), observed_at: observed, source_feed: e.source_feed, threat_type: e.threat_type,
          indicator, indicator_type: e.indicator_type, malware_family: family, confidence,
          src_country: cleanCountry(geo.country), src_lat: geo.lat, src_lon: geo.lon,
          src_asn: geo.asn, src_org: org, reference,
        });
      }
    }
    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }
  if (fresh.length) {
    fresh.sort((a, b) => b.observed_at.localeCompare(a.observed_at));
    bus.emit('events', fresh.slice(0, 50));
  }
  return fresh.length;
}
