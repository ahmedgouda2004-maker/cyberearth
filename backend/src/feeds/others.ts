import { config } from '../config.js';
import { db } from '../db.js';
import { ingest, type RawEvent, type ThreatType } from '../ingest.js';
import { getJson } from './http.js';
import type { Feed } from './types.js';

// ---------- AbuseIPDB: top reported malicious IPs (free blacklist, 10k IPs, refreshed daily) ----------
interface AbuseRow { ipAddress: string; countryCode: string | null; abuseConfidenceScore: number; lastReportedAt: string }

export const abuseipdb: Feed = {
  id: 'abuseipdb',
  label: 'AbuseIPDB',
  defaultIntervalMinutes: 1440,
  keyEnv: 'ABUSEIPDB_API_KEY',
  hasKey: () => !!config.keys.abuseipdb,
  async run() {
    const body = await getJson<{ data: AbuseRow[] }>(
      'https://api.abuseipdb.com/api/v2/blacklist?confidenceMinimum=90&limit=10000',
      { headers: { Key: config.keys.abuseipdb } },
      120_000,
    );
    const events: RawEvent[] = body.data.map((r) => ({
      observed_at: r.lastReportedAt,
      source_feed: 'abuseipdb',
      threat_type: 'abusive_ip',
      indicator: r.ipAddress,
      indicator_type: 'ip',
      confidence: r.abuseConfidenceScore,
      src_ip: r.ipAddress,
      src_country: r.countryCode,
      reference: `https://www.abuseipdb.com/check/${r.ipAddress}`,
    }));
    return ingest(events);
  },
};

// ---------- AlienVault OTX: indicators from subscribed community pulses ----------
interface OtxIndicator { indicator: string; type: string; created: string }
interface OtxPulse {
  id: string; name: string; modified: string; tags: string[];
  malware_families: { display_name: string }[] | string[]; indicators: OtxIndicator[];
}

function otxType(p: OtxPulse): ThreatType {
  const text = `${p.name} ${p.tags.join(' ')}`.toLowerCase();
  if (text.includes('phish')) return 'phishing';
  if (/\b(c2|c&c|botnet|command and control)\b/.test(text)) return 'botnet_c2';
  if (text.includes('ddos')) return 'ddos';
  return 'malware';
}

export const otx: Feed = {
  id: 'otx',
  label: 'AlienVault OTX',
  defaultIntervalMinutes: 30,
  keyEnv: 'OTX_API_KEY',
  hasKey: () => !!config.keys.otx,
  async run() {
    const since = new Date(Date.now() - 24 * 3600 * 1000).toISOString().slice(0, 19);
    const body = await getJson<{ results: OtxPulse[] }>(
      `https://otx.alienvault.com/api/v1/pulses/subscribed?limit=20&modified_since=${since}`,
      { headers: { 'X-OTX-API-KEY': config.keys.otx } },
      120_000,
    );
    const events: RawEvent[] = [];
    for (const p of body.results) {
      const fam = p.malware_families?.[0];
      const family = typeof fam === 'string' ? fam : fam?.display_name ?? null;
      for (const i of p.indicators.slice(0, 500)) {
        const kind = i.type === 'IPv4' || i.type === 'IPv6' ? 'ip' : i.type === 'domain' || i.type === 'hostname' ? 'domain' : i.type === 'URL' ? 'url' : null;
        if (!kind) continue;
        events.push({
          observed_at: i.created || p.modified,
          source_feed: 'otx',
          threat_type: otxType(p),
          indicator: i.indicator,
          indicator_type: kind,
          malware_family: family,
          src_ip: kind === 'ip' ? i.indicator : null,
          reference: `https://otx.alienvault.com/pulse/${p.id}`,
        });
      }
    }
    return ingest(events);
  },
};

// ---------- Cloudflare Radar: L7 attack origin -> target country pairs (the arcs) ----------
interface RadarPair { originCountryAlpha2: string; targetCountryAlpha2: string; value: string }

export const radar: Feed = {
  id: 'radar',
  label: 'Cloudflare Radar',
  defaultIntervalMinutes: 30,
  keyEnv: 'CLOUDFLARE_API_TOKEN',
  hasKey: () => !!config.keys.cloudflare,
  async run() {
    const body = await getJson<{ success: boolean; result: { top_0: RadarPair[]; meta?: { dateRange?: { startTime: string }[] } } }>(
      'https://api.cloudflare.com/client/v4/radar/attacks/layer7/top/attacks?dateRange=1d&limit=60&format=json',
      { headers: { Authorization: `Bearer ${config.keys.cloudflare}` } },
    );
    if (!body.success) throw new Error('Cloudflare Radar: request not successful');
    // One snapshot per run: the newest window is what the globe draws.
    const windowStart = new Date().toISOString().slice(0, 16) + ':00Z';
    const stmt = db.prepare('INSERT OR REPLACE INTO country_pair_stat (window_start, src_country, dst_country, attack_share) VALUES (?, ?, ?, ?)');
    db.exec('BEGIN');
    let n = 0;
    for (const p of body.result.top_0) {
      if (!p.originCountryAlpha2 || !p.targetCountryAlpha2) continue;
      stmt.run(windowStart, p.originCountryAlpha2, p.targetCountryAlpha2, Number(p.value) || 0);
      n++;
    }
    db.exec('COMMIT');
    return n;
  },
};

// ---------- CISA KEV: newly exploited vulnerabilities ----------
interface KevRow {
  cveID: string; vendorProject: string; product: string; vulnerabilityName: string;
  dateAdded: string; knownRansomwareCampaignUse: string;
}

export const kev: Feed = {
  id: 'kev',
  label: 'CISA KEV',
  defaultIntervalMinutes: 360,
  hasKey: () => true,
  async run() {
    const body = await getJson<{ vulnerabilities: KevRow[] }>(
      'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json', {}, 120_000,
    );
    const stmt = db.prepare(`INSERT OR IGNORE INTO vulnerability (cve_id, vendor, product, name, date_added, known_ransomware_use)
                             VALUES (?, ?, ?, ?, ?, ?)`);
    let n = 0;
    db.exec('BEGIN');
    for (const r of body.vulnerabilities) {
      n += Number(stmt.run(r.cveID, r.vendorProject, r.product, r.vulnerabilityName, r.dateAdded, r.knownRansomwareCampaignUse).changes);
    }
    db.exec('COMMIT');
    return n;
  },
};
