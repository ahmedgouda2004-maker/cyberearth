import { config } from '../config.js';
import { isIp } from '../geo/index.js';
import { ingest, type RawEvent, type ThreatType } from '../ingest.js';
import { getJson } from './http.js';
import type { Feed } from './types.js';

const authHeaders = (): Record<string, string> => (config.keys.abusech ? { 'Auth-Key': config.keys.abusech } : {});

// ---------- Feodo Tracker: active botnet C2 servers ----------
interface FeodoRow {
  ip_address: string; port: number; status: string; hostname: string | null; as_number: number | null;
  as_name: string | null; country: string | null; first_seen: string | null; last_online: string | null; malware: string | null;
}

export const feodo: Feed = {
  id: 'feodo',
  label: 'abuse.ch Feodo Tracker',
  defaultIntervalMinutes: 60,
  hasKey: () => true, // public blocklist; Auth-Key sent when available
  async run() {
    const rows = await getJson<FeodoRow[]>('https://feodotracker.abuse.ch/downloads/ipblocklist.json', { headers: authHeaders() });
    const events: RawEvent[] = rows.map((r) => ({
      observed_at: r.last_online ?? r.first_seen ?? '',
      source_feed: 'feodo',
      threat_type: 'botnet_c2',
      indicator: r.ip_address,
      indicator_type: 'ip',
      malware_family: r.malware,
      confidence: 100,
      src_ip: r.ip_address,
      src_country: r.country,
      reference: `https://feodotracker.abuse.ch/browse/host/${r.ip_address}/`,
      raw: r,
    }));
    return ingest(events);
  },
};

// ---------- ThreatFox: recent malware IOCs ----------
interface ThreatFoxIoc {
  id: string; ioc: string; threat_type: string; ioc_type: string; malware_printable: string | null;
  confidence_level: number | null; first_seen: string | null; tags: string[] | null;
}

const tfType = (t: string): ThreatType => (t === 'botnet_cc' ? 'botnet_c2' : t.includes('phish') ? 'phishing' : 'malware');

export const threatfox: Feed = {
  id: 'threatfox',
  label: 'abuse.ch ThreatFox',
  defaultIntervalMinutes: 15,
  keyEnv: 'ABUSECH_AUTH_KEY',
  hasKey: () => !!config.keys.abusech,
  async run() {
    const body = await getJson<{ query_status: string; data: ThreatFoxIoc[] | string }>('https://threatfox-api.abuse.ch/api/v1/', {
      method: 'POST',
      headers: { ...authHeaders(), 'Content-Type': 'application/json' },
      body: JSON.stringify({ query: 'get_iocs', days: 1 }),
    });
    if (body.query_status !== 'ok' || !Array.isArray(body.data)) {
      if (body.query_status === 'no_result') return 0;
      throw new Error(`ThreatFox: ${body.query_status}`);
    }
    const events: RawEvent[] = [];
    for (const r of body.data) {
      let indicator = r.ioc;
      let indicator_type: RawEvent['indicator_type'];
      let src_ip: string | null = null;
      if (r.ioc_type === 'ip:port') {
        indicator = r.ioc.replace(/:\d+$/, '');
        indicator_type = 'ip';
        src_ip = indicator;
      } else if (r.ioc_type === 'domain') indicator_type = 'domain';
      else if (r.ioc_type === 'url') indicator_type = 'url';
      else continue; // hashes have no location
      events.push({
        observed_at: r.first_seen ?? '',
        source_feed: 'threatfox',
        threat_type: tfType(r.threat_type),
        indicator,
        indicator_type,
        malware_family: r.malware_printable,
        confidence: r.confidence_level,
        src_ip,
        reference: `https://threatfox.abuse.ch/ioc/${r.id}/`,
        raw: r,
      });
    }
    return ingest(events);
  },
};

// ---------- URLhaus: live malware distribution URLs ----------
interface UrlhausRow {
  id: string; urlhaus_reference: string; url: string; url_status: string; host: string;
  date_added: string; threat: string; tags: string[] | null;
}

export const urlhaus: Feed = {
  id: 'urlhaus',
  label: 'abuse.ch URLhaus',
  defaultIntervalMinutes: 15,
  keyEnv: 'ABUSECH_AUTH_KEY',
  hasKey: () => !!config.keys.abusech,
  async run() {
    const body = await getJson<{ query_status: string; urls?: UrlhausRow[] }>(
      'https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1000/',
      { headers: authHeaders() },
    );
    if (body.query_status !== 'ok' || !body.urls) {
      if (body.query_status === 'no_results') return 0;
      throw new Error(`URLhaus: ${body.query_status}`);
    }
    const events: RawEvent[] = body.urls.map((r) => ({
      observed_at: r.date_added,
      source_feed: 'urlhaus',
      threat_type: r.threat?.includes('phish') ? 'phishing' : 'malware',
      indicator: r.url,
      indicator_type: 'url',
      malware_family: r.tags?.[0] ?? null,
      confidence: r.url_status === 'online' ? 90 : 60,
      src_ip: isIp(r.host) ? r.host : null,
      reference: r.urlhaus_reference,
      raw: r,
    }));
    return ingest(events);
  },
};
