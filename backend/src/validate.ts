/**
 * Live validation of every external integration, using real requests and real data.
 * Prints a results table and writes api-validation-report.md. Credentials are never printed.
 *
 *   local:  npm run validate            (from backend/)
 *   docker: docker compose exec backend node dist/validate.js
 */
import fs from 'node:fs';
import path from 'node:path';
import { config, redact } from './config.js';
import { HttpError, request, type HttpResult } from './feeds/http.js';
import { initGeo, locate } from './geo/index.js';

interface Row {
  service: string;
  auth: string;
  connection: string;
  status: string;
  ms: string;
  records: string;
  rateLimit: string;
  result: 'PASS' | 'FAIL' | 'SKIP';
  error: string;
}

const rows: Row[] = [];
const k = config.keys;

function rl(r: Record<string, string>): string {
  const parts = Object.entries(r).map(([h, v]) => `${h.replace(/^x-/, '')}=${v}`);
  return parts.length ? parts.join(', ') : '—';
}

async function test(
  service: string,
  keyRequired: boolean,
  keyPresent: boolean,
  fn: () => Promise<{ res: HttpResult<unknown>; records: number | string; ok?: boolean; note?: string }>,
) {
  if (keyRequired && !keyPresent) {
    rows.push({ service, auth: 'No key in .env', connection: '—', status: '—', ms: '—', records: '—', rateLimit: '—', result: 'SKIP', error: 'Key not set' });
    return;
  }
  try {
    const { res, records, ok = true, note = '' } = await fn();
    rows.push({
      service,
      auth: keyRequired ? 'Accepted' : 'Not required',
      connection: 'OK',
      status: String(res.status),
      ms: String(res.ms),
      records: String(records),
      rateLimit: rl(res.rateLimit),
      result: ok ? 'PASS' : 'FAIL',
      error: note,
    });
  } catch (err) {
    const e = err as Error;
    const status = err instanceof HttpError ? err.status : 0;
    rows.push({
      service,
      auth: status === 401 || status === 403 ? 'Rejected' : keyRequired ? (status ? 'Accepted' : 'Unknown') : 'Not required',
      connection: status ? 'OK' : 'Failed',
      status: status ? String(status) : '—',
      ms: '—',
      records: '0',
      rateLimit: err instanceof HttpError ? rl(err.rateLimit) : '—',
      result: 'FAIL',
      error: redact(e.message).slice(0, 160),
    });
  }
}

const abuseHeaders = { 'Auth-Key': k.abusech };

await test('Cloudflare Radar (L7 attack pairs)', true, !!k.cloudflare, async () => {
  const res = await request<{ success: boolean; result: { top_0: unknown[] } }>(
    'https://api.cloudflare.com/client/v4/radar/attacks/layer7/top/attacks?dateRange=1d&limit=20&format=json',
    { headers: { Authorization: `Bearer ${k.cloudflare}` } }, { retries: 0 });
  return { res, records: res.data.result?.top_0?.length ?? 0, ok: res.data.success && (res.data.result?.top_0?.length ?? 0) > 0 };
});

await test('abuse.ch ThreatFox', true, !!k.abusech, async () => {
  const res = await request<{ query_status: string; data: unknown }>('https://threatfox-api.abuse.ch/api/v1/', {
    method: 'POST', headers: { ...abuseHeaders, 'Content-Type': 'application/json' }, body: JSON.stringify({ query: 'get_iocs', days: 1 }),
  }, { retries: 0 });
  const n = Array.isArray(res.data.data) ? res.data.data.length : 0;
  return { res, records: n, ok: res.data.query_status === 'ok', note: res.data.query_status === 'ok' ? '' : `query_status=${res.data.query_status}` };
});

await test('abuse.ch URLhaus', true, !!k.abusech, async () => {
  const res = await request<{ query_status: string; urls?: unknown[] }>('https://urlhaus-api.abuse.ch/v1/urls/recent/limit/100/',
    { headers: abuseHeaders }, { retries: 0 });
  return { res, records: res.data.urls?.length ?? 0, ok: res.data.query_status === 'ok', note: res.data.query_status === 'ok' ? '' : `query_status=${res.data.query_status}` };
});

await test('abuse.ch Feodo Tracker', false, true, async () => {
  const res = await request<unknown[]>('https://feodotracker.abuse.ch/downloads/ipblocklist.json',
    { headers: k.abusech ? abuseHeaders : {} }, { retries: 0 });
  return { res, records: Array.isArray(res.data) ? res.data.length : 0, ok: Array.isArray(res.data) };
});

// The free blacklist endpoint allows only 5 calls a day and the backend needs one, so by default
// this checks the key on the "check" endpoint (1,000 a day). Pass --blacklist to test the blacklist itself.
if (process.argv.includes('--blacklist')) {
  await test('AbuseIPDB (blacklist)', true, !!k.abuseipdb, async () => {
    const res = await request<{ data: unknown[] }>('https://api.abuseipdb.com/api/v2/blacklist?confidenceMinimum=90&limit=100',
      { headers: { Key: k.abuseipdb } }, { retries: 0 });
    return { res, records: res.data.data?.length ?? 0, ok: (res.data.data?.length ?? 0) > 0 };
  });
} else {
  await test('AbuseIPDB (check endpoint)', true, !!k.abuseipdb, async () => {
    const res = await request<{ data: { ipAddress: string; abuseConfidenceScore: number } }>(
      'https://api.abuseipdb.com/api/v2/check?ipAddress=185.220.101.1&maxAgeInDays=30', { headers: { Key: k.abuseipdb } }, { retries: 0 });
    return { res, records: res.data.data ? 1 : 0, ok: !!res.data.data, note: res.data.data ? `sample score ${res.data.data.abuseConfidenceScore}%` : '' };
  });
}

await test('AlienVault OTX (subscribed pulses)', true, !!k.otx, async () => {
  const me = await request<{ username?: string }>('https://otx.alienvault.com/api/v1/users/me',
    { headers: { 'X-OTX-API-KEY': k.otx } }, { retries: 0, timeoutMs: 60_000 });
  const res = await request<{ count: number; results: unknown[] }>('https://otx.alienvault.com/api/v1/pulses/subscribed?limit=5',
    { headers: { 'X-OTX-API-KEY': k.otx } }, { retries: 0, timeoutMs: 90_000 });
  const n = res.data.results?.length ?? 0;
  return {
    res: { ...res, ms: res.ms + me.ms }, records: `${n} (of ${res.data.count ?? '?'} pulses)`, ok: true,
    note: n === 0 ? 'Key works but the account follows no pulses: subscribe to some on otx.alienvault.com' : '',
  };
});

await test('CISA KEV', false, true, async () => {
  const res = await request<{ vulnerabilities: unknown[] }>('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
    {}, { retries: 0, timeoutMs: 90_000 });
  return { res, records: res.data.vulnerabilities?.length ?? 0, ok: (res.data.vulnerabilities?.length ?? 0) > 0 };
});

await test('MaxMind GeoLite2 (download auth)', true, !!(k.maxmindAccount && k.maxmindLicense), async () => {
  const auth = Buffer.from(`${k.maxmindAccount}:${k.maxmindLicense}`).toString('base64');
  const res = await request('https://download.maxmind.com/geoip/databases/GeoLite2-City/download?suffix=tar.gz',
    { method: 'HEAD', headers: { Authorization: `Basic ${auth}` } }, { retries: 0, parse: 'none' });
  return { res, records: 'database available' };
});

await test('MaxMind GeoLite2 (local IP lookup)', true, !!(k.maxmindAccount && k.maxmindLicense), async () => {
  const started = performance.now();
  await initGeo();
  const samples = ['8.8.8.8', '1.1.1.1', '185.220.101.1'];
  const found = samples.map((ip) => ({ ip, g: locate(ip) })).filter((s) => s.g.country && s.g.asn);
  const res: HttpResult<unknown> = { data: null, status: 200, ms: Math.round(performance.now() - started), rateLimit: {} };
  const detail = found.map((s) => `${s.ip}→${s.g.country}/AS${s.g.asn}`).join(' ');
  return { res: { ...res, status: found.length ? 200 : 0 }, records: `${found.length}/${samples.length} IPs located`, ok: found.length === samples.length, note: detail };
});

// ---------- output ----------
const cols: [keyof Row, string][] = [
  ['service', 'API service'], ['auth', 'Authentication'], ['connection', 'Connection'], ['status', 'HTTP'],
  ['ms', 'Time (ms)'], ['records', 'Records'], ['rateLimit', 'Rate limit'], ['result', 'Result'], ['error', 'Details'],
];
const md = [
  `# CyberEarth API validation — ${new Date().toISOString()}`,
  '',
  `| ${cols.map((c) => c[1]).join(' | ')} |`,
  `| ${cols.map(() => '---').join(' | ')} |`,
  ...rows.map((r) => `| ${cols.map(([key]) => String(r[key]).replace(/\|/g, '/')).join(' | ')} |`),
  '',
  `Passed ${rows.filter((r) => r.result === 'PASS').length} of ${rows.length}.`,
].join('\n');

console.log(md);
const out = path.resolve(process.cwd(), process.env.REPORT_PATH ?? '../api-validation-report.md');
try { fs.writeFileSync(out, md + '\n'); console.log(`\nReport written to ${out}`); } catch { /* read-only container fs */ }
process.exit(rows.some((r) => r.result === 'FAIL') ? 1 : 0);
