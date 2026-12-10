import type { ThreatType } from './api';

export const TYPE_META: Record<ThreatType, { label: string; color: string }> = {
  malware: { label: 'Malware', color: '#f43f5e' },
  botnet_c2: { label: 'Botnet C2', color: '#f59e0b' },
  phishing: { label: 'Phishing', color: '#a855f7' },
  abusive_ip: { label: 'Abusive IP', color: '#3b82f6' },
  ddos: { label: 'DDoS', color: '#22d3ee' },
};

export const FEED_LABEL: Record<string, string> = {
  radar: 'Cloudflare Radar',
  threatfox: 'ThreatFox',
  urlhaus: 'URLhaus',
  feodo: 'Feodo Tracker',
  abuseipdb: 'AbuseIPDB',
  otx: 'AlienVault OTX',
  kev: 'CISA KEV',
};

const regionNames = typeof Intl !== 'undefined' ? new Intl.DisplayNames(['en'], { type: 'region' }) : null;
export function countryName(code: string | null | undefined): string {
  if (!code) return 'Unknown';
  try { return regionNames?.of(code.toUpperCase()) ?? code; } catch { return code; }
}

export function flag(code: string | null | undefined): string {
  if (!code || code.length !== 2) return '🏳';
  return String.fromCodePoint(...[...code.toUpperCase()].map((c) => 0x1f1e6 + c.charCodeAt(0) - 65));
}

/** Show malicious URLs and domains defanged so they cannot be clicked by accident. */
export function defang(s: string): string {
  return s.replace(/^http/i, 'hxxp').replace(/\./g, '[.]');
}

export function timeAgo(iso: string): string {
  const s = Math.max(0, (Date.now() - Date.parse(iso)) / 1000);
  if (s < 60) return `${Math.floor(s)}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

export const fmt = (n: number) => n.toLocaleString('en-US');
