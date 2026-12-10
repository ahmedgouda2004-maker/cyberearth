export const API_BASE = process.env.NEXT_PUBLIC_API_URL ?? '';

export type ThreatType = 'malware' | 'botnet_c2' | 'phishing' | 'abusive_ip' | 'ddos';

export interface ThreatEvent {
  id: number;
  observed_at: string;
  source_feed: string;
  threat_type: ThreatType;
  indicator: string;
  indicator_type: 'ip' | 'domain' | 'url';
  malware_family: string | null;
  confidence: number | null;
  src_country: string | null;
  src_lat: number | null;
  src_lon: number | null;
  src_asn: number | null;
  src_org: string | null;
  reference: string | null;
  raw?: unknown;
}

export interface KeyCount { key: string; n: number }
export interface Stats {
  total: number;
  byType: KeyCount[];
  byFeed: KeyCount[];
  topSources: KeyCount[];
  topTargets: KeyCount[];
  topFamilies: KeyCount[];
  trend: { t: string; n: number }[];
}
export interface MapPoint { lat: number; lng: number; type: ThreatType; n: number; country: string | null }
export interface Arc {
  src_country: string; dst_country: string; attack_share: number; window_start: string;
  startLat: number; startLng: number; endLat: number; endLng: number;
}
export interface Vuln { cve_id: string; vendor: string; product: string; name: string; date_added: string; known_ransomware_use: string }
export interface FeedStatus {
  id: string; label: string; keyEnv: string | null; enabled?: number;
  last_run_at?: string | null; last_success_at?: string | null; last_error?: string | null; events_last_run?: number | null;
}

export interface Filters { window: string; feed: string; type: string; country: string }

const qs = (f: Partial<Filters>) =>
  new URLSearchParams(Object.entries(f).filter(([, v]) => v) as [string, string][]).toString();

/** Session ended or missing: go to the sign-in page and come back here afterwards. */
export function redirectToLogin(reason: 'expired' | 'signedout' = 'expired') {
  if (typeof window === 'undefined' || window.location.pathname.startsWith('/login')) return;
  const next = window.location.pathname + window.location.search;
  const qs = new URLSearchParams({ reason });
  if (next && next !== '/') qs.set('next', next);
  window.location.replace(`/login?${qs}`);
}

export class AuthError extends Error {}

async function get<T>(path: string): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, { cache: 'no-store', credentials: 'include' });
  if (res.status === 401) { redirectToLogin('expired'); throw new AuthError('signed out'); }
  if (!res.ok) throw new Error(`${path}: HTTP ${res.status}`);
  return res.json() as Promise<T>;
}

/** Sign-in calls: JSON + a custom header, which cross-site pages cannot send (CSRF protection). */
async function post(path: string, body?: unknown): Promise<Response> {
  return fetch(`${API_BASE}${path}`, {
    method: 'POST',
    cache: 'no-store',
    credentials: 'include',
    headers: { 'content-type': 'application/json', 'x-cyberearth-csrf': '1' },
    body: JSON.stringify(body ?? {}),
  });
}

export interface SessionInfo { authenticated: boolean; username?: string; expiresAt?: number }

export const auth = {
  login: (username: string, password: string) => post('/api/auth/login', { username, password }),
  logout: () => post('/api/auth/logout'),
  session: async (): Promise<SessionInfo> => {
    const res = await fetch(`${API_BASE}/api/auth/session`, { cache: 'no-store', credentials: 'include' });
    return res.ok ? res.json() : { authenticated: false };
  },
};

export const api = {
  stats: (f: Filters) => get<Stats>(`/api/stats?${qs(f)}`),
  events: (f: Filters, limit = 150) => get<ThreatEvent[]>(`/api/events?${qs(f)}&limit=${limit}`),
  event: (id: number) => get<ThreatEvent>(`/api/events/${id}`),
  points: (f: Filters) => get<MapPoint[]>(`/api/points?${qs(f)}`),
  arcs: () => get<Arc[]>('/api/arcs'),
  vulns: () => get<Vuln[]>('/api/vulns?limit=25'),
  feeds: () => get<FeedStatus[]>('/api/feeds'),
};
