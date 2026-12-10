import { redact } from '../config.js';

const RATE_HEADERS = [
  'x-ratelimit-limit', 'x-ratelimit-remaining', 'x-ratelimit-reset',
  'ratelimit-limit', 'ratelimit-remaining', 'ratelimit-reset', 'retry-after',
];

export interface HttpResult<T> {
  data: T;
  status: number;
  ms: number;
  rateLimit: Record<string, string>;
}

export class HttpError extends Error {
  constructor(message: string, public status: number, public rateLimit: Record<string, string> = {}) {
    super(message);
  }
}

export interface RequestOptions {
  timeoutMs?: number;
  /** extra attempts after the first, for network errors, HTTP 429 and 5xx */
  retries?: number;
  parse?: 'json' | 'none';
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function rateLimitOf(res: Response): Record<string, string> {
  const out: Record<string, string> = {};
  for (const h of RATE_HEADERS) {
    const v = res.headers.get(h);
    if (v) out[h] = v;
  }
  return out;
}

/**
 * fetch with a timeout, retries with exponential back-off (honouring Retry-After, capped at 60 s),
 * and error messages that never contain credentials.
 */
export async function request<T = unknown>(url: string, init: RequestInit = {}, opts: RequestOptions = {}): Promise<HttpResult<T>> {
  const { timeoutMs = 60_000, retries = 2, parse = 'json' } = opts;
  const host = new URL(url).host;
  let lastErr: Error = new Error('no attempt made');
  for (let attempt = 0; attempt <= retries; attempt++) {
    const started = performance.now();
    try {
      const res = await fetch(url, {
        ...init,
        headers: { 'User-Agent': 'CyberEarth/1.0 (self-hosted threat observatory)', Accept: 'application/json', ...(init.headers ?? {}) },
        signal: AbortSignal.timeout(timeoutMs),
      });
      const ms = Math.round(performance.now() - started);
      const rateLimit = rateLimitOf(res);
      if (res.ok) {
        const data = (parse === 'json' ? await res.json() : undefined) as T;
        return { data, status: res.status, ms, rateLimit };
      }
      const body = (await res.text().catch(() => '')).replace(/\s+/g, ' ').slice(0, 200);
      lastErr = new HttpError(redact(`HTTP ${res.status} from ${host}${body ? `: ${body}` : ''}`), res.status, rateLimit);
      const retryable = res.status === 429 || res.status >= 500;
      if (!retryable || attempt === retries) throw lastErr;
      const retryAfter = Number(res.headers.get('retry-after'));
      await sleep(Math.min(60_000, Number.isFinite(retryAfter) && retryAfter > 0 ? retryAfter * 1000 : 2000 * 2 ** attempt));
    } catch (err) {
      if (err instanceof HttpError) throw err;
      const e = err as Error & { cause?: { code?: string } };
      const reason = e.name === 'TimeoutError' ? `timed out after ${timeoutMs / 1000}s` : e.cause?.code ?? e.message;
      lastErr = new Error(redact(`Network error contacting ${host}: ${reason}`));
      if (attempt === retries) throw lastErr;
      await sleep(2000 * 2 ** attempt);
    }
  }
  throw lastErr;
}

export async function getJson<T = unknown>(url: string, init: RequestInit = {}, timeoutMs = 60_000): Promise<T> {
  return (await request<T>(url, init, { timeoutMs })).data;
}
