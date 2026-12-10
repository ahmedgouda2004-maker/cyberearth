import fs from 'node:fs';
import path from 'node:path';
import { pipeline } from 'node:stream/promises';
import { Readable } from 'node:stream';
import maxmind, { type AsnResponse, type CityResponse, type Reader } from 'maxmind';
import * as tar from 'tar';
import { config } from '../config.js';
import { centroid } from './centroids.js';

export interface GeoResult {
  country: string | null;
  lat: number | null;
  lon: number | null;
  asn: number | null;
  org: string | null;
}

let city: Reader<CityResponse> | null = null;
let asn: Reader<AsnResponse> | null = null;

const file = (edition: string) => path.join(config.geoDir, `${edition}.mmdb`);
const EDITIONS = ['GeoLite2-City', 'GeoLite2-ASN'] as const;
const WEEK = 7 * 24 * 3600 * 1000;

export const geoStatus = () => ({ city: !!city, asn: !!asn });

/** Download (or refresh weekly) the GeoLite2 databases, then open them. */
export async function initGeo(force = false): Promise<void> {
  fs.mkdirSync(config.geoDir, { recursive: true });
  const { maxmindAccount, maxmindLicense } = config.keys;
  if (maxmindAccount && maxmindLicense) {
    for (const edition of EDITIONS) {
      const f = file(edition);
      const stale = !fs.existsSync(f) || Date.now() - fs.statSync(f).mtimeMs > WEEK;
      if (!force && !stale) continue;
      try {
        await download(edition, maxmindAccount, maxmindLicense);
        console.log(`[geo] downloaded ${edition}`);
      } catch (err) {
        console.warn(`[geo] could not download ${edition}: ${(err as Error).message}`);
      }
    }
  }
  if (fs.existsSync(file('GeoLite2-City'))) city = await maxmind.open<CityResponse>(file('GeoLite2-City'));
  if (fs.existsSync(file('GeoLite2-ASN'))) asn = await maxmind.open<AsnResponse>(file('GeoLite2-ASN'));
  if (!city) console.warn('[geo] GeoLite2 not installed: IPs fall back to country centroids where the feed gives a country');
}

async function download(edition: string, account: string, license: string) {
  const url = `https://download.maxmind.com/geoip/databases/${edition}/download?suffix=tar.gz`;
  const auth = Buffer.from(`${account}:${license}`).toString('base64');
  const res = await fetch(url, { headers: { Authorization: `Basic ${auth}` } });
  if (!res.ok || !res.body) throw new Error(`HTTP ${res.status}`);
  const tmp = path.join(config.geoDir, `${edition}.tar.gz`);
  await pipeline(Readable.fromWeb(res.body as never), fs.createWriteStream(tmp));
  await tar.x({ file: tmp, cwd: config.geoDir, strip: 1, filter: (p) => p.endsWith('.mmdb') });
  fs.rmSync(tmp, { force: true });
  fs.utimesSync(file(edition), new Date(), new Date());
}

const IPV4 = /^(\d{1,3}\.){3}\d{1,3}$/;
export const isIp = (s: string | null | undefined) => !!s && (IPV4.test(s) || s.includes(':'));

/** Locate an IP; fall back to the feed-supplied country's centroid. */
export function locate(ip: string | null | undefined, fallbackCountry?: string | null): GeoResult {
  const out: GeoResult = { country: fallbackCountry ?? null, lat: null, lon: null, asn: null, org: null };
  if (ip && isIp(ip)) {
    try {
      const c = city?.get(ip);
      if (c) {
        out.country = c.country?.iso_code ?? c.registered_country?.iso_code ?? out.country;
        out.lat = c.location?.latitude ?? null;
        out.lon = c.location?.longitude ?? null;
      }
      const a = asn?.get(ip);
      if (a) {
        out.asn = a.autonomous_system_number ?? null;
        out.org = a.autonomous_system_organization ?? null;
      }
    } catch {
      /* invalid IP: keep fallback */
    }
  }
  if ((out.lat === null || out.lon === null) && out.country) {
    const c = centroid(out.country);
    if (c) [out.lat, out.lon] = c;
  }
  return out;
}
