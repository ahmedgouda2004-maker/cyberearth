'use client';

import { Area, AreaChart, ResponsiveContainer, Tooltip, XAxis } from 'recharts';
import type { FeedStatus, KeyCount, Stats, ThreatEvent, Vuln } from '@/lib/api';
import { FEED_LABEL, TYPE_META, countryName, defang, flag, fmt, timeAgo } from '@/lib/format';

export function Card({ title, children, right }: { title: string; children: React.ReactNode; right?: React.ReactNode }) {
  return (
    <section className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 backdrop-blur">
      <header className="mb-2 flex items-center justify-between">
        <h2 className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">{title}</h2>
        {right}
      </header>
      {children}
    </section>
  );
}

function Bars({ rows, color, label, suffix = '' }: { rows: KeyCount[]; color: (k: string) => string; label: (k: string) => React.ReactNode; suffix?: string }) {
  const max = Math.max(1, ...rows.map((r) => r.n));
  if (!rows.length) return <p className="text-xs text-slate-500">No data yet</p>;
  return (
    <ul className="space-y-1.5">
      {rows.map((r) => (
        <li key={r.key} className="text-xs">
          <div className="flex justify-between gap-2 text-slate-300">
            <span className="truncate">{label(r.key)}</span>
            <span className="tabular-nums text-slate-400">{fmt(r.n)}{suffix}</span>
          </div>
          <div className="mt-0.5 h-1 rounded bg-slate-800">
            <div className="h-1 rounded" style={{ width: `${(r.n / max) * 100}%`, background: color(r.key) }} />
          </div>
        </li>
      ))}
    </ul>
  );
}

export function StatsPanel({ stats, liveCount }: { stats: Stats | null; liveCount: number }) {
  // hourly buckets look like 2026-12-09T14, daily ones like 2026-12-09
  const trend = (stats?.trend ?? []).map((d) => ({ t: d.t.length > 10 ? `${d.t.slice(5, 10)} ${d.t.slice(11, 13)}:00 UTC` : d.t.slice(5), n: d.n }));
  return (
    <div className="flex flex-col gap-3">
      <Card title="Events in window">
        <div className="text-3xl font-semibold tabular-nums text-white">{fmt(stats?.total ?? 0)}</div>
        <div className="text-xs text-emerald-400">+{fmt(liveCount)} live since page opened</div>
        <div className="mt-2 h-16">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={trend} margin={{ top: 4, right: 0, bottom: 0, left: 0 }}>
              <defs>
                <linearGradient id="tr" x1="0" x2="0" y1="0" y2="1">
                  <stop offset="0%" stopColor="#f43f5e" stopOpacity={0.6} />
                  <stop offset="100%" stopColor="#f43f5e" stopOpacity={0} />
                </linearGradient>
              </defs>
              <XAxis dataKey="t" hide />
              <Tooltip contentStyle={{ background: '#0b1220', border: '1px solid #334155', fontSize: 12 }} labelStyle={{ color: '#94a3b8' }} />
              <Area type="monotone" dataKey="n" name="events" stroke="#f43f5e" fill="url(#tr)" strokeWidth={1.5} isAnimationActive={false} />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      </Card>
      <Card title="Threat types">
        <Bars rows={stats?.byType ?? []} color={(k) => TYPE_META[k as keyof typeof TYPE_META]?.color ?? '#64748b'}
          label={(k) => TYPE_META[k as keyof typeof TYPE_META]?.label ?? k} />
      </Card>
      <Card title="Top source countries">
        <Bars rows={stats?.topSources ?? []} color={() => '#f43f5e'} label={(k) => `${flag(k)} ${countryName(k)}`} />
      </Card>
      <Card title="Top targeted countries" right={<span className="text-[10px] text-slate-500">Cloudflare L7, 24 h</span>}>
        <Bars rows={stats?.topTargets ?? []} color={() => '#22d3ee'} label={(k) => `${flag(k)} ${countryName(k)}`} suffix="%" />
        <p className="mt-2 text-[10px] leading-snug text-slate-500">
          Share of application-layer attacks Cloudflare saw. Target = billing country of the attacked customer.
        </p>
      </Card>
      <Card title="Top malware families">
        <Bars rows={stats?.topFamilies ?? []} color={() => '#f59e0b'} label={(k) => k} />
      </Card>
    </div>
  );
}

export function LiveFeed({ events, paused, onTogglePause, onSelect }: {
  events: ThreatEvent[]; paused: boolean; onTogglePause: () => void; onSelect: (e: ThreatEvent) => void;
}) {
  return (
    <Card title="Live feed" right={
      <button onClick={onTogglePause} className="rounded border border-slate-700 px-2 py-0.5 text-[11px] text-slate-300 hover:bg-slate-800">
        {paused ? '▶ Resume' : '❚❚ Pause'}
      </button>}>
      <ul className="max-h-[calc(100vh-190px)] space-y-1 overflow-y-auto pr-1">
        {events.length === 0 && <li className="text-xs text-slate-500">Waiting for events…</li>}
        {events.map((e) => (
          <li key={e.id}>
            <button onClick={() => onSelect(e)} className="w-full rounded border border-transparent px-2 py-1.5 text-left hover:border-slate-700 hover:bg-slate-900">
              <div className="flex items-center gap-2 text-[11px]">
                <span className="h-2 w-2 shrink-0 rounded-full" style={{ background: TYPE_META[e.threat_type]?.color }} />
                <span className="font-medium text-slate-200">{TYPE_META[e.threat_type]?.label}</span>
                <span className="text-slate-500">{FEED_LABEL[e.source_feed] ?? e.source_feed}</span>
                <span className="ml-auto text-slate-500">{timeAgo(e.observed_at)}</span>
              </div>
              <div className="mt-0.5 truncate font-mono text-[11px] text-slate-400">
                {flag(e.src_country)} {e.indicator_type === 'ip' ? e.indicator : defang(e.indicator)}
                {e.malware_family ? <span className="text-amber-400"> · {e.malware_family}</span> : null}
              </div>
            </button>
          </li>
        ))}
      </ul>
    </Card>
  );
}

export function DetailDrawer({ event, onClose }: { event: ThreatEvent | null; onClose: () => void }) {
  if (!event) return null;
  const rows: [string, React.ReactNode][] = [
    ['Indicator', <span key="i" className="break-all font-mono">{event.indicator_type === 'ip' ? event.indicator : defang(event.indicator)}</span>],
    ['Type', TYPE_META[event.threat_type]?.label ?? event.threat_type],
    ['Indicator type', event.indicator_type.toUpperCase()],
    ['Malware family', event.malware_family ?? '—'],
    ['Confidence', event.confidence != null ? `${event.confidence}%` : '—'],
    ['Country', `${flag(event.src_country)} ${countryName(event.src_country)}`],
    ['ASN', event.src_asn ? `AS${event.src_asn}` : '—'],
    ['Organisation', event.src_org ?? '—'],
    ['Observed', new Date(event.observed_at).toUTCString()],
    ['Source feed', FEED_LABEL[event.source_feed] ?? event.source_feed],
  ];
  return (
    <aside className="absolute right-3 top-3 z-30 w-[360px] max-w-[calc(100%-24px)] rounded-lg border border-slate-700 bg-slate-950/95 p-4 shadow-2xl">
      <div className="mb-3 flex items-center justify-between">
        <h3 className="text-sm font-semibold text-white">Event #{event.id}</h3>
        <button onClick={onClose} className="text-slate-400 hover:text-white" aria-label="Close">✕</button>
      </div>
      <dl className="space-y-1.5 text-xs">
        {rows.map(([k, val]) => (
          <div key={k} className="grid grid-cols-[110px_1fr] gap-2">
            <dt className="text-slate-500">{k}</dt>
            <dd className="text-slate-200">{val}</dd>
          </div>
        ))}
      </dl>
      {event.reference && (
        <a href={event.reference} target="_blank" rel="noopener noreferrer"
          className="mt-3 inline-block rounded border border-slate-700 px-2 py-1 text-xs text-sky-400 hover:bg-slate-900">
          Open source record ↗
        </a>
      )}
    </aside>
  );
}

export function FeedHealth({ feeds }: { feeds: FeedStatus[] }) {
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      {feeds.map((f) => {
        const ok = f.enabled === 1 && !f.last_error && f.last_success_at;
        const noKey = f.enabled === 0;
        const color = ok ? 'bg-emerald-500' : noKey ? 'bg-slate-500' : f.last_error ? 'bg-rose-500' : 'bg-amber-400';
        const title = noKey ? `${f.label}: waiting for ${f.keyEnv}` : f.last_error ? `${f.label}: ${f.last_error}`
          : f.last_success_at ? `${f.label}: live, last update ${timeAgo(f.last_success_at)}` : `${f.label}: starting`;
        return (
          <span key={f.id} title={title} className="flex items-center gap-1 rounded-full border border-slate-800 bg-slate-900/80 px-2 py-0.5 text-[10px] text-slate-300">
            <span className={`h-1.5 w-1.5 rounded-full ${color}`} />{FEED_LABEL[f.id] ?? f.label}
          </span>
        );
      })}
    </div>
  );
}

export function KevTicker({ vulns }: { vulns: Vuln[] }) {
  if (!vulns.length) return null;
  const items = [...vulns, ...vulns];
  return (
    <div className="relative flex h-8 items-center overflow-hidden border-t border-slate-800 bg-slate-950/90 text-xs">
      <span className="z-10 shrink-0 bg-rose-600 px-3 py-2 font-semibold text-white">EXPLOITED NOW · CISA KEV</span>
      <div className="ticker flex shrink-0 gap-8 whitespace-nowrap pl-6">
        {items.map((v, i) => (
          <a key={`${v.cve_id}-${i}`} href={`https://nvd.nist.gov/vuln/detail/${v.cve_id}`} target="_blank" rel="noopener noreferrer" className="text-slate-300 hover:text-white">
            <span className="font-mono text-amber-400">{v.cve_id}</span> {v.vendor} {v.product}
            <span className="text-slate-500"> · added {v.date_added}</span>
            {v.known_ransomware_use === 'Known' && <span className="text-rose-400"> · ransomware</span>}
          </a>
        ))}
      </div>
    </div>
  );
}
