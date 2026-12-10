'use client';

import { useCallback, useEffect, useRef, useState } from 'react';
import { io } from 'socket.io-client';
import GlobeView, { pingFor, type Ping } from './GlobeView';
import Logo from './Logo';
import { DetailDrawer, FeedHealth, KevTicker, LiveFeed, StatsPanel } from './Panels';
import { API_BASE, AuthError, api, auth, redirectToLogin, type Arc, type FeedStatus, type Filters, type MapPoint, type Stats, type ThreatEvent, type Vuln } from '@/lib/api';
import { FEED_LABEL, TYPE_META, countryName, flag } from '@/lib/format';

const WINDOWS = [['1h', 'Last hour'], ['24h', '24 hours'], ['7d', '7 days'], ['30d', '30 days']] as const;
const EVENT_FEEDS = ['threatfox', 'urlhaus', 'feodo', 'abuseipdb', 'otx'];

function Select({ value, onChange, children, label }: { value: string; onChange: (v: string) => void; children: React.ReactNode; label: string }) {
  return (
    <select aria-label={label} value={value} onChange={(e) => onChange(e.target.value)}
      className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-xs text-slate-200 outline-none focus:border-sky-500">
      {children}
    </select>
  );
}

export default function Dashboard() {
  const [filters, setFilters] = useState<Filters>({ window: '24h', feed: '', type: '', country: '' });
  const [stats, setStats] = useState<Stats | null>(null);
  const [events, setEvents] = useState<ThreatEvent[]>([]);
  const [points, setPoints] = useState<MapPoint[]>([]);
  const [arcs, setArcs] = useState<Arc[]>([]);
  const [vulns, setVulns] = useState<Vuln[]>([]);
  const [feeds, setFeeds] = useState<FeedStatus[]>([]);
  const [pings, setPings] = useState<Ping[]>([]);
  const [selected, setSelected] = useState<ThreatEvent | null>(null);
  const [paused, setPaused] = useState(false);
  const [liveCount, setLiveCount] = useState(0);
  const [connected, setConnected] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [username, setUsername] = useState<string | null>(null);
  const [signingOut, setSigningOut] = useState(false);

  // Latest values for the socket and timer callbacks, kept in sync after each render.
  const filtersRef = useRef(filters);
  const pausedRef = useRef(paused);
  useEffect(() => { filtersRef.current = filters; pausedRef.current = paused; }, [filters, paused]);

  const loadFiltered = useCallback(async (f: Filters) => {
    try {
      const [s, e, p] = await Promise.all([api.stats(f), api.events(f), api.points(f)]);
      setStats(s); setEvents(e); setPoints(p); setError(null);
    } catch (err) {
      if (err instanceof AuthError) return; // on the way to the sign-in page
      setError(`Cannot reach the CyberEarth API (${(err as Error).message})`);
    }
  }, []);

  const loadGlobal = useCallback(async () => {
    try {
      const [a, v, fs] = await Promise.all([api.arcs(), api.vulns(), api.feeds()]);
      setArcs(a); setVulns(v); setFeeds(fs);
    } catch { /* reported by loadFiltered */ }
  }, []);

  // initial load + refresh every 60 s; reload when filters change
  // Fetching from the API is synchronising with an external system, which is what effects are for;
  // the state updates happen after the network round-trip, not synchronously.
  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect
    void loadFiltered(filters);
    const t = setInterval(() => void loadFiltered(filtersRef.current), 60_000);
    return () => clearInterval(t);
  }, [filters, loadFiltered]);

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect
    void loadGlobal();
    const t = setInterval(() => void loadGlobal(), 30_000);
    return () => clearInterval(t);
  }, [loadGlobal]);

  // who is signed in (the server already refused this page without a session)
  useEffect(() => {
    let alive = true;
    void auth.session().then((s) => {
      if (!alive) return;
      if (s.authenticated) setUsername(s.username ?? null); else redirectToLogin('expired');
    });
    return () => { alive = false; };
  }, []);

  const signOut = async () => {
    setSigningOut(true);
    try { await auth.logout(); } finally { window.location.replace('/login?reason=signedout'); }
  };

  // live stream (the server only accepts the connection with a valid session cookie)
  useEffect(() => {
    const socket = io(API_BASE || undefined, { transports: ['websocket', 'polling'], withCredentials: true });
    socket.on('connect', () => setConnected(true));
    socket.on('disconnect', () => setConnected(false));
    socket.on('auth_expired', () => redirectToLogin('expired'));
    socket.on('connect_error', () => {
      void auth.session().then((s) => { if (!s.authenticated) redirectToLogin('expired'); });
    });
    socket.on('events', (incoming: ThreatEvent[]) => {
      const f = filtersRef.current;
      const match = incoming.filter((e) =>
        (!f.feed || e.source_feed === f.feed) && (!f.type || e.threat_type === f.type) && (!f.country || e.src_country === f.country));
      if (!match.length) return;
      setLiveCount((n) => n + match.length);
      const newPings = match.map(pingFor).filter((p): p is Ping => !!p).slice(0, 20);
      setPings((ps) => [...ps, ...newPings].slice(-40));
      if (!pausedRef.current) setEvents((es) => [...match, ...es].slice(0, 300));
    });
    return () => { socket.disconnect(); };
  }, []);

  // expire pings after 4 s
  useEffect(() => {
    const t = setInterval(() => setPings((ps) => ps.filter((p) => Date.now() - p.born < 4000)), 1000);
    return () => clearInterval(t);
  }, []);

  const set = (k: keyof Filters) => (v: string) => setFilters((f) => ({ ...f, [k]: v }));

  const openEvent = async (e: ThreatEvent) => {
    setSelected(e);
    try { setSelected(await api.event(e.id)); } catch { /* keep list version */ }
  };

  return (
    <div className="flex h-screen flex-col overflow-hidden bg-[#030712] text-slate-200">
      {/* top bar */}
      <header className="z-20 flex flex-wrap items-center gap-3 border-b border-slate-800 bg-slate-950/90 px-4 py-2">
        <div className="flex items-center gap-2">
          <Logo className="h-7 w-7" />
          <div>
            <h1 className="text-sm font-bold tracking-wide text-white">CyberEarth</h1>
            <p className="text-[10px] text-slate-500">Global Cyber Threat Observatory</p>
          </div>
          <span className={`ml-2 flex items-center gap-1 rounded-full px-2 py-0.5 text-[10px] ${connected ? 'bg-emerald-500/15 text-emerald-400' : 'bg-slate-700/40 text-slate-400'}`}>
            <span className={`h-1.5 w-1.5 rounded-full ${connected ? 'animate-pulse bg-emerald-400' : 'bg-slate-500'}`} />
            {connected ? 'LIVE' : 'OFFLINE'}
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Select label="Time window" value={filters.window} onChange={set('window')}>
            {WINDOWS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
          </Select>
          <Select label="Feed" value={filters.feed} onChange={set('feed')}>
            <option value="">All feeds</option>
            {EVENT_FEEDS.filter((f) => !feeds.length || feeds.some((x) => x.id === f)).map((f) => <option key={f} value={f}>{FEED_LABEL[f]}</option>)}
          </Select>
          <Select label="Threat type" value={filters.type} onChange={set('type')}>
            <option value="">All threat types</option>
            {Object.entries(TYPE_META).map(([k, m]) => <option key={k} value={k}>{m.label}</option>)}
          </Select>
          {filters.country && (
            <button onClick={() => set('country')('')} className="rounded-full border border-sky-600 bg-sky-500/10 px-2 py-0.5 text-xs text-sky-300">
              {flag(filters.country)} {countryName(filters.country)} ✕
            </button>
          )}
        </div>
        <div className="ml-auto flex items-center gap-3">
          <FeedHealth feeds={feeds} />
          <div className="flex items-center gap-2 border-l border-slate-800 pl-3">
            {username && (
              <span className="hidden items-center gap-1.5 text-[11px] text-slate-400 sm:flex" title="Signed in">
                <svg viewBox="0 0 16 16" className="h-3.5 w-3.5" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden>
                  <circle cx="8" cy="5.5" r="2.75" /><path d="M2.5 14c.8-2.6 2.9-4 5.5-4s4.7 1.4 5.5 4" strokeLinecap="round" />
                </svg>
                {username}
              </span>
            )}
            <button onClick={signOut} disabled={signingOut}
              className="rounded border border-slate-700 px-2 py-1 text-[11px] text-slate-300 transition hover:border-rose-500/60 hover:bg-rose-500/10 hover:text-rose-200 disabled:opacity-50">
              {signingOut ? 'Signing out…' : 'Sign out'}
            </button>
          </div>
        </div>
      </header>

      {error && <div className="z-20 bg-rose-600/90 px-4 py-1 text-xs text-white">{error}</div>}

      {/* main area */}
      <main className="relative flex min-h-0 flex-1">
        <div className="absolute inset-0"><GlobeView points={points} arcs={arcs} pings={pings}
          onPointClick={(p) => p.country && set('country')(p.country)} /></div>

        <div className="pointer-events-none relative z-10 flex w-full justify-between gap-3 p-3">
          <div className="pointer-events-auto w-[280px] shrink-0 overflow-y-auto"><StatsPanel stats={stats} liveCount={liveCount} /></div>
          <div className="pointer-events-auto relative w-[340px] shrink-0">
            <LiveFeed events={events} paused={paused} onTogglePause={() => setPaused((p) => !p)} onSelect={openEvent} />
          </div>
        </div>

        <DetailDrawer event={selected} onClose={() => setSelected(null)} />

        {/* legend */}
        <div className="pointer-events-none absolute bottom-3 left-1/2 z-10 flex -translate-x-1/2 gap-3 rounded-full border border-slate-800 bg-slate-950/80 px-3 py-1 text-[10px] text-slate-300">
          {Object.entries(TYPE_META).map(([k, m]) => (
            <span key={k} className="flex items-center gap-1"><span className="h-2 w-2 rounded-full" style={{ background: m.color }} />{m.label}</span>
          ))}
          <span className="flex items-center gap-1"><span className="h-0.5 w-4 bg-gradient-to-r from-cyan-400 to-rose-500" />Attack arc</span>
        </div>
      </main>

      <KevTicker vulns={vulns} />
      <footer className="border-t border-slate-900 bg-black px-4 py-1 text-[10px] text-slate-500">
        Data: Cloudflare Radar (CC BY-NC 4.0) · abuse.ch ThreatFox, URLhaus, Feodo Tracker · AbuseIPDB · LevelBlue OTX · CISA KEV.
        This product includes GeoLite2 data created by MaxMind, available from <a className="underline" href="https://www.maxmind.com" target="_blank" rel="noopener noreferrer">maxmind.com</a>.
        Indicators are shown defanged; CyberEarth never connects to them.
      </footer>
    </div>
  );
}
