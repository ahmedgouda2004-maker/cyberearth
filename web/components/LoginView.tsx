'use client';

import { useEffect, useRef, useState, type FormEvent } from 'react';
import Logo from './Logo';
import { auth } from '@/lib/api';

/** Only same-site paths are allowed as the post-login destination (no open redirect). */
function nextPath(): string {
  const n = new URLSearchParams(window.location.search).get('next') ?? '/';
  return n.startsWith('/') && !n.startsWith('//') && !n.startsWith('/\\') && !n.startsWith('/login') ? n : '/';
}

/* ---------- animated background globe: dots on a rotating sphere + attack arcs (Canvas 2D) ---------- */

function GlobeBackdrop() {
  const ref = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const canvas = ref.current;
    const ctx = canvas?.getContext('2d');
    if (!canvas || !ctx) return;
    const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    // Fibonacci sphere: evenly spread points
    const N = 900;
    const pts = Array.from({ length: N }, (_, i) => {
      const y = 1 - (i / (N - 1)) * 2;
      const r = Math.sqrt(1 - y * y);
      const th = Math.PI * (3 - Math.sqrt(5)) * i;
      return [Math.cos(th) * r, y, Math.sin(th) * r] as const;
    });
    type Arc = { a: number; b: number; born: number; life: number };
    const arcs: Arc[] = [];
    const newArc = (t: number): Arc => ({ a: (Math.random() * N) | 0, b: (Math.random() * N) | 0, born: t, life: 2600 + Math.random() * 2200 });

    let w = 0, h = 0, dpr = 1, raf = 0, rot = 0, last = performance.now();
    const resize = () => {
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      w = canvas.clientWidth; h = canvas.clientHeight;
      canvas.width = w * dpr; canvas.height = h * dpr;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };
    resize();
    const ro = new ResizeObserver(resize);
    ro.observe(canvas);

    const tilt = 0.38;
    const project = (p: readonly [number, number, number], R: number, cx: number, cy: number) => {
      const x1 = p[0] * Math.cos(rot) - p[2] * Math.sin(rot);
      const z1 = p[0] * Math.sin(rot) + p[2] * Math.cos(rot);
      const y2 = p[1] * Math.cos(tilt) - z1 * Math.sin(tilt);
      const z2 = p[1] * Math.sin(tilt) + z1 * Math.cos(tilt);
      return { x: cx + x1 * R, y: cy + y2 * R, z: z2 };
    };
    // point on the great circle between two unit vectors, lifted off the surface
    const slerp = (p: readonly number[], q: readonly number[], t: number) => {
      const dot = Math.max(-1, Math.min(1, p[0] * q[0] + p[1] * q[1] + p[2] * q[2]));
      const om = Math.acos(dot) || 1e-6;
      const s0 = Math.sin((1 - t) * om) / Math.sin(om), s1 = Math.sin(t * om) / Math.sin(om);
      const lift = 1 + Math.sin(Math.PI * t) * 0.18 * om;
      return [(p[0] * s0 + q[0] * s1) * lift, (p[1] * s0 + q[1] * s1) * lift, (p[2] * s0 + q[2] * s1) * lift] as const;
    };

    const frame = (now: number) => {
      const dt = Math.min(64, now - last); last = now;
      rot += dt * 0.00009;
      const wide = w >= 1024;
      const R = Math.min(w, h) * (wide ? 0.42 : 0.46);
      const cx = wide ? w * 0.36 : w / 2, cy = wide ? h / 2 : h * 0.42;
      ctx.clearRect(0, 0, w, h);

      // atmosphere glow
      const g = ctx.createRadialGradient(cx, cy, R * 0.7, cx, cy, R * 1.35);
      g.addColorStop(0, 'rgba(34,211,238,0.10)'); g.addColorStop(1, 'rgba(34,211,238,0)');
      ctx.fillStyle = g; ctx.beginPath(); ctx.arc(cx, cy, R * 1.35, 0, Math.PI * 2); ctx.fill();

      for (const p of pts) {
        const s = project(p, R, cx, cy);
        if (s.z < -0.15) continue;
        const a = 0.12 + 0.55 * Math.max(0, s.z);
        ctx.fillStyle = `rgba(56,189,248,${a.toFixed(3)})`;
        ctx.fillRect(s.x, s.y, 1.6, 1.6);
      }

      if (!reduced) {
        while (arcs.length < 7) arcs.push(newArc(now - Math.random() * 1500));
        for (let i = arcs.length - 1; i >= 0; i--) {
          const arc = arcs[i];
          const t = (now - arc.born) / arc.life;
          if (t >= 1) { arcs.splice(i, 1); continue; }
          const head = Math.min(1, t * 1.6), tail = Math.max(0, t * 1.6 - 0.45);
          ctx.beginPath();
          let started = false, visible = false;
          for (let k = 0; k <= 24; k++) {
            const u = tail + ((head - tail) * k) / 24;
            const s = project(slerp(pts[arc.a], pts[arc.b], u), R, cx, cy);
            if (s.z > -0.05) visible = true;
            if (!started) { ctx.moveTo(s.x, s.y); started = true; } else ctx.lineTo(s.x, s.y);
          }
          if (!visible) continue;
          const fade = t < 0.8 ? 1 : (1 - t) / 0.2;
          ctx.strokeStyle = `rgba(244,63,94,${(0.75 * fade).toFixed(3)})`;
          ctx.lineWidth = 1.3;
          ctx.stroke();
          if (head < 1) {
            const s = project(slerp(pts[arc.a], pts[arc.b], head), R, cx, cy);
            ctx.fillStyle = `rgba(251,113,133,${fade.toFixed(3)})`;
            ctx.beginPath(); ctx.arc(s.x, s.y, 2.2, 0, Math.PI * 2); ctx.fill();
          }
        }
      }
      if (!reduced) raf = requestAnimationFrame(frame);
    };
    raf = requestAnimationFrame(frame);

    const onVis = () => {
      cancelAnimationFrame(raf);
      if (!document.hidden && !reduced) { last = performance.now(); raf = requestAnimationFrame(frame); }
    };
    document.addEventListener('visibilitychange', onVis);
    return () => { cancelAnimationFrame(raf); ro.disconnect(); document.removeEventListener('visibilitychange', onVis); };
  }, []);

  return <canvas ref={ref} className="absolute inset-0 h-full w-full" aria-hidden />;
}

/* ---------- sign-in form ---------- */

const Eye = ({ open }: { open: boolean }) => (
  <svg viewBox="0 0 24 24" className="h-4 w-4" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden>
    <path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12Z" />
    <circle cx="12" cy="12" r="3" />
    {!open && <path d="M4 4l16 16" />}
  </svg>
);

export default function LoginView() {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [show, setShow] = useState(false);
  const [busy, setBusy] = useState(false);
  const [checking, setChecking] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [retryIn, setRetryIn] = useState(0);
  const [capsLock, setCapsLock] = useState(false);
  const passRef = useRef<HTMLInputElement>(null);

  // Already signed in? Go straight to the dashboard. Otherwise explain why we are here.
  useEffect(() => {
    const reason = new URLSearchParams(window.location.search).get('reason');
    let alive = true;
    void auth.session().then((s) => {
      if (!alive) return;
      if (s.authenticated) { window.location.replace(nextPath()); return; }
      setChecking(false);
      if (reason === 'expired') setNotice('Your session has ended. Please sign in again.');
      else if (reason === 'signedout') setNotice('You have been signed out.');
    });
    return () => { alive = false; };
  }, []);

  // countdown while sign-in is temporarily blocked
  useEffect(() => {
    if (retryIn <= 0) return;
    const t = setTimeout(() => setRetryIn((s) => s - 1), 1000);
    return () => clearTimeout(t);
  }, [retryIn]);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (busy || retryIn > 0) return;
    if (!username.trim() || !password) { setError('Enter your username and password.'); return; }
    setBusy(true); setError(null); setNotice(null);
    try {
      const res = await auth.login(username.trim(), password);
      if (res.ok) { window.location.replace(nextPath()); return; }
      const body = await res.json().catch(() => ({})) as { error?: string; retryAfterSeconds?: number };
      if (res.status === 429 && body.retryAfterSeconds) setRetryIn(body.retryAfterSeconds);
      setError(res.status === 401 ? 'Invalid username or password.' : (body.error ?? 'Sign-in failed. Please try again.'));
      setPassword('');
      passRef.current?.focus();
    } catch {
      setError('Cannot reach the CyberEarth server. Check your connection and try again.');
    } finally {
      setBusy(false);
    }
  };

  const blocked = retryIn > 0;
  const mins = Math.floor(retryIn / 60), secs = String(retryIn % 60).padStart(2, '0');

  return (
    <div className="relative min-h-screen overflow-hidden bg-[#030712] text-slate-200">
      {/* backdrop */}
      <div className="pointer-events-none absolute inset-0">
        <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_top_left,rgba(14,116,144,0.20),transparent_55%),radial-gradient(ellipse_at_bottom_right,rgba(190,18,60,0.14),transparent_55%)]" />
        <div className="absolute inset-0 opacity-[0.07] [background-image:linear-gradient(rgba(148,163,184,0.6)_1px,transparent_1px),linear-gradient(90deg,rgba(148,163,184,0.6)_1px,transparent_1px)] [background-size:44px_44px]" />
        <GlobeBackdrop />
      </div>

      <div className="relative z-10 mx-auto flex min-h-screen w-full max-w-6xl flex-col px-5 py-6 sm:px-8">
        <header className="flex items-center gap-3">
          <Logo className="h-9 w-9" />
          <div>
            <p className="text-sm font-bold tracking-wide text-white">CyberEarth</p>
            <p className="text-[11px] text-slate-400">Global Cyber Threat Observatory</p>
          </div>
        </header>

        <main className="flex flex-1 items-center justify-center py-10 lg:justify-end">
          <div className="hidden max-w-md flex-1 pr-10 lg:block">
            {/* left column stays over the globe on wide screens */}
          </div>

          <section className="ce-rise w-full max-w-sm">
            <div className="rounded-2xl border border-slate-700/60 bg-slate-950/70 p-7 shadow-[0_0_60px_-15px_rgba(34,211,238,0.35)] backdrop-blur-xl sm:p-8">
              <div className="mb-6">
                <p className="mb-2 inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[10px] font-medium uppercase tracking-wider text-emerald-300">
                  <svg viewBox="0 0 16 16" className="h-3 w-3" fill="none" stroke="currentColor" strokeWidth="1.6" aria-hidden><rect x="3" y="7" width="10" height="7" rx="1.5" /><path d="M5.5 7V5a2.5 2.5 0 0 1 5 0v2" /></svg>
                  Secure access
                </p>
                <h1 className="text-xl font-semibold text-white">Sign in to CyberEarth</h1>
                <p className="mt-1 text-xs text-slate-400">Live threat intelligence for authorized users.</p>
              </div>

              {notice && !error && (
                <div role="status" className="mb-4 rounded-lg border border-sky-500/30 bg-sky-500/10 px-3 py-2 text-xs text-sky-200">{notice}</div>
              )}
              {error && (
                <div role="alert" className="ce-shake mb-4 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
                  {error}
                  {blocked && <span className="mt-1 block text-rose-300/80">Try again in {mins}:{secs}</span>}
                </div>
              )}

              {/* method=post: even a submit before the script loads never puts the password in the URL */}
              <form onSubmit={submit} method="post" noValidate className="space-y-4">
                <label className="block">
                  <span className="mb-1.5 block text-xs font-medium text-slate-300">Username</span>
                  <input
                    name="username" autoComplete="username" autoCapitalize="none" spellCheck={false} autoFocus
                    value={username} onChange={(e) => setUsername(e.target.value)} disabled={busy || checking}
                    className="w-full rounded-lg border border-slate-700 bg-slate-900/80 px-3 py-2.5 text-sm text-white outline-none transition placeholder:text-slate-500 focus:border-cyan-400 focus:ring-2 focus:ring-cyan-400/25 disabled:opacity-60"
                    placeholder="Enter your username" maxLength={64}
                  />
                </label>

                <label className="block">
                  <span className="mb-1.5 block text-xs font-medium text-slate-300">Password</span>
                  <div className="relative">
                    <input
                      ref={passRef} name="password" type={show ? 'text' : 'password'} autoComplete="current-password"
                      value={password} onChange={(e) => setPassword(e.target.value)} disabled={busy || checking}
                      onKeyUp={(e) => setCapsLock(e.getModifierState('CapsLock'))}
                      className="w-full rounded-lg border border-slate-700 bg-slate-900/80 py-2.5 pl-3 pr-10 text-sm text-white outline-none transition placeholder:text-slate-500 focus:border-cyan-400 focus:ring-2 focus:ring-cyan-400/25 disabled:opacity-60"
                      placeholder="Enter your password" maxLength={256}
                    />
                    <button type="button" onClick={() => setShow((v) => !v)}
                      aria-label={show ? 'Hide password' : 'Show password'} aria-pressed={show}
                      className="absolute inset-y-0 right-0 flex w-10 items-center justify-center rounded-r-lg text-slate-400 transition hover:text-cyan-300 focus-visible:text-cyan-300 focus-visible:outline-none">
                      <Eye open={show} />
                    </button>
                  </div>
                  {capsLock && <span className="mt-1 block text-[11px] text-amber-300">Caps Lock is on</span>}
                </label>

                <button type="submit" disabled={busy || checking || blocked}
                  className="group relative flex w-full items-center justify-center gap-2 overflow-hidden rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 px-4 py-2.5 text-sm font-semibold text-white shadow-lg shadow-cyan-900/30 transition hover:from-cyan-400 hover:to-blue-500 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300 disabled:cursor-not-allowed disabled:opacity-60">
                  {busy && <span className="h-4 w-4 animate-spin rounded-full border-2 border-white/30 border-t-white" aria-hidden />}
                  {busy ? 'Verifying…' : checking ? 'Checking session…' : blocked ? 'Temporarily locked' : 'Sign in'}
                </button>
              </form>

              <p className="mt-6 flex items-center gap-1.5 border-t border-slate-800 pt-4 text-[11px] text-slate-500">
                <svg viewBox="0 0 16 16" className="h-3.5 w-3.5 shrink-0" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden><path d="M8 1.5 2.5 3.8v4c0 3.2 2.3 5.6 5.5 6.7 3.2-1.1 5.5-3.5 5.5-6.7v-4L8 1.5Z" /></svg>
                Protected system. Sign-in attempts are logged and rate-limited.
              </p>
            </div>
          </section>
        </main>

        <footer className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500">
          <span>Encrypted connection · Real-time data from public threat-intelligence feeds</span>
          <span>© CyberEarth</span>
        </footer>
      </div>
    </div>
  );
}
