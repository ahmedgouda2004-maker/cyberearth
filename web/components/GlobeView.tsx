'use client';

import { useEffect, useRef } from 'react';
import type { Arc, MapPoint, ThreatEvent } from '@/lib/api';
import { TYPE_META, countryName } from '@/lib/format';

/** Tooltips are HTML strings: escape everything that comes from feed data. */
const esc = (s: unknown) =>
  String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);

export interface Ping { id: number; lat: number; lng: number; color: string; born: number }

interface Props {
  points: MapPoint[];
  arcs: Arc[];
  pings: Ping[];
  onPointClick?: (p: MapPoint) => void;
}

/* eslint-disable @typescript-eslint/no-explicit-any */
export default function GlobeView({ points, arcs, pings, onPointClick }: Props) {
  const host = useRef<HTMLDivElement>(null);
  const globe = useRef<any>(null);
  // Latest props for the globe's callbacks and for data that arrives before the globe is ready.
  const clickRef = useRef(onPointClick);
  const pointsRef = useRef(points);
  const arcsRef = useRef(arcs);
  const pingsRef = useRef(pings);
  useEffect(() => {
    clickRef.current = onPointClick;
    pointsRef.current = points;
    arcsRef.current = arcs;
    pingsRef.current = pings;
  });

  // Create the globe once (browser only: globe.gl needs WebGL).
  useEffect(() => {
    let disposed = false;
    const container = host.current;
    let ro: ResizeObserver | null = null;
    (async () => {
      const { default: Globe } = await import('globe.gl');
      if (disposed || !host.current) return;
      const el = host.current;
      const g: any = new (Globe as any)(el, { animateIn: true });
      g.globeImageUrl('/globe/earth-night.jpg')
        .bumpImageUrl('/globe/earth-topology.png')
        .backgroundImageUrl('/globe/night-sky.png')
        .showAtmosphere(true)
        .atmosphereColor('#3b82f6')
        .atmosphereAltitude(0.18)
        // points = aggregated events
        .pointLat('lat').pointLng('lng')
        .pointColor((d: MapPoint) => TYPE_META[d.type]?.color ?? '#fff')
        .pointAltitude((d: MapPoint) => Math.min(0.35, 0.01 + Math.log10(d.n + 1) * 0.06))
        .pointRadius((d: MapPoint) => Math.min(0.9, 0.2 + Math.log10(d.n + 1) * 0.15))
        .pointsMerge(false)
        .pointLabel((d: MapPoint) =>
          `<div style="font:12px system-ui;background:#0b1220;border:1px solid #334155;padding:6px 8px;border-radius:6px">
             <b>${esc(countryName(d.country))}</b><br/>${esc(TYPE_META[d.type]?.label ?? d.type)}: ${esc(Number(d.n).toLocaleString())} events</div>`)
        .onPointClick((d: MapPoint) => clickRef.current?.(d))
        // arcs = Cloudflare Radar origin -> target pairs
        .arcStartLat('startLat').arcStartLng('startLng').arcEndLat('endLat').arcEndLng('endLng')
        .arcColor(() => ['rgba(34,211,238,0.15)', 'rgba(244,63,94,0.95)'])
        .arcStroke((d: Arc) => Math.min(1.4, 0.25 + d.attack_share / 6))
        .arcDashLength(0.45).arcDashGap(0.25).arcDashInitialGap(() => Math.random())
        .arcDashAnimateTime(2200)
        .arcAltitudeAutoScale(0.45)
        .arcLabel((d: Arc) =>
          `<div style="font:12px system-ui;background:#0b1220;border:1px solid #334155;padding:6px 8px;border-radius:6px">
             ${esc(countryName(d.src_country))} → ${esc(countryName(d.dst_country))}<br/>${esc(d.attack_share)}% of Cloudflare-seen L7 attacks (24 h)</div>`)
        // rings = live pings for new events
        .ringLat('lat').ringLng('lng')
        .ringColor((d: Ping) => (t: number) => `${d.color}${Math.round((1 - t) * 255).toString(16).padStart(2, '0')}`)
        .ringMaxRadius(5).ringPropagationSpeed(3).ringRepeatPeriod(900);
      const controls = g.controls();
      controls.autoRotate = true;
      controls.autoRotateSpeed = 0.35;
      g.pointOfView({ lat: 25, lng: 30, altitude: 2.3 });
      const resize = () => g.width(el.clientWidth).height(el.clientHeight);
      resize();
      ro = new ResizeObserver(resize);
      ro.observe(el);
      globe.current = g;
      // push any data that arrived before the globe was ready
      g.pointsData(pointsRef.current).arcsData(arcsRef.current).ringsData(pingsRef.current);
    })();
    return () => {
      disposed = true;
      ro?.disconnect();
      globe.current?._destructor?.();
      globe.current = null;
      if (container) container.innerHTML = '';
    };
  }, []);

  useEffect(() => { globe.current?.pointsData(points); }, [points]);
  useEffect(() => { globe.current?.arcsData(arcs); }, [arcs]);
  useEffect(() => { globe.current?.ringsData(pings); }, [pings]);

  return <div ref={host} className="absolute inset-0" />;
}

export function pingFor(e: ThreatEvent): Ping | null {
  if (e.src_lat == null || e.src_lon == null) return null;
  return { id: e.id, lat: e.src_lat, lng: e.src_lon, color: TYPE_META[e.threat_type]?.color ?? '#ffffff', born: Date.now() };
}
