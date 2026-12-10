/** CyberEarth mark: a globe with meridians and an orbiting signal. */
export default function Logo({ className = 'h-8 w-8' }: { className?: string }) {
  return (
    <svg viewBox="0 0 48 48" className={className} role="img" aria-label="CyberEarth">
      <defs>
        <linearGradient id="ce-g" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#22d3ee" />
          <stop offset="1" stopColor="#3b82f6" />
        </linearGradient>
        <radialGradient id="ce-core" cx="0.35" cy="0.3" r="0.8">
          <stop offset="0" stopColor="#0e7490" stopOpacity="0.55" />
          <stop offset="1" stopColor="#020617" stopOpacity="0.9" />
        </radialGradient>
      </defs>
      <circle cx="24" cy="24" r="15" fill="url(#ce-core)" stroke="url(#ce-g)" strokeWidth="2" />
      <ellipse cx="24" cy="24" rx="6.5" ry="15" fill="none" stroke="url(#ce-g)" strokeWidth="1.4" opacity="0.85" />
      <path d="M9.6 19h28.8M9.6 29h28.8" stroke="url(#ce-g)" strokeWidth="1.4" opacity="0.7" />
      <ellipse cx="24" cy="24" rx="22" ry="8" fill="none" stroke="#f43f5e" strokeWidth="1.3" opacity="0.75" transform="rotate(-24 24 24)" />
      <circle cx="43.2" cy="15.6" r="2.4" fill="#f43f5e" />
    </svg>
  );
}
