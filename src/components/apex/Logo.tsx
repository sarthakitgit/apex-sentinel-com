export function LogoMark({ className = "h-9 w-9" }: { className?: string }) {
  return (
    <svg viewBox="0 0 64 64" className={className} aria-hidden="true">
      <path d="M32 3 8 12v18c0 15 10.4 26.7 24 31 13.6-4.3 24-16 24-31V12L32 3Z" fill="var(--primary)" />
      <path d="M32 9 14 16v14c0 11.5 7.6 21 18 24.6C42.4 51 50 41.5 50 30V16L32 9Z" fill="var(--card)" />
      <path d="m17 44 11-17 6 8 4-5 9 14H17Z" fill="var(--primary)" />
      <path d="m28 27 3.2 4.3L33 29l-5-7-3.5 5.4L28 27Z" fill="var(--foreground)" />
    </svg>
  );
}
export function Logo() {
  return (
    <span className="flex items-center gap-2">
      <LogoMark />
      <span className="text-xl font-extrabold tracking-tight"><span className="text-primary">APEX</span> <span className="text-foreground">SENTINEL</span></span>
    </span>
  );
}
