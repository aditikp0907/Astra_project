/**
 * ASTRA's mark: the letter A drawn as a constellation ("astra" is Latin for
 * stars). Points are findings, lines are the reasoning that connects them.
 */
export function AstraMark({ size = 20, className = "" }: { size?: number; className?: string }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" className={className} aria-hidden="true">
      <path d="M4.5 20 12 4.5 19.5 20M8 13h8" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" opacity="0.55" />
      <circle cx="4.5" cy="20" r="1.9" fill="currentColor" />
      <circle cx="19.5" cy="20" r="1.9" fill="currentColor" />
      <circle cx="8" cy="13" r="1.5" fill="currentColor" />
      <circle cx="16" cy="13" r="1.5" fill="currentColor" />
      <path d="M12 1.2 13.1 3.4 15.3 4.5 13.1 5.6 12 7.8 10.9 5.6 8.7 4.5 10.9 3.4Z" fill="currentColor" />
    </svg>
  );
}

const STARS: [number, number, number][] = [
  [6, 18, 1.2], [14, 32, 0.8], [22, 12, 1], [31, 26, 1.4], [40, 9, 0.9], [47, 30, 1.1],
  [56, 16, 1.3], [64, 34, 0.8], [71, 11, 1.2], [79, 24, 1], [86, 8, 0.8], [93, 28, 1.4],
  [10, 44, 0.9], [27, 48, 1.1], [52, 46, 0.9], [74, 46, 1.2], [90, 44, 0.8],
];

const LINKS: [number, number][] = [[2, 3], [3, 5], [5, 6], [6, 8], [8, 9], [9, 11], [3, 13], [6, 14], [9, 15]];

/** A faint, slowly twinkling constellation used behind briefing panels. */
export function Constellation({ className = "" }: { className?: string }) {
  return (
    <svg viewBox="0 0 100 50" preserveAspectRatio="xMidYMid slice" className={className} aria-hidden="true">
      {LINKS.map(([a, b]) => (
        <line
          key={`${a}-${b}`}
          x1={STARS[a][0]}
          y1={STARS[a][1]}
          x2={STARS[b][0]}
          y2={STARS[b][1]}
          stroke="currentColor"
          strokeWidth="0.08"
          opacity="0.35"
        />
      ))}
      {STARS.map(([x, y, r], index) => (
        <circle
          key={index}
          cx={x}
          cy={y}
          r={r * 0.2}
          fill="currentColor"
          className="twinkle"
          style={{ animationDelay: `${(index * 0.37) % 3}s` }}
        />
      ))}
    </svg>
  );
}
