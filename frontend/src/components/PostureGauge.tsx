interface PostureGaugeProps {
  score: number
  grade: string
  label?: string
}

export function PostureGauge({ score, grade, label = 'Passive Posture' }: PostureGaugeProps) {
  const clamped = Math.max(0, Math.min(100, score))
  const radius = 58
  const circumference = 2 * Math.PI * radius
  const visualPct = clamped === 0 ? 4 : clamped
  const dashOffset = circumference * (1 - visualPct / 100)

  const strokeColor =
    clamped >= 85 ? '#10b981' : clamped >= 68 ? '#0ea5e9' : clamped >= 50 ? '#f59e0b' : '#f43f5e'
  const textColor =
    clamped >= 85
      ? 'var(--tone-emerald-text)'
      : clamped >= 68
        ? 'var(--tone-cyan-text)'
        : clamped >= 50
          ? 'var(--tone-amber-text)'
          : 'var(--tone-rose-text)'

  return (
    <div className="relative flex flex-col items-center justify-center select-none">
      <svg
        width="156"
        height="156"
        viewBox="0 0 156 156"
        role="img"
        aria-label={`${label}: ${clamped} out of 100, Grade ${grade}`}
      >
        <defs>
          <filter id="sentinel-glow" x="-30%" y="-30%" width="160%" height="160%">
            <feGaussianBlur stdDeviation="3.5" result="blur" />
            <feMerge>
              <feMergeNode in="blur" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
        </defs>
        <circle
          cx="78"
          cy="78"
          r={radius}
          fill="none"
          stroke="currentColor"
          strokeOpacity="0.12"
          strokeWidth="11"
        />
        <circle
          cx="78"
          cy="78"
          r={radius}
          fill="none"
          stroke={strokeColor}
          strokeWidth="11"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={dashOffset}
          transform="rotate(-90 78 78)"
          filter="url(#sentinel-glow)"
          style={{ transition: 'stroke-dashoffset 700ms cubic-bezier(0.22, 1, 0.36, 1)' }}
        />
        <text
          x="78"
          y="73"
          textAnchor="middle"
          fill="currentColor"
          className="font-display"
          fontSize="36"
          fontWeight="800"
        >
          {grade}
        </text>
        <text
          x="78"
          y="97"
          textAnchor="middle"
          fill={textColor}
          className="font-mono"
          fontSize="13"
          fontWeight="600"
        >
          {clamped.toFixed(1)} / 100
        </text>
      </svg>
      <span className="text-xs font-medium tracking-wide uppercase text-[var(--text-secondary)] -mt-1">
        {label}
      </span>
    </div>
  )
}
