export interface DonutSlice {
  label: string;
  value: number;
  color: string; // CSS var, e.g. "--primary"
}

/** Plain SVG donut with an accessible legend listing exact values. */
export function DonutChart({ slices, ariaLabel }: { slices: DonutSlice[]; ariaLabel: string }) {
  const total = slices.reduce((a, s) => a + s.value, 0);
  const r = 40;
  const c = 2 * Math.PI * r;
  let offset = 0;
  return (
    <div className="donut">
      <svg viewBox="0 0 100 100" role="img" aria-label={ariaLabel} className="donut-svg">
        <circle cx="50" cy="50" r={r} fill="none" stroke="var(--border)" strokeWidth="14" />
        {total > 0 &&
          slices.map((s) => {
            const len = (s.value / total) * c;
            const el = (
              <circle
                key={s.label}
                cx="50"
                cy="50"
                r={r}
                fill="none"
                stroke={`var(${s.color})`}
                strokeWidth="14"
                strokeDasharray={`${len} ${c - len}`}
                strokeDashoffset={-offset}
                transform="rotate(-90 50 50)"
              />
            );
            offset += len;
            return el;
          })}
      </svg>
      <ul className="donut-legend">
        {slices.map((s) => (
          <li key={s.label}>
            <span className="donut-swatch" style={{ background: `var(${s.color})` }} aria-hidden="true" />
            <span>{s.label}</span>
            <strong>
              {s.value.toLocaleString("id-ID")}
              {total > 0 ? ` (${((s.value / total) * 100).toFixed(1)}%)` : ""}
            </strong>
          </li>
        ))}
      </ul>
    </div>
  );
}
