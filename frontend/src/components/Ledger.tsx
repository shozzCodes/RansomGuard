import type { DashboardSummary, VerdictKey } from '../api/types';
import { formatDay } from '../lib/format';

type Trend = DashboardSummary['trend'];
const STACK: VerdictKey[] = ['malware_like', 'review', 'low']; // flagged samples sit on the baseline so they are easy to compare day by day
const FILL: Record<VerdictKey, string> = { malware_like: 'var(--hot)', review: 'var(--review)', low: 'var(--calm)' };
const NAME: Record<VerdictKey, string> = { malware_like: 'malware-like', review: 'needs review', low: 'no malware indicators' };

export function Ledger({ trend }: { trend: Trend }) {
  const n = trend.length;
  const max = Math.max(1, ...trend.map((d) => d.malware_like + d.review + d.low));
  const slot = 10;
  const total = trend.reduce((s, d) => s + d.malware_like + d.review + d.low, 0);
  const aria = `Daily scans over the last ${n} days, ${total} in total. Bars are stacked: malware-like at the bottom, then needs review, then no indicators.`;
  return (
    <div>
      <svg className="ledger" viewBox={`0 0 ${n * slot} 100`} preserveAspectRatio="none" role="img" aria-label={aria}>
        <line x1="0" x2={n * slot} y1="99.5" y2="99.5" stroke="var(--line-strong)" strokeWidth="1" vectorEffect="non-scaling-stroke" />
        {trend.map((d, i) => {
          const sum = d.malware_like + d.review + d.low;
          const x = i * slot + 1.5;
          let y = 99;
          const rects = STACK.map((k) => {
            const h = (d[k] / max) * 96;
            y -= h;
            return h > 0 ? <rect key={k} x={x} y={y} width={slot - 3} height={h} fill={FILL[k]} /> : null;
          });
          return (
            <g key={d.date}>
              <title>{`${formatDay(d.date)}: ${d.malware_like} malware-like, ${d.review} needs review, ${d.low} no indicators`}</title>
              {sum === 0 ? <rect x={x} y={97.5} width={slot - 3} height="1.5" fill="var(--line-strong)" /> : rects}
            </g>
          );
        })}
      </svg>
      <div className="ledger__axis num" aria-hidden="true">
        <span>{formatDay(trend[0]?.date ?? '')}</span>
        <span>{formatDay(trend[Math.floor(n / 2)]?.date ?? '')}</span>
        <span>{formatDay(trend[n - 1]?.date ?? '')}</span>
      </div>
      <div className="legend" aria-hidden="true">
        {STACK.map((k) => (
          <span key={k}><i style={{ background: FILL[k] }} />{NAME[k]}</span>
        ))}
      </div>
    </div>
  );
}

export function LedgerTable({ trend }: { trend: Trend }) {
  const rows = [...trend].reverse().filter((d) => d.malware_like + d.review + d.low > 0);
  if (!rows.length) return <p className="muted">No scans in this period.</p>;
  return (
    <div className="table-wrap">
      <table className="table num">
        <caption className="visually-hidden">Scans per day by verdict</caption>
        <thead><tr><th scope="col">Day</th><th scope="col" className="right">Malware-like</th><th scope="col" className="right">Needs review</th><th scope="col" className="right">No indicators</th></tr></thead>
        <tbody>
          {rows.map((d) => (
            <tr key={d.date}><th scope="row">{formatDay(d.date)}</th><td className="right">{d.malware_like}</td><td className="right">{d.review}</td><td className="right">{d.low}</td></tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
