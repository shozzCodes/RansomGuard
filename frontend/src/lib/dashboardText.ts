import type { DashboardSummary } from '../api/types';
import { formatPercent, plural } from './format';

export interface Seg {
  text: string;
  bold?: boolean;
}

/** The one-sentence summary at the top of the dashboard, as segments so numbers can be emphasised. */
export function dashboardSentence(s: Pick<DashboardSummary, 'period_days' | 'totals'>): Seg[] {
  const p = s.totals.by_verdict_period;
  const total = p.malware_like + p.review + p.low;
  if (total === 0) return [{ text: `No samples were scanned in the last ${s.period_days} days.` }];
  const out: Seg[] = [
    { text: `In the last ${s.period_days} days you scanned ` },
    { text: plural(total, 'sample'), bold: true },
    { text: '. ' },
  ];
  if (p.malware_like > 0) {
    out.push({ text: String(p.malware_like), bold: true }, { text: ` (${formatPercent(p.malware_like / total)}) had a malware-like profile` });
  } else {
    out.push({ text: 'None had a malware-like profile' });
  }
  if (p.review > 0) {
    out.push({ text: ', and ' }, { text: String(p.review), bold: true }, { text: ` ${p.review === 1 ? 'needs' : 'need'} review` });
  }
  out.push({ text: '.' });
  return out;
}
