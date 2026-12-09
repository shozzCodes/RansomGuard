import { describe, expect, it } from 'vitest';
import { dashboardSentence } from './dashboardText';

const mk = (days: number, hot: number, review: number, low: number) => ({
  period_days: days,
  totals: { all_time: 0, today: 0, last_7_days: 0, by_verdict_all_time: { malware_like: 0, review: 0, low: 0 }, by_verdict_period: { malware_like: hot, review, low } },
});
const text = (s: ReturnType<typeof dashboardSentence>) => s.map((x) => x.text).join('');

describe('dashboardSentence', () => {
  it('says so when nothing was scanned', () => {
    expect(text(dashboardSentence(mk(30, 0, 0, 0)))).toBe('No samples were scanned in the last 30 days.');
  });
  it('reports counts, share and review with correct grammar', () => {
    expect(text(dashboardSentence(mk(30, 18, 3, 121)))).toBe('In the last 30 days you scanned 142 samples. 18 (12.7%) had a malware-like profile, and 3 need review.');
    expect(text(dashboardSentence(mk(7, 1, 1, 0)))).toBe('In the last 7 days you scanned 2 samples. 1 (50.0%) had a malware-like profile, and 1 needs review.');
  });
  it('handles none flagged and singular samples', () => {
    expect(text(dashboardSentence(mk(90, 0, 0, 1)))).toBe('In the last 90 days you scanned 1 sample. None had a malware-like profile.');
  });
  it('bolds the numbers only', () => {
    const bold = dashboardSentence(mk(30, 18, 3, 121)).filter((s) => s.bold).map((s) => s.text);
    expect(bold).toEqual(['142 samples', '18', '3']);
  });
});
