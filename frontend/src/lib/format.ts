// Number, probability and date formatting shared by every page. Pure functions: easy to test.

const MINUS = '\u2212';

export function formatNumber(v: number): string {
  if (!Number.isFinite(v)) return '-';
  if (v === 0) return '0';
  const a = Math.abs(v);
  if (a >= 1e5 || a < 1e-3) return v.toExponential(2).replace('e+', 'e');
  return new Intl.NumberFormat('en-US', { maximumFractionDigits: 2 }).format(v);
}

export function formatProbability(p: number): string {
  if (!Number.isFinite(p)) return '-';
  if (p > 0.9999) return '>0.9999';
  if (p < 0.0001) return '<0.0001';
  return p.toFixed(4);
}

/** Log-odds with a real minus sign and two decimals. */
export function formatLogit(x: number): string {
  if (!Number.isFinite(x)) return '-';
  const s = Math.abs(x).toFixed(2);
  return x < 0 ? `${MINUS}${s}` : s;
}

export function formatPercent(fraction: number | null, digits = 1): string {
  return fraction === null || !Number.isFinite(fraction) ? '-' : `${(fraction * 100).toFixed(digits)}%`;
}

export interface DateOptions {
  locale?: string;
  timeZone?: string;
}

export function formatDateTime(iso: string | null, o: DateOptions = {}): string {
  if (!iso) return '-';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '-';
  return new Intl.DateTimeFormat(o.locale, { dateStyle: 'medium', timeStyle: 'short', timeZone: o.timeZone }).format(d);
}

export function formatDay(isoDate: string, o: DateOptions = {}): string {
  const d = new Date(`${isoDate}T00:00:00Z`);
  if (Number.isNaN(d.getTime())) return isoDate;
  return new Intl.DateTimeFormat(o.locale, { day: 'numeric', month: 'short', timeZone: 'UTC' }).format(d);
}

export function relativeTime(iso: string, now: Date = new Date()): string {
  const t = new Date(iso).getTime();
  if (Number.isNaN(t)) return '-';
  const s = Math.round((now.getTime() - t) / 1000);
  if (s < 45) return 'just now';
  if (s < 3600) return `${Math.max(1, Math.round(s / 60))} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  if (s < 86400 * 14) return `${Math.round(s / 86400)} d ago`;
  return formatDateTime(iso);
}

export function shortId(id: string): string {
  return id.slice(0, 8);
}

export function plural(n: number, one: string, many = `${one}s`): string {
  return `${n.toLocaleString('en-US')} ${n === 1 ? one : many}`;
}
