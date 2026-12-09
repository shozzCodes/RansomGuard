import type { VerdictKey } from '../api/types';

/**
 * Where a score sits on the three-zone ruler (0 = far left, 1 = far right).
 * Zones are equal thirds: [no indicators | needs review | malware-like]. Inside the middle zone the
 * position is proportional; in the outer zones it saturates, because log-odds can be huge
 * (an extreme input scores in the hundreds) and a linear scale would hide everything else.
 */
export function scalePosition(logit: number, tReview: number, tHigh: number, tail = 8): number {
  const third = 1 / 3;
  if (!Number.isFinite(logit)) return logit > 0 ? 1 : 0;
  if (logit < tReview) return third * Math.exp(-(tReview - logit) / tail);
  if (logit >= tHigh) return 2 * third + third * (1 - Math.exp(-(logit - tHigh) / tail));
  const span = tHigh - tReview;
  return span <= 1e-9 ? 2 * third : third + ((logit - tReview) / span) * third;
}

/** The verdict implied by a score and the two thresholds (same rule as the server). */
export function zoneOf(logit: number, tReview: number, tHigh: number): VerdictKey {
  return logit >= tHigh ? 'malware_like' : logit >= tReview ? 'review' : 'low';
}
