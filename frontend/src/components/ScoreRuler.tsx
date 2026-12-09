import type { CSSProperties } from 'react';
import type { VerdictKey } from '../api/types';
import { formatLogit, formatProbability } from '../lib/format';
import { scalePosition, zoneOf } from '../lib/scale';

export interface RulerLabels {
  low: string;
  review: string;
  high: string;
}
const DEFAULT_LABELS: RulerLabels = { low: 'No malware indicators found', review: 'Needs review', high: 'Malware-like profile' };

interface Props {
  logit: number;
  tReview: number;
  tHigh: number;
  probability?: number;
  labels?: RulerLabels;
}

const ZONE_NAME: Record<VerdictKey, keyof RulerLabels> = { low: 'low', review: 'review', malware_like: 'high' };

/** The signature element: where this score falls between the review and malware-like thresholds. */
export function ScoreRuler({ logit, tReview, tHigh, probability, labels = DEFAULT_LABELS }: Props) {
  const pos = scalePosition(logit, tReview, tHigh) * 100;
  const flag = Math.min(91, Math.max(9, pos)); // keep the number inside the page even at the extremes
  const zone = labels[ZONE_NAME[zoneOf(logit, tReview, tHigh)]];
  const aria = `Score ${formatLogit(logit)} on the log-odds scale, in the zone "${zone}". Review starts at ${formatLogit(tReview)}; malware-like starts at ${formatLogit(tHigh)}.`;
  return (
    <figure className="ruler" role="img" aria-label={aria}>
      <div className="ruler__flag" style={{ '--pos': `${flag}%` } as CSSProperties}>
        <strong className="num">{formatLogit(logit)}</strong>
        <span>{probability !== undefined ? `probability ${formatProbability(probability)}` : 'score (log-odds)'}</span>
      </div>
      <div className="ruler__track">
        <div className="ruler__zones">
          <div className="ruler__zone ruler__zone--calm" />
          <div className="ruler__zone ruler__zone--review" />
          <div className="ruler__zone ruler__zone--hot" />
          <div className="ruler__ticks" />
        </div>
        <div className="ruler__needle" style={{ left: `${Math.min(99.6, Math.max(0.4, pos))}%` }} />
      </div>
      <div className="ruler__bounds num" aria-hidden="true">
        <span style={{ left: '33.333%' }}>{formatLogit(tReview)}</span>
        <span style={{ left: '66.667%' }}>{formatLogit(tHigh)}</span>
      </div>
      <div className="ruler__labels" aria-hidden="true">
        <span>{labels.low}</span>
        <span>{labels.review}</span>
        <span>{labels.high}</span>
      </div>
    </figure>
  );
}

/** Small version for tables. Decorative: the verdict badge next to it carries the meaning. */
export function MiniRuler({ logit, tReview, tHigh }: { logit: number; tReview: number; tHigh: number }) {
  const pos = scalePosition(logit, tReview, tHigh) * 100;
  return (
    <span className="mini" aria-hidden="true">
      <i /><i /><i />
      <b style={{ left: `${pos}%` }} />
    </span>
  );
}
