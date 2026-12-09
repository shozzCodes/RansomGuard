import type { Verdict } from '../api/types';
import { verdictMeta } from '../lib/verdict';
import { Icon } from './Icon';

export function VerdictBadge({ verdict, large = false }: { verdict: Verdict; large?: boolean }) {
  const m = verdictMeta(verdict.key);
  return (
    <span className={`badge badge--${m.tone}${large ? ' badge--lg' : ''}`}>
      <Icon name={m.glyph} />
      {verdict.label}
    </span>
  );
}
