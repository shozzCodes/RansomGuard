import type { VerdictKey } from '../api/types';

export type Tone = 'hot' | 'review' | 'calm';
export type Glyph = 'alert' | 'eye' | 'check';

export interface VerdictMeta {
  key: VerdictKey;
  tone: Tone;
  glyph: Glyph; // shape differs per verdict, so colour is never the only signal
}

const META: Record<VerdictKey, VerdictMeta> = {
  malware_like: { key: 'malware_like', tone: 'hot', glyph: 'alert' },
  review: { key: 'review', tone: 'review', glyph: 'eye' },
  low: { key: 'low', tone: 'calm', glyph: 'check' },
};

export const VERDICT_ORDER: VerdictKey[] = ['malware_like', 'review', 'low'];

export function verdictMeta(key: VerdictKey): VerdictMeta {
  return META[key];
}
