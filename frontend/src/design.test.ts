import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

// WCAG 2.x contrast of every foreground/background pair the stylesheet uses, in both themes.
const css = readFileSync(resolve(process.cwd(), 'src/styles.css'), 'utf8');

function token(name: string, theme: 0 | 1): string {
  const re = new RegExp(`--${name}:\\s*(?:light-dark\\(\\s*(#[0-9a-fA-F]{6})\\s*,\\s*(#[0-9a-fA-F]{6})\\s*\\)|(#[0-9a-fA-F]{6}))\\s*;`);
  const m = re.exec(css);
  if (!m) throw new Error(`token --${name} not found`);
  return (m[3] ?? m[1 + theme]) as string;
}

function lum(hex: string): number {
  const c = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
  return 0.2126 * (c[0] as number) + 0.7152 * (c[1] as number) + 0.0722 * (c[2] as number);
}
function ratio(a: string, b: string): number {
  const [hi, lo] = [lum(a), lum(b)].sort((x, y) => y - x) as [number, number];
  return (hi + 0.05) / (lo + 0.05);
}

const TEXT_PAIRS: Array<[string, string]> = [
  ['ink', 'paper'], ['ink', 'surface'], ['ink', 'sunken'],
  ['ink-2', 'paper'], ['ink-2', 'surface'], ['ink-2', 'sunken'],
  ['accent', 'paper'], ['accent', 'surface'], ['accent-ink', 'accent'], ['ink', 'accent-soft'],
  ['hot', 'hot-bg'], ['review', 'review-bg'], ['calm', 'calm-bg'],
  ['hot', 'paper'], ['review', 'paper'], ['calm', 'paper'], ['hot', 'surface'],
  ['rail-ink', 'rail'], ['rail-ink-2', 'rail'], ['rail-ink', 'rail-active'],
];
const UI_PAIRS: Array<[string, string]> = [['line-strong', 'surface'], ['line-strong', 'paper'], ['focus', 'paper'], ['focus', 'surface']];

describe('colour contrast (WCAG AA)', () => {
  for (const theme of [0, 1] as const) {
    const name = theme === 0 ? 'light' : 'dark';
    it(`${name}: all text pairs reach 4.5:1`, () => {
      for (const [fg, bg] of TEXT_PAIRS) {
        const r = ratio(token(fg, theme), token(bg, theme));
        expect(r).toBeGreaterThanOrEqual(4.5);
      }
    });
    it(`${name}: component borders and the focus ring reach 3:1`, () => {
      for (const [fg, bg] of UI_PAIRS) {
        const r = ratio(token(fg, theme), token(bg, theme));
        expect(r).toBeGreaterThanOrEqual(3);
      }
    });
  }
  it('the checker itself is right (black on white is 21:1)', () => {
    expect(ratio('#000000', '#ffffff')).toBeCloseTo(21, 0);
    expect(ratio('#777777', '#ffffff')).toBeLessThan(4.6);
  });
});
