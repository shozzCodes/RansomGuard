import { describe, expect, it } from 'vitest';
import { scalePosition, zoneOf } from './scale';

const R = -6.833;
const H = 1.846;

describe('scalePosition', () => {
  it('puts the thresholds exactly on the zone borders', () => {
    expect(scalePosition(R, R, H)).toBeCloseTo(1 / 3, 6);
    expect(scalePosition(H, R, H)).toBeCloseTo(2 / 3, 6);
  });
  it('is proportional inside the review zone', () => {
    expect(scalePosition((R + H) / 2, R, H)).toBeCloseTo(0.5, 6);
  });
  it('saturates in the outer zones and never leaves 0..1', () => {
    for (const x of [-1e6, -496, -16.4, -7, 2, 50, 496, 1e6]) {
      const p = scalePosition(x, R, H);
      expect(p).toBeGreaterThanOrEqual(0);
      expect(p).toBeLessThanOrEqual(1);
    }
    expect(scalePosition(496, R, H)).toBeGreaterThan(0.99);
    expect(scalePosition(-496, R, H)).toBeLessThan(0.01);
  });
  it('is monotonic', () => {
    let prev = -1;
    for (let x = -60; x <= 60; x += 0.5) {
      const p = scalePosition(x, R, H);
      expect(p).toBeGreaterThan(prev - 1e-12);
      prev = p;
    }
  });
  it('survives a zero-width review zone and non-finite input', () => {
    expect(scalePosition(0, 0, 0)).toBeGreaterThanOrEqual(2 / 3);
    expect(scalePosition(Infinity, R, H)).toBe(1);
    expect(scalePosition(-Infinity, R, H)).toBe(0);
  });
});

describe('zoneOf', () => {
  it('matches the server rule, boundaries included', () => {
    expect(zoneOf(H, R, H)).toBe('malware_like');
    expect(zoneOf(H - 1e-9, R, H)).toBe('review');
    expect(zoneOf(R, R, H)).toBe('review');
    expect(zoneOf(R - 1e-9, R, H)).toBe('low');
  });
});
