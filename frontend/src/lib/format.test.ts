import { describe, expect, it } from 'vitest';
import { formatDateTime, formatDay, formatLogit, formatNumber, formatPercent, formatProbability, plural, relativeTime, shortId } from './format';

describe('formatNumber', () => {
  it('groups digits, trims zeros and switches to exponent for extremes', () => {
    expect(formatNumber(0)).toBe('0');
    expect(formatNumber(1080)).toBe('1,080');
    expect(formatNumber(12.5)).toBe('12.5');
    expect(formatNumber(0.12345)).toBe('0.12');
    expect(formatNumber(35242)).toBe('35,242');
    expect(formatNumber(174400)).toBe('1.74e5');
    expect(formatNumber(0.0004)).toBe('4.00e-4');
    expect(formatNumber(NaN)).toBe('-');
  });
});

describe('probability and log-odds', () => {
  it('caps the extremes instead of printing 1.0000 or 0.0000', () => {
    expect(formatProbability(0.99999)).toBe('>0.9999');
    expect(formatProbability(0.00001)).toBe('<0.0001');
    expect(formatProbability(0.5)).toBe('0.5000');
    expect(formatProbability(NaN)).toBe('-');
  });
  it('uses a real minus sign for log-odds', () => {
    expect(formatLogit(-6.833)).toBe('\u22126.83');
    expect(formatLogit(1.846)).toBe('1.85');
    expect(formatLogit(496.037)).toBe('496.04');
  });
  it('formats percentages', () => {
    expect(formatPercent(0.1267)).toBe('12.7%');
    expect(formatPercent(null)).toBe('-');
    expect(formatPercent(1, 0)).toBe('100%');
  });
});

describe('dates', () => {
  const iso = '2026-01-01T12:05:00+00:00';
  it('formats in a fixed locale and zone', () => {
    expect(formatDateTime(iso, { locale: 'en-GB', timeZone: 'UTC' })).toBe('1 Jan 2026, 12:05');
    expect(formatDateTime(null)).toBe('-');
    expect(formatDateTime('garbage')).toBe('-');
    expect(formatDay('2026-03-09', { locale: 'en-GB' })).toBe('9 Mar');
  });
  it('relative time steps', () => {
    const now = new Date('2026-01-01T12:05:00Z');
    expect(relativeTime('2026-01-01T12:04:50+00:00', now)).toBe('just now');
    expect(relativeTime('2026-01-01T11:55:00+00:00', now)).toBe('10 min ago');
    expect(relativeTime('2026-01-01T09:05:00+00:00', now)).toBe('3 h ago');
    expect(relativeTime('2025-12-29T12:05:00+00:00', now)).toBe('3 d ago');
    expect(relativeTime('nope', now)).toBe('-');
  });
});

describe('small helpers', () => {
  it('shortId and plural', () => {
    expect(shortId('e45208bbdd0e47ac')).toBe('e45208bb');
    expect(plural(1, 'scan')).toBe('1 scan');
    expect(plural(1234, 'scan')).toBe('1,234 scans');
    expect(plural(0, 'batch', 'batches')).toBe('0 batches');
  });
});
