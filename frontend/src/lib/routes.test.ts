import { describe, expect, it } from 'vitest';
import { matchRoute, normalizePath, resolveRoute } from './routes';

describe('normalizePath', () => {
  it('strips query, hash and trailing slashes', () => {
    expect(normalizePath('/scans/abc/?x=1#top')).toBe('/scans/abc');
    expect(normalizePath('/')).toBe('/');
    expect(normalizePath('analyze')).toBe('/analyze');
  });
});

describe('matchRoute', () => {
  it('matches static paths and extracts params', () => {
    expect(matchRoute('/analyze', '/analyze')).toEqual({});
    expect(matchRoute('/scans/:id', '/scans/abc123')).toEqual({ id: 'abc123' });
    expect(matchRoute('/a/:x/b/:y', '/a/1/b/2/')).toEqual({ x: '1', y: '2' });
  });
  it('refuses other shapes and bad encodings', () => {
    expect(matchRoute('/scans/:id', '/scans')).toBeNull();
    expect(matchRoute('/scans/:id', '/scans/a/b')).toBeNull();
    expect(matchRoute('/analyze', '/analyse')).toBeNull();
    expect(matchRoute('/scans/:id', '/scans/%E0%A4%A')).toBeNull();
  });
  it('decodes percent-encoded params', () => {
    expect(matchRoute('/scans/:id', '/scans/a%20b')).toEqual({ id: 'a b' });
  });
});

describe('resolveRoute', () => {
  const routes = [
    { path: '/', render: () => 'home' },
    { path: '/scans/:id', render: (p: Record<string, string>) => `scan:${p.id}` },
  ];
  it('returns the first match with its params', () => {
    const m = resolveRoute(routes, '/scans/xyz');
    expect(m?.route.render(m.params)).toBe('scan:xyz');
    expect(resolveRoute(routes, '/')?.route.render({})).toBe('home');
    expect(resolveRoute(routes, '/nope')).toBeNull();
  });
});
