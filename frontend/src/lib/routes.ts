// Route matching without a router library (a handful of routes does not need one).

export type Params = Record<string, string>;

export function normalizePath(path: string): string {
  const p = path.split(/[?#]/)[0] ?? '/';
  const trimmed = p.length > 1 ? p.replace(/\/+$/, '') : p;
  return trimmed.startsWith('/') ? trimmed : `/${trimmed}`;
}

/** '/scans/:id' vs '/scans/abc' -> { id: 'abc' }. Returns null when it does not match. */
export function matchRoute(pattern: string, path: string): Params | null {
  const a = normalizePath(pattern).split('/').filter(Boolean);
  const b = normalizePath(path).split('/').filter(Boolean);
  if (a.length !== b.length) return null;
  const params: Params = {};
  for (let i = 0; i < a.length; i++) {
    const seg = a[i] as string;
    const val = b[i] as string;
    if (seg.startsWith(':')) {
      try {
        params[seg.slice(1)] = decodeURIComponent(val);
      } catch {
        return null; // malformed percent-encoding
      }
    } else if (seg !== val) {
      return null;
    }
  }
  return params;
}

export interface RouteDef<T> {
  path: string;
  render: (params: Params) => T;
}

export function resolveRoute<T>(routes: RouteDef<T>[], path: string): { route: RouteDef<T>; params: Params } | null {
  for (const route of routes) {
    const params = matchRoute(route.path, path);
    if (params) return { route, params };
  }
  return null;
}
