import { describe, expect, it } from 'vitest';
import { ApiError, api, buildUrl, errorFromBody, onUnauthorized, request, setCsrfToken } from './client';

type Call = { url: string; init: RequestInit };

function stub(responder: (call: Call) => Response | Promise<Response>): Call[] {
  const calls: Call[] = [];
  (globalThis as { fetch: unknown }).fetch = async (url: string, init: RequestInit) => {
    const c = { url, init };
    calls.push(c);
    return responder(c);
  };
  return calls;
}
const json = (body: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', ...headers } });

describe('buildUrl', () => {
  it('prefixes the API base and drops empty query values', () => {
    expect(buildUrl('/scans')).toBe('/api/v1/scans');
    expect(buildUrl('/scans', { verdict: 'low', q: '', limit: 10, x: undefined, y: null })).toBe('/api/v1/scans?verdict=low&limit=10');
  });
});

describe('errorFromBody', () => {
  it('reads the stable error shape, with a fallback for anything else', () => {
    const e = errorFromBody(400, { error: { code: 'invalid_columns', message: 'Nope', details: { missing: ['a'] }, request_id: 'r1' } }, null);
    expect(e).toBeInstanceOf(ApiError);
    expect([e.status, e.code, e.message, e.requestId]).toEqual([400, 'invalid_columns', 'Nope', 'r1']);
    expect(e.details).toEqual({ missing: ['a'] });
    const f = errorFromBody(502, '<html>bad gateway</html>', 'hdr');
    expect([f.code, f.requestId]).toEqual(['http_error', 'hdr']);
  });
});

describe('request', () => {
  it('sends credentials and no CSRF header on GET', async () => {
    setCsrfToken('tok');
    const calls = stub(() => json({ ok: true }));
    expect(await api.get<{ ok: boolean }>('/model')).toEqual({ ok: true });
    const init = calls[0]!.init;
    expect(init.credentials).toBe('same-origin');
    expect((init.headers as Record<string, string>)['X-CSRF-Token']).toBeUndefined();
  });
  it('adds the CSRF header on state-changing calls and serialises JSON', async () => {
    setCsrfToken('tok-123');
    const calls = stub(() => json({ id: 'x' }, 201));
    await api.post('/scans', { features: { a: 1 } });
    const h = calls[0]!.init.headers as Record<string, string>;
    expect(h['X-CSRF-Token']).toBe('tok-123');
    expect(h['Content-Type']).toBe('application/json');
    expect(calls[0]!.init.body).toBe('{"features":{"a":1}}');
    setCsrfToken(null);
    await api.del('/scans/x');
    expect((calls[1]!.init.headers as Record<string, string>)['X-CSRF-Token']).toBeUndefined();
  });
  it('returns undefined for 204', async () => {
    stub(() => new Response(null, { status: 204 }));
    expect(await api.del('/scans/x')).toBeUndefined();
  });
  it('turns error bodies into ApiError and carries the request id', async () => {
    stub(() => json({ error: { code: 'not_found', message: 'Scan not found.', details: {} } }, 404, { 'x-request-id': 'abc' }));
    try {
      await api.get('/scans/zzz');
      expect('no throw').toBe('should have thrown');
    } catch (e) {
      expect(e).toBeInstanceOf(ApiError);
      expect([(e as ApiError).status, (e as ApiError).code, (e as ApiError).requestId]).toEqual([404, 'not_found', 'abc']);
    }
  });
  it('notifies listeners on 401 unless quiet, and unsubscribes', async () => {
    stub(() => json({ error: { code: 'unauthorized', message: 'Sign in.', details: {} } }, 401));
    let hits = 0;
    const off = onUnauthorized(() => { hits++; });
    await request('GET', '/auth/me').catch(() => undefined);
    await request('GET', '/auth/me', { quiet401: true }).catch(() => undefined);
    expect(hits).toBe(1);
    off();
    await request('GET', '/model').catch(() => undefined);
    expect(hits).toBe(1);
  });
  it('maps a network failure to a friendly error', async () => {
    (globalThis as { fetch: unknown }).fetch = async () => { throw new TypeError('fetch failed'); };
    try {
      await api.get('/model');
      expect('no throw').toBe('should have thrown');
    } catch (e) {
      expect((e as ApiError).code).toBe('network_error');
      expect((e as ApiError).message).toContain('Cannot reach the server');
    }
  });
  it('lets an abort through unchanged so callers can ignore it', async () => {
    (globalThis as { fetch: unknown }).fetch = async () => { throw new DOMException('aborted', 'AbortError'); };
    try {
      await api.get('/model');
      expect('no throw').toBe('should have thrown');
    } catch (e) {
      expect((e as Error).name).toBe('AbortError');
    }
  });
});
