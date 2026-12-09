import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import type { ReactNode } from 'react';
import { ApiError, api, onUnauthorized, setCsrfToken } from '../api/client';
import type { SessionInfo } from '../api/types';

export type AuthState =
  | { kind: 'loading' }
  | { kind: 'unreachable'; error: ApiError }
  | { kind: 'anonymous'; setupRequired: boolean; notice: string | null }
  | { kind: 'authenticated'; username: string; expiresAt: string };

interface AuthValue {
  state: AuthState;
  login: (username: string, password: string) => Promise<void>;
  setup: (username: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  retry: () => void;
}

const AuthContext = createContext<AuthValue | null>(null);

async function probe(): Promise<AuthState> {
  try {
    const s = await api.get<SessionInfo>('/auth/me', { quiet401: true });
    setCsrfToken(s.csrf_token);
    return { kind: 'authenticated', username: s.user.username, expiresAt: s.expires_at };
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) {
      const st = await api.get<{ setup_required: boolean }>('/auth/status');
      return { kind: 'anonymous', setupRequired: st.setup_required, notice: null };
    }
    throw e;
  }
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<AuthState>({ kind: 'loading' });
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    let alive = true;
    setState({ kind: 'loading' });
    probe().then(
      (s) => { if (alive) setState(s); },
      (e: unknown) => { if (alive) setState({ kind: 'unreachable', error: e instanceof ApiError ? e : new ApiError(0, 'unexpected', 'Something went wrong.') }); },
    );
    return () => { alive = false; };
  }, [attempt]);

  useEffect(
    () => onUnauthorized(() => {
      setCsrfToken(null);
      setState((s) => (s.kind === 'authenticated' ? { kind: 'anonymous', setupRequired: false, notice: 'Your session ended. Sign in again.' } : s));
    }),
    [],
  );

  const login = useCallback(async (username: string, password: string) => {
    const s = await api.post<SessionInfo>('/auth/login', { username, password }, { quiet401: true });
    setCsrfToken(s.csrf_token);
    setState({ kind: 'authenticated', username: s.user.username, expiresAt: s.expires_at });
  }, []);

  const setup = useCallback(async (username: string, password: string) => {
    await api.post('/auth/setup', { username, password });
    await login(username, password);
  }, [login]);

  const logout = useCallback(async () => {
    try {
      await api.post('/auth/logout');
    } catch {
      /* already signed out on the server */
    }
    setCsrfToken(null);
    setState({ kind: 'anonymous', setupRequired: false, notice: 'You signed out.' });
  }, []);

  const retry = useCallback(() => setAttempt((n) => n + 1), []);
  const value = useMemo(() => ({ state, login, setup, logout, retry }), [state, login, setup, logout, retry]);
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthValue {
  const v = useContext(AuthContext);
  if (!v) throw new Error('useAuth must be used inside <AuthProvider>');
  return v;
}
