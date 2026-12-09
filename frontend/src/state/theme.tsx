import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import type { ReactNode } from 'react';
import { api } from '../api/client';
import type { SettingsResponse } from '../api/types';
import { useAuth } from './auth';

export type ThemePref = 'system' | 'light' | 'dark';
const KEY = 'rg-theme';

function stored(): ThemePref {
  try {
    const v = localStorage.getItem(KEY);
    return v === 'light' || v === 'dark' ? v : 'system';
  } catch {
    return 'system';
  }
}

function apply(pref: ThemePref): void {
  const root = document.documentElement;
  if (pref === 'system') delete root.dataset.theme;
  else root.dataset.theme = pref;
  try {
    if (pref === 'system') localStorage.removeItem(KEY);
    else localStorage.setItem(KEY, pref);
  } catch {
    /* storage unavailable: the choice lasts for this page only */
  }
}

interface ThemeValue {
  pref: ThemePref;
  setPref: (p: ThemePref) => void;
}
const ThemeContext = createContext<ThemeValue | null>(null);

export function ThemeProvider({ children }: { children: ReactNode }) {
  const { state } = useAuth();
  const [pref, setPrefState] = useState<ThemePref>(stored);
  const authed = state.kind === 'authenticated';

  // the saved account setting wins once we know who is signed in
  useEffect(() => {
    if (!authed) return;
    const ctrl = new AbortController();
    api.get<SettingsResponse>('/settings', { signal: ctrl.signal }).then(
      (s) => { setPrefState(s.settings.theme); apply(s.settings.theme); },
      () => undefined,
    );
    return () => ctrl.abort();
  }, [authed]);

  const setPref = useCallback((p: ThemePref) => {
    setPrefState(p);
    apply(p);
    if (authed) api.put('/settings', { theme: p }).catch(() => undefined);
  }, [authed]);

  const value = useMemo(() => ({ pref, setPref }), [pref, setPref]);
  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>;
}

export function useTheme(): ThemeValue {
  const v = useContext(ThemeContext);
  if (!v) throw new Error('useTheme must be used inside <ThemeProvider>');
  return v;
}
