import { useEffect, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { api } from '../api/client';
import type { ModelInfo } from '../api/types';
import { useRouter, Link } from '../state/router';
import { useTheme } from '../state/theme';
import type { ThemePref } from '../state/theme';
import { useAsync } from '../state/useAsync';
import { BrandMark, Icon } from './Icon';
import type { IconName } from './Icon';
import { Banner } from './StateViews';

interface NavDef {
  to?: string;
  label: string;
  icon: IconName;
  end?: boolean;
  soon?: boolean;
}

export const NAV: NavDef[] = [
  { to: '/', label: 'Dashboard', icon: 'gauge', end: true },
  { to: '/analyze', label: 'Analyze', icon: 'search' },
  { label: 'Batch scan', icon: 'layers', soon: true },
  { label: 'History', icon: 'clock', soon: true },
  { label: 'Reports', icon: 'file', soon: true },
  { label: 'Settings', icon: 'sliders', soon: true },
];

const THEMES: Array<{ id: ThemePref; label: string; icon: IconName }> = [
  { id: 'system', label: 'Match system', icon: 'monitor' },
  { id: 'light', label: 'Light', icon: 'sun' },
  { id: 'dark', label: 'Dark', icon: 'moon' },
];

interface Props {
  username: string;
  onLogout: () => void;
  children: ReactNode;
}

export function Shell({ username, onLogout, children }: Props) {
  const { path } = useRouter();
  const { pref, setPref } = useTheme();
  const [open, setOpen] = useState(false);
  const main = useRef<HTMLElement>(null);
  const first = useRef(true);
  const model = useAsync((signal) => api.get<ModelInfo>('/model', { signal }), []);

  // after navigating, move focus to the page so keyboard and screen-reader users start at the top
  useEffect(() => {
    setOpen(false);
    if (first.current) { first.current = false; return; }
    main.current?.focus();
  }, [path]);

  const info = model.data;
  const status = model.loading && !info ? 'Checking model…' : info?.available ? `Model ${info.version} ready` : 'Model unavailable';

  return (
    <div className="app">
      <a className="skip" href="#main">Skip to content</a>
      <aside className={`rail${open ? ' rail--open' : ''}`}>
        <Link to="/" className="brand"><BrandMark />RansomGuard</Link>
        <button type="button" className="btn btn--ghost menu-btn" aria-expanded={open} aria-controls="rail-body" onClick={() => setOpen((o) => !o)}>
          <Icon name={open ? 'x' : 'menu'} /><span className="visually-hidden">Menu</span>
        </button>
        <div className="rail__body" id="rail-body">
          <nav aria-label="Main">
            <ul className="rail__nav">
              {NAV.map((n) => {
                const active = n.to ? (n.end ? path === n.to : path === n.to || path.startsWith(`${n.to}/`)) : false;
                return (
                  <li key={n.label}>
                    {n.to ? (
                      <Link to={n.to} className="nav-item" aria-current={active ? 'page' : undefined}><Icon name={n.icon} />{n.label}</Link>
                    ) : (
                      <span className="nav-item" aria-disabled="true"><Icon name={n.icon} />{n.label}<span className="tag">Soon</span></span>
                    )}
                  </li>
                );
              })}
            </ul>
          </nav>
          <div className="rail__foot">
            <span role="status">{status}</span>
            <div className="seg" role="group" aria-label="Colour theme">
              {THEMES.map((t) => (
                <button key={t.id} type="button" aria-pressed={pref === t.id} onClick={() => setPref(t.id)} title={t.label}>
                  <Icon name={t.icon} /><span className="visually-hidden">{t.label}</span>
                </button>
              ))}
            </div>
            <div className="rail__user">
              <span>{username}</span>
              <button type="button" className="btn btn--small" onClick={onLogout}><Icon name="logout" />Sign out</button>
            </div>
          </div>
        </div>
      </aside>
      <main id="main" className="main" tabIndex={-1} ref={main}>
        {info && !info.available ? (
          <div className="page" style={{ paddingBottom: 0 }}>
            <Banner tone="error" title="The detection model is not available">
              <p>Scans cannot be scored until it is loaded. Ask the administrator to check the server logs.</p>
            </Banner>
          </div>
        ) : null}
        {children}
      </main>
    </div>
  );
}
