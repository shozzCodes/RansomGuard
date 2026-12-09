import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import type { AnchorHTMLAttributes, MouseEvent, ReactNode } from 'react';
import { normalizePath } from '../lib/routes';

interface RouterValue {
  path: string;
  search: string;
  navigate: (to: string, opts?: { replace?: boolean }) => void;
}

const RouterContext = createContext<RouterValue | null>(null);

function here(fallback = '/') {
  if (typeof window === 'undefined') return { path: normalizePath(fallback), search: '' }; // server-side rendering / tests
  return { path: normalizePath(window.location.pathname), search: window.location.search };
}

export function RouterProvider({ children, initialPath }: { children: ReactNode; initialPath?: string }) {
  const [loc, setLoc] = useState(() => here(initialPath));

  useEffect(() => {
    const onPop = () => setLoc(here());
    window.addEventListener('popstate', onPop);
    return () => window.removeEventListener('popstate', onPop);
  }, []);

  const navigate = useCallback((to: string, opts?: { replace?: boolean }) => {
    const url = new URL(to, window.location.origin);
    if (url.origin !== window.location.origin) {
      window.location.assign(to); // never keep a foreign URL inside the app
      return;
    }
    const full = url.pathname + url.search;
    if (opts?.replace) window.history.replaceState(null, '', full);
    else window.history.pushState(null, '', full);
    setLoc({ path: normalizePath(url.pathname), search: url.search });
    window.scrollTo(0, 0);
  }, []);

  const value = useMemo(() => ({ ...loc, navigate }), [loc, navigate]);
  return <RouterContext.Provider value={value}>{children}</RouterContext.Provider>;
}

export function useRouter(): RouterValue {
  const v = useContext(RouterContext);
  if (!v) throw new Error('useRouter must be used inside <RouterProvider>');
  return v;
}

type LinkProps = { to: string } & Omit<AnchorHTMLAttributes<HTMLAnchorElement>, 'href'>;

export function Link({ to, onClick, children, ...rest }: LinkProps) {
  const { navigate } = useRouter();
  const handle = (e: MouseEvent<HTMLAnchorElement>) => {
    onClick?.(e);
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || rest.target === '_blank') return;
    e.preventDefault();
    navigate(to);
  };
  return (
    <a href={to} onClick={handle} {...rest}>
      {children}
    </a>
  );
}
