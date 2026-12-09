import { useState } from 'react';
import type { ReactNode } from 'react';
import { Shell } from './components/Shell';
import { ErrorState, Loading } from './components/StateViews';
import { resolveRoute } from './lib/routes';
import type { RouteDef } from './lib/routes';
import { AnalyzePage } from './pages/AnalyzePage';
import { DashboardPage } from './pages/DashboardPage';
import { LoginPage } from './pages/LoginPage';
import { NotFoundPage } from './pages/NotFoundPage';
import { ScanPage } from './pages/ScanPage';
import { AuthProvider, useAuth } from './state/auth';
import { RouterProvider, useRouter } from './state/router';
import { ThemeProvider } from './state/theme';
import { ToastProvider } from './state/toast';

const ROUTES: RouteDef<ReactNode>[] = [
  { path: '/', render: () => <DashboardPage /> },
  { path: '/analyze', render: () => <AnalyzePage /> },
  { path: '/scans/:id', render: (p) => <ScanPage key={p.id} id={p.id ?? ''} /> },
];

function Routes() {
  const { path } = useRouter();
  const hit = resolveRoute(ROUTES, path);
  return <>{hit ? hit.route.render(hit.params) : <NotFoundPage />}</>;
}

function Gate() {
  const { state, logout, retry } = useAuth();
  const [signingOut, setSigningOut] = useState(false);
  if (state.kind === 'loading') return <div className="auth"><Loading label="Starting" /></div>;
  if (state.kind === 'unreachable') return <div className="auth"><ErrorState error={state.error} onRetry={retry} title="Cannot reach RansomGuard" /></div>;
  if (state.kind === 'anonymous') return <LoginPage />;
  const out = async () => { setSigningOut(true); await logout(); setSigningOut(false); };
  return (
    <Shell username={state.username} onLogout={signingOut ? () => undefined : out}>
      <Routes />
    </Shell>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <ThemeProvider>
        <ToastProvider>
          <RouterProvider>
            <Gate />
          </RouterProvider>
        </ToastProvider>
      </ThemeProvider>
    </AuthProvider>
  );
}
