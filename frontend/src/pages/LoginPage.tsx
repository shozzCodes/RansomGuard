import { useState } from 'react';
import type { FormEvent } from 'react';
import { ApiError } from '../api/client';
import { BrandMark, Icon } from '../components/Icon';
import { Banner } from '../components/StateViews';
import { friendlyError } from '../lib/errors';
import { passwordChecks, usernameOk } from '../lib/password';
import { useAuth } from '../state/auth';
import { usePageTitle } from '../state/useAsync';

export interface LoginViewProps {
  mode: 'login' | 'setup';
  notice: string | null;
  busy: boolean;
  error: string | null;
  onSubmit: (username: string, password: string) => void;
}

export function LoginView({ mode, notice, busy, error, onSubmit }: LoginViewProps) {
  const setup = mode === 'setup';
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const checks = passwordChecks(password, username);
  const valid = !setup || (usernameOk(username) && checks.every((c) => c.ok) && password === confirm);
  const filled = username.trim() !== '' && password !== '';

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!busy && filled && valid) onSubmit(username.trim(), password);
  };

  return (
    <div className="auth">
      <div className="auth__card">
        <div className="auth__brand"><BrandMark className="brand__mark" />RansomGuard</div>
        <h1>{setup ? 'Create the administrator account' : 'Sign in'}</h1>
        <p className="muted">
          {setup
            ? 'This is the first start. The account you create here is the only one, and it can change everything. Choose a long passphrase.'
            : 'Memory-feature triage for suspected malware. Decision support only, not antivirus.'}
        </p>
        <form onSubmit={submit} noValidate>
          {notice ? <Banner tone="info"><p>{notice}</p></Banner> : null}
          {error ? <Banner tone="error"><p>{error}</p></Banner> : null}
          <div className="field">
            <label htmlFor="username">Username</label>
            <input id="username" className="input" autoComplete="username" autoCapitalize="none" spellCheck={false} value={username}
              onChange={(e) => setUsername(e.target.value)} aria-describedby={setup ? 'username-hint' : undefined} />
            {setup ? <span id="username-hint" className="hint">3 to 32 letters, digits, dots, underscores or hyphens.</span> : null}
          </div>
          <div className="field">
            <label htmlFor="password">{setup ? 'Passphrase' : 'Password'}</label>
            <input id="password" className="input" type="password" autoComplete={setup ? 'new-password' : 'current-password'} value={password}
              onChange={(e) => setPassword(e.target.value)} aria-describedby={setup ? 'pw-checks' : undefined} />
            {setup ? (
              <ul id="pw-checks" className="checklist">
                {checks.map((c) => (
                  <li key={c.id} data-ok={c.ok}><Icon name={c.ok ? 'check' : 'info'} className="icon" /><span>{c.label}</span></li>
                ))}
              </ul>
            ) : null}
          </div>
          {setup ? (
            <div className="field">
              <label htmlFor="confirm">Repeat the passphrase</label>
              <input id="confirm" className="input" type="password" autoComplete="new-password" value={confirm}
                onChange={(e) => setConfirm(e.target.value)} aria-invalid={confirm !== '' && confirm !== password} />
              {confirm !== '' && confirm !== password ? <span className="hint" role="alert">The two entries do not match.</span> : null}
            </div>
          ) : null}
          <button type="submit" className="btn btn--primary" disabled={busy || !filled || !valid}>
            {busy ? <span className="spinner" aria-hidden="true" /> : null}
            {setup ? 'Create account and sign in' : 'Sign in'}
          </button>
        </form>
      </div>
    </div>
  );
}

export function LoginPage() {
  const { state, login, setup } = useAuth();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const isSetup = state.kind === 'anonymous' && state.setupRequired;
  usePageTitle(isSetup ? 'Create account' : 'Sign in');

  const run = async (username: string, password: string) => {
    setBusy(true);
    setError(null);
    try {
      await (isSetup ? setup(username, password) : login(username, password));
    } catch (e) {
      setError(e instanceof ApiError ? friendlyError(e) : 'Something went wrong. Try again.');
      setBusy(false);
    }
  };

  return <LoginView mode={isSetup ? 'setup' : 'login'} notice={state.kind === 'anonymous' ? state.notice : null} busy={busy} error={error} onSubmit={run} />;
}
