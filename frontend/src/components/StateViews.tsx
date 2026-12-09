import type { ReactNode } from 'react';
import type { ApiError } from '../api/client';
import { friendlyError } from '../lib/errors';
import { Icon } from './Icon';

export function Loading({ label = 'Loading' }: { label?: string }) {
  return (
    <div className="state" role="status" aria-live="polite">
      <span className="spinner" aria-hidden="true" />
      <span>{label}…</span>
    </div>
  );
}

export function Skeleton({ height = '1rem', width = '100%' }: { height?: string; width?: string }) {
  return <div className="skeleton" style={{ height, width }} aria-hidden="true" />;
}

export function ErrorState({ error, onRetry, title = 'Could not load this page' }: { error: ApiError; onRetry?: () => void; title?: string }) {
  return (
    <div className="state" role="alert">
      <Icon name="alert" className="icon" />
      <h2>{title}</h2>
      <p>{friendlyError(error)}</p>
      {error.requestId ? <p className="small">Reference: <code>{error.requestId}</code></p> : null}
      {onRetry ? <button type="button" className="btn" onClick={onRetry}>Try again</button> : null}
    </div>
  );
}

export function EmptyState({ title, children, action }: { title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="state">
      <h2>{title}</h2>
      {children ? <p>{children}</p> : null}
      {action}
    </div>
  );
}

export function Banner({ tone, title, children }: { tone: 'error' | 'warn' | 'ok' | 'info'; title?: string; children?: ReactNode }) {
  const icon = tone === 'ok' ? 'check' : tone === 'info' ? 'info' : 'alert';
  return (
    <div className={`banner banner--${tone}`} role={tone === 'error' ? 'alert' : 'status'}>
      <Icon name={icon} />
      <div>
        {title ? <p className="banner__title">{title}</p> : null}
        {children}
      </div>
    </div>
  );
}

/** A short list of column names: first few, then "+N more". */
export function Chips({ items, max = 8 }: { items: string[]; max?: number }) {
  const shown = items.slice(0, max);
  return (
    <div className="chips">
      {shown.map((c) => <code key={c}>{c}</code>)}
      {items.length > max ? <span className="small muted">+{items.length - max} more</span> : null}
    </div>
  );
}
