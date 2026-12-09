import { ApiError } from '../api/client';

function duration(seconds: number): string {
  const s = Math.max(1, Math.round(seconds));
  if (s < 60) return `${s} second${s === 1 ? '' : 's'}`;
  const m = Math.floor(s / 60);
  const r = s % 60;
  return `${m} minute${m === 1 ? '' : 's'}${r ? ` ${r} second${r === 1 ? '' : 's'}` : ''}`;
}

/** One plain-language sentence for an API error. The server's code is the contract; this is the wording. */
export function friendlyError(e: ApiError): string {
  const d = e.details as Record<string, unknown>;
  switch (e.code) {
    case 'network_error':
      return e.message;
    case 'rate_limited':
      return `Too many attempts. Try again in ${duration(Number(d.retry_after_seconds ?? 60))}.`;
    case 'csrf_failed':
    case 'unauthorized':
      return e.status === 401 && e.message ? e.message : 'Your session needs refreshing. Sign in again.';
    case 'model_unavailable':
      return 'The detection model is not available right now, so nothing can be scored. Ask the administrator to check the server.';
    case 'invalid_columns': {
      const m = Number(d.missing_count ?? 0);
      const u = Number(d.unexpected_count ?? 0);
      const parts = [m ? `${m} expected column${m === 1 ? ' is' : 's are'} missing` : '', u ? `${u} column${u === 1 ? ' is' : 's are'} not recognised` : ''].filter(Boolean);
      return `${parts.join(' and ') || 'The columns do not match'}.`;
    }
    case 'invalid_value':
      return `${Number(d.count ?? 0) || 'Some'} value${Number(d.count ?? 0) === 1 ? ' is' : 's are'} empty or not a plain number.`;
    case 'weak_password': {
      const p = Array.isArray(d.problems) ? (d.problems as string[]) : [];
      return p.length ? p.join(' ') : e.message;
    }
    default:
      return e.message;
  }
}
