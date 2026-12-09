import { describe, expect, it } from 'vitest';
import { ApiError } from '../api/client';
import { friendlyError } from './errors';

const err = (code: string, message = 'Server message.', details: Record<string, unknown> = {}, status = 400) => new ApiError(status, code, message, details);

describe('friendlyError', () => {
  it('turns the retry delay into minutes and seconds', () => {
    expect(friendlyError(err('rate_limited', '', { retry_after_seconds: 45 }, 429))).toBe('Too many attempts. Try again in 45 seconds.');
    expect(friendlyError(err('rate_limited', '', { retry_after_seconds: 80 }, 429))).toBe('Too many attempts. Try again in 1 minute 20 seconds.');
    expect(friendlyError(err('rate_limited', '', { retry_after_seconds: 120 }, 429))).toBe('Too many attempts. Try again in 2 minutes.');
    expect(friendlyError(err('rate_limited', '', {}, 429))).toBe('Too many attempts. Try again in 1 minute.');
  });
  it('summarises column problems with the right plurals', () => {
    expect(friendlyError(err('invalid_columns', '', { missing_count: 1, unexpected_count: 0 }))).toBe('1 expected column is missing.');
    expect(friendlyError(err('invalid_columns', '', { missing_count: 3, unexpected_count: 2 }))).toBe('3 expected columns are missing and 2 columns are not recognised.');
  });
  it('explains model and session problems without jargon', () => {
    expect(friendlyError(err('model_unavailable', '', {}, 503))).toContain('not available');
    expect(friendlyError(err('csrf_failed', '', {}, 403))).toBe('Your session needs refreshing. Sign in again.');
    expect(friendlyError(err('unauthorized', 'Invalid username or password.', {}, 401))).toBe('Invalid username or password.');
  });
  it('lists password problems and falls back to the server message', () => {
    expect(friendlyError(err('weak_password', 'x', { problems: ['Use at least 12 characters.', 'Too common.'] }))).toBe('Use at least 12 characters. Too common.');
    expect(friendlyError(err('something_else', 'Plain message.'))).toBe('Plain message.');
    expect(friendlyError(new ApiError(0, 'network_error', 'Cannot reach the server.'))).toBe('Cannot reach the server.');
  });
});
