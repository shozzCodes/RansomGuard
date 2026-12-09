import { describe, expect, it } from 'vitest';
import { passwordChecks, passwordOk, usernameOk } from './password';

describe('passwordChecks', () => {
  it('accepts a long varied passphrase', () => {
    expect(passwordOk('correct horse battery staple', 'admin')).toBe(true);
  });
  it('flags each rule separately', () => {
    const by = (pw: string, u = 'admin') => Object.fromEntries(passwordChecks(pw, u).map((c) => [c.id, c.ok]));
    expect(by('short')).toEqual({ length: false, max: true, variety: true, username: true });
    expect(by('aaaaaaaaaaaaaaaa').variety).toBe(false);
    expect(by('x'.repeat(129)).max).toBe(false);
    expect(by('my-ADMIN-passphrase!').username).toBe(false);
    expect(by('anything long enough', '').username).toBe(true);
  });
});

describe('usernameOk', () => {
  it('matches the server rule', () => {
    expect(usernameOk('admin.user-1')).toBe(true);
    for (const bad of ['', 'ab', 'a b', 'a'.repeat(33), '<x>', 'semi;colon']) expect(usernameOk(bad)).toBe(false);
  });
});
