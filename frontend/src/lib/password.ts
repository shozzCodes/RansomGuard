// Client-side hints only: the server is the authority (it also rejects common passwords).

export interface PasswordCheck {
  id: string;
  label: string;
  ok: boolean;
}

export function passwordChecks(password: string, username: string): PasswordCheck[] {
  const u = username.trim().toLowerCase();
  return [
    { id: 'length', label: 'At least 12 characters', ok: password.length >= 12 },
    { id: 'max', label: 'No more than 128 characters', ok: password.length <= 128 },
    { id: 'variety', label: 'At least 5 different characters', ok: new Set(password).size >= 5 },
    { id: 'username', label: 'Does not contain your username', ok: !u || !password.toLowerCase().includes(u) },
  ];
}

export function passwordOk(password: string, username: string): boolean {
  return passwordChecks(password, username).every((c) => c.ok);
}

export function usernameOk(username: string): boolean {
  return /^[A-Za-z0-9._-]{3,32}$/.test(username.trim());
}
