export class APIError extends Error {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

let csrf = '';
let grant = null;
let pendingUnlock;
let askForUnlock;
let onExpired;
let onWindow;
let generation = 0;

export function configureAPI(handlers) {
  ({ askForUnlock, onExpired, onWindow } = handlers);
}

function csrfCookie() {
  const match = document.cookie.match(/(?:^|;\s*)__Host-shield-csrf=([A-Za-z0-9_-]{43})(?:;|$)/);
  return match?.[1] || csrf;
}

export async function request(route, { data, query, step, allowUnauthorized = false } = {}) {
  const path = new URL('/api/' + route, location.origin);
  for (const [key, value] of Object.entries(query || {})) {
    if (value !== undefined && value !== null && value !== '') path.searchParams.set(key, value);
  }
  const headers = { Accept: 'application/json' };
  if (data !== undefined) {
    headers['Content-Type'] = 'application/json';
    const token = csrfCookie();
    if (token) headers['X-CSRF-Token'] = token;
    if (step) headers['X-Shield-Step-Up'] = step;
  }
  let response;
  let result;
  try {
    response = await fetch(path, {
      method: data === undefined ? 'GET' : 'POST', headers,
      body: data === undefined ? undefined : JSON.stringify(data), credentials: 'same-origin', cache: 'no-store',
    });
    result = await response.json();
  } catch {
    throw new APIError(0, 'network');
  }
  if (!response.ok || !result.ok) {
    const error = new APIError(response.status, result.error?.code ?? 'network', result.error?.message);
    if (response.status === 401 && !allowUnauthorized) onExpired?.();
    throw error;
  }
  return result.data;
}

export async function signIn(challenge, code, recovery) {
  const session = await request('auth/2fa', { data: { challenge, code, recovery }, allowUnauthorized: true });
  csrf = session.csrf;
  return session;
}

export function secondsLeft() {
  if (!grant) return 0;
  return Math.max(0, Math.ceil((grant.deadline - performance.now()) / 1000));
}

function setGrant(value) {
  grant = value;
  onWindow?.();
}

export function resetCredentials() {
  generation += 1;
  csrf = '';
  setGrant(null);
}

export async function unlock(code) {
  const activeGeneration = generation;
  const started = performance.now();
  const result = await request('step-up/unlock', { data: { code }, allowUnauthorized: true });
  if (activeGeneration !== generation) throw new APIError(0, 'cancelled');
  const deadline = result.ttl_seconds ? started + result.ttl_seconds * 1000
    : performance.now() + result.expires * 1000 - Date.now();
  setGrant({ token: result.token, deadline });
}

export async function lock() {
  await request('step-up/lock', { data: {} });
  setGrant(null);
}

export function ensureWindow() {
  if (secondsLeft()) return Promise.resolve(true);
  pendingUnlock ??= Promise.resolve(askForUnlock()).finally(() => { pendingUnlock = undefined; });
  return pendingUnlock;
}

export async function write(method, data) {
  const activeGeneration = generation;
  for (let attempt = 0; attempt < 2; attempt += 1) {
    if (!await ensureWindow() || activeGeneration !== generation) throw new APIError(0, 'cancelled');
    const step = grant?.token;
    try {
      return await request('operations/' + method, { data, step, allowUnauthorized: true });
    } catch (error) {
      if (error.status !== 401) throw error;
      if (error.message !== 'step-up required') {
        onExpired?.();
        throw error;
      }
      if (grant?.token === step) setGrant(null);
    }
  }
  throw new APIError(401, 'auth', 'step-up required');
}

export function subscribe({ onAccess, onReset, onStatus }) {
  let stream;
  let state = 'connecting';
  let closed = false;
  let check;
  let retry = 2500;
  onStatus(state);

  function connect() {
    stream = new EventSource('/api/events');
    stream.addEventListener('open', () => {
      if (state === 'reconnecting') onReset();
      onStatus(state = 'live');
      clearTimeout(check);
      check = undefined;
      retry = 2500;
    });
    stream.addEventListener('access', (event) => {
      let record;
      try { record = JSON.parse(event.data); } catch { return; }
      onAccess(record);
    });
    stream.addEventListener('reset', onReset);
    stream.addEventListener('error', () => {
      onStatus(state = 'reconnecting');
      if (closed || check) return;
      check = setTimeout(async () => {
        try {
          await request('auth/session', { allowUnauthorized: true });
        } catch (error) {
          if (!closed && error.status === 401) onExpired?.();
        } finally {
          check = undefined;
        }
        if (!closed && stream.readyState === EventSource.CLOSED) {
          // EventSource retries interrupted streams but stops on some HTTP errors.
          retry = Math.min(retry * 2, 20000);
          connect();
        }
      }, retry);
    });
  }
  connect();
  return () => {
    closed = true;
    clearTimeout(check);
    stream.close();
  };
}
