import { useEffect, useState } from 'react';

// Small fetch helper: typed JSON in/out, cookies included (same origin),
// errors thrown as { status, error, detail } like the backend sends them.

export interface ApiError {
  status: number;
  error: string;
  detail: string;
}

// Sent with every request so the backend can tell our XHR/fetch calls from cross-site forms.
export const CLIENT_HEADER = { 'x-requested-with': 'mcp-auth-lab' } as const;

let unauthorizedHandler: (() => void) | null = null;

/** Called whenever any request comes back 401 (the app treats that as "signed out"). */
export function onUnauthorized(handler: (() => void) | null) {
  unauthorizedHandler = handler;
}

export function signalUnauthorized() {
  unauthorizedHandler?.();
}

interface ApiInit {
  method?: string;
  body?: unknown;
  signal?: AbortSignal;
}

export async function api<T>(path: string, init: ApiInit = {}): Promise<T> {
  const headers: Record<string, string> = { accept: 'application/json', ...CLIENT_HEADER };
  if (init.body !== undefined) headers['content-type'] = 'application/json';

  let res: Response;
  try {
    res = await fetch(path, {
      method: init.method ?? 'GET',
      headers,
      body: init.body === undefined ? undefined : JSON.stringify(init.body),
      credentials: 'same-origin',
      signal: init.signal,
    });
  } catch (err) {
    if (init.signal?.aborted) throw err;
    throw networkError();
  }

  if (res.status === 401) signalUnauthorized();
  if (!res.ok) throw await readError(res);
  if (res.status === 204) return undefined as T;

  const type = res.headers.get('content-type') ?? '';
  return (type.includes('json') ? await res.json() : await res.text()) as T;
}

export function networkError(): ApiError {
  return { status: 0, error: 'network_error', detail: 'Could not reach the server.' };
}

/** Turns a failed response (fetch or XHR body text) into an ApiError. */
export function parseError(status: number, bodyText: string, statusText = ''): ApiError {
  try {
    const body = JSON.parse(bodyText) as { error?: unknown; detail?: unknown };
    if (body && typeof body === 'object') {
      return {
        status,
        error: typeof body.error === 'string' ? body.error : `http_${status}`,
        detail: typeof body.detail === 'string' ? body.detail : statusText || `HTTP ${status}`,
      };
    }
  } catch {
    // not JSON — fall through
  }
  return { status, error: `http_${status}`, detail: statusText || `HTTP ${status}` };
}

async function readError(res: Response): Promise<ApiError> {
  const text = await res.text().catch(() => '');
  return parseError(res.status, text, res.statusText);
}

export function isApiError(value: unknown): value is ApiError {
  return typeof value === 'object' && value !== null && 'status' in value && 'error' in value;
}

export function errorText(value: unknown): string {
  if (isApiError(value)) return value.detail || value.error;
  if (value instanceof Error) return value.message;
  return String(value);
}

export interface ApiState<T> {
  data: T | null;
  error: ApiError | null;
  loading: boolean;
  reload: () => void;
}

/**
 * Fetch `path` when it changes (null = don't fetch). Changing `refreshKey` refetches
 * in the background while keeping the previous data on screen.
 */
export function useApi<T>(path: string | null, refreshKey?: unknown): ApiState<T> {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [loading, setLoading] = useState(path !== null);
  const [nonce, setNonce] = useState(0);

  useEffect(() => {
    if (path === null) {
      setLoading(false);
      return;
    }
    const controller = new AbortController();
    setLoading(true);
    api<T>(path, { signal: controller.signal }).then(
      (result) => {
        setData(result);
        setError(null);
        setLoading(false);
      },
      (err: unknown) => {
        if (controller.signal.aborted) return;
        setError(isApiError(err) ? err : { status: 0, error: 'error', detail: errorText(err) });
        setLoading(false);
      },
    );
    return () => controller.abort();
  }, [path, refreshKey, nonce]);

  return { data, error, loading, reload: () => setNonce((n) => n + 1) };
}
