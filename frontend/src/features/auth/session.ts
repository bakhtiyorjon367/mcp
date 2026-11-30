import { api, errorText, onUnauthorized } from '../../shared/api';
import { createStore } from '../../shared/store';
import type { Me, PublicConfig, Settings } from '../../shared/types';
import { connectEvents, disconnectEvents, onSettingsEvent } from '../events/live';

// Who is signed in + the public config. Everything else in the app reads these from here.

/** Used until /api/config answers (and if the backend is unreachable). */
export const FALLBACK_CONFIG: PublicConfig = {
  issuer: 'https://chuncheon.uz',
  mcp_url: 'https://chuncheon.uz/mcp',
  google_enabled: true,
  max_upload_bytes: 20 * 1024 * 1024,
  allowed_extensions: ['.txt', '.md'],
  protocol_versions: { modern: ['2026-07-28'], legacy: ['2025-11-25', '2025-06-18', '2025-03-26'] },
  anthropic_egress_ranges: ['160.79.104.0/21', '153.61.208.0/20'],
  openai_egress: { source: 'https://openai.com/chatgpt-connectors.json', prefixes: 0, as_of: null },
  settings: { mcp_auth_mode: 'lazy', client_registration: 'cimd_and_dcr', access_token_ttl: 900 },
};

interface SessionState {
  config: PublicConfig;
  configLoaded: boolean;
  /** Set when the backend can't be reached. */
  backendError: string | null;
  /** null until /api/me answers */
  me: Me | null;
}

export const sessionStore = createStore<SessionState>({
  config: FALLBACK_CONFIG,
  configLoaded: false,
  backendError: null,
  me: null,
});

export type SignedInMe = Extract<Me, { authenticated: true }>;

export function signedInMe(me: Me | null): SignedInMe | null {
  return me && me.authenticated ? me : null;
}

export function isAdmin(me: Me | null): boolean {
  return Boolean(me && me.authenticated && me.user.role === 'admin');
}

export function setSettings(settings: Settings) {
  sessionStore.set((s) => ({ config: { ...s.config, settings } }));
}

export async function loadConfig() {
  try {
    const config = await api<PublicConfig>('/api/config');
    sessionStore.set({ config: { ...FALLBACK_CONFIG, ...config }, configLoaded: true, backendError: null });
  } catch (err) {
    sessionStore.set({ configLoaded: true, backendError: errorText(err) });
  }
}

export async function loadMe() {
  try {
    const me = await api<Me>('/api/me');
    sessionStore.set({ me });
    if (me.authenticated) connectEvents();
    else disconnectEvents('signed-out');
  } catch (err) {
    sessionStore.set({ me: { authenticated: false }, backendError: errorText(err) });
    disconnectEvents('offline');
  }
}

/** POST /logout, then re-read /api/me. Returns an error message or null. */
export async function signOut(): Promise<string | null> {
  let error: string | null = null;
  try {
    await api('/logout', { method: 'POST' });
  } catch (err) {
    error = errorText(err);
  }
  await loadMe();
  return error;
}

/** Wire up 401 handling + settings sync and load config / me. Returns a cleanup. */
export function bootSession(): () => void {
  onUnauthorized(() => {
    // Any 401 means our session cookie is gone or expired.
    if (sessionStore.get().me?.authenticated) sessionStore.set({ me: { authenticated: false } });
    disconnectEvents('signed-out');
  });
  const offSettings = onSettingsEvent(setSettings);
  void loadConfig();
  void loadMe();
  return () => {
    onUnauthorized(null);
    offSettings();
    disconnectEvents('connecting');
  };
}
