import type { EventKind, NodeId, OriginKind } from './types';

// Human names for the ids used in events.

export const NODE_LABEL: Record<NodeId, string> = {
  client: 'Claude app',
  anthropic: 'Anthropic',
  oauth: 'OAuth server',
  mcp: 'HTTPS MCP',
  google: 'Google sign-in',
  dashboard: 'Dashboard',
};

export const KIND_LABEL: Record<EventKind, string> = {
  mcp: 'MCP',
  oauth: 'OAuth',
  login: 'Login',
  google: 'Google',
  discovery: 'Discovery',
  dashboard: 'Dashboard',
};

export const ORIGIN_LABEL: Record<OriginKind, string> = {
  anthropic: 'Anthropic',
  openai: 'OpenAI',
  google: 'Google (Gemini)',
  'claude-code': 'Claude Code',
  inspector: 'Inspector',
  browser: 'Browser',
  script: 'Script',
  unknown: 'Unknown',
};

export type StatusTone = 'ok' | 'redirect' | 'error' | 'neutral';

export function statusTone(status: number | null | undefined): StatusTone {
  if (status === null || status === undefined) return 'neutral';
  if (status >= 400) return 'error';
  if (status >= 300) return 'redirect';
  return 'ok';
}

export function authMethodLabel(method: 'password' | 'google' | null | undefined): string {
  if (method === 'google') return 'Google';
  if (method === 'password') return 'Password';
  return '—';
}
