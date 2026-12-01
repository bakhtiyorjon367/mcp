import { NODE_LABEL } from './labels';
import type { EventSummary, NodeId } from './types';

// Whose cloud sits on the remote diagram's top node. Claude's traffic comes from Anthropic's cloud,
// ChatGPT's from OpenAI's, Gemini's from Google's — events use the node id "anthropic" for all three.

export type Brand = 'anthropic' | 'openai' | 'google';

export interface BrandText {
  cloud: string; // "Anthropic"
  server: string; // "Anthropic Server"
  app: string; // "Claude"
  apps: string; // "Desktop · Web · Phone"
  model: string; // "Claude's model · cloud"
  host: string; // where the browser hands back the sign-in code
}

export const BRANDS: Record<Brand, BrandText> = {
  anthropic: {
    cloud: 'Anthropic',
    server: 'Anthropic Server',
    app: 'Claude',
    apps: 'Desktop · Web · Phone',
    model: "Claude's model · cloud",
    host: 'claude.ai',
  },
  openai: {
    cloud: 'OpenAI',
    server: 'OpenAI Server',
    app: 'ChatGPT',
    apps: 'Web · Desktop · Phone',
    model: "ChatGPT's model · cloud",
    host: 'chatgpt.com',
  },
  google: {
    cloud: 'Google',
    server: 'Google Server',
    app: 'Gemini',
    apps: 'Web · Android · iPhone',
    model: "Gemini's model · cloud",
    host: 'oauth-redirect.googleusercontent.com',
  },
};

type BrandSource = Pick<EventSummary, 'origin' | 'client_id' | 'client_name'>;

/** Whose traffic an event is: by the caller's origin, else by the OAuth client it belongs to. */
export function brandOf(event: BrandSource): Brand | null {
  const kind = event.origin.kind;
  if (kind === 'anthropic' || kind === 'openai' || kind === 'google') return kind;
  const id = `${event.client_id ?? ''} ${event.client_name ?? ''}`.toLowerCase();
  if (id.includes('chatgpt') || id.includes('openai')) return 'openai';
  if (id.includes('claude') || id.includes('anthropic')) return 'anthropic';
  // Gemini registers with DCR under the name "Google".
  if (id.includes('gemini') || (event.client_name ?? '').trim().toLowerCase() === 'google') return 'google';
  return null;
}

/** Brand of the newest event that has one (events newest first) — Anthropic until another cloud shows up. */
export function latestBrand(events: BrandSource[]): Brand {
  for (const event of events) {
    const brand = brandOf(event);
    if (brand) return brand;
  }
  return 'anthropic';
}

/** A diagram node's name as seen by one brand ("OpenAI", "ChatGPT app", "OAuth server"). */
export function nodeName(id: NodeId, brand: Brand): string {
  if (id === 'anthropic') return BRANDS[brand].cloud;
  if (id === 'client') return `${BRANDS[brand].app} app`;
  return NODE_LABEL[id] ?? id;
}
