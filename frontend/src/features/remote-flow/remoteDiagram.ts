import { BRANDS, brandOf, nodeName, type Brand } from '../../shared/brand';
import type { NodeId } from '../../shared/types';
import type { NodeBox } from '../diagram/geometry';
import type { DiagramFrame } from '../diagram/Triangle';
import { laneKey, type Hop, type Tone } from '../diagram/PacketPlayer';
import type { EventRow } from '../events/live';

// The remote triangle: where nodes sit, which lane an event travels on, and what to animate.

export const VIEW = { width: 600, height: 540 };

export type RemoteNodeId = 'anthropic' | 'client' | 'mcp' | 'oauth' | 'google';

// The MCP server is one box (the frame) with two parts: OAuth in its top-left corner (sign-in and
// tokens) and the MCP endpoint (tools + files). Anthropic's MCP lane passes right of the OAuth corner.
export const SERVER_FRAME: Omit<DiagramFrame, 'label'> = { x: 330, y: 372, w: 264, h: 144 };

export const POS: Record<RemoteNodeId, NodeBox> = {
  anthropic: { cx: 300, cy: 60, w: 184, h: 58 },
  client: { cx: 100, cy: 465, w: 184, h: 58 },
  oauth: { cx: 396, cy: 408, w: 112, h: 52 },
  mcp: { cx: 522, cy: 470, w: 132, h: 58 },
  google: { cx: 268, cy: 300, w: 128, h: 40 },
};

const ON_DIAGRAM = new Set<NodeId>(['client', 'anthropic', 'oauth', 'mcp', 'google']);

/** Lanes the MCP server can never observe (drawn dashed). */
export const GHOST_LANES = new Set(['client>anthropic', 'anthropic>client', 'client>google', 'google>client']);

// {cloud}, {app} and {host} are filled in for whichever cloud is on the top node (see laneInfo).
const LANE_TEXT: Record<string, { label: string; detail: string }> = {
  'client>anthropic': {
    label: '{app} app → {cloud}',
    detail: 'Your prompts and the conversation — not visible to the MCP server',
  },
  'anthropic>client': {
    label: '{cloud} → {app} app',
    detail: "{app}'s streamed answers — not visible to the MCP server",
  },
  'anthropic>mcp': { label: '{cloud} → HTTPS MCP', detail: 'MCP requests (POST /mcp) and resource discovery' },
  'mcp>anthropic': { label: 'HTTPS MCP → {cloud}', detail: 'MCP results and 401 sign-in challenges' },
  'client>mcp': { label: 'Direct client → HTTPS MCP', detail: 'Claude Code / MCP Inspector on your own machine' },
  'mcp>client': { label: 'HTTPS MCP → direct client', detail: 'Responses to Claude Code / MCP Inspector' },
  'client>oauth': { label: 'Browser → OAuth (in your MCP server)', detail: 'The sign-in popup: authorize, login, Google callback, consent' },
  'oauth>client': { label: 'OAuth → Browser', detail: 'Sign-in pages and the redirect that carries the one-time code to {host}' },
  'anthropic>oauth': { label: '{cloud} → OAuth (in your MCP server)', detail: '{app} gets its token here: discovery, registration, /token, refresh' },
  'oauth>anthropic': {
    label: 'OAuth → {cloud}',
    detail: "Metadata and the access token for {app} — plus our fetch of {app}'s client metadata (CIMD)",
  },
  'oauth>google': { label: 'OAuth → Google', detail: "Server-to-server: swap Google's code for an ID token" },
  'google>oauth': { label: 'Google → OAuth', detail: "Google's answer: an ID token saying who you are" },
  'client>google': { label: 'Browser → Google', detail: "Google's own sign-in page — not visible to the MCP server" },
  'google>client': { label: 'Google → Browser', detail: 'Google sends you back — not visible to the MCP server' },
};

/** A lane's name and description, worded for the cloud on the top node. */
export function laneInfo(key: string, brand: Brand): { label: string; detail: string } {
  const text = LANE_TEXT[key];
  if (!text) return { label: key, detail: '' };
  const words = BRANDS[brand];
  const fill = (s: string) => s.replace(/\{(cloud|app|host)\}/g, (_, k: 'cloud' | 'app' | 'host') => words[k]);
  return { label: fill(text.label), detail: fill(text.detail) };
}

export interface LaneEntry {
  row: EventRow;
  role: 'request' | 'response' | 'ghost-before' | 'ghost-after';
}

/** Observed tools/call relayed by a cloud (Anthropic, OpenAI): wrapped in ghost hops (prompt before, answer after). */
export function isPromptWrapped(row: EventRow): boolean {
  return (
    row.observed && row.step === 'mcp.tools/call' && (row.origin.kind === 'anthropic' || row.origin.kind === 'openai')
  );
}

function hasResponse(row: EventRow): boolean {
  if (!row.observed) return false;
  if (row.full) return row.full.response !== null;
  return row.status !== null;
}

/** Every lane an event touches, in travel order. */
export function lanesForEvent(row: EventRow): { key: string; role: LaneEntry['role'] }[] {
  if (row.kind === 'dashboard' || !ON_DIAGRAM.has(row.from) || !ON_DIAGRAM.has(row.to)) return [];
  const wrapped = isPromptWrapped(row);
  const lanes: { key: string; role: LaneEntry['role'] }[] = [];
  if (wrapped) lanes.push({ key: 'client>anthropic', role: 'ghost-before' });
  lanes.push({ key: laneKey(row.from, row.to), role: 'request' });
  if (hasResponse(row)) lanes.push({ key: laneKey(row.to, row.from), role: 'response' });
  if (wrapped) lanes.push({ key: 'anthropic>client', role: 'ghost-after' });
  return lanes;
}

/** Last 50 entries per lane, newest first (rows are newest first). */
export function buildLaneIndex(rows: EventRow[]): Map<string, LaneEntry[]> {
  const index = new Map<string, LaneEntry[]>();
  for (const row of rows) {
    for (const { key, role } of lanesForEvent(row)) {
      let list = index.get(key);
      if (!list) {
        list = [];
        index.set(key, list);
      }
      if (list.length < 50) list.push({ row, role });
    }
  }
  return index;
}

const STEP_LABEL: Record<string, string> = {
  'discovery.protected_resource': 'resource metadata',
  'discovery.authorization_server': 'AS metadata',
  'discovery.jwks': 'JWKS',
  'oauth.register': 'register (DCR)',
  'oauth.cimd_fetch': 'client metadata',
  'oauth.authorize': 'authorize',
  'login.password': 'password login',
  'google.start': 'to Google',
  'google.redirect': 'Google sign-in',
  'google.callback': 'Google callback',
  'google.token': 'code → tokens',
  'oauth.consent': 'consent',
  'oauth.token': 'token',
  'oauth.refresh': 'refresh token',
  'oauth.revoke': 'revoke',
  'oauth.userinfo': 'userinfo',
};

function packetLabel(row: EventRow): string {
  if (row.step === 'oauth.callback_redirect') {
    // "Browser delivers the code to chatgpt.com" / "Browser → claude.ai/api/mcp/auth_callback"
    return `code → ${(row.title.split(' ').pop() ?? '').split('/')[0] || 'app'}`;
  }
  if (row.kind === 'mcp') {
    const method = row.mcp_method ?? row.step.replace(/^mcp\./, '');
    return row.tool_name ? `${method} · ${row.tool_name}` : method;
  }
  return STEP_LABEL[row.step] ?? row.step.split('.').pop() ?? row.title;
}


/** Hops to animate for one event: request, response (reverse lane), plus ghost hops. */
// Claude Desktop / web / mobile never reach the MCP endpoint directly, so the diagram has no
// client ⇄ mcp arrow. Requests from direct clients (Claude Code, Inspector, curl) still show in the
// live log; they just aren't animated.
const NO_ARROW = new Set(['client>mcp', 'mcp>client']);

export function hopsForEvent(row: EventRow): Hop[] {
  const brand = brandOf(row) ?? 'anthropic';
  const words = BRANDS[brand];
  const name = (id: NodeId) => nodeName(id, brand);
  return lanesForEvent(row)
    .filter(({ key }) => !NO_ARROW.has(key))
    .map(({ key, role }): Hop => {
    const [from, to] = key.split('>') as [string, string];
    const base = { from, to, tag: row.id };
    switch (role) {
      case 'ghost-before':
        return {
          ...base,
          tone: 'ghost',
          ghost: true,
          caption: `Your prompt + conversation + tool list go to ${words.cloud} (not visible to the MCP server)`,
        };
      case 'ghost-after':
        return {
          ...base,
          tone: 'ghost',
          ghost: true,
          caption:
            row.status === 401
              ? brand === 'anthropic'
                ? 'Claude shows a "Connect" button in your app (not visible to the MCP server)'
                : `${words.app} has to sign in before it can retry (not visible to the MCP server)`
              : `${words.app}'s answer streams back to your app (not visible to the MCP server)`,
        };
      case 'request':
        return {
          ...base,
          tone: row.observed ? (row.kind as Tone) : 'ghost',
          ghost: !row.observed,
          label: packetLabel(row),
          caption: `${name(row.from)} → ${name(row.to)} · ${row.title}${row.observed ? '' : ' (reconstructed)'}`,
        };
      case 'response': {
        const error = (row.status ?? 0) >= 400;
        return {
          ...base,
          tone: error ? 'error' : (row.kind as Tone),
          label: row.status !== null ? String(row.status) : 'reply',
          caption: `${name(row.to)} → ${name(row.from)} · ${row.status ?? ''} ${row.summary}`.replace(/\s+/g, ' '),
        };
      }
    }
    });
}
