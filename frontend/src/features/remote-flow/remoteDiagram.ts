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

/** Where the open card for a step on each arrow sits (center + width, VIEW units): in free space
 *  beside the arrow, clear of the cards; a dotted leader ties it to the arrow's middle. */
export const NOTE_AT: Record<string, { x: number; y: number; width: number }> = {
  'client>oauth': { x: 104, y: 330, width: 196 }, // up-left of the sign-in arrow, beside Google
  'client>anthropic': { x: 104, y: 142, width: 196 }, // top-left, outside the chat arrow
  'client>google': { x: 104, y: 142, width: 196 },
  'anthropic>oauth': { x: 497, y: 142, width: 198 }, // top-right, outside the MCP arrow
  'oauth>anthropic': { x: 497, y: 142, width: 198 },
  'anthropic>mcp': { x: 497, y: 142, width: 198 },
  'oauth>google': { x: 497, y: 142, width: 198 },
};

/** Arrows the MCP server can never observe (drawn dashed). */
export const GHOST_LANES = new Set(['client>anthropic', 'client>google']);

// One arrow per caller → destination; the reply travels back along it.
// {cloud}, {app} and {host} are filled in for whichever cloud is on the top node (see laneInfo).
const LANE_TEXT: Record<string, { label: string; detail: string }> = {
  'client>anthropic': {
    label: '{app} app → {cloud}',
    detail: 'Your prompt goes up, the answer streams back — not visible to the MCP server',
  },
  'anthropic>mcp': { label: '{cloud} → HTTPS MCP', detail: 'MCP requests (POST /mcp) and their results or 401 challenges' },
  'client>mcp': { label: 'Direct client → HTTPS MCP', detail: 'Claude Code / MCP Inspector on your own machine' },
  'client>oauth': {
    label: 'Browser → OAuth (in your MCP server)',
    detail: 'The sign-in popup: authorize, login, Google callback, consent — and the pages and redirects that come back',
  },
  'oauth>client': { label: 'OAuth → client metadata host', detail: "Our fetch of a client's metadata document (CIMD)" },
  'anthropic>oauth': {
    label: '{cloud} → OAuth (in your MCP server)',
    detail: '{app} gets its token here: discovery, registration, /token, refresh',
  },
  'oauth>anthropic': {
    label: 'OAuth → {cloud}',
    detail: "Your MCP server fetches {app}'s client metadata document (CIMD) to check who is asking",
  },
  'oauth>google': { label: 'OAuth → Google sign-in', detail: "Server-to-server: swap Google's code for an ID token" },
  'client>google': { label: 'Browser → Google sign-in', detail: "Google's own sign-in page — not visible to the MCP server" },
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
  /** `exchange`: the event itself (its request and reply). `prompt`: the reconstructed chat exchange
   *  (your prompt up to the cloud, the answer back) around a tool call relayed by the cloud. */
  role: 'exchange' | 'prompt';
}

/** Observed tools/call relayed by a cloud (Anthropic, OpenAI): wrapped in a ghost chat exchange (prompt up, answer back). */
export function isPromptWrapped(row: EventRow): boolean {
  return (
    row.observed && row.step === 'mcp.tools/call' && (row.origin.kind === 'anthropic' || row.origin.kind === 'openai' || row.origin.kind === 'google')
  );
}

function hasResponse(row: EventRow): boolean {
  // A reconstructed exchange only has a reply when one was rebuilt too (the demo's chat).
  if (!row.observed) return Boolean(row.full?.response);
  if (row.full) return row.full.response !== null;
  return row.status !== null;
}

/** Every arrow an event is listed on: its caller → destination arrow, plus the chat arrow for a relayed tool call. */
export function lanesForEvent(row: EventRow): { key: string; role: LaneEntry['role'] }[] {
  if (row.kind === 'dashboard' || !ON_DIAGRAM.has(row.from) || !ON_DIAGRAM.has(row.to)) return [];
  const lanes: { key: string; role: LaneEntry['role'] }[] = [];
  if (isPromptWrapped(row)) lanes.push({ key: 'client>anthropic', role: 'prompt' });
  lanes.push({ key: laneKey(row.from, row.to), role: 'exchange' });
  return lanes;
}

/** Last 50 exchanges per arrow, newest first (rows are newest first). */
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
  'oauth.consent_page': 'Allow page',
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


/** Hops to animate for one event: the request along its arrow, the reply back along the same arrow,
 *  and for a relayed tool call the chat around it (prompt up before, answer back after). */
// Claude Desktop / web / mobile never reach the MCP endpoint directly, so the diagram has no
// client → mcp arrow. Requests from direct clients (Claude Code, Inspector, curl) still show in the
// live log; they just aren't animated.
const NO_ARROW = new Set(['client>mcp']);

export function hopsForEvent(row: EventRow, { wrapPrompt = true }: { wrapPrompt?: boolean } = {}): Hop[] {
  const brand = brandOf(row) ?? 'anthropic';
  const words = BRANDS[brand];
  const name = (id: NodeId) => nodeName(id, brand);
  const key = laneKey(row.from, row.to);
  if (lanesForEvent(row).length === 0 || NO_ARROW.has(key)) return [];
  const wrapped = wrapPrompt && isPromptWrapped(row);
  const hops: Hop[] = [];
  if (wrapped) {
    hops.push({
      from: 'client',
      to: 'anthropic',
      tag: row.id,
      tone: 'ghost',
      ghost: true,
      caption: `Your prompt + conversation + tool list go to ${words.cloud} (not visible to the MCP server)`,
    });
  }
  hops.push({
    from: row.from,
    to: row.to,
    tag: row.id,
    tone: row.observed ? (row.kind as Tone) : 'ghost',
    ghost: !row.observed,
    label: packetLabel(row),
    caption: `${name(row.from)} → ${name(row.to)} · ${row.title}${row.observed ? '' : ' (reconstructed)'}`,
  });
  if (hasResponse(row)) {
    const error = (row.status ?? 0) >= 400;
    hops.push({
      from: row.to,
      to: row.from,
      lane: key,
      tag: row.id,
      tone: !row.observed ? 'ghost' : error ? 'error' : (row.kind as Tone),
      ghost: !row.observed,
      label: row.status !== null ? String(row.status) : 'reply',
      // Summaries usually start with the status already ("302 · approved by …"): don't say it twice.
      caption: `↩ ${name(row.to)} → ${name(row.from)} · ${
        row.status !== null && !row.summary.startsWith(String(row.status)) ? `${row.status} · ` : ''
      }${row.summary}`.replace(/\s+/g, ' '),
    });
  }
  if (wrapped) {
    hops.push({
      from: 'anthropic',
      to: 'client',
      lane: 'client>anthropic',
      tag: row.id,
      tone: 'ghost',
      ghost: true,
      caption:
        row.status === 401
          ? brand === 'anthropic'
            ? 'Claude shows a "Connect" button in your app (not visible to the MCP server)'
            : brand === 'google'
              ? "Gemini says the app isn't authorized — connect it in Gemini's settings (not visible to the MCP server)"
              : `${words.app} has to sign in before it can retry (not visible to the MCP server)`
          : `${words.app}'s answer streams back to your app (not visible to the MCP server)`,
    });
  }
  return hops;
}
