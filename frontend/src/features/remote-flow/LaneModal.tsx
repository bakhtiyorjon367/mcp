import { useState } from 'react';
import { useApi } from '../../shared/api';
import { BRANDS, brandOf, type Brand } from '../../shared/brand';
import { fmtTime } from '../../shared/format';
import { IconChevronLeft } from '../../shared/icons';
import { Modal } from '../../shared/Modal';
import type { EventFull } from '../../shared/types';
import { OriginBadge, SampleBadge, StatusPill } from '../events/badges';
import { EventDetail } from '../events/EventDetail';
import { JsonView } from '../events/JsonView';
import type { EventRow } from '../events/live';
import { GHOST_LANES, laneInfo, type LaneEntry } from './remoteDiagram';
import { SAMPLE_TOOLS } from './sampleFlows';
import './LaneModal.scss';

// Everything that travelled on one lane (newest first). Selecting an entry shows the
// event detail — or, for hops the server can't see, a reconstruction.

function ghostText(laneKey: string, brand: Brand): string[] {
  const { cloud } = BRANDS[brand];
  if (laneKey === 'client>anthropic') {
    const where = brand === 'openai' ? 'ChatGPT (web, desktop or mobile)' : 'claude.ai, Claude Desktop or the mobile app';
    const tools = brand === 'openai' ? "the app's tool list" : "the connector's tool list";
    return [
      `When you chat in ${where}, your message, the conversation so far and ${tools} go to ${cloud}, where the model runs.`,
      `chuncheon.uz never sees this hop. It only sees what ${cloud}'s MCP client sends next — the tools/call on the right edge.`,
    ];
  }
  if (laneKey === 'anthropic>client') {
    return [
      `Once the tool result is back, the model writes its answer and ${cloud} streams it to your app.`,
      'chuncheon.uz never sees this hop either.',
    ];
  }
  return GOOGLE_GHOST_TEXT[laneKey] ?? [];
}

const GOOGLE_GHOST_TEXT: Record<string, string[]> = {
  'client>google': [
    "With Google sign-in, your browser leaves chuncheon.uz and shows Google's own sign-in page.",
    "chuncheon.uz can't see what happens there — it only gets you back on /oauth/google/callback.",
  ],
  'google>client': ["Google's pages talk to your browser directly; chuncheon.uz can't observe them."],
};

function entryTitle({ row, role }: LaneEntry): string {
  switch (role) {
    case 'ghost-before':
      return `Prompt → ${BRANDS[brandOf(row) ?? 'anthropic'].cloud} · before ${row.title}`;
    case 'ghost-after':
      return row.status === 401 ? `“Connect” card · after ${row.title}` : `Answer → your app · after ${row.title}`;
    case 'response':
      return `↩ reply · ${row.title}`;
    default:
      return row.title;
  }
}

interface LaneModalProps {
  laneKey: string;
  /** The cloud on the top node — lane names are worded for it. */
  brand: Brand;
  entries: LaneEntry[];
  onClose: () => void;
}

export function LaneModal({ laneKey, brand, entries, onClose }: LaneModalProps) {
  const info = laneInfo(laneKey, brand);
  const ghost = GHOST_LANES.has(laneKey);
  // Clicking an arrow opens straight onto the newest message that travelled on it.
  const [selected, setSelected] = useState<LaneEntry | null>(entries[0] ?? null);

  return (
    <Modal
      title={info.label}
      subtitle={selected ? entryTitle(selected) : info.detail}
      onClose={onClose}
      size="lg"
      actions={
        selected &&
        entries.length > 1 && (
          <button type="button" className="btn btn--sm" onClick={() => setSelected(null)}>
            <IconChevronLeft size={13} /> All {entries.length} on this arrow
          </button>
        )
      }
    >
      {selected ? (
        selected.role === 'ghost-before' || selected.role === 'ghost-after' ? (
          <GhostDetail entry={selected} onOpenEvent={(row) => setSelected({ row, role: 'request' })} />
        ) : (
          <EventDetail
            row={selected.row}
            defaultTab="raw"
            focus={selected.role === 'response' ? 'response' : 'request'}
          />
        )
      ) : (
        <div className="lane-modal">
          {ghost && (
            <div className="lane-modal__ghost">
              <span className="badge">not visible to the MCP server</span>
              {ghostText(laneKey, brand).map((text) => (
                <p key={text}>{text}</p>
              ))}
              {entries.some((e) => e.role.startsWith('ghost')) && (
                <p className="muted">Pick an entry to see a reconstruction built from the real tool call.</p>
              )}
            </div>
          )}
          {entries.length === 0 ? (
            <p className="empty">Nothing has travelled on this lane yet.</p>
          ) : (
            <ul className="lane-list" aria-label="Events on this lane, newest first">
              {entries.map((entry) => (
                <li key={`${entry.row.id}-${entry.role}`}>
                  <button
                    type="button"
                    className={`lane-item tone-${entry.row.kind}${entry.role.startsWith('ghost') || !entry.row.observed ? ' is-ghost' : ''}`}
                    onClick={() => setSelected(entry)}
                  >
                    <span className="lane-item__time">{fmtTime(entry.row.ts)}</span>
                    <span className="lane-item__title">
                      {entryTitle(entry)}
                      {entry.row.sample && <SampleBadge />}
                    </span>
                    <span className="lane-item__meta">
                      <StatusPill status={entry.row.status} observed={entry.row.observed} />
                      <span className="lane-item__user">{entry.row.user?.username ?? '—'}</span>
                      <OriginBadge origin={entry.row.origin} />
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          )}
          {entries.length >= 50 && <p className="faint lane-modal__cap">Showing the last 50.</p>}
        </div>
      )}
    </Modal>
  );
}

// ---------- ghost reconstructions ----------

function toolCallOf(full: EventFull | null): { name: string | null; args: unknown } {
  const body = full?.request.body;
  if (body && typeof body === 'object' && 'params' in body) {
    const params = (body as { params?: { name?: unknown; arguments?: unknown } }).params;
    return {
      name: typeof params?.name === 'string' ? params.name : null,
      args: params?.arguments ?? {},
    };
  }
  return { name: null, args: {} };
}

function resultTextOf(full: EventFull | null): string | null {
  const body = full?.response?.body;
  if (!body || typeof body !== 'object' || !('result' in body)) return null;
  const content = (body as { result?: { content?: unknown } }).result?.content;
  if (!Array.isArray(content)) return null;
  const text = content.find((c) => c && typeof c === 'object' && (c as { type?: unknown }).type === 'text') as
    | { text?: unknown }
    | undefined;
  return typeof text?.text === 'string' ? text.text : null;
}

function GhostDetail({ entry, onOpenEvent }: { entry: LaneEntry; onOpenEvent: (row: EventRow) => void }) {
  const { row, role } = entry;
  const remote = useApi<EventFull>(row.full ? null : `/api/events/${encodeURIComponent(row.id)}`);
  const full = row.full ?? remote.data;
  const call = toolCallOf(full);
  const toolName = call.name ?? row.tool_name ?? 'list_files';
  const fromReal = Boolean(full && call.name);
  const brand = brandOf(row) ?? 'anthropic';
  const { app, cloud } = BRANDS[brand];

  const openReal = (
    <button type="button" className="btn btn--sm" onClick={() => onOpenEvent(row)}>
      Open the real {row.title}
    </button>
  );
  const basis = (
    <p className="faint ghost__basis">
      {remote.loading && !full
        ? 'Loading the real tool call…'
        : fromReal
          ? `Built from the real ${row.title} at ${fmtTime(row.ts)} (tool name + arguments are real; the rest is illustrative).`
          : 'Illustrative — the real arguments were not available.'}
    </p>
  );

  if (role === 'ghost-before' && brand !== 'anthropic') {
    return (
      <div className="ghost">
        <p>
          Your app sent your message to {cloud}. The model saw the app's tools and decided to call{' '}
          <code>{toolName}</code>. {cloud}'s MCP client then sent that call to chuncheon.uz — the part the server can
          see.
        </p>
        <JsonView
          label={`The model's decision (inside ${cloud} — format illustrative)`}
          value={{ tool: toolName, arguments: call.args }}
          expandAll
        />
        {basis}
        {openReal}
      </div>
    );
  }

  if (role === 'ghost-before') {
    return (
      <div className="ghost">
        <p>
          Your app sent your message to Anthropic. The model saw the connector's tools and decided to call{' '}
          <code>{toolName}</code>. Anthropic's MCP client then sent that call to chuncheon.uz — the part the server
          can see.
        </p>
        <JsonView
          label="App → Anthropic (reconstructed)"
          value={{
            model: 'claude-…',
            tools: SAMPLE_TOOLS.map((t) => ({ name: t.name, description: t.description, input_schema: t.inputSchema })),
            messages: [{ role: 'user', content: '‹your message, e.g. “What files do I have on chuncheon.uz?”›' }],
          }}
          expandAll
        />
        <JsonView
          label="The model asks for a tool (inside Anthropic)"
          value={{
            role: 'assistant',
            stop_reason: 'tool_use',
            content: [{ type: 'tool_use', id: 'toolu_01…', name: toolName, input: call.args }],
          }}
          expandAll
        />
        {basis}
        {openReal}
      </div>
    );
  }

  if (row.status === 401 && brand !== 'anthropic') {
    return (
      <div className="ghost">
        <p>
          The server answered <strong>401</strong>, so {app} has no result to show. It has to follow the challenge —
          OAuth discovery, then the sign-in page in your browser — before it can retry the call with a token.
        </p>
        {openReal}
      </div>
    );
  }

  if (row.status === 401) {
    return (
      <div className="ghost">
        <p>
          The server answered <strong>401</strong>, so there is no answer to stream yet. Instead your app shows a card
          asking you to <strong>Connect</strong> the server.
        </p>
        <p>
          Clicking Connect opens the sign-in popup in your browser (the Claude → OAuth lane). After you sign in, Claude
          retries the same call with a token.
        </p>
        {openReal}
      </div>
    );
  }

  const result = resultTextOf(full);
  if (brand !== 'anthropic') {
    return (
      <div className="ghost">
        <p>
          {cloud} handed the result of <code>{toolName}</code> to the model, which wrote the answer and sent it to
          your {app} app — chuncheon.uz never sees it.
        </p>
        <JsonView
          label="What the model got back (from the real call)"
          value={{ tool: toolName, result: result ? result.slice(0, 240) : '…' }}
        />
        {basis}
        {openReal}
      </div>
    );
  }
  const answer = result ? `Here's what I found:\n${result.slice(0, 240)}` : 'Here is what I found: …';
  const stream = [
    'event: content_block_delta',
    `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: answer } })}`,
    '',
    'event: message_delta',
    'data: {"type":"message_delta","delta":{"stop_reason":"end_turn"}}',
  ].join('\n');

  return (
    <div className="ghost">
      <p>
        Anthropic handed the result of <code>{toolName}</code> to the model, which wrote the answer. It streams to your
        app as server-sent events — chuncheon.uz never sees it.
      </p>
      <JsonView label="Anthropic → app (reconstructed)" value={stream} />
      {basis}
      {openReal}
    </div>
  );
}
