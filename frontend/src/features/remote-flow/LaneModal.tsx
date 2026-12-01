import { useState, type ReactNode } from 'react';
import { useApi } from '../../shared/api';
import { BRANDS, brandOf, type Brand } from '../../shared/brand';
import { fmtTime } from '../../shared/format';
import { IconChevronLeft } from '../../shared/icons';
import { Modal } from '../../shared/Modal';
import type { EventFull } from '../../shared/types';
import { OriginBadge, SampleBadge, StatusPill } from '../events/badges';
import { EventDetail, ExchangePart } from '../events/EventDetail';
import { JsonView } from '../events/JsonView';
import type { EventRow } from '../events/live';
import { GHOST_LANES, laneInfo, type LaneEntry } from './remoteDiagram';
import { SAMPLE_TOOLS } from './sampleFlows';
import './LaneModal.scss';

// Every exchange on one arrow (newest first): a request from the caller and the reply that came back
// along the same arrow. Selecting one shows both — or, for hops the server can't see, a reconstruction.

function ghostText(laneKey: string, brand: Brand): string[] {
  const { cloud } = BRANDS[brand];
  if (laneKey === 'client>anthropic') {
    const where = {
      anthropic: 'claude.ai, Claude Desktop or the mobile app',
      openai: 'ChatGPT (web, desktop or mobile)',
      google: 'Gemini (web or mobile)',
    }[brand];
    const tools = brand === 'anthropic' ? "the connector's tool list" : "the app's tool list";
    return [
      `When you chat in ${where}, your message, the conversation so far and ${tools} go to ${cloud}, where the model runs. The answer streams back on the same connection.`,
      `chuncheon.uz never sees this exchange. It only sees what ${cloud}'s MCP client sends in between — the tools/call on the ${cloud} → HTTPS MCP arrow.`,
    ];
  }
  if (laneKey === 'client>google') {
    return [
      "With Google sign-in, your browser leaves chuncheon.uz and shows Google's own sign-in page.",
      "chuncheon.uz can't see what happens there — it only gets you back on /oauth/google/callback.",
    ];
  }
  return [];
}

function entryTitle({ row, role }: LaneEntry): string {
  if (role === 'prompt') return `Your prompt → ${BRANDS[brandOf(row) ?? 'anthropic'].cloud} → answer · around ${row.title}`;
  return row.title;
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
        selected.role === 'prompt' ? (
          <GhostDetail row={selected.row} onOpenEvent={(row) => setSelected({ row, role: 'exchange' })} />
        ) : (
          <EventDetail row={selected.row} defaultTab="overview" />
        )
      ) : (
        <div className="lane-modal">
          {ghost && (
            <div className="lane-modal__ghost">
              <span className="badge">not visible to the MCP server</span>
              {ghostText(laneKey, brand).map((text) => (
                <p key={text}>{text}</p>
              ))}
              {entries.some((e) => e.role === 'prompt') && (
                <p className="muted">Pick an entry to see a reconstruction built from the real tool call.</p>
              )}
            </div>
          )}
          {entries.length === 0 ? (
            <p className="empty">Nothing has travelled on this arrow yet.</p>
          ) : (
            <ul className="lane-list" aria-label="Exchanges on this arrow, newest first">
              {entries.map((entry) => (
                <li key={`${entry.row.id}-${entry.role}`}>
                  <button
                    type="button"
                    className={`lane-item tone-${entry.row.kind}${entry.role === 'prompt' || !entry.row.observed ? ' is-ghost' : ''}`}
                    onClick={() => setSelected(entry)}
                  >
                    <span className="lane-item__time">{fmtTime(entry.row.ts)}</span>
                    <span className="lane-item__title">
                      {entryTitle(entry)}
                      {entry.row.sample && <SampleBadge />}
                    </span>
                    <span className="lane-item__meta">
                      <StatusPill status={entry.row.status} observed={entry.role !== 'prompt' && entry.row.observed} />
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

/** The chat around a relayed tool call — your prompt up to the cloud, the answer back — rebuilt from the real call. */
function GhostDetail({ row, onOpenEvent }: { row: EventRow; onOpenEvent: (row: EventRow) => void }) {
  const remote = useApi<EventFull>(row.full ? null : `/api/events/${encodeURIComponent(row.id)}`);
  const full = row.full ?? remote.data;
  const call = toolCallOf(full);
  const toolName = call.name ?? row.tool_name ?? 'list_files';
  const fromReal = Boolean(full && call.name);
  const brand = brandOf(row) ?? 'anthropic';
  const { app, cloud } = BRANDS[brand];
  const anthropic = brand === 'anthropic';
  const needsSignIn = row.status === 401;
  const result = resultTextOf(full);

  const request = anthropic ? (
    <JsonView
      label="App → Anthropic (reconstructed)"
      value={{
        model: 'claude-…',
        tools: SAMPLE_TOOLS.map((t) => ({ name: t.name, description: t.description, input_schema: t.inputSchema })),
        messages: [{ role: 'user', content: '‹your message, e.g. “What files do I have on chuncheon.uz?”›' }],
      }}
      expandAll
    />
  ) : (
    <JsonView
      label={`${app} → ${cloud} (reconstructed — format illustrative)`}
      value={{
        messages: [{ role: 'user', content: '‹your message, e.g. “What files do I have on chuncheon.uz?”›' }],
        tools: SAMPLE_TOOLS.map((t) => t.name),
      }}
      expandAll
    />
  );

  const decision = anthropic ? (
    <JsonView
      label="The model asks for a tool (inside Anthropic)"
      value={{ role: 'assistant', stop_reason: 'tool_use', content: [{ type: 'tool_use', id: 'toolu_01…', name: toolName, input: call.args }] }}
      expandAll
    />
  ) : (
    <JsonView
      label={`The model's decision (inside ${cloud} — format illustrative)`}
      value={{ tool: toolName, arguments: call.args }}
      expandAll
    />
  );

  let response: ReactNode;
  if (needsSignIn && brand === 'google') {
    response = (
      <p>
        The server answered <strong>401</strong>. Gemini doesn't open a sign-in popup from the chat: it says the app
        isn't authorized (<code>TOOL_AUTHORIZATION_STATUS_NOT_SET</code>) and you connect it in Gemini's app settings,
        which opens the sign-in page (Browser → OAuth). Then Gemini retries the call with a token.
      </p>
    );
  } else if (needsSignIn) {
    response = anthropic ? (
      <p>
        The server answered <strong>401</strong>, so there is no answer to stream. Your app shows a card asking you to{' '}
        <strong>Connect</strong>; that opens the sign-in popup (Browser → OAuth), and afterwards Claude retries the same
        call with a token.
      </p>
    ) : (
      <p>
        The server answered <strong>401</strong>, so {app} has no result to show. It has to sign in first — OAuth
        discovery, then the sign-in page in your browser — and then retry the call with a token.
      </p>
    );
  } else if (anthropic) {
    const answer = result ? `Here's what I found:\n${result.slice(0, 240)}` : 'Here is what I found: …';
    response = (
      <JsonView
        label="Anthropic → app (reconstructed)"
        value={[
          'event: content_block_delta',
          `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: answer } })}`,
          '',
          'event: message_delta',
          'data: {"type":"message_delta","delta":{"stop_reason":"end_turn"}}',
        ].join('\n')}
      />
    );
  } else {
    response = (
      <JsonView
        label="What the model got back from the real call, before writing its answer"
        value={{ tool: toolName, result: result ? result.slice(0, 240) : '…' }}
      />
    );
  }

  return (
    <div className="ghost">
      <p>
        Your app sent your message to {cloud}. The model saw the {anthropic ? "connector's" : "app's"} tools and decided
        to call <code>{toolName}</code>; {cloud}'s MCP client sent that call to chuncheon.uz (the part the server can
        see), then the answer came back to your app.
      </p>
      <div className="exchange">
        <ExchangePart
          direction="request"
          route={`${app} app → ${cloud}`}
          ghost
          summary={
            <>
              <span>your message + the tool list</span>
              <StatusPill status={null} observed={false} />
            </>
          }
        >
          {request}
        </ExchangePart>
        <div className="ghost__inside">
          <p className="muted">
            Meanwhile, inside {cloud}: the model calls <code>{toolName}</code> and {cloud} sends the real{' '}
            <code>tools/call</code> to chuncheon.uz.
          </p>
          {decision}
          <button type="button" className="btn btn--sm" onClick={() => onOpenEvent(row)}>
            Open the real {row.title}
          </button>
        </div>
        <ExchangePart
          direction="response"
          route={`${cloud} → ${app} app`}
          ghost
          summary={
            <>
              <span>
                {needsSignIn
                  ? anthropic
                    ? '“Connect” card'
                    : brand === 'google'
                      ? 'connect it in settings'
                      : 'sign in first'
                  : 'the answer, streamed'}
              </span>
              <StatusPill status={null} observed={false} />
            </>
          }
        >
          {response}
        </ExchangePart>
      </div>
      <p className="faint ghost__basis">
        {remote.loading && !full
          ? 'Loading the real tool call…'
          : fromReal
            ? `Built from the real ${row.title} at ${fmtTime(row.ts)} (tool name, arguments and result are real; the rest is illustrative).`
            : 'Illustrative — the real arguments were not available.'}
      </p>
    </div>
  );
}
