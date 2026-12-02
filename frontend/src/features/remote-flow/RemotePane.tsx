import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { BRANDS, latestBrand, type Brand } from '../../shared/brand';
import { hostOf } from '../../shared/format';
import { useNow } from '../../shared/hooks';
import {
  IconChevronLeft,
  IconChevronRight,
  IconCircleG,
  IconCloud,
  IconDevices,
  IconPause,
  IconPlay,
  IconServer,
  IconShieldKey,
  IconX,
} from '../../shared/icons';
import { Modal } from '../../shared/Modal';
import { useStore } from '../../shared/store';
import type { EventFull, EventKind, PublicConfig } from '../../shared/types';
import { isAdmin, sessionStore } from '../auth/session';
import { InfoModal, type InfoContent } from '../diagram/InfoModal';
import { laneKey, PacketPlayer, type Hop } from '../diagram/PacketPlayer';
import { Triangle, type DiagramEdge, type DiagramLane, type DiagramNode, type DiagramNote } from '../diagram/Triangle';
import { eventsStore, onFreshEvent, serverNow, setSampleRows, type EventRow } from '../events/live';
import { LiveLog } from '../events/LiveLog';
import { FilesModal } from '../files/FilesModal';
import { ClientsTab } from './ClientsTab';
import { ConnectTab } from './ConnectTab';
import { LaneModal } from './LaneModal';
import { buildLaneIndex, GHOST_LANES, hopsForEvent, laneInfo, NOTE_AT, POS, SERVER_FRAME, VIEW } from './remoteDiagram';
import { buildSampleFlow, type SampleBeat, type SampleVariant } from './sampleFlows';
import { SampleMenu } from './SampleMenu';
import { SessionsTab } from './SessionsTab';
import { StepCard } from './StepCard';
import { stepNote } from './stepNotes';
import { UsersTab } from './UsersTab';
import './RemotePane.scss';

// Right pane: the live view of chuncheon.uz — every captured request animates on the triangle.
// (When the pane is collapsed the player keeps running "headless", so samples and counts continue.)

type Panel = 'log' | 'sessions' | 'clients' | 'users' | 'connect';

// Everything except the diagram lives in modals — the pane itself is just the live triangle.
const PANELS: { id: Panel; label: string; subtitle: string }[] = [
  { id: 'log', label: 'Live log', subtitle: 'Requests since you opened this page, newest first — streamed live; a reload starts empty' },
  { id: 'sessions', label: 'Sessions', subtitle: 'What this server is holding in memory right now' },
  { id: 'clients', label: 'Clients', subtitle: 'Apps that registered (DCR) or identified themselves (CIMD)' },
  { id: 'users', label: 'Users', subtitle: 'Who may sign in — admins add people here first; Google only links to them' },
  { id: 'connect', label: 'Connect', subtitle: 'Add this server to Claude (Desktop, claude.ai, mobile, Claude Code) or ChatGPT' },
];

type Dialog =
  | { type: 'lane'; key: string }
  | { type: 'files' }
  | { type: 'info'; info: InfoContent }
  | { type: 'panel'; panel: Panel };

const SIGN_IN_KINDS: EventKind[] = ['discovery', 'oauth', 'login', 'google'];
const ACTIVE_WINDOW_MS = 60_000;

const LEGEND = [
  { tone: 'mcp', label: 'MCP' },
  { tone: 'oauth', label: 'OAuth / login' },
  { tone: 'google', label: 'Google' },
  { tone: 'discovery', label: 'Discovery' },
  { tone: 'error', label: '4xx / 5xx' },
  { tone: 'ghost', label: 'not visible to the server' },
];

function infoFor(id: string, config: PublicConfig, brand: Brand): InfoContent {
  const host = hostOf(config.issuer);
  const words = BRANDS[brand];
  switch (id) {
    case 'anthropic':
      return {
        title: words.server,
        subtitle: words.model,
        body: (
          <>
            <p>
              {brand === 'openai'
                ? `Where ChatGPT runs. ChatGPT apps (connectors) are called from OpenAI's cloud — so ${host} sees requests from OpenAI's addresses, not from your device.`
                : brand === 'google'
                  ? `Where Gemini runs. Gemini's custom apps are called from Google's cloud — so ${host} sees requests from Google's own addresses (user-agent "Google" for MCP, "OpenAuth" for sign-in), not from your device.`
                  : `Where Claude runs. For claude.ai, Claude Desktop and the mobile apps, remote connectors are called from Anthropic's cloud — so ${host} sees requests from Anthropic's IP ranges, not from your device.`}
            </p>
            <p>
              This box shows whichever cloud sent the latest traffic: Claude, ChatGPT and Gemini reach your server the
              same way.
            </p>
            <p className="muted">
              Anthropic's egress ranges: {config.anthropic_egress_ranges.join(', ') || '—'}
              <br />
              OpenAI's published list: {config.openai_egress.prefixes || '—'} prefixes ({config.openai_egress.source})
              <br />
              Google (Gemini): Google's own address blocks, with user-agent “Google” or “OpenAuth”
            </p>
          </>
        ),
      };
    case 'client':
      return {
        title: `${words.app} (${words.apps})`,
        body: (
          <>
            <p>
              The app you type into. With a remote {brand === 'anthropic' ? 'connector' : 'app'} it never talks to{' '}
              {host}/mcp itself: {words.cloud}'s cloud is the MCP client. The only direct contact between your device
              and {host} is the sign-in popup in your browser.
            </p>
          </>
        ),
      };
    case 'oauth':
      return {
        title: 'OAuth — part of your MCP server',
        subtitle: `Same app, same domain (${host}), different job`,
        body: (
          <>
            <p>
              The sign-in part of your MCP server: it publishes metadata (<code>/.well-known/…</code>), knows clients
              (DCR or CIMD), shows the login page (<code>/authorize</code>) and gives {words.app} its token (
              <code>/token</code>).
            </p>
            <p>
              The MCP endpoint next to it checks every token's signature with this part's public key — no network
              call. It stays in the shadow until someone signs in.
            </p>
          </>
        ),
      };
    case 'google':
      return {
        title: 'Google (OIDC)',
        subtitle: config.google_enabled ? 'Optional upstream sign-in' : 'Not enabled on this server',
        body: (
          <>
            <p>
              The OAuth server can send your browser to Google, get a code back on <code>/oauth/google/callback</code>{' '}
              and swap it for an ID token.
            </p>
            <p>{words.app} never sees Google's tokens — it only gets {host}'s own access token.</p>
          </>
        ),
      };
    default:
      return {
        title: 'Trusts tokens signed by',
        subtitle: 'Not a network call',
        body: (
          <>
            <p>
              The MCP endpoint verifies each bearer token's signature with the OAuth server's public key (JWKS), then
              checks <code>iss</code>, <code>aud</code> = {config.mcp_url}, <code>exp</code> and <code>scope</code>.
            </p>
            <p>Both live in one process here, so there is no network call — but the trust works the same way as with a separate authorization server.</p>
          </>
        ),
      };
  }
}

const REQUEST_HOLD_MS = 1100; // the request waits at its destination before the reply leaves
const ONE_WAY_HOLD_MS = 1500; // a hop with no reply (one the server can't see)

/** Keys these own, so ← → don't step the sample there. */
const OWNS_ARROW_KEYS = 'input, textarea, select, [contenteditable="true"], [role="menu"], [role="separator"], [role="slider"]';

interface SampleState {
  variant: SampleVariant;
  /** Step on screen, 1…steps. */
  step: number;
  steps: number;
}

/** The step whose card is open on its arrow. */
interface SampleNote {
  row: EventRow;
  step: number;
  replied: boolean;
}

interface SampleScript {
  variant: SampleVariant;
  /** Tells this opening's log rows apart from an earlier one's. */
  id: number;
  events: EventFull[];
  /** One step each. */
  beats: SampleBeat[];
  /** The step (beat index) where each event first shows up. */
  firstBeat: number[];
  rows: Map<number, EventRow>;
}

/** Each event's log row, made the first time its step is reached (its time is then). */
function sampleRow(script: SampleScript, event: number): EventRow {
  let row = script.rows.get(event);
  if (!row) {
    const ts = new Date(serverNow()).toISOString();
    const full = { ...script.events[event]!, id: `smp${script.id}-${event}`, seq: 0, ts };
    row = { ...full, t: Date.parse(ts), sample: true, full };
    script.rows.set(event, row);
  }
  return row;
}

/** A sample flow, one step at a time: ‹ › move between steps; each step animates its arrow and
 *  opens its card. The log holds the events up to the step on screen. */
function useSampleSteps(player: PacketPlayer, config: PublicConfig) {
  const [state, setState] = useState<SampleState | null>(null);
  const [note, setNote] = useState<SampleNote | null>(null);
  const script = useRef<SampleScript | null>(null);
  const at = useRef(0);
  const opened = useRef(0);
  // Bumped on every move: a step that was left mid-animation must not update the card any more.
  const run = useRef(0);

  const show = useCallback(
    (b: number) => {
      const s = script.current;
      const beat = s?.beats[b];
      if (!s || !beat) return;
      const token = ++run.current;
      at.current = b;
      player.clear();
      player.setPaused(false);
      setSampleRows(s.events.flatMap((_, e) => (s.firstBeat[e]! <= b ? [sampleRow(s, e)] : [])));
      const row = sampleRow(s, beat.event);
      const step = b + 1;
      const steps = s.beats.length;
      setState({ variant: s.variant, step, steps });
      setNote({ row, step, replied: beat.part === 'reply' });
      const caption = `Step ${step} of ${steps}`;
      const [request, reply] = hopsForEvent(row, { wrapPrompt: false });
      const hops: Hop[] = [];
      if (beat.part !== 'reply' && request) {
        const oneWay = beat.part === 'request' || !reply;
        hops.push({ ...request, caption, holdMs: oneWay ? ONE_WAY_HOLD_MS : REQUEST_HOLD_MS });
      }
      if (beat.part !== 'request' && reply) {
        const replied = () => {
          if (run.current === token) setNote({ row, step, replied: true });
        };
        hops.push({ ...reply, caption, holdMs: 300, onStart: replied });
      }
      player.enqueue(hops);
    },
    [player],
  );

  const open = useCallback(
    (variant: SampleVariant) => {
      const { events, beats } = buildSampleFlow(variant, config);
      const firstBeat = events.map((_, e) => {
        const first = beats.findIndex((beat) => beat.event === e);
        return first < 0 ? Infinity : first;
      });
      opened.current += 1;
      script.current = { variant, id: opened.current, events, beats, firstBeat, rows: new Map() };
      show(0);
    },
    [config, show],
  );

  /** One step back (-1) or forward (+1); nothing past either end. */
  const move = useCallback(
    (delta: number) => {
      const s = script.current;
      if (!s) return;
      const b = Math.min(s.beats.length - 1, Math.max(0, at.current + delta));
      if (b !== at.current) show(b);
    },
    [show],
  );

  /** Ends the sample; its rows stay in the log. */
  const close = useCallback(() => {
    run.current += 1;
    script.current = null;
    player.clear();
    setState(null);
    setNote(null);
  }, [player]);

  const isOpen = useCallback(() => script.current !== null, []);

  return { sample: state, note, open, move, close, isOpen };
}

function useDebounced<T>(value: T, ms: number): T {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const id = window.setTimeout(() => setDebounced(value), ms);
    return () => window.clearTimeout(id);
  }, [value, ms]);
  return debounced;
}

export function RemotePane() {
  const player = useMemo(() => new PacketPlayer({ hopMs: 650, speedUp: true }), []);
  // Narrow selectors: the player store changes several times per hop.
  const paused = useStore(player.store, (s) => s.paused);
  const currentCaption = useStore(player.store, (s) => s.current?.caption ?? null);
  const rows = useStore(eventsStore, (s) => s.rows);
  const offsetMs = useStore(eventsStore, (s) => s.offsetMs);
  const latestSeq = useStore(eventsStore, (s) => s.rows.find((r) => !r.sample)?.seq ?? 0);
  const me = useStore(sessionStore, (s) => s.me);
  const config = useStore(sessionStore, (s) => s.config);
  const signedIn = me?.authenticated === true;
  const admin = isAdmin(me);
  const [dialog, setDialog] = useState<Dialog | null>(null);
  const { sample, note, open, move, close, isOpen } = useSampleSteps(player, config);
  const sampleOpen = sample !== null;
  const [compact, setCompact] = useState(false);
  const refreshKey = useDebounced(latestSeq, 1500);
  const now = useNow(3000) + offsetMs;

  useEffect(() => () => player.clear(), [player]);
  const togglePause = useCallback(() => player.setPaused(!player.store.get().paused), [player]);

  // Animate live events as they arrive (unless animations are paused). An open sample keeps the
  // diagram to itself; live traffic still shows up in the log.
  useEffect(
    () =>
      onFreshEvent((row) => {
        if (!isOpen() && !player.store.get().paused) player.enqueue(hopsForEvent(row));
      }),
    [player, isOpen],
  );

  // ← → step through an open sample too.
  useEffect(() => {
    if (!sampleOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return;
      if (e.defaultPrevented || e.altKey || e.ctrlKey || e.metaKey || e.shiftKey) return;
      if (e.target instanceof Element && e.target.closest(OWNS_ARROW_KEYS)) return;
      if (document.querySelector('dialog[open]')) return;
      e.preventDefault();
      move(e.key === 'ArrowRight' ? 1 : -1);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [sampleOpen, move]);

  const lanes = useMemo(() => buildLaneIndex(rows), [rows]);
  // The top node is the cloud whose traffic came last (Anthropic for Claude, OpenAI for ChatGPT, Google for Gemini).
  const brand = useMemo(() => latestBrand(rows), [rows]);
  const words = BRANDS[brand];

  const recent = (kinds: EventKind[]) => {
    for (const row of rows) {
      if (now - row.t > ACTIVE_WINDOW_MS) break; // rows are newest first
      if (kinds.includes(row.kind)) return true;
    }
    return false;
  };
  const signInActive = sampleOpen || recent(SIGN_IN_KINDS);
  // In a sample, Google lights up from its first Google step on, however long each step stays up.
  const googleActive = (sampleOpen && rows.some((r) => r.sample && r.kind === 'google')) || recent(['google']);
  const lastMcp = rows.find((r) => r.kind === 'mcp');
  const directBadge =
    lastMcp?.origin.kind === 'claude-code' ? 'Claude Code' : lastMcp?.origin.kind === 'inspector' ? 'Inspector' : null;
  const host = hostOf(config.issuer);
  const info = (id: string) => setDialog({ type: 'info', info: infoFor(id, config, brand) });

  const lane = (key: string): DiagramLane => ({
    label: laneInfo(key, brand).label,
    detail: laneInfo(key, brand).detail || undefined,
    count: lanes.get(key)?.length ?? 0,
    ghost: GHOST_LANES.has(key),
    onActivate: () => setDialog({ type: 'lane', key }),
  });

  const nodes: DiagramNode[] = [
    {
      id: 'anthropic',
      ...POS.anthropic,
      title: words.server,
      short: words.cloud,
      sub: words.model,
      icon: IconCloud,
      hint: `${words.app}'s MCP client runs here`,
      onActivate: () => info('anthropic'),
    },
    {
      id: 'client',
      ...POS.client,
      title: words.app,
      short: words.app,
      sub: words.apps,
      icon: IconDevices,
      badge: directBadge,
      hint: directBadge ? `Latest MCP traffic came from ${directBadge}` : 'The app you chat in',
      onActivate: () => info('client'),
    },
    {
      id: 'mcp',
      ...POS.mcp,
      title: 'MCP',
      short: 'MCP',
      sub: '/mcp · tools + files',
      icon: IconServer,
      badge: 'files',
      hint: `Click to see the files ${words.app} can read`,
      onActivate: () => setDialog({ type: 'files' }),
    },
    {
      id: 'oauth',
      ...POS.oauth,
      title: 'OAuth',
      short: 'OAuth',
      sub: 'login · tokens',
      icon: IconShieldKey,
      shadowed: !signInActive,
      hint: signInActive ? 'Sign-in traffic in the last minute' : 'Wakes up when someone signs in',
      onActivate: () => info('oauth'),
    },
    {
      id: 'google',
      ...POS.google,
      title: 'Google (OIDC)',
      short: 'Google',
      icon: IconCircleG,
      small: true,
      shadowed: !googleActive,
      hint: 'Only for “Continue with Google”',
      onActivate: () => info('google'),
    },
  ];

  const edges: DiagramEdge[] = [
    { a: 'client', b: 'anthropic', ab: lane('client>anthropic') },
    {
      a: 'anthropic',
      b: 'mcp',
      ab: lane('anthropic>mcp'),
      label: 'MCP over HTTPS · POST /mcp',
      labelSide: -1,
    },
    {
      a: 'client',
      b: 'oauth',
      ab: lane('client>oauth'),
      // Only when the server fetched a client's metadata from a host that isn't a cloud (rare).
      ba: lanes.has('oauth>client') ? lane('oauth>client') : undefined,
      label: 'sign-in popup',
      labelSide: -1,
      dim: !signInActive,
    },
    {
      a: 'anthropic',
      b: 'oauth',
      ab: lane('anthropic>oauth'),
      ba: lane('oauth>anthropic'), // the server fetches the app's client metadata (CIMD)
      dim: !signInActive,
    },
    { a: 'oauth', b: 'google', ab: lane('oauth>google'), dim: !googleActive, bubbleAt: 0.2 },
    { a: 'client', b: 'google', ab: lane('client>google'), dim: !googleActive },
  ];


  const caption = sample
    ? `${paused ? 'Paused · ' : ''}Sample ${sample.variant === 'google' ? 'Google' : 'password'} sign-in · step ${
        sample.step
      } of ${sample.steps}`
    : currentCaption
      ? `${paused ? 'Paused · ' : ''}${currentCaption}`
      : paused
        ? 'Animations paused — new traffic still shows up in the log.'
        : signedIn
          ? `Live — waiting for traffic. Ask ${words.app} to list your files; click any arrow to see its payload.`
          : 'Sign in to watch live traffic, or open a sample flow. Click any arrow to see its payload.';

  // The open card of the step on screen (essentials only; the arrow's pop-up still has everything).
  const card = note?.row.full ? (
    <StepCard step={note.step} note={stepNote(note.row.full)} replied={note.replied} />
  ) : null;
  const noteLane = note ? laneKey(note.row.from, note.row.to) : '';
  const notePlace = NOTE_AT[noteLane];
  const diagramNote: DiagramNote | null =
    note && card && notePlace
      ? {
          lane: noteLane,
          ...notePlace,
          tone: !note.row.observed ? 'ghost' : note.replied && (note.row.status ?? 0) >= 400 ? 'error' : note.row.kind,
          content: card,
        }
      : null;

  return (
    <div className="remote">
      <div className="remote__diagram">
        <Triangle
          width={VIEW.width}
          height={VIEW.height}
          nodes={nodes}
          edges={edges}
          frames={[{ ...SERVER_FRAME, label: host, sub: 'your MCP server' }]}
          player={player}
          title={`Remote MCP: ${words.app}, ${words.cloud} and your MCP server (with its OAuth part)`}
          note={diagramNote}
          onCompactChange={setCompact}
        />
        {compact && card && <div className={`remote__note-below tone-${diagramNote?.tone ?? 'neutral'}`}>{card}</div>}
        <div className="remote__caption-row">
          {sample && (
            <button
              type="button"
              className="btn remote__step-btn"
              aria-label="Previous step"
              title="Previous step (←)"
              disabled={sample.step <= 1}
              onClick={() => move(-1)}
            >
              <IconChevronLeft size={16} />
            </button>
          )}
          <p className="remote__caption" aria-live="polite">
            {caption}
          </p>
          {sample && (
            <button
              type="button"
              className="btn remote__step-btn"
              aria-label="Next step"
              title="Next step (→)"
              disabled={sample.step >= sample.steps}
              onClick={() => move(1)}
            >
              <IconChevronRight size={16} />
            </button>
          )}
        </div>
        <ul className="legend" aria-label="Colors">
          {LEGEND.map((item) => (
            <li key={item.tone} className={`tone-${item.tone}`}>
              <span className="legend__swatch" />
              {item.label}
            </li>
          ))}
        </ul>
      </div>

      <div className="remote__toolbar" role="toolbar" aria-label="Server views">
        {PANELS.filter((p) => p.id !== 'users' || admin).map((p) => (
          <button key={p.id} type="button" className="btn btn--sm" onClick={() => setDialog({ type: 'panel', panel: p.id })}>
            {p.label}
            {p.id === 'log' && rows.length > 0 && <span className="remote__count">{rows.length}</span>}
          </button>
        ))}
        {sample ? (
          <button type="button" className="btn btn--sm" onClick={close}>
            <IconX size={13} /> Close sample
          </button>
        ) : (
          <SampleMenu onOpen={open} googleEnabled={config.google_enabled} />
        )}
        <button type="button" className="btn btn--sm btn--ghost" aria-pressed={paused} onClick={togglePause}>
          {paused ? <IconPlay size={13} /> : <IconPause size={13} />}
          {paused ? 'Resume' : 'Pause'}
        </button>
      </div>

      {dialog?.type === 'panel' && (
        <Modal
          title={PANELS.find((p) => p.id === dialog.panel)?.label}
          subtitle={PANELS.find((p) => p.id === dialog.panel)?.subtitle}
          onClose={() => setDialog(null)}
          size="xl"
        >
          {dialog.panel === 'log' && (
            <LiveLog
              signedIn={signedIn}
              paused={paused}
              onTogglePause={togglePause}
              sampleOpen={sampleOpen}
            />
          )}
          {dialog.panel === 'sessions' && <SessionsTab signedIn={signedIn} refreshKey={refreshKey} />}
          {dialog.panel === 'clients' && <ClientsTab signedIn={signedIn} refreshKey={refreshKey} />}
          {dialog.panel === 'users' && admin && <UsersTab refreshKey={refreshKey} />}
          {dialog.panel === 'connect' && <ConnectTab config={config} isAdmin={admin} />}
        </Modal>
      )}

      {dialog?.type === 'lane' && (
        <LaneModal
          laneKey={dialog.key}
          brand={brand}
          entries={lanes.get(dialog.key) ?? []}
          onClose={() => setDialog(null)}
        />
      )}
      {dialog?.type === 'files' && <FilesModal onClose={() => setDialog(null)} />}
      {dialog?.type === 'info' && <InfoModal info={dialog.info} onClose={() => setDialog(null)} />}
    </div>
  );
}
