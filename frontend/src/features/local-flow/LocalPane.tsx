import { useEffect, useMemo, useState } from 'react';
import {
  IconCloud,
  IconLaptop,
  IconPause,
  IconPlay,
  IconReset,
  IconTerminal,
} from '../../shared/icons';
import { useStore } from '../../shared/store';
import type { NodeBox } from '../diagram/geometry';
import { InfoModal, type InfoContent } from '../diagram/InfoModal';
import { laneKey, PacketPlayer, type Hop, type Tone } from '../diagram/PacketPlayer';
import { Triangle, type DiagramEdge, type DiagramLane, type DiagramNode } from '../diagram/Triangle';
import { StepModal } from './StepModal';
import { LOCAL_NODE_NAME, PHASE_LABEL, STEPS, type LocalNodeId, type LocalPhase } from './steps';
import './LocalPane.scss';

// Left pane: a static walkthrough of a local (stdio) MCP server.

const VIEW = { width: 600, height: 540 };

const POS: Record<LocalNodeId, NodeBox> = {
  anthropic: { cx: 300, cy: 60, w: 184, h: 58 },
  desktop: { cx: 100, cy: 465, w: 184, h: 58 },
  local: { cx: 500, cy: 465, w: 184, h: 58 },
};

const LANE_TONE: Record<string, Tone> = {
  'desktop>local': 'mcp',
  'desktop>anthropic': 'model',
};

// One arrow per caller: Claude Desktop calls both; every reply travels back along the same arrow.
const LANE_TEXT: Record<string, { label: string; detail: string }> = {
  'desktop>anthropic': {
    label: 'Claude Desktop → Anthropic',
    detail: 'Up: your prompt, the tool list, tool results · back: tool_use requests and the streamed answer',
  },
  'desktop>local': {
    label: 'Claude Desktop → Local MCP',
    detail: 'JSON-RPC requests on the server’s stdin · replies come back on its stdout',
  },
};

/** The arrow a hop rides: Desktop is always the caller, so a reply runs back along Desktop's arrow. */
const arrowOf = (from: LocalNodeId, to: LocalNodeId) => (from === 'desktop' ? laneKey(from, to) : laneKey(to, from));

const INFO: Record<string, InfoContent> = {
  anthropic: {
    title: 'Anthropic Server',
    subtitle: "Claude's model, in the cloud",
    body: (
      <>
        <p>
          Runs the model. It receives your prompt plus the tool definitions and answers with a <code>tool_use</code>{' '}
          when it wants a tool run.
        </p>
        <p>It never connects to a local MCP server — it doesn’t even know where that server runs.</p>
      </>
    ),
  },
  desktop: {
    title: 'Claude Desktop',
    subtitle: 'MCP host + client on your computer',
    body: (
      <>
        <p>
          Launches local servers from <code>claude_desktop_config.json</code>, talks JSON-RPC over their stdin/stdout,
          asks for your permission and relays every tool call between the model and the server.
        </p>
      </>
    ),
  },
  local: {
    title: 'Local MCP server',
    subtitle: 'child process · stdin/stdout',
    body: (
      <>
        <p>A program on your computer (here a small Python script) started by Claude Desktop.</p>
        <p>
          It runs with your user’s permissions. Credentials such as API keys come from environment variables or its own
          config — there is no OAuth for stdio.
        </p>
      </>
    ),
  },
};


type Status = 'idle' | 'playing' | 'done';

// Play follows one question (it reaches the model first). The launch handshake — Claude Desktop starting
// the server and loading its tool list — happened earlier, so it has its own button.
const IDLE_TEXT =
  'Press Play to follow one question — it goes to the model first. “App launch” shows what Claude Desktop did earlier, when it started.';

export function LocalPane({ collapsed }: { collapsed: boolean }) {
  // ~650 ms per hop like the live side, plus a longer dwell so each step can be read.
  // No speed-up: the whole walkthrough is queued at once, it isn't a backlog.
  const player = useMemo(() => new PacketPlayer({ hopMs: 650, holdMs: 750, speedUp: false }), []);
  const { current, paused } = useStore(player.store);
  const [status, setStatus] = useState<Status>('idle');
  const [counts, setCounts] = useState<Record<string, number>>({});
  const [reached, setReached] = useState(-1);
  // The modal shows the steps that travel on one arrow (or all steps), starting at `index`.
  const [open, setOpen] = useState<{ within: number[]; index: number } | null>(null);
  const [info, setInfo] = useState<InfoContent | null>(null);
  // Which phase the controls are playing: one question (Play) or the app launch.
  const [mode, setMode] = useState<LocalPhase>('question');

  useEffect(() => () => player.clear(), [player]);

  // Don't keep playing into a hidden pane.
  useEffect(() => {
    if (collapsed) player.setPaused(true);
  }, [collapsed, player]);

  const running = status === 'playing' && !paused;

  /** The hops of one phase; `onDone` runs when its last hop ends. */
  function phaseHops(phase: LocalPhase, onDone: () => void): Hop[] {
    const steps = STEPS.flatMap((step, si) => (step.phase === phase ? [{ step, si }] : []));
    return steps.flatMap(({ step, si }, n) =>
      step.hops.map((hop, hi): Hop => {
        const key = arrowOf(hop.from, hop.to);
        const isRequest = hop.from === 'desktop';
        const last = n === steps.length - 1 && hi === step.hops.length - 1;
        return {
          from: hop.from,
          to: hop.to,
          tone: LANE_TONE[key] ?? 'neutral',
          label: hop.label,
          caption: `${PHASE_LABEL[phase]} · ${LOCAL_NODE_NAME[hop.from]} → ${LOCAL_NODE_NAME[hop.to]} · ${step.title}`,
          tag: step.id,
          lane: key,
          onStart: () => {
            if (isRequest) setCounts((c) => ({ ...c, [key]: (c[key] ?? 0) + 1 }));
            setReached(si);
          },
          onEnd: last ? onDone : undefined,
        };
      }),
    );
  }

  function run(phase: LocalPhase) {
    if (status === 'playing' && paused && mode === phase) {
      player.setPaused(false);
      return;
    }
    player.clear();
    player.setPaused(false);
    setCounts({});
    setReached(-1);
    setMode(phase);
    setStatus('playing');
    player.enqueue(phaseHops(phase, () => setStatus('done')));
  }

  function reset() {
    player.clear();
    player.setPaused(false);
    setCounts({});
    setReached(-1);
    setStatus('idle');
  }

  function openSteps(within: number[]) {
    if (within.length === 0) return;
    if (running) player.setPaused(true);
    setOpen({ within, index: within[0]! });
  }

  const lane = (key: string): DiagramLane => ({
    label: LANE_TEXT[key]!.label,
    detail: LANE_TEXT[key]!.detail,
    count: counts[key] ?? 0,
    onActivate: () =>
      openSteps(STEPS.flatMap((s, i) => (s.hops.some((h) => arrowOf(h.from, h.to) === key) ? [i] : []))),
  });

  const nodes: DiagramNode[] = [
    {
      id: 'anthropic',
      ...POS.anthropic,
      title: 'Anthropic Server',
      short: 'Anthropic',
      sub: "Claude's model · cloud",
      icon: IconCloud,
      hint: 'Runs the model — never talks to the local server',
      onActivate: () => setInfo(INFO.anthropic!),
    },
    {
      id: 'desktop',
      ...POS.desktop,
      title: 'Claude Desktop',
      short: 'Desktop',
      sub: 'MCP client · your computer',
      icon: IconLaptop,
      hint: 'Launches the server and relays every message',
      onActivate: () => setInfo(INFO.desktop!),
    },
    {
      id: 'local',
      ...POS.local,
      title: 'Local MCP server',
      short: 'Local MCP',
      sub: 'child process · stdin/stdout',
      icon: IconTerminal,
      hint: 'A program on your computer, started by Claude Desktop',
      onActivate: () => setInfo(INFO.local!),
    },
  ];

  const edges: DiagramEdge[] = [
    {
      a: 'desktop',
      b: 'anthropic',
      ab: lane('desktop>anthropic'),
      label: 'Messages API over HTTPS',
      labelSide: -1,
    },
    {
      a: 'desktop',
      b: 'local',
      ab: lane('desktop>local'),
      label: 'stdin / stdout · JSON-RPC',
      labelSide: 1,
    },
  ];


  const caption = current?.caption
    ? `${paused ? 'Paused · ' : ''}${current.caption}`
    : status === 'done'
      ? mode === 'launch'
        ? 'That happened once, when Claude Desktop started — the tools are loaded. Press Play to follow a question.'
        : 'Done — click any arrow to see what travelled on it.'
      : status === 'playing'
        ? 'Paused — press Resume.'
        : IDLE_TEXT;
  const resumable = (phase: LocalPhase) => status === 'playing' && paused && mode === phase;
  const reachedStep = STEPS[reached];
  const phaseSteps = reachedStep ? STEPS.filter((s) => s.phase === reachedStep.phase) : [];


  return (
    <div className="local">
      <div className="local__diagram">
        <Triangle
          width={VIEW.width}
          height={VIEW.height}
          nodes={nodes}
          edges={edges}
          player={player}
          title="Local MCP: Claude Desktop relays between Anthropic and a server on your computer"
        />
        <p className="local__caption" aria-live="polite">
          {caption}
        </p>
      </div>

      <div className="local__controls">
        <button
          type="button"
          className="btn btn--primary"
          onClick={() => run('question')}
          disabled={running && mode === 'question'}
          title="Follow one question: Claude Desktop → model → tool call → answer"
        >
          <IconPlay size={14} />
          {resumable('question') ? 'Resume' : status === 'done' && mode === 'question' ? 'Replay' : 'Play'}
        </button>
        <button type="button" className="btn" onClick={() => player.setPaused(true)} disabled={!running}>
          <IconPause size={14} /> Pause
        </button>
        <button type="button" className="btn" onClick={reset} disabled={status === 'idle'}>
          <IconReset size={14} /> Reset
        </button>
        <button
          type="button"
          className="btn"
          onClick={() => run('launch')}
          disabled={running && mode === 'launch'}
          title="What Claude Desktop does once, when it starts: launch the server and load its tool list"
        >
          {resumable('launch') ? 'Resume launch' : 'App launch'}
        </button>
        <button type="button" className="btn btn--ghost" onClick={() => openSteps(STEPS.map((_, i) => i))}>
          All steps
        </button>
        {status !== 'idle' && reachedStep && (
          <span className="local__progress">
            {PHASE_LABEL[reachedStep.phase]} · step {phaseSteps.indexOf(reachedStep) + 1} of {phaseSteps.length}
          </span>
        )}
      </div>

      {open && (
        <StepModal
          index={open.index}
          within={open.within}
          onIndex={(index) => setOpen({ ...open, index })}
          onClose={() => setOpen(null)}
        />
      )}

      {info && <InfoModal info={info} onClose={() => setInfo(null)} />}
    </div>
  );
}
