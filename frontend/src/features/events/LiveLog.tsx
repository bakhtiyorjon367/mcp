import { memo, useCallback, useMemo, useRef, useState } from 'react';
import { fmtTime } from '../../shared/format';
import { useDismiss } from '../../shared/hooks';
import { IconChevronDown, IconPause, IconPlay, IconReplay, IconTrash, IconX } from '../../shared/icons';
import type { EventKind } from '../../shared/types';
import type { SampleVariant } from '../remote-flow/sampleFlows';
import { OriginBadge, SampleBadge, StatusPill } from './badges';
import { EventDetailModal } from './EventDetail';
import { clearLive, eventsStore, removeSampleRows, type EventRow } from './live';
import { useStore } from '../../shared/store';
import './LiveLog.scss';

type Filter = 'all' | 'mcp' | 'oauth' | 'google' | 'discovery' | 'dashboard';

const FILTERS: { id: Filter; label: string; kinds: EventKind[] }[] = [
  { id: 'all', label: 'All', kinds: [] },
  { id: 'mcp', label: 'MCP', kinds: ['mcp'] },
  { id: 'oauth', label: 'OAuth', kinds: ['oauth', 'login'] },
  { id: 'google', label: 'Google', kinds: ['google'] },
  { id: 'discovery', label: 'Discovery', kinds: ['discovery'] },
  { id: 'dashboard', label: 'Dashboard', kinds: ['dashboard'] },
];

interface LiveLogProps {
  signedIn: boolean;
  paused: boolean;
  onTogglePause: () => void;
  replaying: SampleVariant | null;
  onReplay: (variant: SampleVariant) => void;
  onStopReplay: () => void;
  googleEnabled: boolean;
}

// memo: the parent re-renders on every animation hop; the log only needs to on new rows / props.
export const LiveLog = memo(function LiveLog(props: LiveLogProps) {
  const { signedIn, paused, onTogglePause, replaying, onReplay, onStopReplay, googleEnabled } = props;
  const rows = useStore(eventsStore, (s) => s.rows);
  const [filter, setFilter] = useState<Filter>('all');
  const [openId, setOpenId] = useState<string | null>(null);

  const visible = useMemo(() => {
    const kinds = FILTERS.find((f) => f.id === filter)?.kinds ?? [];
    return kinds.length ? rows.filter((r) => kinds.includes(r.kind)) : rows;
  }, [rows, filter]);
  const openRow = openId ? rows.find((r) => r.id === openId) : undefined;
  const hasSamples = rows.some((r) => r.sample);

  return (
    <div className="live-log">
      <div className="live-log__toolbar">
        <div className="live-log__filters" role="group" aria-label="Filter events">
          {FILTERS.map((f) => (
            <button
              key={f.id}
              type="button"
              className="chip"
              aria-pressed={filter === f.id}
              onClick={() => setFilter(f.id)}
            >
              {f.label}
            </button>
          ))}
        </div>
        <div className="live-log__actions">
          <button type="button" className="btn btn--sm" aria-pressed={paused} onClick={onTogglePause}>
            {paused ? <IconPlay size={13} /> : <IconPause size={13} />}
            {paused ? 'Resume animations' : 'Pause animations'}
          </button>
          <ReplayMenu replaying={replaying} onReplay={onReplay} onStop={onStopReplay} googleEnabled={googleEnabled} />
          {rows.length > 0 && (
            <button type="button" className="btn btn--sm btn--ghost" onClick={clearLive}>
              <IconTrash size={13} /> Clear
            </button>
          )}
        </div>
      </div>

      {!signedIn && (
        <div className="empty live-log__signin">
          <strong>Sign in to watch live traffic</strong>
          Every request that reaches chuncheon.uz shows up here as it happens. Until then, replay a sample flow.
          <div>
            <a className="btn btn--primary" href="/login?next=/">
              Sign in
            </a>
          </div>
        </div>
      )}

      {signedIn && rows.length === 0 && (
        <div className="empty">
          <strong>No traffic since you opened this page</strong>
          Requests show up here as they happen; a reload starts empty. Ask Claude, ChatGPT or Gemini to list your files (see
          Connect) — or replay a sample flow.
        </div>
      )}

      {rows.length > 0 && visible.length === 0 && (
        <p className="empty">No {FILTERS.find((f) => f.id === filter)?.label} events yet.</p>
      )}

      {visible.length > 0 && (
        <ul className="live-log__list" aria-label="Events, newest first">
          {visible.map((row) => (
            <li key={row.id}>
              <LogRow row={row} onOpen={() => setOpenId(row.id)} />
            </li>
          ))}
        </ul>
      )}

      {hasSamples && !replaying && (
        <p className="live-log__samples">
          <button type="button" className="link-btn" onClick={removeSampleRows}>
            Remove sample rows
          </button>
        </p>
      )}

      {openRow && <EventDetailModal row={openRow} onClose={() => setOpenId(null)} />}
    </div>
  );
});

function LogRow({ row, onOpen }: { row: EventRow; onOpen: () => void }) {
  return (
    <button
      type="button"
      className={`log-row tone-${row.kind}${row.observed ? '' : ' is-reconstructed'}`}
      onClick={onOpen}
    >
      <span className="log-row__time">{fmtTime(row.ts)}</span>
      <span className="log-row__origin">
        <OriginBadge origin={row.origin} />
      </span>
      <span className="log-row__main">
        <span className="log-row__title">
          {row.title}
          {row.sample && <SampleBadge />}
        </span>
        <span className="log-row__summary">
          {row.observed ? row.summary : `reconstructed · ${row.summary}`}
        </span>
      </span>
      <span className="log-row__user">{row.user?.username ?? '—'}</span>
      <span className="log-row__status">
        <StatusPill status={row.status} observed={row.observed} />
      </span>
    </button>
  );
}

export function ReplayMenu({
  replaying,
  onReplay,
  onStop,
  googleEnabled,
}: {
  replaying: SampleVariant | null;
  onReplay: (variant: SampleVariant) => void;
  onStop: () => void;
  googleEnabled: boolean;
}) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  const close = useCallback(() => setOpen(false), []);
  useDismiss(ref, open, close);

  if (replaying) {
    return (
      <button type="button" className="btn btn--sm" onClick={onStop}>
        <IconX size={13} /> Stop replay
      </button>
    );
  }

  const pick = (variant: SampleVariant) => {
    setOpen(false);
    onReplay(variant);
  };

  return (
    <div className="replay-menu" ref={ref}>
      <button
        type="button"
        className="btn btn--sm"
        aria-haspopup="menu"
        aria-expanded={open}
        onClick={() => setOpen((o) => !o)}
      >
        <IconReplay size={13} /> Replay sample flow <IconChevronDown size={12} />
      </button>
      {open && (
        <div className="replay-menu__list" role="menu">
          <button type="button" role="menuitem" onClick={() => pick('password')}>
            <strong>Password sign-in</strong>
            <span>Lazy auth → 401 → discovery → CIMD → login → token → retry</span>
          </button>
          <button type="button" role="menuitem" onClick={() => pick('google')}>
            <strong>Google sign-in</strong>
            <span>Same flow, but you sign in with Google (OIDC){googleEnabled ? '' : ' — sample only'}</span>
          </button>
        </div>
      )}
    </div>
  );
}
