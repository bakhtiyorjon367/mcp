import { IconCloud, IconMonitor, IconTerminal, type IconComponent } from '../../shared/icons';
import { KIND_LABEL, ORIGIN_LABEL, statusTone } from '../../shared/labels';
import type { EventKind, Origin, OriginKind } from '../../shared/types';
import './badges.scss';

// Small presentational pieces shared by the log, lane lists and event details.

export function StatusPill({ status, observed = true }: { status: number | null; observed?: boolean }) {
  if (!observed) return <span className="pill tone-ghost">reconstructed</span>;
  if (status === null) return <span className="pill tone-neutral">—</span>;
  return <span className={`pill tone-${statusTone(status)}`}>{status}</span>;
}

export function KindBadge({ kind }: { kind: EventKind }) {
  return <span className={`badge badge--tone tone-${kind}`}>{KIND_LABEL[kind]}</span>;
}

const ORIGIN_ICON: Record<OriginKind, IconComponent> = {
  anthropic: IconCloud,
  openai: IconCloud,
  google: IconCloud,
  'claude-code': IconTerminal,
  inspector: IconTerminal,
  browser: IconMonitor,
  script: IconTerminal,
  unknown: IconMonitor,
};

/** Origin badge; hovering shows the label, IP and user-agent. */
export function OriginBadge({ origin }: { origin: Origin }) {
  const Icon = ORIGIN_ICON[origin.kind] ?? IconMonitor;
  const details = [
    origin.label,
    `IP: ${origin.ip ?? '—'}`,
    `User-Agent: ${origin.user_agent ?? '—'}`,
    origin.client_info ? `clientInfo: ${origin.client_info.name} ${origin.client_info.version ?? ''}`.trim() : '',
  ]
    .filter(Boolean)
    .join('\n');
  return (
    <span className={`badge origin-badge origin-badge--${origin.kind}`} title={details}>
      <Icon size={11} />
      {ORIGIN_LABEL[origin.kind] ?? origin.kind}
    </span>
  );
}

export function EraBadge({ era, version }: { era: 'modern' | 'legacy' | null; version: string | null }) {
  if (!era && !version) return null;
  return (
    <span
      className={`badge era-badge era-badge--${era ?? 'unknown'}`}
      title={era === 'legacy' ? 'initialize handshake + Mcp-Session-Id' : 'stateless: protocol version in every request'}
    >
      {era ?? 'MCP'}
      {version ? ` · ${version}` : ''}
    </span>
  );
}

export function SampleBadge() {
  return (
    <span className="badge badge--accent" title="Replayed sample — not real traffic">
      sample
    </span>
  );
}

/** Tiny "from → to" diagram. */
export function FlowArrow({ from, to, ghost = false }: { from: string; to: string; ghost?: boolean }) {
  return (
    <span className={`flow-arrow${ghost ? ' is-ghost' : ''}`}>
      <span className="flow-arrow__node" aria-hidden="true">{from}</span>
      <svg width="34" height="10" viewBox="0 0 34 10" aria-hidden="true">
        <path d="M1 5h29" />
        <path d="M27 1.5 31.5 5 27 8.5" />
      </svg>
      <span className="flow-arrow__node" aria-hidden="true">{to}</span>
      <span className="visually-hidden">{`${from} to ${to}${ghost ? ' (reconstructed)' : ''}`}</span>
    </span>
  );
}
