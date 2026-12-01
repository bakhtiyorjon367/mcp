import {
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useState,
  type CSSProperties,
  type KeyboardEvent,
  type ReactNode,
} from 'react';
import type { IconComponent } from '../../shared/icons';
import { useStore } from '../../shared/store';
import { labelPath, LANE_OFFSET, pointAt, segment, type NodeBox } from './geometry';
import { hopLane, laneKey, type PacketPlayer } from './PacketPlayer';
import './Triangle.scss';

// One SVG used by both panes: three (or five) node cards, edges drawn as one arrow per caller
// (caller → destination; the reply travels back along the same arrow), plus chips/labels.
// Arrows and nodes are focusable buttons.

export interface DiagramNode extends NodeBox {
  id: string;
  title: string;
  /** Title used when the diagram is narrow. */
  short?: string;
  sub?: string;
  icon: IconComponent;
  shadowed?: boolean;
  /** Small pill on the card's top-right corner. */
  badge?: string | null;
  hint?: string;
  /** Single-line card (no subtitle). */
  small?: boolean;
  onActivate?: () => void;
}

export interface DiagramLane {
  /** Tooltip title + accessible name, e.g. "Anthropic → HTTPS MCP". */
  label: string;
  detail?: string;
  count?: number;
  /** Dashed lane for hops the MCP server can't see. */
  ghost?: boolean;
  onActivate?: () => void;
}

export interface DiagramChip {
  lines: string[];
  /** Shorter text for the narrow (phone) layout. */
  compactLines?: string[];
  /** Position along the a→b center line (0–1). */
  at?: number;
  /** Sideways offset from the center line (+ = a→b normal). */
  offset?: number;
  danger?: boolean;
  ariaLabel: string;
  onActivate: () => void;
}

export interface DiagramEdge {
  a: string;
  b: string;
  /** Arrow a → b: a calls b (b's replies travel back along it). */
  ab?: DiagramLane;
  /** Arrow b → a, only when b also calls a. With both, they sit side by side like road lanes. */
  ba?: DiagramLane;
  label?: string;
  labelSide?: 1 | -1;
  chip?: DiagramChip;
  dim?: boolean;
  /** Where the count bubble sits along each lane (0–1 from the lane's start). */
  bubbleAt?: number;
}

/** A non-network relation (dotted / dashed line), no lanes or packets. */
export interface DiagramLink {
  a: string;
  b: string;
  dashed?: boolean;
  arrow?: boolean;
  label?: string;
  labelSide?: 1 | -1;
  chip?: DiagramChip;
  ariaLabel?: string;
  onActivate?: () => void;
}

/** An open card that explains one arrow (e.g. the step a demo replay is on); no click needed. */
export interface DiagramNote {
  /** The arrow it explains ("caller>destination"); it stays highlighted while the note shows. */
  lane: string;
  /** Card center and width, in SVG user units — somewhere clear of the cards and the arrow itself. */
  x: number;
  y: number;
  width: number;
  tone: string;
  content: ReactNode;
}

/** A labelled box drawn behind some cards — e.g. "these cards are parts of one server". */
export interface DiagramFrame {
  x: number;
  y: number;
  w: number;
  h: number;
  label: string;
  sub?: string;
}

interface TriangleProps {
  width: number;
  height: number;
  nodes: DiagramNode[];
  edges: DiagramEdge[];
  links?: DiagramLink[];
  frames?: DiagramFrame[];
  player: PacketPlayer;
  title: string;
  /** Drawn only in the wide layout; in the narrow one the owner shows it under the diagram. */
  note?: DiagramNote | null;
  /** Told when the diagram switches between the wide and the narrow (phone) layout. */
  onCompactChange?: (compact: boolean) => void;
}

/** Height of the box the note card is centered in (the card itself sizes to its content). */
const NOTE_BOX = 160;

interface Tip {
  key: string;
  x: number;
  y: number;
  below: boolean;
  title: string;
  detail?: string;
}

const MARKERS = ['idle', 'hover', 'ghost', 'mcp', 'oauth', 'login', 'google', 'discovery', 'dashboard', 'model', 'error', 'neutral'];

/** One arrow sits on the center line; two (each side calls the other) sit side by side. */
const laneOffset = (edge: DiagramEdge) => (edge.ab && edge.ba ? LANE_OFFSET : 0);

function activateOnKey(action?: () => void) {
  return (event: KeyboardEvent) => {
    if (!action || (event.key !== 'Enter' && event.key !== ' ')) return;
    event.preventDefault();
    action();
  };
}

export function Triangle({
  width,
  height,
  nodes,
  edges,
  links = [],
  frames = [],
  player,
  title,
  note,
  onCompactChange,
}: TriangleProps) {
  const uid = useId().replace(/[^a-zA-Z0-9_-]/g, '');
  const { current, touching } = useStore(player.store);
  const wrapRef = useRef<HTMLDivElement>(null);
  const [boxWidth, setBoxWidth] = useState(0);
  const [tip, setTip] = useState<Tip | null>(null);

  useLayoutEffect(() => {
    const el = wrapRef.current;
    if (!el) return;
    setBoxWidth(el.getBoundingClientRect().width);
    const observer = new ResizeObserver((entries) => setBoxWidth(entries[0]?.contentRect.width ?? 0));
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  const visible = boxWidth > 0;
  const compact = visible && boxWidth < 460;
  useEffect(() => onCompactChange?.(compact), [compact, onCompactChange]);
  const byId = new Map(nodes.map((node) => [node.id, node]));
  const activeKey = current ? hopLane(current) : null;
  // A reply runs back along the caller's arrow: point an arrowhead at the caller too.
  const replying = current ? activeKey !== laneKey(current.from, current.to) : false;
  const marker = (tone: string) => `url(#${uid}-arrow-${tone})`;

  const showTip = (next: Tip) => setTip(next);
  const hideTip = (key: string) => setTip((t) => (t?.key === key ? null : t));
  const tipHandlers = (next: Tip): TipHandlers => ({
    onPointerEnter: () => showTip(next),
    onPointerLeave: () => hideTip(next.key),
    onFocus: () => showTip(next),
    onBlur: () => hideTip(next.key),
  });

  const renderLane = (key: string, from: NodeBox, to: NodeBox, spec: DiagramLane, edge: DiagramEdge) => {
    const seg = segment(from, to, laneOffset(edge));
    const active = activeKey === key && current;
    const noted = !active && note?.lane === key ? note : null;
    const hovered = tip?.key === key;
    const tone = active ? current.tone : noted ? noted.tone : hovered ? 'hover' : spec.ghost ? 'ghost' : 'idle';
    const mid = pointAt(seg, 0.5);
    const classes = [
      'tri__lane',
      spec.ghost && 'is-ghost',
      edge.dim && 'is-dim',
      active && `is-active tone-${current.tone}`,
      active && current.ghost && 'is-ghost-hop',
      noted && `is-noted tone-${noted.tone}`,
    ]
      .filter(Boolean)
      .join(' ');
    const count = spec.count ?? 0;
    return (
      <g
        key={key}
        className={classes}
        tabIndex={0}
        role="button"
        aria-label={`${spec.label}${count ? `, ${count} event${count === 1 ? '' : 's'}` : ''}`}
        onClick={spec.onActivate}
        onKeyDown={activateOnKey(spec.onActivate)}
        {...tipHandlers({
          key,
          x: mid.x,
          y: mid.y,
          below: mid.y < height * 0.3,
          title: spec.label,
          detail: [spec.detail, count ? `${count} event${count === 1 ? '' : 's'} · click to inspect` : 'Click to inspect']
            .filter(Boolean)
            .join(' — '),
        })}
      >
        <path d={seg.d} className="tri__lane-hit" />
        <path
          d={seg.d}
          ref={player.pathRef(key)}
          className="tri__lane-line"
          markerEnd={marker(tone)}
          markerStart={active && replying ? marker(tone) : undefined}
        />
      </g>
    );
  };

  const renderBubble = (key: string, from: NodeBox, to: NodeBox, edge: DiagramEdge, count: number | undefined, at: number) => {
    if (!count) return null;
    const p = pointAt(segment(from, to, laneOffset(edge)), at);
    return (
      <g key={`b-${key}`} className="tri__bubble" transform={`translate(${p.x.toFixed(1)} ${p.y.toFixed(1)})`}>
        <circle r={compact ? 11.5 : count > 99 ? 10 : 8.5} />
        <text dy="0.35em" textAnchor="middle">
          {count > 99 ? '99+' : count}
        </text>
      </g>
    );
  };

  const renderNote = (n: DiagramNote) => {
    const [fromId = '', toId = ''] = n.lane.split('>');
    const from = byId.get(fromId);
    const to = byId.get(toId);
    const edge = edges.find((e) => (e.a === fromId && e.b === toId) || (e.a === toId && e.b === fromId));
    const anchor = from && to && edge ? pointAt(segment(from, to, laneOffset(edge)), 0.5) : null;
    return (
      <g className={`tri__note tone-${n.tone}`}>
        {anchor && (
          <>
            <line x1={anchor.x} y1={anchor.y} x2={n.x} y2={n.y} className="tri__note-leader" />
            <circle cx={anchor.x} cy={anchor.y} r={3.2} className="tri__note-dot" />
          </>
        )}
        <foreignObject x={n.x - n.width / 2} y={n.y - NOTE_BOX / 2} width={n.width} height={NOTE_BOX} className="tri__note-box">
          <div className="tri__note-wrap">{n.content}</div>
        </foreignObject>
      </g>
    );
  };

  const renderChip = (key: string, chip: DiagramChip, a: NodeBox, b: NodeBox) => {
    const base = segment(a, b, 0);
    const at = pointAt(base, chip.at ?? 0.5, chip.offset ?? 0);
    // Text is drawn bigger in the narrow layout (the whole SVG is scaled down there).
    const scale = compact ? 1.45 : 1;
    const lines = (compact && chip.compactLines) || chip.lines;
    const lineH = 13 * scale;
    const w = Math.max(...lines.map((l) => l.length)) * 5.6 * scale + 18;
    const h = lines.length * lineH + 8;
    return (
      <g
        key={key}
        className={`tri__chip${chip.danger ? ' is-danger' : ''}`}
        transform={`translate(${at.x.toFixed(1)} ${at.y.toFixed(1)})`}
        tabIndex={0}
        role="button"
        aria-label={chip.ariaLabel}
        onClick={chip.onActivate}
        onKeyDown={activateOnKey(chip.onActivate)}
      >
        <rect x={-w / 2} y={-h / 2} width={w} height={h} rx={Math.min(h / 2, 9)} />
        {lines.map((line, i) => (
          <text key={i} y={-h / 2 + 4 + lineH * (i + 0.5)} dy="0.35em" textAnchor="middle">
            {line}
          </text>
        ))}
      </g>
    );
  };

  return (
    <div
      ref={wrapRef}
      className="tri"
      data-compact={compact || undefined}
      style={{ '--ar': `${width / height}`, aspectRatio: `${width} / ${height}` } as CSSProperties}
    >
      <svg className="tri__svg" viewBox={`0 0 ${width} ${height}`} role="group" aria-label={title}>
        <defs>
          {MARKERS.map((tone) => (
            <marker
              key={tone}
              id={`${uid}-arrow-${tone}`}
              viewBox="0 0 10 10"
              refX="8.6"
              refY="5"
              markerWidth="8.5"
              markerHeight="8.5"
              markerUnits="userSpaceOnUse"
              orient="auto-start-reverse"
            >
              <path d="M0.6 0.8 9.4 5 0.6 9.2z" className={`tri__arrow arrow-${tone} tone-${tone}`} />
            </marker>
          ))}
        </defs>

        {/* Frames (one server with several parts), under everything */}
        {frames.map((frame) => (
          <g key={frame.label} className="tri__frame" aria-hidden="true">
            <rect x={frame.x} y={frame.y} width={frame.w} height={frame.h} rx={16} className="tri__frame-box" />
            <text x={frame.x + frame.w - 12} y={frame.y + 17} className="tri__frame-label">
              {frame.label}
            </text>
            {frame.sub && (
              <text x={frame.x + frame.w - 12} y={frame.y + 30} className="tri__frame-sub">
                {frame.sub}
              </text>
            )}
          </g>
        ))}

        {/* Non-network relations, under everything */}
        {links.map((link, i) => {
          const a = byId.get(link.a);
          const b = byId.get(link.b);
          if (!a || !b) return null;
          const seg = segment(a, b, 0);
          const key = `link-${i}`;
          const labelId = `${uid}-link-${i}`;
          const body = (
            <>
              <path d={seg.d} className="tri__link-hit" />
              <path
                d={seg.d}
                className={`tri__link ${link.dashed ? 'is-dashed' : 'is-dotted'}`}
                markerEnd={link.arrow ? marker('idle') : undefined}
              />
              {link.label && visible && !compact && (
                <EdgeLabel
                  id={labelId}
                  d={labelPath(a, b, link.labelSide ?? 1)}
                  text={link.label}
                  available={Math.hypot(seg.end.x - seg.start.x, seg.end.y - seg.start.y) - 12}
                  className="tri__link-label"
                />
              )}
            </>
          );
          return link.onActivate ? (
            <g
              key={key}
              className="tri__link-group"
              tabIndex={0}
              role="button"
              aria-label={link.ariaLabel ?? link.label}
              onClick={link.onActivate}
              onKeyDown={activateOnKey(link.onActivate)}
            >
              {body}
            </g>
          ) : (
            <g key={key}>{body}</g>
          );
        })}

        {/* Edge labels */}
        {visible &&
          !compact &&
          edges.map((edge, i) => {
            const a = byId.get(edge.a);
            const b = byId.get(edge.b);
            if (!a || !b || !edge.label) return null;
            const seg = segment(a, b, 0);
            return (
              <EdgeLabel
                key={`label-${i}`}
                id={`${uid}-edge-${i}`}
                d={labelPath(a, b, edge.labelSide ?? 1)}
                text={edge.label}
                available={Math.hypot(seg.end.x - seg.start.x, seg.end.y - seg.start.y) - 12}
                className={`tri__edge-label${edge.dim ? ' is-dim' : ''}`}
              />
            );
          })}

        {/* Arrows (one per caller) */}
        {edges.map((edge) => {
          const a = byId.get(edge.a);
          const b = byId.get(edge.b);
          if (!a || !b) return null;
          return [
            edge.ab && renderLane(laneKey(edge.a, edge.b), a, b, edge.ab, edge),
            edge.ba && renderLane(laneKey(edge.b, edge.a), b, a, edge.ba, edge),
          ];
        })}

        {/* Count bubbles */}
        {edges.map((edge) => {
          const a = byId.get(edge.a);
          const b = byId.get(edge.b);
          if (!a || !b) return null;
          const at = edge.bubbleAt ?? 0.3;
          return [
            renderBubble(laneKey(edge.a, edge.b), a, b, edge, edge.ab?.count, at),
            renderBubble(laneKey(edge.b, edge.a), b, a, edge, edge.ba?.count, at),
          ];
        })}

        {/* Nodes */}
        {nodes.map((node) => (
          <NodeCard
            key={node.id}
            node={node}
            touching={touching.includes(node.id)}
            compact={compact}
            visible={visible}
            tipHandlers={tipHandlers({
              key: `node-${node.id}`,
              x: node.cx,
              y: node.cy < height * 0.3 ? node.cy + node.h / 2 : node.cy - node.h / 2,
              below: node.cy < height * 0.3,
              title: node.title,
              detail: node.hint,
            })}
          />
        ))}

        {/* The open note (wide layout only), above the cards it was placed clear of */}
        {note && visible && !compact && renderNote(note)}

        {/* Chips on top */}
        {edges.map((edge, i) => {
          const a = byId.get(edge.a);
          const b = byId.get(edge.b);
          return a && b && edge.chip ? renderChip(`chip-e${i}`, edge.chip, a, b) : null;
        })}
        {links.map((link, i) => {
          const a = byId.get(link.a);
          const b = byId.get(link.b);
          return a && b && link.chip ? renderChip(`chip-l${i}`, link.chip, a, b) : null;
        })}

        {/* The travelling packet (moved by PacketPlayer) */}
        <g
          ref={player.packetRef}
          className={`tri__packet tone-${current?.tone ?? 'neutral'}${current?.ghost ? ' is-ghost' : ''}`}
          aria-hidden="true"
        >
          <circle r={7} />
          {current?.ghost ? (
            <text y={-13} textAnchor="middle">
              not visible to the MCP server
            </text>
          ) : (
            current?.label && (
              <text y={-13} textAnchor="middle">
                {current.label}
              </text>
            )
          )}
        </g>
      </svg>

      {tip && <Tooltip tip={tip} width={width} height={height} />}
    </div>
  );
}

function Tooltip({ tip, width, height }: { tip: Tip; width: number; height: number }) {
  const fx = tip.x / width;
  // Keep the bubble inside the diagram: anchor left / center / right by position.
  const tx = fx < 0.28 ? '-24px' : fx > 0.72 ? 'calc(-100% + 24px)' : '-50%';
  const ty = tip.below ? '12px' : 'calc(-100% - 12px)';
  return (
    <div
      className="tri__tip"
      role="tooltip"
      style={{ left: `${fx * 100}%`, top: `${(tip.y / height) * 100}%`, transform: `translate(${tx}, ${ty})` }}
    >
      <strong>{tip.title}</strong>
      {tip.detail && <span>{tip.detail}</span>}
    </div>
  );
}

interface TipHandlers {
  onPointerEnter: () => void;
  onPointerLeave: () => void;
  onFocus: () => void;
  onBlur: () => void;
}

interface NodeCardProps {
  node: DiagramNode;
  touching: boolean;
  compact: boolean;
  visible: boolean;
  tipHandlers: TipHandlers;
}

function NodeCard({ node, touching, compact, visible, tipHandlers }: NodeCardProps) {
  const { w, h } = node;
  const Icon = node.icon;
  const interactive = Boolean(node.onActivate);
  const title = compact ? (node.short ?? node.title) : node.title;
  // FitText measures once per mount, so remount it whenever what it measures changes.
  const fitKey = `${visible}|${compact}|${title}`;

  let content: ReactNode;
  if (compact) {
    const icon = node.small ? 18 : 22;
    content = (
      <>
        <Icon x={10} y={(h - icon) / 2} size={icon} className="tri__node-icon" />
        <FitText key={fitKey} x={16 + icon} y={h / 2} maxWidth={w - 26 - icon} className="tri__node-title is-compact">
          {title}
        </FitText>
      </>
    );
  } else if (node.small) {
    content = (
      <>
        <Icon x={10} y={(h - 16) / 2} size={16} className="tri__node-icon" />
        <FitText key={fitKey} x={32} y={h / 2} maxWidth={w - 40} className="tri__node-title is-small">
          {title}
        </FitText>
      </>
    );
  } else {
    content = (
      <>
        <Icon x={11} y={10} size={19} className="tri__node-icon" />
        <FitText key={fitKey} x={36} y={20} maxWidth={w - 46} className="tri__node-title">
          {title}
        </FitText>
        {node.sub && (
          <FitText key={`${visible}|${node.sub}`} x={12} y={42} maxWidth={w - 22} className="tri__node-sub">
            {node.sub}
          </FitText>
        )}
      </>
    );
  }

  const badgeScale = compact ? 1.4 : 1;
  const badgeW = node.badge ? node.badge.length * 6 * badgeScale + 14 : 0;
  const badgeH = 18 * badgeScale;

  return (
    <g
      className="tri__node"
      data-shadowed={node.shadowed || undefined}
      data-touch={touching || undefined}
      transform={`translate(${node.cx - w / 2} ${node.cy - h / 2})`}
      tabIndex={interactive ? 0 : undefined}
      role={interactive ? 'button' : 'img'}
      aria-label={`${node.title}${node.sub ? ` — ${node.sub}` : ''}${node.badge ? ` (${node.badge})` : ''}`}
      onClick={node.onActivate}
      onKeyDown={activateOnKey(node.onActivate)}
      {...tipHandlers}
    >
      <rect className="tri__node-halo" x={-6} y={-6} width={w + 12} height={h + 12} rx={16} />
      <rect className="tri__node-ring" x={-3} y={-3} width={w + 6} height={h + 6} rx={13.5} />
      <rect className="tri__node-card" width={w} height={h} rx={11} />
      {content}
      {node.badge && (
        <g className="tri__node-badge" transform={`translate(${w - badgeW - 6} ${-badgeH / 2})`}>
          <rect width={badgeW} height={badgeH} rx={badgeH / 2} />
          <text x={badgeW / 2} y={badgeH / 2} dy="0.35em" textAnchor="middle">
            {node.badge}
          </text>
        </g>
      )}
    </g>
  );
}

/** SVG text that squeezes itself (textLength) instead of overflowing its card. */
function FitText({
  x,
  y,
  maxWidth,
  className,
  children,
}: {
  x: number;
  y: number;
  maxWidth: number;
  className: string;
  children: string;
}) {
  const ref = useRef<SVGTextElement>(null);
  const [squeeze, setSqueeze] = useState(false);

  useLayoutEffect(() => {
    const el = ref.current;
    if (el && el.getComputedTextLength() > maxWidth) setSqueeze(true);
  }, [maxWidth]);

  return (
    <text
      ref={ref}
      x={x}
      y={y}
      dy="0.35em"
      className={className}
      {...(squeeze ? { textLength: maxWidth, lengthAdjust: 'spacingAndGlyphs' } : {})}
    >
      {children}
    </text>
  );
}

function EdgeLabel({
  id,
  d,
  text,
  available,
  className,
}: {
  id: string;
  d: string;
  text: string;
  available: number;
  className: string;
}) {
  const ref = useRef<SVGTextElement>(null);
  const [squeeze, setSqueeze] = useState(false);

  useLayoutEffect(() => {
    const el = ref.current;
    if (el && el.getComputedTextLength() > available) setSqueeze(true);
  }, [available]);

  return (
    <>
      <path id={id} d={d} fill="none" stroke="none" />
      <text ref={ref} className={className}>
        <textPath
          href={`#${id}`}
          startOffset="50%"
          textAnchor="middle"
          {...(squeeze ? { textLength: available, lengthAdjust: 'spacingAndGlyphs' } : {})}
        >
          {text}
        </textPath>
      </text>
    </>
  );
}
