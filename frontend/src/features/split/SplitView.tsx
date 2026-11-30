import {
  useEffect,
  useId,
  useRef,
  useState,
  type CSSProperties,
  type KeyboardEvent,
  type PointerEvent,
  type ReactNode,
} from 'react';
import { readStored, writeStored } from '../../shared/hooks';
import { IconChevronDown, IconCollapse, IconExpand } from '../../shared/icons';
import './SplitView.scss';

// Two panes side by side with a draggable divider. Either pane can take the full width
// (the other shrinks to a 44px rail). Below 900px the panes stack and behave like an accordion.

type Side = 'left' | 'right';
/** 'left' = only the left pane is open, the right one is a rail (and vice versa). */
type Mode = 'split' | Side;

interface Layout {
  ratio: number;
  mode: Mode;
}

export interface PaneDef {
  title: string;
  subtitle: string;
  render: (state: { collapsed: boolean }) => ReactNode;
}

const STORAGE_KEY = 'mcp-auth-lab.layout';
const MIN = 0.25;
const MAX = 0.75;
const clamp = (ratio: number) => Math.min(MAX, Math.max(MIN, ratio));

function loadLayout(): Layout {
  const saved = readStored<Partial<Layout>>(STORAGE_KEY, {});
  const ratio = typeof saved.ratio === 'number' && Number.isFinite(saved.ratio) ? clamp(saved.ratio) : 0.5;
  const mode = saved.mode === 'left' || saved.mode === 'right' ? saved.mode : 'split';
  return { ratio, mode };
}

export function SplitView({ left, right }: { left: PaneDef; right: PaneDef }) {
  const [layout, setLayout] = useState(loadLayout);
  const [dragging, setDragging] = useState(false);
  const containerRef = useRef<HTMLDivElement>(null);
  const ids = useId();

  useEffect(() => {
    if (!dragging) writeStored(STORAGE_KEY, layout);
  }, [layout, dragging]);

  const restore = () => setLayout({ ratio: 0.5, mode: 'split' });
  const setRatio = (ratio: number) => setLayout((l) => ({ ...l, ratio: clamp(ratio) }));

  function onPointerDown(event: PointerEvent<HTMLDivElement>) {
    if (event.button !== 0) return;
    event.currentTarget.setPointerCapture(event.pointerId);
    setDragging(true);
  }

  function onPointerMove(event: PointerEvent<HTMLDivElement>) {
    if (!dragging) return;
    const rect = containerRef.current?.getBoundingClientRect();
    if (rect && rect.width > 0) setRatio((event.clientX - rect.left) / rect.width);
  }

  function onPointerUp(event: PointerEvent<HTMLDivElement>) {
    if (event.currentTarget.hasPointerCapture(event.pointerId)) {
      event.currentTarget.releasePointerCapture(event.pointerId);
    }
    setDragging(false);
  }

  function onDividerKey(event: KeyboardEvent<HTMLDivElement>) {
    const step = event.shiftKey ? 0.1 : 0.02;
    const keys: Record<string, number> = {
      ArrowLeft: layout.ratio - step,
      ArrowRight: layout.ratio + step,
      Home: MIN,
      End: MAX,
      Enter: 0.5,
    };
    if (event.key in keys) {
      event.preventDefault();
      setRatio(keys[event.key]!);
    }
  }

  const renderPane = (side: Side, pane: PaneDef) => {
    const other: Side = side === 'left' ? 'right' : 'left';
    const collapsed = layout.mode === other;
    const expanded = layout.mode === side;
    const paneId = `${ids}-${side}`;
    const titleId = `${ids}-${side}-title`;

    return (
      <>
        {collapsed && (
          <button
            type="button"
            className={`split__rail split__rail--${side}`}
            onClick={restore}
            aria-controls={paneId}
            aria-expanded={false}
            title={`Show “${pane.title}”`}
          >
            <span className="split__rail-text">
              <span className="split__rail-title">{pane.title}</span>
              <span className="split__rail-sub">{pane.subtitle}</span>
            </span>
            <IconChevronDown size={16} className="split__rail-icon" />
          </button>
        )}
        <section id={paneId} className={`split__pane split__pane--${side}`} hidden={collapsed} aria-labelledby={titleId}>
          <header className="pane-head">
            <div className="pane-head__titles">
              <h2 id={titleId}>{pane.title}</h2>
              <p>{pane.subtitle}</p>
            </div>
            <div className="pane-head__actions">
              <button
                type="button"
                className="icon-btn"
                aria-pressed={expanded}
                aria-label={expanded ? 'Restore both panes' : `Expand “${pane.title}”`}
                title={expanded ? 'Restore both panes' : 'Expand'}
                onClick={() => (expanded ? restore() : setLayout((l) => ({ ...l, mode: side })))}
              >
                <IconExpand size={16} />
              </button>
              <button
                type="button"
                className="icon-btn"
                aria-label={`Collapse “${pane.title}”`}
                title="Collapse"
                onClick={() => setLayout((l) => ({ ...l, mode: other }))}
              >
                <IconCollapse size={16} />
              </button>
            </div>
          </header>
          <div className="split__body">{pane.render({ collapsed })}</div>
        </section>
      </>
    );
  };

  return (
    <div
      ref={containerRef}
      className="split"
      data-mode={layout.mode}
      data-dragging={dragging || undefined}
      style={{ '--ratio': layout.ratio } as CSSProperties}
    >
      {renderPane('left', left)}
      {layout.mode === 'split' && (
        <div
          className="split__divider"
          role="separator"
          aria-orientation="vertical"
          aria-label="Resize panes"
          aria-controls={`${ids}-left`}
          aria-valuemin={MIN * 100}
          aria-valuemax={MAX * 100}
          aria-valuenow={Math.round(layout.ratio * 100)}
          tabIndex={0}
          title="Drag to resize · double-click to reset"
          onPointerDown={onPointerDown}
          onPointerMove={onPointerMove}
          onPointerUp={onPointerUp}
          onPointerCancel={onPointerUp}
          onDoubleClick={() => setRatio(0.5)}
          onKeyDown={onDividerKey}
        >
          <span className="split__grip" />
        </div>
      )}
      {renderPane('right', right)}
    </div>
  );
}
