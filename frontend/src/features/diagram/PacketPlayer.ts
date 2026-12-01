import { createStore } from '../../shared/store';

// Animates "packets" hop by hop along the diagram lanes.
// React renders the lanes and the packet dot; the player moves the dot each frame
// (requestAnimationFrame + path.getPointAtLength) and publishes which hop is running
// and which nodes it is touching through a small store.

export type Tone =
  | 'mcp'
  | 'oauth'
  | 'login'
  | 'google'
  | 'discovery'
  | 'dashboard'
  | 'model'
  | 'ghost'
  | 'error'
  | 'neutral';

export interface Hop {
  from: string;
  to: string;
  tone: Tone;
  /** Illustrative hop the MCP server can't see: dashed lane + hollow packet. */
  ghost?: boolean;
  /** Short text that rides next to the packet. */
  label?: string;
  /** Sentence shown under the diagram while the hop runs. */
  caption?: string;
  /** Owner-defined id (step id, event id…). */
  tag?: string;
  /** The arrow this hop rides ("caller>destination"). Defaults to "from>to"; when it is the reverse,
   *  the hop is the reply and the packet runs back along the caller's arrow. */
  lane?: string;
  /** Dwell time on the destination for this hop (default: the player's holdMs). */
  holdMs?: number;
  onStart?: () => void;
  onEnd?: () => void;
}

export interface PlayerState {
  current: Hop | null;
  /** Nodes the packet is touching right now (they glow). */
  touching: readonly string[];
  paused: boolean;
  pending: number;
}

interface PlayerOptions {
  /** Travel time per hop at normal speed. */
  hopMs?: number;
  /** Dwell time on the destination before the next hop. */
  holdMs?: number;
  /** Speed up when hops queue up (live traffic). */
  speedUp?: boolean;
}

export const laneKey = (from: string, to: string) => `${from}>${to}`;

/** The arrow a hop rides on. */
export const hopLane = (hop: Hop) => hop.lane ?? laneKey(hop.from, hop.to);

const easeInOut = (t: number) => (t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2);

function prefersReducedMotion(): boolean {
  return typeof window.matchMedia === 'function' && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
}

export class PacketPlayer {
  readonly store = createStore<PlayerState>({ current: null, touching: [], paused: false, pending: 0 });

  private queue: Hop[] = [];
  private paths = new Map<string, SVGPathElement>();
  private pathRefs = new Map<string, (el: SVGPathElement | null) => void>();
  private packet: SVGGElement | null = null;
  private raf = 0;
  private inFrame = false;
  private startedAt = 0;
  private pausedAt = 0;
  private travelMs = 0;
  private holdMs = 0;
  private path: SVGPathElement | null = null;
  private length = 0;
  private backward = false;
  private reduced = false;
  private readonly hopMs: number;
  private readonly baseHoldMs: number;
  private readonly speedUp: boolean;

  constructor(options: PlayerOptions = {}) {
    this.hopMs = options.hopMs ?? 650;
    this.baseHoldMs = options.holdMs ?? 160;
    this.speedUp = options.speedUp ?? true;
  }

  /** Stable ref callback for the visible path of lane `key` ("from>to"). */
  pathRef(key: string): (el: SVGPathElement | null) => void {
    let ref = this.pathRefs.get(key);
    if (!ref) {
      ref = (el) => {
        if (el) this.paths.set(key, el);
        else this.paths.delete(key);
      };
      this.pathRefs.set(key, ref);
    }
    return ref;
  }

  readonly packetRef = (el: SVGGElement | null) => {
    this.packet = el;
  };

  enqueue(hops: Hop[]) {
    if (hops.length === 0) return;
    this.queue.push(...hops);
    this.store.set({ pending: this.queue.length });
    this.kick();
  }

  /** Drop everything (pending hops' callbacks are not called). Keeps the paused flag. */
  clear() {
    this.queue = [];
    if (this.raf) cancelAnimationFrame(this.raf);
    this.raf = 0;
    this.hidePacket();
    this.store.set({ current: null, touching: [], pending: 0 });
  }

  setPaused(paused: boolean) {
    if (paused === this.store.get().paused) return;
    if (paused) {
      this.pausedAt = performance.now();
      if (this.raf) cancelAnimationFrame(this.raf);
      this.raf = 0;
    } else {
      this.startedAt += performance.now() - this.pausedAt;
    }
    this.store.set({ paused });
    if (!paused) this.kick();
  }

  private kick() {
    if (this.raf || this.inFrame || this.store.get().paused) return;
    this.raf = requestAnimationFrame(this.frame);
  }

  private frame = (now: number) => {
    this.raf = 0;
    this.inFrame = true;
    try {
      this.step(now);
    } finally {
      this.inFrame = false;
    }
    const state = this.store.get();
    if (!state.paused && (state.current || this.queue.length > 0)) {
      this.raf = requestAnimationFrame(this.frame);
    }
  };

  private step(now: number) {
    if (this.store.get().paused) return;
    const hop = this.store.get().current ?? this.begin(now);
    if (!hop) return;

    const elapsed = now - this.startedAt;
    if (elapsed < this.travelMs) {
      const t = elapsed / this.travelMs;
      this.place(easeInOut(t));
      this.touch(t < 0.3 ? [hop.from] : t > 0.7 ? [hop.to] : []);
    } else if (elapsed < this.travelMs + this.holdMs) {
      this.place(1);
      this.touch([hop.to]);
    } else {
      this.store.set({ current: null });
      hop.onEnd?.();
      const state = this.store.get();
      if (!state.paused && !state.current) this.begin(now);
    }
  }

  private begin(now: number): Hop | null {
    const hop = this.queue.shift();
    if (!hop) {
      this.hidePacket();
      this.store.set({ current: null, touching: [], pending: 0 });
      return null;
    }

    const backlog = this.queue.length;
    const speed = this.speedUp ? Math.min(4, 1 + Math.max(0, backlog - 2) * 0.35) : 1;
    this.reduced = prefersReducedMotion();
    const key = hopLane(hop);
    this.path = this.paths.get(key) ?? null;
    this.backward = key !== laneKey(hop.from, hop.to);
    this.length = 0;
    if (this.path) {
      try {
        this.length = this.path.getTotalLength();
      } catch {
        this.length = 0; // not rendered (pane collapsed) → run "headless"
      }
    }
    const headless = this.length === 0;
    // Reduced motion: no travelling dot, the lane just lights up for a moment.
    const travel = this.reduced ? Math.max(this.hopMs * 0.6, 380) : this.hopMs;
    this.travelMs = headless ? 60 : travel / speed;
    this.holdMs = headless ? 20 : (hop.holdMs ?? this.baseHoldMs) / speed;
    this.startedAt = now;

    this.store.set({ current: hop, touching: [hop.from], pending: backlog });
    hop.onStart?.();
    if (headless || this.reduced) this.hidePacket();
    else this.place(0);
    return hop;
  }

  private touch(nodes: string[]) {
    const current = this.store.get().touching;
    if (current.length === nodes.length && current.every((id, i) => id === nodes[i])) return;
    this.store.set({ touching: nodes });
  }

  private place(progress: number) {
    if (!this.packet || !this.path || this.length === 0 || this.reduced) return;
    const point = this.path.getPointAtLength((this.backward ? 1 - progress : progress) * this.length);
    this.packet.setAttribute('transform', `translate(${point.x.toFixed(1)} ${point.y.toFixed(1)})`);
    this.packet.setAttribute('data-show', '');
  }

  private hidePacket() {
    this.packet?.removeAttribute('data-show');
  }
}
