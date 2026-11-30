// Geometry for the triangle diagrams: node boxes, two parallel lanes per edge, edge labels.

export interface Pt {
  x: number;
  y: number;
}

/** A node card: center + size (SVG user units). */
export interface NodeBox {
  cx: number;
  cy: number;
  w: number;
  h: number;
}

export interface Segment {
  start: Pt;
  end: Pt;
  /** unit direction start → end */
  ux: number;
  uy: number;
  /** unit normal (direction rotated +90°) — lanes are offset along it */
  nx: number;
  ny: number;
  d: string;
}

export const LANE_OFFSET = 6;
const GAP = 7; // breathing room between a card and the arrow tip

const r1 = (n: number) => Math.round(n * 10) / 10;

/** Distance from the box center to its border along direction (ux, uy). */
function exitDistance(box: NodeBox, ux: number, uy: number): number {
  const tx = Math.abs(ux) > 1e-6 ? box.w / 2 / Math.abs(ux) : Infinity;
  const ty = Math.abs(uy) > 1e-6 ? box.h / 2 / Math.abs(uy) : Infinity;
  return Math.min(tx, ty);
}

/** Straight segment between two cards, trimmed at their borders and shifted sideways by `offset`. */
export function segment(a: NodeBox, b: NodeBox, offset = 0, gap = GAP): Segment {
  const dx = b.cx - a.cx;
  const dy = b.cy - a.cy;
  const len = Math.hypot(dx, dy) || 1;
  const ux = dx / len;
  const uy = dy / len;
  const nx = -uy;
  const ny = ux;
  const ta = exitDistance(a, ux, uy) + gap;
  const tb = exitDistance(b, ux, uy) + gap;
  const start = { x: a.cx + ux * ta + nx * offset, y: a.cy + uy * ta + ny * offset };
  const end = { x: b.cx - ux * tb + nx * offset, y: b.cy - uy * tb + ny * offset };
  return { start, end, ux, uy, nx, ny, d: `M${r1(start.x)} ${r1(start.y)} L${r1(end.x)} ${r1(end.y)}` };
}

/** The lane carrying traffic a → b. Each direction sits on its own side, like road lanes. */
export function lane(a: NodeBox, b: NodeBox): Segment {
  return segment(a, b, LANE_OFFSET);
}

export function pointAt(seg: Segment, t: number, sideways = 0): Pt {
  return {
    x: seg.start.x + (seg.end.x - seg.start.x) * t + seg.nx * sideways,
    y: seg.start.y + (seg.end.y - seg.start.y) * t + seg.ny * sideways,
  };
}

/**
 * A path for text that runs along the a–b edge, `distance` units to one side.
 * It always reads left→right (bottom→top when vertical) so the text is never upside down.
 */
export function labelPath(a: NodeBox, b: NodeBox, side: 1 | -1, distance = 13, fontSize = 10.5): string {
  const center = segment(a, b, 0, GAP + 4);
  const sx = center.nx * side;
  const sy = center.ny * side;
  let { start, end } = center;
  const vertical = Math.abs(end.x - start.x) < 1;
  if (vertical ? end.y > start.y : end.x < start.x) [start, end] = [end, start];

  // Glyphs grow "up" from the baseline; on the other side push the baseline further out.
  const rx = end.x - start.x;
  const ry = end.y - start.y;
  const rl = Math.hypot(rx, ry) || 1;
  const upX = ry / rl;
  const upY = -rx / rl;
  const away = sx * upX + sy * upY > 0 ? distance : distance + fontSize * 0.72;

  const p1 = { x: start.x + sx * away, y: start.y + sy * away };
  const p2 = { x: end.x + sx * away, y: end.y + sy * away };
  return `M${r1(p1.x)} ${r1(p1.y)} L${r1(p2.x)} ${r1(p2.y)}`;
}
