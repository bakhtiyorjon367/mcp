import { api, signalUnauthorized } from '../../shared/api';
import { createStore } from '../../shared/store';
import type { EventFull, EventSummary, Me, Settings } from '../../shared/types';

// The live event log: only what streams in while this page is open. The server sends each event
// once WITH its full payload, so the arrow / log modals never need to fetch, and a reload starts
// empty. (The server keeps a short in-memory buffer — to attach anonymous steps to the user once
// they sign in, and to fill the gap after a dropped connection — but never replays it to a fresh
// page.) Events are upserted by id: the same id can come back with more data, e.g. a user
// attributed after sign-in.

export type LiveStatus = 'connecting' | 'live' | 'reconnecting' | 'offline' | 'signed-out';

export interface EventRow extends EventSummary {
  /** `ts` in ms */
  t: number;
  /** Replayed sample flow, not from the server. */
  sample?: boolean;
  /** Full payload: streamed by the server, or built in for samples (no fetch needed). */
  full?: EventFull;
}

interface EventsState {
  /** newest first */
  rows: EventRow[];
  status: LiveStatus;
  /** server clock − browser clock (from the SSE hello), used for "is this fresh?" */
  offsetMs: number;
  viewer: { username: string; role: string } | null;
}

export const eventsStore = createStore<EventsState>({
  rows: [],
  status: 'connecting',
  offsetMs: 0,
  viewer: null,
});

const MAX_ROWS = 300;
const FRESH_MS = 15_000;

const freshListeners = new Set<(row: EventRow) => void>();
const settingsListeners = new Set<(settings: Settings) => void>();
const seen = new Set<string>();

/** Called once per new, recent event (the remote diagram animates it). */
export function onFreshEvent(listener: (row: EventRow) => void) {
  freshListeners.add(listener);
  return () => {
    freshListeners.delete(listener);
  };
}

export function onSettingsEvent(listener: (settings: Settings) => void) {
  settingsListeners.add(listener);
  return () => {
    settingsListeners.delete(listener);
  };
}

/** "Now" on the server's clock. */
export function serverNow(): number {
  return Date.now() + eventsStore.get().offsetMs;
}

// ---------- rows ----------

function toRow(event: EventSummary | EventFull): EventRow {
  const t = Date.parse(event.ts);
  const full = 'request' in event ? event : undefined;
  return { ...event, t: Number.isNaN(t) ? Date.now() : t, ...(full ? { full } : {}) };
}

function newestFirst(a: EventRow, b: EventRow): number {
  return b.t - a.t || b.seq - a.seq;
}

function insertRow(rows: EventRow[], row: EventRow): EventRow[] {
  const next = rows.slice();
  let i = 0;
  while (i < next.length && newestFirst(next[i]!, row) <= 0) i += 1;
  next.splice(i, 0, row);
  return next.length > MAX_ROWS ? next.slice(0, MAX_ROWS) : next;
}

function markSeen(id: string) {
  if (seen.size > 5000) seen.clear();
  seen.add(id);
}

export function upsertEvent(event: EventSummary | EventFull, animate: boolean) {
  const { rows } = eventsStore.get();
  const index = rows.findIndex((r) => r.id === event.id);
  const firstTime = !seen.has(event.id);
  markSeen(event.id);

  if (index >= 0) {
    const next = rows.slice();
    next[index] = { ...rows[index]!, ...toRow(event) };
    eventsStore.set({ rows: next });
    return;
  }

  const row = toRow(event);
  eventsStore.set({ rows: insertRow(rows, row) });
  if (animate && firstTime && serverNow() - row.t < FRESH_MS) {
    freshListeners.forEach((listener) => listener(row));
  }
}

function mergeList(events: (EventSummary | EventFull)[]) {
  const byId = new Map(eventsStore.get().rows.map((r) => [r.id, r]));
  for (const event of events) {
    byId.set(event.id, { ...byId.get(event.id), ...toRow(event) });
    markSeen(event.id);
  }
  eventsStore.set({ rows: [...byId.values()].sort(newestFirst).slice(0, MAX_ROWS) });
}

/** Adds one replayed sample event (with its full payload). */
export function addSampleRow(full: EventFull) {
  const t = Date.parse(full.ts);
  const row: EventRow = { ...full, t: Number.isNaN(t) ? Date.now() : t, sample: true, full };
  eventsStore.set((s) => ({ rows: insertRow(s.rows, row) }));
}

export function removeSampleRows() {
  eventsStore.set((s) => ({ rows: s.rows.filter((r) => !r.sample) }));
}

/** Empty this page's log; what came before won't return, not even after a reconnect. */
export function clearLive() {
  liveSince = serverNow();
  eventsStore.set({ rows: [] });
}

// ---------- connection ----------

let source: EventSource | null = null;
let generation = 0;
let retryTimer = 0;
let retryDelay = 2000;
let wanted = false;
let windowListeners = false;
/** Server time this page started listening (or was cleared): nothing older is shown. */
let liveSince: number | null = null;

function parse<T>(message: MessageEvent): T | null {
  try {
    return JSON.parse(String(message.data)) as T;
  } catch {
    return null;
  }
}

function stop() {
  generation += 1;
  source?.close();
  source = null;
  window.clearTimeout(retryTimer);
}

/** Open the live stream (call when signed in). Starts empty: only new traffic shows. */
export function connectEvents() {
  stop();
  wanted = true;
  retryDelay = 2000;
  liveSince = null;
  const gen = generation;
  eventsStore.set({ status: 'connecting' });

  if (!windowListeners) {
    windowListeners = true;
    window.addEventListener('offline', () => {
      if (wanted) eventsStore.set({ status: 'offline' });
    });
    window.addEventListener('online', () => {
      if (wanted && !source) connectEvents();
    });
  }

  openStream(gen);
}

/** Close the stream. Signing out also drops the (user-specific) live rows. */
export function disconnectEvents(status: LiveStatus) {
  stop();
  wanted = false;
  eventsStore.set((s) => ({
    status,
    viewer: status === 'signed-out' ? null : s.viewer,
    rows: status === 'signed-out' ? s.rows.filter((r) => r.sample) : s.rows,
  }));
}

/** After a dropped connection: add what arrived meanwhile — never anything from before this page. */
async function fillGap(gen: number) {
  const since = liveSince;
  if (since === null) return;
  try {
    const { events } = await api<{ events: EventFull[] }>('/api/events?limit=200');
    if (gen === generation) mergeList(events.filter((event) => Date.parse(event.ts) >= since));
  } catch {
    // 401 is handled globally (signed out); other errors surface through the stream status.
  }
}

function openStream(gen: number) {
  const es = new EventSource('/api/events/stream');
  source = es;
  let openedBefore = false;

  es.onopen = () => {
    if (gen !== generation) return;
    retryDelay = 2000;
    eventsStore.set({ status: 'live' });
    if (openedBefore) void fillGap(gen); // reconnected: fill the gap
    openedBefore = true;
  };

  es.addEventListener('hello', (message: MessageEvent) => {
    const hello = parse<{ viewer?: { username: string; role: string }; server_time?: string }>(message);
    if (!hello || gen !== generation) return;
    const serverTime = hello.server_time ? Date.parse(hello.server_time) : Number.NaN;
    eventsStore.set({
      viewer: hello.viewer ?? null,
      offsetMs: Number.isNaN(serverTime) ? 0 : serverTime - Date.now(),
    });
    if (liveSince === null) liveSince = Number.isNaN(serverTime) ? Date.now() : serverTime;
  });

  es.addEventListener('lab-event', (message: MessageEvent) => {
    const event = parse<EventSummary>(message);
    if (event?.id && gen === generation) upsertEvent(event, true);
  });

  // An admin deleted this browser session: stop listening and show the signed-out state.
  es.addEventListener('session-ended', () => {
    if (gen !== generation) return;
    stop();
    signalUnauthorized();
  });

  es.addEventListener('settings', (message: MessageEvent) => {
    const settings = parse<Settings>(message);
    if (settings && gen === generation) settingsListeners.forEach((listener) => listener(settings));
  });

  es.onerror = () => {
    if (gen !== generation) return;
    if (es.readyState === EventSource.CLOSED) {
      // The server refused the stream (401, 5xx, proxy error) — EventSource won't retry.
      source = null;
      void recover(gen);
    } else {
      eventsStore.set({ status: navigator.onLine === false ? 'offline' : 'reconnecting' });
    }
  };
}

async function recover(gen: number) {
  try {
    const me = await api<Me>('/api/me');
    if (gen !== generation) return;
    if (!me.authenticated) {
      signalUnauthorized();
      return;
    }
  } catch {
    // server unreachable — retry below
  }
  if (gen !== generation) return;
  eventsStore.set({ status: 'offline' });
  retryTimer = window.setTimeout(() => {
    if (gen !== generation) return;
    void fillGap(gen);
    openStream(gen);
  }, retryDelay);
  retryDelay = Math.min(retryDelay * 2, 30_000);
}
