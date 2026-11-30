import { useState, type ReactNode } from 'react';
import { api, errorText, useApi } from '../../shared/api';
import { fmtAgo, fmtDateTime } from '../../shared/format';
import { useNow } from '../../shared/hooks';
import { IconRefresh } from '../../shared/icons';
import { authMethodLabel } from '../../shared/labels';
import type { SessionsResponse } from '../../shared/types';
import { SignInNote } from './SignInNote';
import './SessionsTab.scss';

// The server's in-memory session stores, as four small tables.

const FLOW_TONE: Record<SessionsResponse['oauth_flows'][number]['status'], string> = {
  started: 'tone-oauth',
  authenticated: 'tone-oauth',
  approved: 'tone-oauth',
  completed: 'tone-ok',
  denied: 'tone-error',
  expired: 'tone-neutral',
};

const CONNECTION_TONE: Record<SessionsResponse['connections'][number]['status'], string> = {
  active: 'tone-ok',
  revoked: 'tone-error',
  expired: 'tone-neutral',
};

type Target = { kind: 'session' | 'connection'; id: string };

export function SessionsTab({ signedIn, refreshKey }: { signedIn: boolean; refreshKey: unknown }) {
  const { data, error, loading, reload } = useApi<SessionsResponse>(signedIn ? '/api/sessions' : null, refreshKey);
  const now = useNow(15_000);
  // Admins: the row waiting for its Delete / Revoke to be confirmed, and what the last one did.
  const [confirming, setConfirming] = useState<Target | null>(null);
  const [busy, setBusy] = useState(false);
  const [outcome, setOutcome] = useState<{ ok: boolean; text: string } | null>(null);
  const canDelete = data?.browser_sessions.some((s) => s.handle) ?? false;
  const canRevoke = data?.connections.some((c) => c.revocable) ?? false;

  async function run(target: Target) {
    setBusy(true);
    setOutcome(null);
    try {
      if (target.kind === 'session') {
        const r = await api<{ username: string; revoked_refresh_tokens: number }>(
          `/api/sessions/${encodeURIComponent(target.id)}`,
          { method: 'DELETE' },
        );
        const n = r.revoked_refresh_tokens;
        setOutcome({
          ok: true,
          text:
            `Deleted ${r.username}'s session — they have to sign in again` +
            (n ? `, and ${n} app connection${n === 1 ? '' : 's'} made through it must reconnect.` : '.'),
        });
      } else {
        const r = await api<{ username: string; client_name: string }>(
          `/api/connections/${encodeURIComponent(target.id)}`,
          { method: 'DELETE' },
        );
        setOutcome({ ok: true, text: `Revoked ${r.username}'s ${r.client_name} connection — it has to sign in again.` });
      }
      setConfirming(null);
      reload();
    } catch (err) {
      setOutcome({ ok: false, text: `Couldn't do that: ${errorText(err)}` });
    } finally {
      setBusy(false);
    }
  }

  const isConfirming = (kind: Target['kind'], id: string) => confirming?.kind === kind && confirming.id === id;
  const actionCell = (target: Target, label: string, question: string, title: string) =>
    isConfirming(target.kind, target.id) ? (
      <span className="sessions__confirm">
        <span>{question}</span>
        <button type="button" className="btn btn--sm btn--danger" disabled={busy} onClick={() => run(target)}>
          {busy ? `${label}…` : label}
        </button>
        <button type="button" className="btn btn--sm" disabled={busy} onClick={() => setConfirming(null)}>
          Cancel
        </button>
      </span>
    ) : (
      <button
        type="button"
        className="btn btn--sm btn--ghost sessions__delete"
        title={title}
        onClick={() => {
          setOutcome(null);
          setConfirming(target);
        }}
      >
        {label}
      </button>
    );

  if (!signedIn) return <SignInNote what="see the server's session stores" />;

  const when = (iso: string) => <span title={fmtDateTime(iso)}>{fmtAgo(iso, now)}</span>;

  return (
    <div className="sessions">
      <div className="tab-intro">
        <p>Everything here lives in server memory and disappears on restart.</p>
        <button type="button" className="btn btn--sm" onClick={reload} disabled={loading}>
          <IconRefresh size={13} /> Refresh
        </button>
      </div>

      {error && <p className="notice">Couldn't load sessions: {error.detail}</p>}
      {outcome && <p className={outcome.ok ? 'notice notice--ok' : 'notice'}>{outcome.text}</p>}
      {loading && !data && (
        <p className="muted">
          <span className="spinner" /> Loading…
        </p>
      )}

      {data && (
        <>
          <MiniTable
            title="Browser sessions"
            hint="lab_session cookies — this dashboard and the sign-in popup"
            empty="No browser sessions."
            head={['Session', 'User', 'Method', 'Created', 'Last seen', 'From', ...(canDelete ? [''] : [])]}
            rows={data.browser_sessions.map((s) => [
              <>
                <code>{s.sid_short}</code> {s.current && <span className="badge badge--accent">you</span>}
              </>,
              s.username,
              authMethodLabel(s.auth_method),
              when(s.created_at),
              when(s.last_seen),
              <>
                {s.origin_label}
                {s.ip && <span className="faint mono"> · {s.ip}</span>}
              </>,
              ...(canDelete
                ? [
                    s.handle
                      ? actionCell(
                          { kind: 'session', id: s.handle },
                          'Delete',
                          `End ${s.username}'s session?`,
                          'End this session: the user has to sign in again, and apps connected through it must reconnect',
                        )
                      : null,
                  ]
                : []),
            ])}
          />
          <MiniTable
            title="OAuth flows"
            hint="One per /authorize, from the sign-in popup until the code is redeemed"
            empty="No OAuth flows yet."
            head={['Flow', 'Client', 'Status', 'User', 'Scope', 'Redirect to', 'Started', 'From']}
            rows={data.oauth_flows.map((f) => [
              <code>{f.flow_id}</code>,
              <>
                {f.client_name ?? '—'}
                <span className="sessions__sub mono">{f.client_id}</span>
              </>,
              <span className={`pill ${FLOW_TONE[f.status] ?? ''}`}>{f.status}</span>,
              f.username ?? '—',
              <code>{f.scope}</code>,
              f.redirect_host,
              when(f.created_at),
              <>
                {f.origin_label}
                {f.ip && <span className="faint mono"> · {f.ip}</span>}
              </>,
            ])}
          />
          <MiniTable
            title="MCP sessions (legacy)"
            hint="Mcp-Session-Id from initialize — modern 2026-07-28 clients are stateless and don't get one"
            empty="No legacy MCP sessions."
            head={['Session', 'Protocol', 'Client', 'User', 'Requests', 'Created', 'Last seen']}
            rows={data.mcp_sessions.map((m) => [
              <code>{m.id_short}</code>,
              <code>{m.protocol_version}</code>,
              m.client_info ? `${m.client_info.name} ${m.client_info.version ?? ''}`.trim() : '—',
              m.username ?? '—',
              m.requests,
              when(m.created_at),
              when(m.last_seen),
            ])}
          />
          <MiniTable
            title="App connections (refresh tokens)"
            hint="One row per app sign-in. Each refresh replaces its refresh token; the old one is kept as 'rotated', and reusing it revokes the whole connection."
            empty="No app has signed in yet."
            head={['App', 'User', 'Status', 'Connected', 'Last refresh', 'Rotations', 'Expires', ...(canRevoke ? [''] : [])]}
            rows={data.connections.map((c) => [
              <>
                {c.client_name ?? '—'}
                <span className="sessions__sub mono">{c.client_id}</span>
              </>,
              c.username,
              <span className={`pill ${CONNECTION_TONE[c.status] ?? ''}`}>{c.status}</span>,
              when(c.connected_at),
              when(c.last_refresh),
              c.rotations,
              when(c.expires_at),
              ...(canRevoke
                ? [
                    c.revocable
                      ? actionCell(
                          { kind: 'connection', id: c.family },
                          'Revoke',
                          `Revoke ${c.username}'s ${c.client_name ?? 'app'} connection?`,
                          'Only this app has to sign in again; the user stays signed in elsewhere',
                        )
                      : null,
                  ]
                : []),
            ])}
          />
          {data.notes.length > 0 && (
            <div className="sessions__notes">
              <h5 className="section-title">Notes</h5>
              <ul className="notes">
                {data.notes.map((note, i) => (
                  <li key={i}>{note}</li>
                ))}
              </ul>
            </div>
          )}
        </>
      )}
    </div>
  );
}

function MiniTable({
  title,
  hint,
  head,
  rows,
  empty,
}: {
  title: string;
  hint?: string;
  head: string[];
  rows: ReactNode[][];
  empty: string;
}) {
  return (
    <section className="mini-table">
      <header className="mini-table__head">
        <h4>
          {title} <span className="mini-table__count">{rows.length}</span>
        </h4>
        {hint && <p className="muted">{hint}</p>}
      </header>
      {rows.length === 0 ? (
        <p className="faint mini-table__empty">{empty}</p>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                {head.map((h) => (
                  <th key={h} scope="col">
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((cells, i) => (
                <tr key={i}>
                  {cells.map((cell, j) => (
                    <td key={j}>{cell}</td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
