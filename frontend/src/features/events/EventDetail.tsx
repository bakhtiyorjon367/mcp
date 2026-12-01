import { useId, useState, type ReactNode } from 'react';
import { useApi } from '../../shared/api';
import { CopyButton } from '../../shared/CopyButton';
import { fmtDateTime, fmtMs, fmtRelative, fmtTime } from '../../shared/format';
import { useNow } from '../../shared/hooks';
import { brandOf, nodeName } from '../../shared/brand';
import { authMethodLabel, KIND_LABEL } from '../../shared/labels';
import { Modal } from '../../shared/Modal';
import type { EventFull, HttpPart } from '../../shared/types';
import { EraBadge, FlowArrow, KindBadge, OriginBadge, SampleBadge, StatusPill } from './badges';
import { JsonView } from './JsonView';
import type { EventRow } from './live';
import { TokenView } from './TokenView';
import './EventDetail.scss';

export type Tab = 'overview' | 'request' | 'response' | 'token' | 'raw';

const TABS: { id: Tab; label: string }[] = [
  { id: 'overview', label: 'Overview' },
  { id: 'request', label: 'Request' },
  { id: 'response', label: 'Response' },
  { id: 'token', label: 'Token' },
  { id: 'raw', label: 'Raw' },
];

/** Which message of the exchange an arrow carried: the request, or the reply on the way back. */
export type Focus = 'request' | 'response';

/** Everything about one event. Samples carry their payload; live rows load GET /api/events/{id}.
 *  With `focus` (opened from an arrow), Raw shows just the message that travelled on that arrow. */
export function EventDetail({ row, defaultTab = 'overview', focus }: { row: EventRow; defaultTab?: Tab; focus?: Focus }) {
  const remote = useApi<EventFull>(row.full ? null : `/api/events/${encodeURIComponent(row.id)}`);
  const full = row.full ?? remote.data;
  const event = full ?? row;
  const [tab, setTab] = useState<Tab>(defaultTab);
  const [wholeExchange, setWholeExchange] = useState(false);
  const uid = useId();
  const now = useNow(10_000);
  const tokenCount = full
    ? [full.token, full.issued?.access_token, full.issued?.id_token, full.issued?.refresh_token].filter(Boolean).length
    : 0;

  const needsFull = (content: (f: EventFull) => ReactNode) => {
    if (full) return content(full);
    if (remote.loading) {
      return (
        <p className="muted">
          <span className="spinner" /> Loading the full event…
        </p>
      );
    }
    return <p className="notice">Couldn't load this event{remote.error ? `: ${remote.error.detail}` : ''}.</p>;
  };

  return (
    <div className={`event-detail tone-${event.kind}`}>
      <div className="event-detail__head">
        <div className="event-detail__badges">
          <StatusPill status={event.status} observed={event.observed} />
          <KindBadge kind={event.kind} />
          <OriginBadge origin={event.origin} />
          {event.kind === 'mcp' && <EraBadge era={event.era} version={event.protocol_version} />}
          {row.sample && <SampleBadge />}
          <span className="event-detail__time" title={fmtDateTime(event.ts)}>
            {fmtTime(event.ts)} · {fmtRelative(row.t, now)}
          </span>
        </div>
        <FlowArrow
          from={nodeName(focus === 'response' ? event.to : event.from, brandOf(event) ?? 'anthropic')}
          to={nodeName(focus === 'response' ? event.from : event.to, brandOf(event) ?? 'anthropic')}
          ghost={!event.observed}
        />
      </div>

      <div className="tabs" role="tablist" aria-label="Event sections">
        {TABS.map((t) => (
          <button
            key={t.id}
            type="button"
            role="tab"
            id={`${uid}-tab-${t.id}`}
            className="tab"
            aria-selected={tab === t.id}
            aria-controls={`${uid}-panel`}
            onClick={() => setTab(t.id)}
          >
            {t.label}
            {t.id === 'token' && tokenCount > 0 && <span className="event-detail__count">{tokenCount}</span>}
          </button>
        ))}
      </div>

      <div className="event-detail__panel" role="tabpanel" id={`${uid}-panel`} aria-labelledby={`${uid}-tab-${tab}`}>
        {tab === 'overview' && <Overview row={row} full={full} loading={remote.loading} />}
        {tab === 'request' && needsFull((f) => <HttpPartView part={f.request} side="request" />)}
        {tab === 'response' &&
          needsFull((f) =>
            f.response ? (
              <HttpPartView part={f.response} side="response" />
            ) : (
              <p className="muted">
                {f.observed
                  ? 'No response was recorded for this request.'
                  : 'Reconstructed hop — chuncheon.uz never sees this request, so there is no response to show.'}
              </p>
            ),
          )}
        {tab === 'token' && needsFull((f) => <Tokens full={f} />)}
        {tab === 'raw' &&
          (focus
            ? needsFull((f) => (
                <RawMessage
                  full={f}
                  focus={focus}
                  whole={wholeExchange}
                  onToggle={() => setWholeExchange((w) => !w)}
                />
              ))
            : <JsonView value={full ?? row} />)}
      </div>
    </div>
  );
}

export function EventDetailModal({ row, onClose }: { row: EventRow; onClose: () => void }) {
  return (
    <Modal title={row.title} subtitle={row.summary} onClose={onClose} size="lg">
      <EventDetail row={row} />
    </Modal>
  );
}

function Overview({ row, full, loading }: { row: EventRow; full: EventFull | null; loading: boolean }) {
  const e = full ?? row;
  const user = e.user;
  const facts: [string, ReactNode][] = [
    ['Step', <code key="s">{e.step}</code>],
    ['What', e.summary],
    [
      'User',
      user ? (
        <>
          <strong>{user.username}</strong>
          {user.name && user.name !== user.username ? ` (${user.name})` : ''} · {user.role} ·{' '}
          {authMethodLabel(user.auth_method)}
        </>
      ) : (
        <span className="muted">not signed in (yet)</span>
      ),
    ],
    [
      'Origin',
      <>
        {e.origin.label}
        <span className="event-detail__sub mono">IP {e.origin.ip ?? '—'}</span>
        {e.origin.user_agent && <span className="event-detail__sub mono">{e.origin.user_agent}</span>}
        {e.origin.client_info && (
          <span className="event-detail__sub mono">
            clientInfo: {e.origin.client_info.name} {e.origin.client_info.version ?? ''}
          </span>
        )}
      </>,
    ],
  ];
  if (e.kind === 'mcp') {
    facts.push([
      'MCP',
      <>
        {e.mcp_method ?? '—'}
        {e.tool_name ? ` · ${e.tool_name}` : ''}
        {e.protocol_version ? ` · ${e.era ?? ''} ${e.protocol_version}` : ''}
      </>,
    ]);
  }
  if (e.auth) {
    const authText = { none: 'no bearer token', valid: 'valid bearer token', invalid: 'invalid bearer token' }[e.auth];
    facts.push(['Authorization', authText]);
  }
  if (e.flow_id) facts.push(['OAuth flow', <code key="f">{e.flow_id}</code>]);
  if (e.client_id || e.client_name) {
    facts.push([
      'Client',
      <>
        {e.client_name ?? '—'}
        {e.client_id && <span className="event-detail__sub mono">{e.client_id}</span>}
      </>,
    ]);
  }
  facts.push(['Duration', fmtMs(e.duration_ms)]);
  facts.push(['Time', fmtDateTime(e.ts)]);
  facts.push([
    'Event',
    <span key="id" className="mono">
      {row.sample ? 'sample' : `#${e.seq}`} · {e.id}
    </span>,
  ]);

  return (
    <div className="event-detail__overview">
      {!e.observed && (
        <p className="callout">
          Reconstructed hop: chuncheon.uz can't see this request — it's drawn so the flow makes sense.
        </p>
      )}
      <table className="kv">
        <tbody>
          {facts.map(([label, value]) => (
            <tr key={label}>
              <th scope="row">{label}</th>
              <td>{value}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <div className="event-detail__notes">
        <h5 className="section-title">Notes</h5>
        {full ? (
          full.notes.length > 0 ? (
            <ul className="notes">
              {full.notes.map((note, i) => (
                <li key={i}>{note}</li>
              ))}
            </ul>
          ) : (
            <p className="muted">No notes for this step.</p>
          )
        ) : loading ? (
          <p className="muted">
            <span className="spinner" /> Loading…
          </p>
        ) : (
          <p className="muted">Notes unavailable.</p>
        )}
      </div>
      <p className="faint event-detail__kind">
        {KIND_LABEL[e.kind]} event · {e.observed ? 'captured on chuncheon.uz' : 'reconstructed'}
      </p>
    </div>
  );
}

function PairTable({ title, rows }: { title: string; rows: [string, string][] }) {
  return (
    <div className="http-part__section">
      <h5 className="section-title">{title}</h5>
      <div className="table-wrap">
        <table className="table http-part__table">
          <tbody>
            {rows.map(([name, value]) => (
              <tr key={name}>
                <td className="mono http-part__name">{name}</td>
                <td className="mono">{value}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

/** Raw view from an arrow: the one HTTP message that travelled on it, fully unfolded. */
function RawMessage({ full, focus, whole, onToggle }: { full: EventFull; focus: Focus; whole: boolean; onToggle: () => void }) {
  const part = full[focus];
  const what = focus === 'response' ? 'the reply chuncheon.uz sent back' : 'the request that reached chuncheon.uz';
  return (
    <div className="event-detail__raw">
      <div className="event-detail__raw-bar">
        <span className="muted">{whole ? 'The whole exchange: request, reply and the server’s notes' : `On this arrow: ${what}`}</span>
        <button type="button" className="btn btn--sm btn--ghost" onClick={onToggle}>
          {whole ? 'Only this arrow' : 'Whole exchange'}
        </button>
      </div>
      {whole ? (
        <JsonView value={full} />
      ) : part ? (
        <JsonView value={part} expandAll />
      ) : (
        <p className="muted">
          {full.observed
            ? 'No response was recorded for this request.'
            : 'Reconstructed hop — chuncheon.uz never sees this request, so there is no response to show.'}
        </p>
      )}
    </div>
  );
}

function HttpPartView({ part, side }: { part: HttpPart; side: 'request' | 'response' }) {
  const headers = Object.entries(part.headers ?? {});
  const query = Object.entries(part.query ?? {});
  const emptyBody = part.body === null || part.body === undefined || part.body === '';

  return (
    <div className="http-part">
      {side === 'request' ? (
        <div className="http-part__line">
          <span className="http-part__method">{part.method ?? '—'}</span>
          <code className="http-part__url">{part.url ?? '—'}</code>
          {part.url && <CopyButton text={part.url} compact label="Copy URL" />}
        </div>
      ) : (
        <div className="http-part__line">
          <span className="muted">Status</span>
          <StatusPill status={part.status ?? null} />
        </div>
      )}
      {headers.length > 0 && <PairTable title="Headers" rows={headers} />}
      {query.length > 0 && <PairTable title="Query" rows={query} />}
      <div className="http-part__section">
        <h5 className="section-title">Body</h5>
        {emptyBody ? <p className="muted">No body.</p> : <JsonView value={part.body} />}
        {part.body_note && <p className="faint http-part__note">{part.body_note}</p>}
      </div>
    </div>
  );
}

function Tokens({ full }: { full: EventFull }) {
  const issued = full.issued;
  const any = full.token || issued?.access_token || issued?.id_token || issued?.refresh_token;
  if (!any) return <p className="muted">No tokens were presented or issued in this step.</p>;
  return (
    <div className="event-detail__tokens">
      {full.token && <TokenView token={full.token} title="Bearer token presented" />}
      {issued?.access_token && <TokenView token={issued.access_token} title="Issued: access token" />}
      {issued?.id_token && <TokenView token={issued.id_token} title="Issued: ID token" />}
      {issued?.refresh_token && (
        <div className="event-detail__refresh">
          <h4>Issued: refresh token</h4>
          <code className="code-block">{issued.refresh_token}</code>
          <p className="muted">
            Refresh tokens are opaque (not JWTs) — Claude trades them at /token for a new access token.
          </p>
        </div>
      )}
    </div>
  );
}
