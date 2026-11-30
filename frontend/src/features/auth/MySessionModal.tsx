import type { ReactNode } from 'react';
import { useApi } from '../../shared/api';
import { fmtAgo, fmtDateTime } from '../../shared/format';
import { useNow } from '../../shared/hooks';
import { authMethodLabel } from '../../shared/labels';
import { Modal } from '../../shared/Modal';
import type { Me } from '../../shared/types';
import { TokenView } from '../events/TokenView';
import './MySessionModal.scss';

// GET /api/me, made readable: user, session, the decoded session JWT and Google's ID token.

function Facts({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <table className="kv">
      <tbody>
        {rows.map(([label, value]) => (
          <tr key={label}>
            <th scope="row">{label}</th>
            <td>{value ?? '—'}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export function MySessionModal({ onClose }: { onClose: () => void }) {
  const { data, error, loading } = useApi<Me>('/api/me');
  const now = useNow(15_000);
  const when = (iso: string) => (
    <>
      {fmtDateTime(iso)} <span className="muted">· {fmtAgo(iso, now)}</span>
    </>
  );

  return (
    <Modal title="My session" subtitle="What chuncheon.uz knows about this browser" onClose={onClose} size="lg">
      {loading && !data && (
        <p className="muted">
          <span className="spinner" /> Loading…
        </p>
      )}
      {error && <p className="notice">Couldn't load /api/me: {error.detail}</p>}
      {data && !data.authenticated && <p className="muted">You're signed out.</p>}
      {data && data.authenticated && (
        <div className="my-session">
          <section>
            <h4>User</h4>
            <Facts
              rows={[
                ['Username', <strong key="u">{data.user.username}</strong>],
                ['Name', data.user.name],
                ['Email', data.user.email ?? '—'],
                ['Role', data.user.role],
                ['Sign-in methods', data.user.providers.join(', ') || '—'],
                ['User id', <code key="id">{data.user.id}</code>],
                ['Created', when(data.user.created_at)],
              ]}
            />
          </section>
          <section>
            <h4>This session</h4>
            <Facts
              rows={[
                ['Session id', <code key="sid">{data.session.sid}</code>],
                ['Signed in with', authMethodLabel(data.session.auth_method)],
                ['Started', when(data.session.created_at)],
                ['Expires', when(data.session.expires_at)],
                ['From', data.session.origin_label],
                ['IP', <code key="ip">{data.session.ip ?? '—'}</code>],
                ['User-Agent', <span key="ua" className="mono">{data.session.user_agent ?? '—'}</span>],
              ]}
            />
          </section>
          <section>
            <h4>Dashboard session token</h4>
            <p className="muted">
              The <code>lab_session</code> cookie is a JWT signed by this server. It's HttpOnly, so this page can't read
              it — the server decodes it for you here.
            </p>
            <TokenView token={data.token} />
          </section>
          {data.google && (
            <section>
              <h4>Google ID token</h4>
              <p className="muted">Kept from your Google sign-in. It never leaves chuncheon.uz.</p>
              <TokenView token={data.google.id_token} />
            </section>
          )}
        </div>
      )}
    </Modal>
  );
}
