import { useApi } from '../../shared/api';
import { CopyButton } from '../../shared/CopyButton';
import { fmtAgo, fmtDateTime } from '../../shared/format';
import { useNow } from '../../shared/hooks';
import { IconRefresh } from '../../shared/icons';
import type { OAuthClientInfo } from '../../shared/types';
import { JsonView } from '../events/JsonView';
import { SignInNote } from './SignInNote';
import './ClientsTab.scss';

// OAuth clients the server knows about: registered with DCR or identified by a CIMD URL.

export function ClientsTab({ signedIn, refreshKey }: { signedIn: boolean; refreshKey: unknown }) {
  const { data, error, loading, reload } = useApi<{ clients: OAuthClientInfo[] }>(
    signedIn ? '/api/clients' : null,
    refreshKey,
  );
  const now = useNow(30_000);

  if (!signedIn) return <SignInNote what="see the registered OAuth clients" />;
  const clients = data?.clients ?? [];

  return (
    <div className="clients">
      <div className="tab-intro">
        <p>
          <strong>DCR</strong>: the client registered itself with <code>POST /register</code>. <strong>CIMD</strong>:
          its client_id is a URL to a metadata document the server fetched.
        </p>
        <button type="button" className="btn btn--sm" onClick={reload} disabled={loading}>
          <IconRefresh size={13} /> Refresh
        </button>
      </div>

      {error && <p className="notice">Couldn't load clients: {error.detail}</p>}
      {loading && !data && (
        <p className="muted">
          <span className="spinner" /> Loading…
        </p>
      )}
      {data && clients.length === 0 && (
        <div className="empty">
          <strong>No clients yet</strong>
          They appear when Claude registers (DCR) or first uses its client metadata URL (CIMD).
        </div>
      )}

      <ul className="clients__list">
        {clients.map((client) => (
          <li key={client.client_id} className="client-card">
            <header className="client-card__head">
              <strong>{client.client_name ?? 'Unnamed client'}</strong>
              <span className={`badge badge--tone ${client.registration === 'cimd' ? 'tone-discovery' : 'tone-oauth'}`}>
                {client.registration === 'cimd' ? 'CIMD' : 'DCR'}
              </span>
              {client.application_type && <span className="badge">{client.application_type}</span>}
            </header>
            <dl className="client-card__facts">
              <dt>client_id</dt>
              <dd className="client-card__id">
                <code>{client.client_id}</code>
                <CopyButton text={client.client_id} compact label="Copy client_id" />
              </dd>
              <dt>Redirect URIs</dt>
              <dd>
                {client.redirect_uris.length === 0 ? (
                  '—'
                ) : (
                  <ul>
                    {client.redirect_uris.map((uri) => (
                      <li key={uri}>
                        <code>{uri}</code>
                      </li>
                    ))}
                  </ul>
                )}
              </dd>
              <dt>Token auth</dt>
              <dd>
                <code>{client.token_endpoint_auth_method}</code>
                {client.token_endpoint_auth_method === 'none' && (
                  <span className="muted"> — public client, proves itself with PKCE</span>
                )}
                {client.declared_auth_method && client.declared_auth_method !== client.token_endpoint_auth_method && (
                  <span className="muted">
                    {' '}
                    (its metadata asks for <code>{client.declared_auth_method}</code>; this server doesn't verify client
                    assertions)
                  </span>
                )}
              </dd>
              <dt>Registered</dt>
              <dd>
                <span title={fmtDateTime(client.created_at)}>{fmtAgo(client.created_at, now)}</span>
                <span className="muted"> · {client.origin_label}</span>
              </dd>
              <dt>Last used</dt>
              <dd>
                {client.last_used_at ? (
                  <span title={fmtDateTime(client.last_used_at)}>{fmtAgo(client.last_used_at, now)}</span>
                ) : (
                  'never'
                )}
              </dd>
            </dl>
            <details className="client-card__meta">
              <summary>Metadata</summary>
              <JsonView value={client.metadata} />
            </details>
          </li>
        ))}
      </ul>
    </div>
  );
}
