import { CopyButton } from '../../shared/CopyButton';
import { fmtDateTime, fmtRelative } from '../../shared/format';
import { useNow } from '../../shared/hooks';
import type { TokenInspection } from '../../shared/types';
import './TokenView.scss';

// A decoded JWT: redacted raw form, header + claims tables with plain-language
// explanations, and the server's verification checks.

const CLAIM_INFO: Record<string, string> = {
  iss: 'Issuer — who minted it',
  sub: 'Subject — user id',
  aud: 'Audience — who may accept it',
  exp: 'Expires',
  iat: 'Issued at',
  nbf: 'Not valid before',
  auth_time: 'When the user signed in',
  scope: 'Scope — what it allows',
  client_id: 'Client — the app it was issued to',
  sid: 'Session id',
  idp: 'Identity provider that authenticated the user',
  amr: 'How the user authenticated',
  jti: 'Token id — unique, lets servers spot replays',
  email: 'Email address',
  email_verified: 'Did the provider verify the email?',
  name: 'Display name',
  given_name: 'Given name',
  family_name: 'Family name',
  picture: 'Profile picture URL',
  azp: 'Authorized party — the client that asked for it',
  nonce: 'Nonce — ties the ID token to this sign-in',
  at_hash: 'Hash of the access token issued with it',
  hd: 'Google Workspace domain',
  username: 'Username on this server',
  role: 'Role on this server',
  typ: 'Token type',
};

const HEADER_INFO: Record<string, string> = {
  alg: 'Signing algorithm',
  typ: 'Token type',
  kid: 'Key id — which public key verifies it',
};

const TIME_CLAIMS = new Set(['exp', 'iat', 'nbf', 'auth_time']);

const AMR_INFO: Record<string, string> = {
  pwd: 'password',
  google: 'signed in with Google',
  fed: 'federated sign-in (here: Google)',
  mfa: 'multi-factor',
  otp: 'one-time code',
};

const ISSUER_LABEL = { self: 'Issued by this server', google: 'Issued by Google', unknown: 'Unknown issuer' } as const;

function ClaimValue({ name, value, now }: { name: string; value: unknown; now: number }) {
  if (TIME_CLAIMS.has(name) && typeof value === 'number') {
    const ms = value * 1000;
    return (
      <>
        {fmtDateTime(ms)} <span className="muted">· {fmtRelative(ms, now)}</span>{' '}
        <span className="faint mono">{value}</span>
      </>
    );
  }
  if (name === 'amr' && Array.isArray(value)) {
    return (
      <span className="claim-amr">
        {value.map((method) => (
          <span key={String(method)} className="badge">
            {String(method)}
          </span>
        ))}
        <span className="muted">{value.map((m) => AMR_INFO[String(m)] ?? String(m)).join(', ')}</span>
      </span>
    );
  }
  if (Array.isArray(value)) return <span className="mono">{value.map((v) => String(v)).join(', ')}</span>;
  if (value !== null && typeof value === 'object') return <code className="mono">{JSON.stringify(value)}</code>;
  return <span className="mono">{String(value)}</span>;
}

function ClaimTable({
  title,
  data,
  info,
  now,
}: {
  title: string;
  data: Record<string, unknown>;
  info: Record<string, string>;
  now: number;
}) {
  return (
    <div className="claims">
      <h5 className="section-title">{title}</h5>
      <table className="claims__table">
        <tbody>
          {Object.entries(data).map(([key, value]) => (
            <tr key={key}>
              <th scope="row">
                <code>{key}</code>
                {info[key] && <span className="claims__info">{info[key]}</span>}
              </th>
              <td>
                <ClaimValue name={key} value={value} now={now} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function TokenView({ token, title }: { token: TokenInspection; title?: string }) {
  const now = useNow(15_000);
  const issuerClass =
    token.issuer_kind === 'google' ? 'badge--tone tone-google' : token.issuer_kind === 'self' ? 'badge--accent' : '';

  return (
    <section className="token-view">
      <header className="token-view__head">
        {title && <h4>{title}</h4>}
        <span className={`badge ${issuerClass}`}>{ISSUER_LABEL[token.issuer_kind] ?? token.issuer_kind}</span>
        <span className={`pill ${token.valid ? 'tone-ok' : 'tone-error'}`}>
          {token.valid ? 'valid' : `invalid${token.error ? ` · ${token.error}` : ''}`}
        </span>
      </header>

      <div className="token-view__raw">
        <code>{token.raw_redacted}</code>
        <CopyButton text={token.raw_redacted} compact label="Copy redacted token" />
      </div>

      {(token.header || token.claims) && (
        <div className="token-view__tables">
          {token.header && <ClaimTable title="Header" data={token.header} info={HEADER_INFO} now={now} />}
          {token.claims && <ClaimTable title="Claims" data={token.claims} info={CLAIM_INFO} now={now} />}
        </div>
      )}

      {token.checks.length > 0 && (
        <div className="token-view__checks">
          <h5 className="section-title">Checks</h5>
          <ul>
            {token.checks.map((check, i) => (
              <li key={`${check.name}-${i}`} className={check.ok ? 'is-ok' : 'is-bad'}>
                <span className="token-view__mark" aria-hidden="true">
                  {check.ok ? '✓' : '✗'}
                </span>
                <span className="visually-hidden">{check.ok ? 'Passed:' : 'Failed:'}</span>
                <strong>{check.name}</strong>
                <span className="muted">{check.detail}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </section>
  );
}
