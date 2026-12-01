import type { ReactNode } from 'react';
import { brandOf, nodeName } from '../../shared/brand';
import { fmtRelative, fmtTime } from '../../shared/format';
import type { EventFull, EventSummary, HttpPart, NodeId } from '../../shared/types';
import { StatusPill } from './badges';
import './AuthDetails.scss';

// The auth side of one exchange, in the order it happened: what the caller sent, what the server
// checked and stored, and what it sent back. Values are the captured ones (secrets already masked
// by the server); JWTs are decoded so their claims can be read.

interface AuthField {
  name: string;
  value: string;
  hint?: string;
  /** Nested values: a JWT's claims, a URL's query parameters, a header's parameters, a cookie list. */
  parts?: AuthField[];
}

const HINTS: Record<string, string> = {
  // authorization request
  response_type: 'code = authorization code flow',
  client_id: 'which app is asking',
  redirect_uri: 'where the browser brings the code',
  code_challenge: "SHA-256 of the app's secret code_verifier",
  code_challenge_method: 'how the challenge was made',
  state: "the app's anti-forgery value, comes back unchanged",
  resource: 'the server the token is for (its audience)',
  scope: 'permissions',
  nonce: 'comes back inside the ID token',
  prompt: 'force a sign-in or an account picker',
  // code delivery
  code: 'one-time authorization code',
  iss: 'who issued it',
  error: 'what went wrong',
  // token request and response
  grant_type: 'what is traded for tokens',
  code_verifier: 'the secret behind code_challenge',
  refresh_token: 'trades for new tokens without the user',
  access_token: 'sent as Bearer on every MCP call',
  token_type: 'how to send the access token',
  expires_in: 'seconds the access token lives',
  id_token: 'who signed in (OpenID Connect)',
  client_secret: "the app's password (confidential clients only)",
  // sign-in pages
  password: 'checked against the stored scrypt hash',
  flow_id: "the server's record of this /authorize",
  flow: "the server's record of this /authorize",
  csrf: 'proves the form came from this browser',
  decision: 'Allow or Deny',
  next: 'page to open after signing in',
  // headers
  authorization: 'credentials sent with the request',
  cookie: 'cookies the browser sent',
  'set-cookie': 'cookie the browser must keep',
  'www-authenticate': 'how to get a token',
  'mcp-session-id': 'which MCP session this call belongs to',
  location: 'the browser goes here next',
  resource_metadata: 'discovery document to read next',
  lab_session: 'browser session on this server (SSO)',
  lab_csrf: 'anti-forgery cookie for the sign-in form',
  // discovery
  authorization_servers: 'who issues tokens for this server',
  bearer_methods_supported: 'where the token goes',
  issuer: "the sign-in server's id (iss in its tokens)",
  authorization_endpoint: 'the browser sign-in starts here',
  token_endpoint: 'code → tokens, and refresh',
  registration_endpoint: 'apps register here (DCR)',
  revocation_endpoint: 'tokens are revoked here',
  userinfo_endpoint: 'who a token belongs to',
  jwks_uri: 'public keys that verify its tokens',
  code_challenge_methods_supported: 'PKCE methods',
  client_id_metadata_document_supported: 'accepts URL client_ids (CIMD)',
  token_endpoint_auth_methods_supported: 'how apps prove who they are at /token',
  keys: 'public signing keys',
  // client metadata (CIMD document, DCR)
  redirect_uris: 'the only addresses a code may go to',
  client_name: 'shown on the Allow page',
  token_endpoint_auth_method: 'none = public client, PKCE only',
  // JWT claims
  sub: 'user id',
  aud: 'who may accept this token',
  exp: 'expires',
  iat: 'issued',
  nbf: 'not valid before',
  auth_time: 'when the user signed in',
  jti: 'token id, used for revocation',
  amr: 'how the user signed in',
  azp: 'app the token was issued to',
  sid: 'sign-in session',
};

const TIME_CLAIMS = new Set(['exp', 'iat', 'nbf', 'auth_time', 'client_id_issued_at']);

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

/** "POST /token" for our own server, "GET claude.ai/oauth/…" for anyone else. */
export function pathOf(url: string | undefined): string {
  if (!url) return '—';
  try {
    const u = new URL(url);
    return u.host === window.location.host ? u.pathname : `${u.host}${u.pathname}`;
  } catch {
    return url;
  }
}

/** A node's name for one event: the browser's sign-in requests are the browser's, not the app's. */
export function partyName(id: NodeId, event: EventSummary): string {
  if (id === 'client' && event.origin.kind === 'browser') return 'Browser';
  return nodeName(id, brandOf(event) ?? 'anthropic');
}

function b64url(segment: string): string {
  const base = segment.replace(/-/g, '+').replace(/_/g, '/');
  const binary = atob(base + '='.repeat((4 - (base.length % 4)) % 4));
  return new TextDecoder().decode(Uint8Array.from(binary, (c) => c.charCodeAt(0)));
}

/** Header and claims of a JWT (the server masks only the signature, so these stay readable). */
export function decodeJwt(value: string): { header: Record<string, unknown>; claims: Record<string, unknown> } | null {
  const m = /^(?:Bearer\s+)?([A-Za-z0-9_-]{8,})\.([A-Za-z0-9_-]{8,})\./.exec(value);
  if (!m) return null;
  try {
    const header = JSON.parse(b64url(m[1]!));
    const claims = JSON.parse(b64url(m[2]!));
    return isObject(header) && isObject(claims) ? { header, claims } : null;
  } catch {
    return null;
  }
}

function display(value: unknown): string {
  if (value === null || value === undefined) return '—';
  if (typeof value === 'string') return value === '' ? '(empty)' : value;
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  if (Array.isArray(value)) {
    if (value.every((v) => !isObject(v) && !Array.isArray(v))) return value.map(String).join(', ') || '(none)';
    return `${value.length} item${value.length === 1 ? '' : 's'}`;
  }
  return JSON.stringify(value);
}

/** Small objects in a list (JWKS keys): their short fields on one line. */
function oneLine(obj: Record<string, unknown>): string {
  return Object.entries(obj)
    .map(([k, v]) => {
      const text = display(v);
      return `${k} ${text.length > 28 ? `${text.slice(0, 16)}…` : text}`;
    })
    .join(' · ');
}

function field(name: string, value: unknown, hint = HINTS[name.toLowerCase()]): AuthField {
  const base = { name, hint: hint || undefined };
  if (typeof value === 'string') {
    const jwt = decodeJwt(value);
    if (jwt) {
      const head = Object.entries(jwt.header)
        .map(([k, v]) => `${k} ${display(v)}`)
        .join(' · ');
      return {
        ...base,
        value: `${value.slice(0, 28)}… · JWT, signature hidden`,
        parts: [{ name: 'header', value: head }, ...Object.entries(jwt.claims).map(([k, v]) => field(k, v))],
      };
    }
  }
  if (typeof value === 'number' && TIME_CLAIMS.has(name)) {
    return { ...base, value: `${value} · ${fmtTime(value * 1000)} (${fmtRelative(value * 1000)})` };
  }
  if (Array.isArray(value) && value.some(isObject)) {
    return {
      ...base,
      value: display(value),
      parts: value.map((v, i) => ({ name: `#${i + 1}`, value: isObject(v) ? oneLine(v) : display(v) })),
    };
  }
  if (isObject(value)) {
    return { ...base, value: `${Object.keys(value).length} fields`, parts: Object.entries(value).map(([k, v]) => field(k, v)) };
  }
  return { ...base, value: display(value) };
}

function queryOf(url: string | undefined): [string, string][] {
  if (!url) return [];
  try {
    return [...new URL(url).searchParams.entries()];
  } catch {
    return [];
  }
}

function headerField(name: string, value: string): AuthField {
  const label =
    name === 'www-authenticate' ? 'WWW-Authenticate' : name.replace(/(^|-)(\w)/g, (_, dash: string, c: string) => dash + c.toUpperCase());
  const hint = HINTS[name];
  if (name === 'www-authenticate') {
    const scheme = value.split(/\s/, 1)[0] ?? value;
    const params = [...value.matchAll(/(\w+)="([^"]*)"/g)].map((m) => field(m[1]!, m[2]!));
    return { name: label, value: scheme, hint, parts: params };
  }
  if (name === 'location') {
    const params = queryOf(value.startsWith('/') ? `${window.location.origin}${value}` : value);
    return { name: label, value: value.split('?')[0] ?? value, hint, parts: params.map(([k, v]) => field(k, v)) };
  }
  if (name === 'cookie') {
    const cookies = value.split(';').map((c) => c.trim()).filter(Boolean);
    return {
      name: label,
      value: `${cookies.length} cookie${cookies.length === 1 ? '' : 's'}`,
      hint,
      parts: cookies.map((c) => {
        const [k = '', v = ''] = c.split('=', 2);
        return field(k, v);
      }),
    };
  }
  if (name === 'set-cookie') {
    const cookie = value.split('=', 1)[0] ?? '';
    const deletes = /max-age=0|expires=thu, 01 jan 1970/i.test(value);
    return { name: label, value, hint: deletes ? 'deletes the cookie' : HINTS[cookie] ?? hint };
  }
  return field(label, value, hint);
}

function sentFields(full: EventFull): AuthField[] {
  const req = full.request;
  const out: AuthField[] = [];
  const query = req.query && Object.keys(req.query).length ? Object.entries(req.query) : queryOf(req.url);
  for (const [k, v] of query) out.push(field(k, v));
  // On sign-in and token endpoints every body field is auth data; an MCP body is JSON-RPC, not auth.
  if (full.kind !== 'mcp' && isObject(req.body)) for (const [k, v] of Object.entries(req.body)) out.push(field(k, v));
  const headers = req.headers ?? {};
  if (headers.authorization) out.push(headerField('authorization', headers.authorization));
  else if (full.kind === 'mcp') out.push({ name: 'Authorization', value: 'none', hint: 'no token sent' });
  if (headers.cookie) out.push(headerField('cookie', headers.cookie));
  if (full.kind === 'mcp') {
    if (headers['mcp-session-id']) out.push(headerField('mcp-session-id', headers['mcp-session-id']));
    const info = clientInfoOf(req.body);
    if (info) out.push({ name: 'clientInfo', value: info, hint: 'the app names itself (not verified)' });
  }
  return out;
}

/** MCP clientInfo: in initialize (legacy), or in every request's _meta (2026-07-28). */
function clientInfoOf(body: unknown): string | null {
  if (!isObject(body) || !isObject(body.params)) return null;
  const meta = isObject(body.params._meta) ? body.params._meta : {};
  const info = body.params.clientInfo ?? meta['io.modelcontextprotocol/clientInfo'];
  if (!isObject(info) || typeof info.name !== 'string') return null;
  return typeof info.version === 'string' ? `${info.name} ${info.version}` : info.name;
}

function returnedFields(full: EventFull, res: HttpPart): AuthField[] {
  const out: AuthField[] = [];
  const headers = res.headers ?? {};
  for (const name of ['www-authenticate', 'location', 'set-cookie']) {
    // A cookie another site sets on this server's own fetch (CIMD, Google) has nothing to do with sign-in.
    if (name === 'set-cookie' && full.from === 'oauth') continue;
    if (headers[name]) out.push(headerField(name, headers[name]!));
  }
  if (full.kind === 'mcp' && headers['mcp-session-id']) {
    out.push({ ...headerField('mcp-session-id', headers['mcp-session-id']), hint: 'new session: the client sends it on every later call' });
  }
  const body = res.body;
  if (isObject(body)) {
    // MCP: only an OAuth-style error (the 401's body) is auth data; a JSON-RPC result or error is not.
    if (full.kind !== 'mcp') {
      for (const [k, v] of Object.entries(body)) out.push(field(k, v));
    } else if (typeof body.error === 'string') {
      out.push(field('error', body.error));
      if (body.error_description) out.push(field('error_description', body.error_description));
    }
  } else if (typeof body === 'string' && /text\/html/.test(headers['content-type'] ?? '')) {
    out.push({ name: 'body', value: 'HTML page', hint: 'the sign-in or Allow page, shown in the popup' });
  }
  return out;
}

function Fields({ fields }: { fields: AuthField[] }) {
  return (
    <dl className="auth__fields">
      {fields.map((f, i) => (
        <div key={`${f.name}-${i}`} className="auth__field">
          <dt>
            <span className="auth__name">{f.name}</span>
            {f.hint && <span className="auth__hint">{f.hint}</span>}
          </dt>
          <dd>
            <span className="auth__value">{f.value}</span>
            {f.parts && f.parts.length > 0 && <Fields fields={f.parts} />}
          </dd>
        </div>
      ))}
    </dl>
  );
}

function Section({ title, aside, tone, children }: { title: string; aside?: ReactNode; tone: string; children: ReactNode }) {
  return (
    <section className={`auth__section is-${tone}`}>
      <header className="auth__head">
        <h4>{title}</h4>
        {aside && <span className="auth__aside">{aside}</span>}
      </header>
      {children}
    </section>
  );
}

const MARK = { ok: '✓', fail: '✗', fact: '•' } as const;

/** Sent → checked → stored → returned, for one exchange. */
export function AuthDetails({ full }: { full: EventFull }) {
  const caller = partyName(full.from, full);
  const callee = partyName(full.to, full);
  // The server's own side: the destination, or the caller when the server made the request (CIMD, Google).
  const server = full.to === 'oauth' || full.to === 'mcp' ? callee : caller;
  const sent = sentFields(full);
  const res = full.response;
  const returned = res ? returnedFields(full, res) : [];
  const checks = full.checks ?? [];
  const stored = full.stored ?? [];
  const ghost = !full.observed;

  return (
    <div className="auth">
      <Section
        title={`Sent by ${caller}`}
        tone="sent"
        aside={
          <code>
            {full.request.method ?? '—'} {pathOf(full.request.url)}
            {ghost ? ' · reconstructed' : ''}
          </code>
        }
      >
        {sent.length > 0 ? <Fields fields={sent} /> : <p className="auth__empty">No auth data in this request.</p>}
      </Section>

      {checks.length > 0 && (
        <Section title={`Checked by ${server}`} tone={checks.some((c) => c.ok === false) ? 'failed' : 'checks'}>
          <ul className="auth__checks">
            {checks.map((c, i) => {
              const state = c.ok === null ? 'fact' : c.ok ? 'ok' : 'fail';
              return (
                <li key={`${c.name}-${i}`} className={`is-${state}`}>
                  <span className="auth__mark" aria-label={state === 'fact' ? 'note' : state === 'ok' ? 'passed' : 'failed'}>
                    {MARK[state]}
                  </span>
                  <span className="auth__name">{c.name}</span>
                  <span className="auth__detail">{c.detail}</span>
                </li>
              );
            })}
          </ul>
        </Section>
      )}

      {stored.length > 0 && (
        <Section title={`Stored by ${server}`} tone="stored">
          <ul className="auth__checks">
            {stored.map((s, i) => (
              <li key={`${s.name}-${i}`} className="is-stored">
                <span className="auth__mark" aria-hidden="true">
                  +
                </span>
                <span className="auth__name">{s.name}</span>
                <span className="auth__detail">{s.detail}</span>
              </li>
            ))}
          </ul>
        </Section>
      )}

      <Section
        title={`Returned by ${callee}`}
        tone="returned"
        aside={res ? <StatusPill status={res.status ?? null} /> : undefined}
      >
        {!res ? (
          <p className="auth__empty">
            {full.observed ? 'No response was recorded.' : 'Not visible to the MCP server — it never sees this hop.'}
          </p>
        ) : returned.length > 0 ? (
          <Fields fields={returned} />
        ) : (
          <p className="auth__empty">
            No auth data in the response{full.kind === 'mcp' ? ' — the JSON-RPC result is under Request & response' : ''}.
          </p>
        )}
      </Section>
    </div>
  );
}
