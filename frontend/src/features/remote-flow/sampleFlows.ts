import { hostOf } from '../../shared/format';
import type {
  EventFull,
  HttpPart,
  Origin,
  ServerCheck,
  StoredItem,
  TokenCheck,
  TokenInspection,
  UserRef,
} from '../../shared/types';

// Two contract-shaped sign-in flows for "Replay sample flow" (and for people who aren't signed in).
// They start with your question in the browser and follow the sign-in it triggers, up to the MCP
// call that carries the token and the answer; each beat is shown openly on its arrow (stepNotes.ts).
// Each event carries the data the server uses to identify the request and the user, in the
// server's own formats, and one set of values runs through the whole flow: one state, one PKCE
// pair (base64url(SHA-256(CODE_VERIFIER)) really is CODE_CHALLENGE), one flow, one code, one
// browser session, one user. What the live log masks is masked here the same way: the password,
// the client secret, cookie values, token signatures and the refresh token. Checks and stored
// items use the server's wording (app/oauth.py, app/google.py, app/mcp.py). IPs come from
// documentation ranges (browser) and Anthropic's published egress range 160.79.104.0/21.
// id / seq / ts are filled in at replay time.

export type SampleVariant = 'password' | 'google';

interface SampleConfig {
  issuer: string;
  mcp_url: string;
  settings: { access_token_ttl: number };
}

const CHROME_UA =
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36';
const CLAUDE_UA = 'Claude-User';
const ANTHROPIC_IP = '160.79.106.35';
const BROWSER_IP = '203.0.113.24';
const CALLBACK = 'https://claude.ai/api/mcp/auth_callback';
const CLAUDE_CLIENT_ID = 'https://claude.ai/oauth/mcp-oauth-client-metadata';
const GOOGLE_CLIENT_ID = '123456789012-mcpauthlab.apps.googleusercontent.com';
const LEGACY = '2025-11-25';

// ---- the sample's identifiers: server formats, the same value wherever it appears ----
const USER_ID = 'ccbdde2981b2673933801a0b'; // MongoDB _id of alice → sub in every token
const KID = 'JvKHxxyowTJUmNGi'; // this server's signing key (first 16 chars of its thumbprint)
const STATE = 'boIQS3I3BVw1Y3JGLjcnrE5MLBiEqYveGrJY2ssVJr8'; // Claude's anti-forgery value
const CODE_VERIFIER = 'qaxAYun0pZ0JA13KU5qJ1ekkYZ5Q9j4mIB9chG2LUrY'; // Claude's PKCE secret
const CODE_CHALLENGE = '0CC9p5xCLXN5qRAyD5o0jKTK6OgTXBi6UbRpG96NkzQ'; // base64url(SHA-256(CODE_VERIFIER))
const FLOW_ID = 'flw_HdZZa_Y5vNXmp8Q5'; // the server's record of this /authorize
const LOGIN_CSRF = 'DWH5r03XZCVx6NSLKMC88g'; // lab_csrf cookie = csrf field of the sign-in form
const BROWSER_SID = 'HdHWrwRydCQwiM-gTzrkkp3Ve1rFRvQO'; // browser session (SSO); the lab_session cookie points at it
const CONSENT_CSRF = 'da751a32ce82a59944bbe9ae47e064f9'; // HMAC(session, flow), first 32 hex
const AUTH_CODE = '9DlFGpPr6poDWblM7kQUQy6mW6enkeunTAowXErXE3I';
const JTI = 'uOyx3CM2KCdjhOdI';
const REFRESH_TOKEN = 'rt_ljpJ5suyFOq3rMvr_bFy_o9MVVNrNuCv7f4HLgqXhbE'; // only ever shown masked
const FAMILY_ID = 'fam_vvxa97rTUOrf';
const SESSION_TAIL = 'f1406e8930391bcc8b79f4d3'; // Mcp-Session-Id after its minute: random (12 hex) + HMAC (12 hex)
// Google round (chuncheon.uz is Google's client here, with its own state, nonce and PKCE pair)
const GOOGLE_STATE = 'fEBAA8CD7duixlbO4TVNvc-PHQIlWZmw';
const GOOGLE_NONCE = 'ymw5fn_HqHB5dTt9QFTglQ';
const GOOGLE_VERIFIER = '9cfIQ8jZhpTkvFRA0DhXNnvxB5SbaSoqyL86ujLydc3lBWlPulnMIPCGclR7272W';
const GOOGLE_CHALLENGE = 'vOtgfekHjObmpnRSQU_x6qdpGLX58UjWyy_qHFiDZvM'; // base64url(SHA-256(GOOGLE_VERIFIER))
const GOOGLE_CODE = '4/0A5lU19QHO2x4piL-Ts51fJSM0xBA9Jx5UnW4-5qND9pNgSQuVXHQ9ShDwPZtyFDXVLXJ9';
const GOOGLE_SUB = '104598127732158763412';
const GOOGLE_KID = 'f104efddfd977b367be4e4115c63da3bfabb5d31';

const COOKIE_CSRF = 'lab_csrf=‹redacted›';
const COOKIE_SIGNED_IN = 'lab_csrf=‹redacted›; lab_session=‹redacted›';
const SET_CSRF = 'lab_csrf=‹redacted›; HttpOnly; Path=/; SameSite=lax; Secure';
const SET_SESSION = 'lab_session=‹redacted›; HttpOnly; Max-Age=43200; Path=/; SameSite=lax; Secure';

/** The lab server's three tools (contract §5). Also used to reconstruct ghost hops. */
export const SAMPLE_TOOLS = [
  {
    name: 'whoami',
    title: 'Who am I?',
    description:
      'Show what this MCP server knows about the caller: whether an access token was sent and its decoded claims, which client and protocol version is talking, and where the request came from. Works without signing in.',
    inputSchema: { type: 'object', additionalProperties: false },
    annotations: { title: 'Who am I?', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: 'list_files',
    title: 'List my files',
    description:
      'List the .txt and .md files the signed-in user uploaded to chuncheon.uz (id, name, size, characters, upload time). Requires the user to sign in.',
    inputSchema: { type: 'object', additionalProperties: false },
    annotations: { title: 'List my files', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: 'read_file',
    title: 'Read a file',
    description:
      "Read one of the signed-in user's files by id or exact name. Large files are returned in pages: pass offset (a character position) to continue where the previous page ended. Requires the user to sign in.",
    inputSchema: {
      type: 'object',
      properties: {
        file: { type: 'string', description: 'File id from list_files, or the exact file name' },
        offset: { type: 'integer', minimum: 0, default: 0, description: 'Character offset to start reading from' },
        max_chars: { type: 'integer', minimum: 1, maximum: 100000, default: 30000, description: 'Maximum number of characters to return (≤ 100000)' },
      },
      required: ['file'],
      additionalProperties: false,
    },
    annotations: { title: 'Read a file', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
];

const ANTHROPIC_MCP: Origin = {
  kind: 'anthropic',
  label: 'Anthropic cloud (claude.ai / Desktop / mobile)',
  ip: ANTHROPIC_IP,
  user_agent: CLAUDE_UA,
  client_info: { name: 'claude-ai', version: '0.1.0' },
};
const ANTHROPIC_HTTP: Origin = { ...ANTHROPIC_MCP, client_info: null };
const BROWSER: Origin = {
  kind: 'browser',
  label: 'Chrome on macOS',
  ip: BROWSER_IP,
  user_agent: CHROME_UA,
  client_info: null,
};
const outgoing = (userAgent: string): Origin => ({
  kind: 'script',
  label: 'This server (outgoing request)',
  ip: null,
  user_agent: userAgent,
  client_info: null,
});

function base64url(value: unknown): string {
  const bytes = new TextEncoder().encode(JSON.stringify(value));
  let binary = '';
  bytes.forEach((b) => {
    binary += String.fromCharCode(b);
  });
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** As app/tokens.py redact_secret: the first characters, then the length. */
function redactSecret(raw: string, keep = 6): string {
  return raw.length <= keep ? '‹redacted›' : `${raw.slice(0, keep)}…‹redacted, ${raw.length} chars›`;
}

/** As app/tokens.py redact_jwt: header and claims stay readable, only the signature is hidden. */
function redactedJwt(header: object, claims: object): string {
  return `${base64url(header)}.${base64url(claims)}.‹signature redacted, 342 chars›`;
}

const pass = (name: string, detail: string): ServerCheck => ({ name, ok: true, detail });
const fact = (name: string, detail: string): ServerCheck => ({ name, ok: null, detail });
const fail = (name: string, detail: string): ServerCheck => ({ name, ok: false, detail });
const kept = (name: string, detail: string): StoredItem => ({ name, detail });
const labelled = (label: string, checks: TokenCheck[]): ServerCheck[] =>
  checks.map((c) => ({ ...c, name: `${label} · ${c.name}` }));

type CoreFields = Pick<EventFull, 'kind' | 'step' | 'title' | 'summary' | 'from' | 'to' | 'request'>;

function make(fields: CoreFields & Partial<EventFull>): EventFull {
  return {
    id: '',
    seq: 0,
    ts: '',
    observed: true,
    status: null,
    duration_ms: null,
    user: null,
    origin: ANTHROPIC_MCP,
    era: null,
    protocol_version: null,
    mcp_method: null,
    tool_name: null,
    flow_id: null,
    client_id: null,
    client_name: null,
    auth: null,
    response: null,
    token: null,
    issued: null,
    checks: [],
    stored: [],
    notes: [],
    ...fields,
  };
}

/** One beat of the demo: an event's request, its reply, or both. */
export interface SampleBeat {
  /** Index into `events`. */
  event: number;
  part: 'request' | 'reply' | 'both';
}

export interface SampleScript {
  events: EventFull[];
  beats: SampleBeat[];
}

export function buildSampleFlow(variant: SampleVariant, config: SampleConfig): SampleScript {
  const issuer = config.issuer.replace(/\/+$/, '');
  const mcpUrl = config.mcp_url;
  const host = hostOf(issuer);
  const ttl = config.settings.access_token_ttl || 900;
  const now = Date.now();
  const iat = Math.floor(now / 1000);
  const google = variant === 'google';

  // Mcp-Session-Id as the server mints it: the minute it was issued (8 hex), then random + HMAC.
  const sessionId = `${Math.floor(now / 60_000).toString(16).padStart(8, '0')}${SESSION_TAIL}`;
  const session = `${sessionId.slice(8, 16)}…`; // how the server writes it in notes and checks
  const sessionKnown = pass('Mcp-Session-Id', `${session} — issued by this server at initialize (protocol ${LEGACY})`);

  const user: UserRef = {
    id: USER_ID,
    username: 'alice',
    name: 'Alice Kim',
    role: 'user',
    auth_method: google ? 'google' : 'password',
  };

  // ---- tokens: chuncheon.uz's access token, and Google's ID token in the Google variant ----
  const atHeader = { alg: 'RS256', kid: KID, typ: 'at+jwt' };
  const atClaims = {
    iss: issuer,
    sub: USER_ID,
    aud: mcpUrl,
    iat,
    nbf: iat,
    exp: iat + ttl,
    jti: JTI,
    client_id: CLAUDE_CLIENT_ID,
    scope: 'files:read',
    sid: BROWSER_SID,
    username: user.username,
    name: user.name,
    email: 'alice@example.com',
    role: user.role,
    auth_time: iat - 20,
    amr: [google ? 'fed' : 'pwd'],
    idp: google ? 'accounts.google.com' : 'local',
  };
  const accessJwt = redactedJwt(atHeader, atClaims);
  const accessChecks = (expiresIn: number): TokenCheck[] => [
    { name: 'signature', ok: true, detail: `RS256 signature valid for this server's key (kid ${KID})` },
    { name: 'iss', ok: true, detail: `issuer '${issuer}' (this server)` },
    { name: 'aud', ok: true, detail: `audience '${mcpUrl}' matches '${mcpUrl}'` },
    { name: 'exp', ok: true, detail: `expires in ${expiresIn} s` },
    { name: 'nbf', ok: true, detail: 'not-before is satisfied' },
    { name: 'typ', ok: true, detail: "header typ 'at+jwt' (expected 'at+jwt')" },
  ];
  const accessToken = (checks: TokenCheck[]): TokenInspection => ({
    raw_redacted: accessJwt,
    header: atHeader,
    claims: atClaims,
    issuer_kind: 'self',
    valid: true,
    error: null,
    checks,
  });
  const issuedAccess = accessToken(accessChecks(ttl));
  // On the MCP call the endpoint also checks the deny list and that sub is still a user.
  const presentedAccess = accessToken([
    ...accessChecks(ttl - 2),
    { name: 'revocation', ok: true, detail: "not revoked — its jti and sign-in session aren't on the deny list" },
    { name: 'user', ok: true, detail: `sub ${USER_ID} → ${user.username}` },
  ]);

  const idHeader = { alg: 'RS256', kid: GOOGLE_KID, typ: 'JWT' };
  const idClaims = {
    iss: 'https://accounts.google.com',
    azp: GOOGLE_CLIENT_ID,
    aud: GOOGLE_CLIENT_ID,
    sub: GOOGLE_SUB,
    email: 'alice@example.com',
    email_verified: true,
    at_hash: 'FT6sJQnuH1GxRA9948NnMA',
    nonce: GOOGLE_NONCE,
    name: 'Alice Kim',
    picture: 'https://lh3.googleusercontent.com/a/ACg8ocK…',
    given_name: 'Alice',
    family_name: 'Kim',
    iat: iat - 25,
    exp: iat - 25 + 3600,
  };
  const idJwt = redactedJwt(idHeader, idClaims);
  const idChecks: TokenCheck[] = [
    { name: 'signature', ok: true, detail: `RS256 signature valid for Google key kid ${GOOGLE_KID} (https://www.googleapis.com/oauth2/v3/certs)` },
    { name: 'iss', ok: true, detail: "issuer 'https://accounts.google.com' (google)" },
    { name: 'aud', ok: true, detail: `audience '${GOOGLE_CLIENT_ID}' matches '${GOOGLE_CLIENT_ID}'` },
    { name: 'exp', ok: true, detail: 'expires in 3599 s' },
    { name: 'nonce', ok: true, detail: 'nonce matches the one we sent' },
    { name: 'email_verified', ok: true, detail: 'email_verified=True' },
  ];
  const idToken: TokenInspection = {
    raw_redacted: idJwt,
    header: idHeader,
    claims: idClaims,
    issuer_kind: 'google',
    valid: true,
    error: null,
    checks: idChecks,
  };

  // ---- requests ----
  const forwarded = (ip: string) => ({ 'x-real-ip': ip, 'x-forwarded-for': ip, 'x-forwarded-proto': 'https' });

  const mcpRequest = (body: unknown, opts: { session?: boolean; token?: boolean } = {}): HttpPart => ({
    method: 'POST',
    url: mcpUrl,
    headers: {
      host,
      'user-agent': CLAUDE_UA,
      accept: 'application/json, text/event-stream',
      'content-type': 'application/json',
      ...(opts.session ? { 'mcp-protocol-version': LEGACY, 'mcp-session-id': sessionId } : {}),
      ...(opts.token ? { authorization: `Bearer ${accessJwt}` } : {}),
      ...forwarded(ANTHROPIC_IP),
    },
    body,
  });

  const browserHeaders = (extra: Record<string, string> = {}) => ({
    host,
    'user-agent': CHROME_UA,
    accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
    'accept-language': 'en-US,en;q=0.9',
    ...extra,
    ...forwarded(BROWSER_IP),
  });

  const htmlHeaders = (extra: Record<string, string> = {}) => ({
    'content-type': 'text/html; charset=utf-8',
    'x-frame-options': 'DENY',
    'content-security-policy': "frame-ancestors 'none'",
    'cache-control': 'no-store',
    ...extra,
  });

  // ---- URLs ----
  const authorizeQuery = {
    response_type: 'code',
    client_id: CLAUDE_CLIENT_ID,
    redirect_uri: CALLBACK,
    scope: 'files:read',
    state: STATE,
    code_challenge: CODE_CHALLENGE,
    code_challenge_method: 'S256',
    resource: mcpUrl,
  };
  const authorizeUrl = `${issuer}/authorize?${new URLSearchParams(authorizeQuery)}`;
  const consentPageUrl = `${issuer}/authorize/consent?flow=${FLOW_ID}`;
  // The 302 after Allow carries the code itself; the browser's hop to claude.ai is reconstructed
  // from it, and there the server keeps only the code's first 8 characters.
  const callbackLocation = `${CALLBACK}?${new URLSearchParams({ code: AUTH_CODE, state: STATE, iss: issuer })}`;
  const codePreview = redactSecret(AUTH_CODE, 8);
  const callbackUrl = callbackLocation.replace(AUTH_CODE, codePreview);
  const googleRedirectUri = `${issuer}/oauth/google/callback`;
  const googleQuery = {
    client_id: GOOGLE_CLIENT_ID,
    redirect_uri: googleRedirectUri,
    response_type: 'code',
    scope: 'openid email profile',
    state: GOOGLE_STATE,
    nonce: GOOGLE_NONCE,
    code_challenge: GOOGLE_CHALLENGE,
    code_challenge_method: 'S256',
    prompt: 'select_account',
  };
  const googleAuthUrl = `https://accounts.google.com/o/oauth2/v2/auth?${new URLSearchParams(googleQuery)}`;
  const googleCallbackQuery = {
    state: GOOGLE_STATE,
    code: GOOGLE_CODE,
    scope: 'email profile openid https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/userinfo.profile',
    authuser: '0',
    prompt: 'consent',
  };

  // ---- 0. the question, the 401, and the authorize URL Claude hands the browser ----
  const resourceMetadata = `${issuer}/.well-known/oauth-protected-resource/mcp`;
  const chatRequest = (message: string): HttpPart => ({
    method: 'POST',
    url: 'https://claude.ai/',
    headers: { host: 'claude.ai', 'user-agent': CHROME_UA },
    body: { message },
  });

  // Reconstructed: the MCP server never sees the chat; its reply here is what the popup opens.
  const prompt = make({
    kind: 'mcp',
    step: 'chat.prompt',
    title: 'Your message to Claude',
    summary: 'reconstructed · Claude answers with a Connect button: the authorize URL',
    from: 'client',
    to: 'anthropic',
    observed: false,
    origin: BROWSER,
    request: chatRequest('List my files'),
    response: { status: null, headers: {}, body: { authorize_url: authorizeUrl } },
    notes: [
      'Reconstructed: your message goes to Anthropic, not to the MCP server.',
      'After the 401, Claude builds the authorize URL (its client_id, the callback, state, PKCE code_challenge) and the Connect button opens it in your browser.',
    ],
  });

  const challenge = make({
    kind: 'mcp',
    step: 'mcp.tools/call',
    title: 'tools/call · list_files',
    summary: '401 · sign-in required · list_files',
    from: 'anthropic',
    to: 'mcp',
    status: 401,
    duration_ms: 3,
    era: 'legacy',
    protocol_version: LEGACY,
    mcp_method: 'tools/call',
    tool_name: 'list_files',
    auth: 'none',
    request: mcpRequest(
      { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'list_files', arguments: {} } },
      { session: true },
    ),
    response: {
      status: 401,
      headers: {
        'content-type': 'application/json',
        'www-authenticate': `Bearer error="invalid_token", error_description="Authentication required for this tool", resource_metadata="${resourceMetadata}", scope="files:read"`,
      },
      body: { error: 'invalid_token', error_description: 'Authentication required for this tool' },
    },
    checks: [sessionKnown, fail('access token', "none, but list_files needs the user's account → 401 + WWW-Authenticate")],
    notes: [
      'list_files needs scope files:read and there is no token → HTTP 401.',
      'WWW-Authenticate says where the protected-resource metadata lives (resource_metadata=…) and which scope to ask for.',
    ],
  });

  const answer = make({
    kind: 'mcp',
    step: 'chat.answer',
    title: "Claude's answer",
    summary: 'reconstructed · the answer streams back to your app',
    from: 'client',
    to: 'anthropic',
    observed: false,
    origin: BROWSER,
    request: chatRequest('List my files'),
    response: { status: null, headers: {}, body: { answer: 'You have 2 files: notes.md and todo.txt.' } },
    notes: ['Reconstructed: the model read the tool result and answers in your chat — not visible to the MCP server.'],
  });

  // ---- 1. the sign-in popup ----
  const authorize = make({
    kind: 'oauth',
    step: 'oauth.authorize',
    title: 'Authorization request (sign-in popup opens)',
    summary: '200 · login page · Chrome on macOS',
    from: 'client',
    to: 'oauth',
    status: 200,
    duration_ms: 196,
    origin: BROWSER,
    flow_id: FLOW_ID,
    client_id: CLAUDE_CLIENT_ID,
    client_name: 'Claude',
    request: {
      method: 'GET',
      url: authorizeUrl,
      headers: browserHeaders({ referer: 'https://claude.ai/' }),
      query: authorizeQuery,
      body: null,
    },
    response: {
      status: 200,
      headers: htmlHeaders({ 'set-cookie': SET_CSRF }),
      body: [
        '<!doctype html>',
        '<title>Sign in · MCP Auth Lab</title>',
        '<h1>Sign in to connect</h1> … app Claude · returns to claude.ai · scopes files:read …',
        '<form method="post" action="/login">',
        `  <input type="hidden" name="csrf" value="${LOGIN_CSRF}">`,
        `  <input type="hidden" name="flow_id" value="${FLOW_ID}">`,
        '  <input type="hidden" name="next" value="/">',
        '  … username, password …',
        '</form>',
        `<a href="/oauth/google/start?flow=${FLOW_ID}">Continue with Google</a>`,
      ].join('\n'),
      body_note: 'HTML page shortened (5.8 KB)',
    },
    checks: [
      pass('client_id', 'Claude — its metadata document at the client_id URL is valid'),
      pass('redirect_uri', "exactly matches one of the client's redirect_uris"),
      pass('response_type', 'code — the authorization code flow'),
      pass('code_challenge', 'present — the app keeps the code_verifier it was made from'),
      pass('code_challenge_method', 'S256 — code_challenge = base64url(SHA-256(code_verifier))'),
      pass('resource', `${mcpUrl} — becomes the token's audience`),
      fact('scope', 'asked for files:read → Allow grants files:read'),
      fact('browser session', 'no lab_session cookie → show the sign-in page'),
    ],
    stored: [
      kept(
        'flow',
        `${FLOW_ID} in server memory (15 min): client_id, redirect_uri, code_challenge, state, resource, scope — the sign-in page only carries this id`,
      ),
    ],
    notes: [
      'Claude opened this URL in a popup in your own browser — so the origin is your browser, not Anthropic.',
      `PKCE: Claude keeps a secret code_verifier and only sent its SHA-256 hash (code_challenge=${CODE_CHALLENGE.slice(0, 12)}…).`,
      `The page carries only the flow id (${FLOW_ID}) and a csrf value that must match the lab_csrf cookie it sets.`,
    ],
  });

  const loginPassword = make({
    kind: 'login',
    step: 'login.password',
    title: 'Password sign-in',
    summary: '303 · alice signed in with a password',
    from: 'client',
    to: 'oauth',
    status: 303,
    duration_ms: 241,
    origin: BROWSER,
    user,
    flow_id: FLOW_ID,
    client_id: CLAUDE_CLIENT_ID,
    client_name: 'Claude',
    request: {
      method: 'POST',
      url: `${issuer}/login`,
      headers: browserHeaders({
        'content-type': 'application/x-www-form-urlencoded',
        origin: issuer,
        referer: authorizeUrl,
        cookie: COOKIE_CSRF,
      }),
      body: { csrf: LOGIN_CSRF, flow_id: FLOW_ID, next: '/', username: 'alice', password: '••••••••' },
    },
    response: {
      status: 303,
      headers: { location: `/authorize/consent?flow=${FLOW_ID}`, 'set-cookie': SET_SESSION },
      body: null,
    },
    checks: [
      pass('csrf', 'form token = lab_csrf cookie (double submit)'),
      pass('username', 'alice found in MongoDB users'),
      pass('password', 'matches the scrypt hash stored for this user'),
    ],
    stored: [
      kept('browser session', `${BROWSER_SID.slice(0, 8)}… in server memory (12 h) for alice`),
      kept(
        'cookie lab_session',
        'signed JWT pointing at that session · HttpOnly · SameSite=Lax — later sign-in popups in this browser skip the password (SSO)',
      ),
    ],
    notes: [
      'Password verified against the scrypt hash stored in MongoDB. It goes only to chuncheon.uz — never to Claude or Anthropic.',
      `A browser session (${BROWSER_SID.slice(0, 8)}…) now lives in server memory; the lab_session cookie holds a signed JWT pointing at it.`,
      'From here on the browser is identified by that cookie, so the next sign-in popup skips the password (SSO).',
    ],
  });

  const googleStart = make({
    kind: 'google',
    step: 'google.start',
    title: 'Continue with Google',
    summary: '302 · off to accounts.google.com',
    from: 'client',
    to: 'oauth',
    status: 302,
    duration_ms: 4,
    origin: BROWSER,
    flow_id: FLOW_ID,
    client_id: CLAUDE_CLIENT_ID,
    client_name: 'Claude',
    request: {
      method: 'GET',
      url: `${issuer}/oauth/google/start?flow=${FLOW_ID}`,
      headers: browserHeaders({ referer: authorizeUrl, cookie: COOKIE_CSRF }),
      query: { flow: FLOW_ID },
      body: null,
    },
    response: { status: 302, headers: { location: googleAuthUrl }, body: null },
    stored: [
      kept(
        'Google sign-in state',
        `state ${GOOGLE_STATE.slice(0, 8)}… in server memory, with the nonce and our own PKCE code_verifier · linked to flow ${FLOW_ID} — this server is now Google's client`,
      ),
    ],
    notes: [
      'This server now acts as an OAuth *client* of Google (the roles flip!).',
      'state protects the round-trip, nonce will be echoed inside Google\'s ID token, PKCE protects the code.',
    ],
  });

  const googleRedirect = make({
    kind: 'google',
    step: 'google.redirect',
    title: "Browser shows Google's sign-in page",
    summary: 'reconstructed · happens between the browser and Google',
    from: 'client',
    to: 'google',
    observed: false,
    origin: BROWSER,
    flow_id: FLOW_ID,
    request: {
      method: 'GET',
      url: googleAuthUrl,
      headers: { host: 'accounts.google.com', 'user-agent': CHROME_UA },
      query: googleQuery,
      body: null,
    },
    notes: [
      'Google authenticates the person (password, passkey, 2FA…) — this server never sees their Google password.',
      `Google will redirect the browser back to ${googleRedirectUri} with ?code and ?state.`,
    ],
  });

  // Published just before the callback: the server made this call while handling it.
  const googleToken = make({
    kind: 'google',
    step: 'google.token',
    title: "Exchange Google's code for an ID token",
    summary: '200 · alice@example.com',
    from: 'oauth',
    to: 'google',
    status: 200,
    duration_ms: 288,
    origin: outgoing('httpx'),
    user,
    flow_id: FLOW_ID,
    client_id: CLAUDE_CLIENT_ID,
    request: {
      method: 'POST',
      url: 'https://oauth2.googleapis.com/token',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: {
        code: redactSecret(GOOGLE_CODE, 10),
        client_id: GOOGLE_CLIENT_ID,
        client_secret: 'GOCSPX…‹redacted, 35 chars›',
        redirect_uri: googleRedirectUri,
        grant_type: 'authorization_code',
        code_verifier: GOOGLE_VERIFIER,
      },
    },
    response: {
      status: 200,
      headers: { 'content-type': 'application/json' },
      body: {
        access_token: 'ya29.a…‹redacted, 218 chars›',
        expires_in: 3599,
        scope: 'openid https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/userinfo.profile',
        token_type: 'Bearer',
        id_token: idJwt,
      },
    },
    issued: { id_token: idToken },
    checks: [pass('HTTP status', '200'), ...labelled('ID token', idChecks)],
    notes: [
      'Server-to-server: this request goes from chuncheon.uz to Google, carrying our client_secret + PKCE verifier.',
      `Google checks base64url(SHA-256(code_verifier)) = ${GOOGLE_CHALLENGE.slice(0, 12)}…, the code_challenge from the redirect.`,
      "Google's ID token is a JWT signed with Google's key — verified here against https://www.googleapis.com/oauth2/v3/certs.",
      "Google's access token is thrown away: we only needed to know who the person is.",
    ],
  });

  const googleCallback = make({
    kind: 'google',
    step: 'google.callback',
    title: 'Back from Google with an authorization code',
    summary: '303 · alice signed in with Google',
    from: 'client',
    to: 'oauth',
    status: 303,
    duration_ms: 305,
    origin: BROWSER,
    user,
    flow_id: FLOW_ID,
    client_id: CLAUDE_CLIENT_ID,
    client_name: 'Claude',
    request: {
      method: 'GET',
      url: `${googleRedirectUri}?${new URLSearchParams(googleCallbackQuery)}`,
      headers: browserHeaders({ referer: 'https://accounts.google.com/', cookie: COOKIE_CSRF }),
      query: googleCallbackQuery,
      body: null,
    },
    response: {
      status: 303,
      headers: { location: `/authorize/consent?flow=${FLOW_ID}`, 'set-cookie': SET_SESSION },
      body: null,
    },
    issued: { id_token: idToken },
    checks: [
      pass('state', 'matches the state we sent to Google (one use) — this browser started the sign-in'),
      pass('code', "Google's one-time code — traded server-to-server next"),
      pass('ID token', `signed by Google, for our client_id, nonce ok — alice@example.com (sub ${GOOGLE_SUB})`),
      pass('user', 'alice — first Google sign-in, matched by verified email'),
    ],
    stored: [
      kept('Google sub', `${GOOGLE_SUB} saved on alice — later sign-ins match by sub`),
      kept('browser session', `${BROWSER_SID.slice(0, 8)}… in server memory (12 h) for alice`),
      kept(
        'cookie lab_session',
        'signed JWT pointing at that session · HttpOnly · SameSite=Lax — later sign-in popups in this browser skip the password (SSO)',
      ),
    ],
    notes: [
      `Google says this is Alice Kim <alice@example.com> (sub ${GOOGLE_SUB}).`,
      "First Google sign-in for 'alice': matched by verified email, and Google's sub is saved — from now on this account is recognised by sub, even if the Gmail address changes.",
      `New browser session ${BROWSER_SID.slice(0, 8)}… — from here on it looks exactly like a password sign-in, except the tokens we mint carry amr=['fed'] and idp=accounts.google.com.`,
    ],
  });

  // ---- 2. consent → code → token ----
  const consent = make({
    kind: 'oauth',
    step: 'oauth.consent',
    title: 'Consent decision',
    summary: '302 · approved by alice → claude.ai',
    from: 'client',
    to: 'oauth',
    status: 302,
    duration_ms: 7,
    origin: BROWSER,
    user,
    flow_id: FLOW_ID,
    client_id: CLAUDE_CLIENT_ID,
    client_name: 'Claude',
    request: {
      method: 'POST',
      url: `${issuer}/authorize/consent`,
      headers: browserHeaders({
        'content-type': 'application/x-www-form-urlencoded',
        origin: issuer,
        referer: consentPageUrl,
        cookie: COOKIE_SIGNED_IN,
      }),
      body: { flow_id: FLOW_ID, csrf: CONSENT_CSRF, decision: 'allow' },
    },
    response: { status: 302, headers: { location: callbackLocation }, body: null },
    checks: [
      pass('flow', `${FLOW_ID} is waiting for approval`),
      pass('browser session', 'cookie lab_session → alice'),
      pass('csrf', 'form token = HMAC(session, flow) — the form came from this browser session'),
      pass('decision', 'Allow, by alice'),
    ],
    stored: [
      kept(
        'authorization code',
        `${AUTH_CODE.slice(0, 8)}… in server memory · one use · 5 min · remembers client_id, redirect_uri, code_challenge, user alice, resource, scope`,
      ),
    ],
    notes: [
      'alice approved: a one-time authorization code (valid 5 min) is minted.',
      `The browser is sent back to ${CALLBACK} with ?code, ?state (Claude's own ${STATE.slice(0, 8)}…) and ?iss (RFC 9207 issuer, guards against mix-up attacks).`,
      'The code is useless on its own: whoever redeems it must also present the PKCE code_verifier.',
    ],
  });

  const callbackRedirect = make({
    kind: 'oauth',
    step: 'oauth.callback_redirect',
    title: 'Browser delivers the code to claude.ai',
    summary: 'reconstructed · the MCP server never sees this request',
    from: 'client',
    to: 'anthropic',
    observed: false,
    origin: BROWSER,
    user,
    flow_id: FLOW_ID,
    client_id: CLAUDE_CLIENT_ID,
    client_name: 'Claude',
    request: {
      method: 'GET',
      url: callbackUrl,
      headers: { host: 'claude.ai', 'user-agent': CHROME_UA },
      query: { code: codePreview, state: STATE, iss: issuer },
      body: null,
    },
    notes: [
      'Reconstructed from our 302 Location header — this hop goes from the browser to claude.ai (Anthropic), not to us.',
      `Claude checks that state is the ${STATE.slice(0, 8)}… it sent to /authorize, then its backend calls /token with the code and the PKCE verifier.`,
    ],
  });

  const tokenExchange = make({
    kind: 'oauth',
    step: 'oauth.token',
    title: 'Token request · authorization_code',
    summary: '200 · tokens for alice · Claude',
    from: 'anthropic',
    to: 'oauth',
    status: 200,
    duration_ms: 19,
    origin: ANTHROPIC_HTTP,
    user,
    flow_id: FLOW_ID,
    client_id: CLAUDE_CLIENT_ID,
    client_name: 'Claude',
    request: {
      method: 'POST',
      url: `${issuer}/token`,
      headers: {
        host,
        'content-type': 'application/x-www-form-urlencoded',
        'user-agent': CLAUDE_UA,
        ...forwarded(ANTHROPIC_IP),
      },
      body: {
        grant_type: 'authorization_code',
        code: AUTH_CODE,
        redirect_uri: CALLBACK,
        client_id: CLAUDE_CLIENT_ID,
        code_verifier: CODE_VERIFIER,
        resource: mcpUrl,
      },
    },
    response: {
      status: 200,
      headers: { 'content-type': 'application/json', 'cache-control': 'no-store', pragma: 'no-cache' },
      body: {
        access_token: accessJwt,
        token_type: 'Bearer',
        expires_in: ttl,
        scope: 'files:read',
        refresh_token: redactSecret(REFRESH_TOKEN),
      },
    },
    issued: { access_token: issuedAccess, refresh_token: redactSecret(REFRESH_TOKEN, 8) },
    checks: [
      pass('client', 'Claude · public client: no secret, PKCE protects the code'),
      fact('grant_type', 'authorization_code — trade the code for tokens'),
      pass('code', 'found in server memory, issued to this client_id'),
      pass('code unused', 'first use'),
      pass('code age', 'issued 3 s ago · valid 5 min'),
      pass('redirect_uri', 'same as in /authorize'),
      pass('PKCE', `base64url(SHA-256(code_verifier)) = ${CODE_CHALLENGE} = code_challenge from /authorize`),
      pass('resource', `${mcpUrl} — same as in /authorize`),
      pass('user', 'alice still exists'),
    ],
    stored: [
      kept('authorization code', 'marked used — redeeming it again would revoke these tokens'),
      kept(
        'refresh token',
        `${redactSecret(REFRESH_TOKEN, 8)} — only its SHA-256 hash, in MongoDB refresh_tokens · new family ${FAMILY_ID} · 30 days`,
      ),
      kept('access token', `jti ${JTI} — not stored: a signed JWT, valid ${Math.round(ttl / 60)} min, checked by its signature`),
    ],
    notes: [
      `PKCE verified: base64url(SHA-256(code_verifier)) = ${CODE_CHALLENGE} — matches the code_challenge sent to /authorize ✓`,
      'Client: public client: no secret, PKCE protects the code.',
      `Access token: an RS256 JWT for audience ${mcpUrl}, valid ${Math.round(ttl / 60)} min, with sub ${USER_ID} (alice). The MCP endpoint checks its signature, aud and exp on every call.`,
      'Refresh token: opaque, stored hashed in MongoDB, rotated on every use (Claude refreshes ~5 min before expiry or on a 401).',
      "This request came from Anthropic's cloud — the browser never sees these tokens.",
    ],
  });

  // ---- 3. the MCP call, now with a token ----
  const retry = make({
    kind: 'mcp',
    step: 'mcp.tools/call',
    title: 'tools/call · list_files',
    summary: '200 · alice · 2 files',
    from: 'anthropic',
    to: 'mcp',
    status: 200,
    duration_ms: 12,
    user,
    era: 'legacy',
    protocol_version: LEGACY,
    mcp_method: 'tools/call',
    tool_name: 'list_files',
    client_id: CLAUDE_CLIENT_ID,
    client_name: 'Claude',
    auth: 'valid',
    token: presentedAccess,
    request: mcpRequest(
      { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'list_files', arguments: {} } },
      { session: true, token: true },
    ),
    response: {
      status: 200,
      headers: { 'content-type': 'application/json' },
      body: {
        jsonrpc: '2.0',
        id: 3,
        result: {
          content: [{ type: 'text', text: '2 files:\n- notes.md (1.2 KB, id fil_8Hc2)\n- todo.txt (310 B, id fil_Q4m9)' }],
          structuredContent: {
            files: [
              { id: 'fil_8Hc2', name: 'notes.md', size: 1236 },
              { id: 'fil_Q4m9', name: 'todo.txt', size: 310 },
            ],
          },
          isError: false,
        },
      },
    },
    checks: [
      sessionKnown,
      ...labelled('access token', presentedAccess.checks),
      pass('scope', "token scope 'files:read' — list_files needs files:read"),
    ],
    notes: [
      `Claude calls the tool again, now with Authorization: Bearer … — the token's sub ${USER_ID} says it is alice.`,
      'The MCP endpoint checked signature, iss, aud, exp and scope itself — no call to the OAuth server needed.',
      'The result goes back to Anthropic, where the model reads it and writes your answer.',
    ],
  });

  // The demo follows the sign-in from your question: Browser → Claude → MCP 401 → Claude hands the
  // browser the authorize URL → sign-in → code back to Claude → /token → MCP 200 → the answer.
  // An exchange that waits on another (the chat around the 401, Google's callback around the code
  // exchange) plays in two beats: its request, then its reply.
  const signIn = google ? [googleStart, googleRedirect, googleCallback, googleToken] : [loginPassword];
  const events = [prompt, challenge, authorize, ...signIn, consent, callbackRedirect, tokenExchange, retry, answer];
  const at = (event: EventFull) => events.indexOf(event);
  const beats: SampleBeat[] = [
    { event: at(prompt), part: 'request' },
    { event: at(challenge), part: 'both' },
    { event: at(prompt), part: 'reply' },
    { event: at(authorize), part: 'both' },
    ...(google
      ? ([
          { event: at(googleStart), part: 'both' },
          { event: at(googleRedirect), part: 'request' },
          { event: at(googleCallback), part: 'request' },
          { event: at(googleToken), part: 'both' },
          { event: at(googleCallback), part: 'reply' },
        ] satisfies SampleBeat[])
      : ([{ event: at(loginPassword), part: 'both' }] satisfies SampleBeat[])),
    { event: at(consent), part: 'both' },
    { event: at(callbackRedirect), part: 'request' },
    { event: at(tokenExchange), part: 'both' },
    { event: at(retry), part: 'both' },
    { event: at(answer), part: 'reply' },
  ];
  return { events, beats };
}
