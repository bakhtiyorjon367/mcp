import { hostOf } from '../../shared/format';
import type { EventFull, HttpPart, Origin, TokenInspection, UserRef } from '../../shared/types';

// Two realistic, contract-shaped sign-in flows for "Replay sample flow" (and for people who
// aren't signed in). Tokens are redacted like the server would; IPs come from documentation
// ranges (browser) and Anthropic's published egress range 160.79.104.0/21.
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
const SERVER_UA = 'mcp-auth-lab/1.0 (+outgoing)';
const ANTHROPIC_IP = '160.79.106.35';
const BROWSER_IP = '203.0.113.24';
const CALLBACK = 'https://claude.ai/api/mcp/auth_callback';
const CLAUDE_CLIENT_ID = 'https://claude.ai/oauth/mcp-oauth-client-metadata';
const GOOGLE_CLIENT_ID = '123456789012-mcpauthlab.apps.googleusercontent.com';
const SESSION_ID = '6f1c2b9e-8d4a-4f0e-9b7a-2c5d1e3f4a60';
const FLOW_ID = 'flw_7Qm2kR9x';
const STATE = 'st_8d2fK1vB';
const GOOGLE_STATE = 'gs_Q4n7Lp2s';
const NONCE = 'n-4Tq9xLw2';
const BEARER = 'Bearer eyJ…‹signature redacted›';
const LEGACY = '2025-11-25';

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
const OUTGOING: Origin = {
  kind: 'script',
  label: 'chuncheon.uz (outgoing request)',
  ip: null,
  user_agent: SERVER_UA,
  client_info: null,
};

function base64url(value: unknown): string {
  const bytes = new TextEncoder().encode(JSON.stringify(value));
  let binary = '';
  bytes.forEach((b) => {
    binary += String.fromCharCode(b);
  });
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function redactedJwt(header: object, claims: object): string {
  return `${base64url(header).slice(0, 10)}….${base64url(claims).slice(0, 10)}….‹signature redacted, 342 chars›`;
}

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
    notes: [],
    ...fields,
  };
}

export function buildSampleFlow(variant: SampleVariant, config: SampleConfig): EventFull[] {
  const issuer = config.issuer.replace(/\/+$/, '');
  const mcpUrl = config.mcp_url;
  const host = hostOf(issuer);
  const ttl = config.settings.access_token_ttl || 900;
  const iat = Math.floor(Date.now() / 1000);
  const google = variant === 'google';

  const user: UserRef = {
    id: 'usr_alice',
    username: 'alice',
    name: 'Alice Kim',
    role: 'user',
    auth_method: google ? 'google' : 'password',
  };

  const forwarded = (ip: string) => ({ 'x-real-ip': ip, 'x-forwarded-for': ip, 'x-forwarded-proto': 'https' });

  const mcpRequest = (body: unknown, opts: { session?: boolean; token?: boolean } = {}): HttpPart => ({
    method: 'POST',
    url: mcpUrl,
    headers: {
      host,
      'user-agent': CLAUDE_UA,
      accept: 'application/json, text/event-stream',
      'content-type': 'application/json',
      ...(opts.session ? { 'mcp-protocol-version': LEGACY, 'mcp-session-id': SESSION_ID } : {}),
      ...(opts.token ? { authorization: BEARER } : {}),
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

  // ---- tokens ----
  const atHeader = { alg: 'RS256', typ: 'at+jwt', kid: 'lab-2026-11' };
  const atClaims = {
    iss: issuer,
    sub: user.id,
    aud: mcpUrl,
    exp: iat + ttl,
    iat,
    jti: 'at_5mK2pQ8vW1',
    scope: 'files:read',
    client_id: CLAUDE_CLIENT_ID,
    username: user.username,
    amr: [google ? 'fed' : 'pwd'],
    idp: google ? 'accounts.google.com' : 'local',
  };
  const accessToken: TokenInspection = {
    raw_redacted: redactedJwt(atHeader, atClaims),
    header: atHeader,
    claims: atClaims,
    issuer_kind: 'self',
    valid: true,
    error: null,
    checks: [
      { name: 'signature', ok: true, detail: `RS256, verified with ${issuer}/.well-known/jwks.json (kid lab-2026-11)` },
      { name: 'iss', ok: true, detail: `${issuer} — this server` },
      { name: 'aud', ok: true, detail: `${mcpUrl} — this MCP endpoint` },
      { name: 'exp', ok: true, detail: `valid for ${Math.round(ttl / 60)} min` },
      { name: 'typ', ok: true, detail: 'at+jwt (RFC 9068 access token)' },
      { name: 'scope', ok: true, detail: 'files:read — enough for list_files and read_file' },
    ],
  };

  const idHeader = { alg: 'RS256', kid: '8e7a4c3f19b2d6a0c5e1', typ: 'JWT' };
  const idClaims = {
    iss: 'https://accounts.google.com',
    azp: GOOGLE_CLIENT_ID,
    aud: GOOGLE_CLIENT_ID,
    sub: '104598127732158763412',
    email: 'alice@example.com',
    email_verified: true,
    at_hash: 'Hk3pQz9vX2mN7aB1cD4eFg',
    nonce: NONCE,
    name: 'Alice Kim',
    picture: 'https://lh3.googleusercontent.com/a/ACg8ocK…',
    given_name: 'Alice',
    family_name: 'Kim',
    iat,
    exp: iat + 3600,
  };
  const idToken: TokenInspection = {
    raw_redacted: redactedJwt(idHeader, idClaims),
    header: idHeader,
    claims: idClaims,
    issuer_kind: 'google',
    valid: true,
    error: null,
    checks: [
      { name: 'signature', ok: true, detail: "RS256, verified with Google's keys (https://www.googleapis.com/oauth2/v3/certs)" },
      { name: 'iss', ok: true, detail: 'https://accounts.google.com' },
      { name: 'aud', ok: true, detail: "matches this server's Google client id" },
      { name: 'exp', ok: true, detail: 'valid for 1 h' },
      { name: 'nonce', ok: true, detail: 'matches the nonce sent in google.start' },
      { name: 'email_verified', ok: true, detail: 'Google verified alice@example.com' },
    ],
  };

  // ---- URLs ----
  const resourceMetadata = `${issuer}/.well-known/oauth-protected-resource/mcp`;
  const authorizeQuery = {
    response_type: 'code',
    client_id: CLAUDE_CLIENT_ID,
    redirect_uri: CALLBACK,
    scope: 'files:read',
    state: STATE,
    code_challenge: 'nZ1vQx8c3kLh2pY7rT9wA0sD5fG6jH4uE1iObMxK3c0',
    code_challenge_method: 'S256',
    resource: mcpUrl,
  };
  const authorizeUrl = `${issuer}/authorize?${new URLSearchParams(authorizeQuery)}`;
  const callbackQuery = { code: '‹redacted›', state: STATE, iss: issuer };
  const callbackUrl = `${CALLBACK}?code=‹redacted›&state=${STATE}&iss=${encodeURIComponent(issuer)}`;
  const googleQuery = {
    client_id: GOOGLE_CLIENT_ID,
    redirect_uri: `${issuer}/oauth/google/callback`,
    response_type: 'code',
    scope: 'openid email profile',
    state: GOOGLE_STATE,
    nonce: NONCE,
    code_challenge: 'Xk2p9QvR7mT4wL1aZ8sN3cB6dF0gH5jY2uE9iOqWxV4',
    code_challenge_method: 'S256',
  };
  const googleAuthUrl = `https://accounts.google.com/o/oauth2/v2/auth?${new URLSearchParams(googleQuery)}`;

  // ---- 1. connect (legacy handshake), no token ----
  const initialize = make({
    kind: 'mcp',
    step: 'mcp.initialize',
    title: 'initialize',
    summary: `200 · legacy ${LEGACY} · new session 6f1c2b9e…`,
    from: 'anthropic',
    to: 'mcp',
    status: 200,
    duration_ms: 14,
    era: 'legacy',
    protocol_version: LEGACY,
    mcp_method: 'initialize',
    auth: 'none',
    request: mcpRequest({
      jsonrpc: '2.0',
      id: 0,
      method: 'initialize',
      params: { protocolVersion: LEGACY, capabilities: {}, clientInfo: { name: 'claude-ai', version: '0.1.0' } },
    }),
    response: {
      status: 200,
      headers: { 'content-type': 'application/json', 'mcp-session-id': SESSION_ID },
      body: {
        jsonrpc: '2.0',
        id: 0,
        result: {
          protocolVersion: LEGACY,
          capabilities: { tools: { listChanged: false } },
          serverInfo: { name: 'mcp-auth-lab', version: '1.0.0' },
          instructions: 'Lists and reads the text files you uploaded to chuncheon.uz.',
        },
      },
    },
    notes: [
      `Legacy handshake (${LEGACY}): initialize agrees on a protocol version and the server hands out an Mcp-Session-Id that it keeps in memory.`,
      'No Authorization header — in lazy mode Claude can connect before anyone signs in.',
      'Modern clients (2026-07-28) skip this: every request carries _meta.io.modelcontextprotocol/protocolVersion instead.',
    ],
  });

  const initialized = make({
    kind: 'mcp',
    step: 'mcp.notifications/initialized',
    title: 'notifications/initialized',
    summary: '202 · notification, nothing to answer',
    from: 'anthropic',
    to: 'mcp',
    status: 202,
    duration_ms: 2,
    era: 'legacy',
    protocol_version: LEGACY,
    mcp_method: 'notifications/initialized',
    auth: 'none',
    request: mcpRequest({ jsonrpc: '2.0', method: 'notifications/initialized' }, { session: true }),
    response: { status: 202, headers: { 'content-length': '0' }, body: null },
    notes: ['A JSON-RPC notification has no id, so the server just answers 202 Accepted with an empty body.'],
  });

  const toolsList = make({
    kind: 'mcp',
    step: 'mcp.tools/list',
    title: 'tools/list',
    summary: '200 · 3 tools (whoami, list_files, read_file)',
    from: 'anthropic',
    to: 'mcp',
    status: 200,
    duration_ms: 6,
    era: 'legacy',
    protocol_version: LEGACY,
    mcp_method: 'tools/list',
    auth: 'none',
    request: mcpRequest({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }, { session: true }),
    response: {
      status: 200,
      headers: { 'content-type': 'application/json' },
      body: { jsonrpc: '2.0', id: 1, result: { tools: SAMPLE_TOOLS } },
    },
    notes: [
      'tools/list works without a token in lazy mode, so the tools show up in Claude before you sign in.',
      "Anthropic gives these names, descriptions and schemas to the model along with your prompt.",
    ],
  });

  const challenge = make({
    kind: 'mcp',
    step: 'mcp.tools/call',
    title: 'tools/call · list_files',
    summary: '401 · sign-in required (scope files:read)',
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
    notes: [
      'Lazy auth: list_files needs scope files:read and there is no token, so the server answers HTTP 401 instead of a result.',
      'WWW-Authenticate tells Claude where the protected-resource metadata lives (resource_metadata=…) and which scope to ask for.',
      'Claude shows a Connect button in the chat; nothing else happens until you click it.',
    ],
  });

  // ---- 2. discovery ----
  const protectedResource = make({
    kind: 'discovery',
    step: 'discovery.protected_resource',
    title: 'GET /.well-known/oauth-protected-resource/mcp',
    summary: '200 · resource metadata (RFC 9728)',
    from: 'anthropic',
    to: 'mcp',
    status: 200,
    duration_ms: 2,
    origin: ANTHROPIC_HTTP,
    request: {
      method: 'GET',
      url: resourceMetadata,
      headers: { host, 'user-agent': CLAUDE_UA, accept: 'application/json', ...forwarded(ANTHROPIC_IP) },
      body: null,
    },
    response: {
      status: 200,
      headers: { 'content-type': 'application/json', 'cache-control': 'public, max-age=300' },
      body: {
        resource: mcpUrl,
        authorization_servers: [issuer],
        scopes_supported: ['files:read'],
        bearer_methods_supported: ['header'],
        resource_name: 'MCP Auth Lab',
      },
    },
    notes: [
      'RFC 9728: the MCP endpoint says which authorization server issues tokens for it.',
      'Here both roles live on the same host, but they could be completely separate servers.',
    ],
  });

  const asMetadata = make({
    kind: 'discovery',
    step: 'discovery.authorization_server',
    title: 'GET /.well-known/oauth-authorization-server',
    summary: '200 · authorization server metadata (RFC 8414)',
    from: 'anthropic',
    to: 'oauth',
    status: 200,
    duration_ms: 2,
    origin: ANTHROPIC_HTTP,
    request: {
      method: 'GET',
      url: `${issuer}/.well-known/oauth-authorization-server`,
      headers: { host, 'user-agent': CLAUDE_UA, accept: 'application/json', ...forwarded(ANTHROPIC_IP) },
      body: null,
    },
    response: {
      status: 200,
      headers: { 'content-type': 'application/json', 'cache-control': 'public, max-age=300' },
      body: {
        issuer,
        authorization_endpoint: `${issuer}/authorize`,
        token_endpoint: `${issuer}/token`,
        registration_endpoint: `${issuer}/register`,
        revocation_endpoint: `${issuer}/revoke`,
        userinfo_endpoint: `${issuer}/userinfo`,
        jwks_uri: `${issuer}/.well-known/jwks.json`,
        response_types_supported: ['code'],
        grant_types_supported: ['authorization_code', 'refresh_token'],
        code_challenge_methods_supported: ['S256'],
        token_endpoint_auth_methods_supported: ['none'],
        scopes_supported: ['files:read'],
        client_id_metadata_document_supported: true,
      },
    },
    notes: [
      'RFC 8414: where to send the user (/authorize), where to get tokens (/token) and what is supported.',
      'client_id_metadata_document_supported: true lets Claude use a URL as its client_id instead of registering first (CIMD).',
      'Claude caches this metadata for about 5 minutes.',
    ],
  });

  // ---- 3. the sign-in popup ----
  // Published just before /authorize: the server fetched it while handling that request.
  const cimdFetch = make({
    kind: 'oauth',
    step: 'oauth.cimd_fetch',
    title: "GET Claude's client metadata (CIMD)",
    summary: '200 · client "Claude" · 1 redirect URI',
    from: 'oauth',
    to: 'anthropic',
    status: 200,
    duration_ms: 184,
    origin: OUTGOING,
    flow_id: FLOW_ID,
    client_id: CLAUDE_CLIENT_ID,
    client_name: 'Claude',
    request: {
      method: 'GET',
      url: CLAUDE_CLIENT_ID,
      headers: { host: 'claude.ai', accept: 'application/json', 'user-agent': SERVER_UA },
      body: null,
    },
    response: {
      status: 200,
      headers: { 'content-type': 'application/json', 'cache-control': 'max-age=3600' },
      body: {
        client_id: CLAUDE_CLIENT_ID,
        client_name: 'Claude',
        client_uri: 'https://claude.ai',
        redirect_uris: [CALLBACK],
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        token_endpoint_auth_method: 'none',
      },
    },
    notes: [
      "Client ID Metadata Document: Claude's client_id is a URL, so the server fetches it to learn the app's name and allowed redirect URIs.",
      'An outgoing call from chuncheon.uz to claude.ai, made while handling the /authorize request below.',
      'Nothing had to be registered beforehand — in "DCR only" mode Claude would POST /register instead.',
    ],
  });

  const authorize = make({
    kind: 'oauth',
    step: 'oauth.authorize',
    title: 'GET /authorize',
    summary: '200 · sign-in page for "Claude"',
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
      headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' },
      body: '<!doctype html>\n<title>Sign in · MCP Auth Lab</title>\n… “Claude” wants to read your files (files:read) …\n<form method="post" action="/login">…</form>',
      body_note: 'HTML page shortened (5.8 KB)',
    },
    notes: [
      'Claude opened this URL in a popup in your own browser — so the origin is your browser, not Anthropic.',
      'PKCE: Claude keeps a random code_verifier secret and only sends its SHA-256 hash (code_challenge).',
      'resource= names the API the token is for, so it will carry aud = the MCP URL.',
    ],
  });

  const loginPassword = make({
    kind: 'login',
    step: 'login.password',
    title: 'POST /login · alice',
    summary: '303 · password OK → consent',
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
      headers: browserHeaders({ 'content-type': 'application/x-www-form-urlencoded', origin: issuer, referer: authorizeUrl }),
      body: { username: 'alice', password: '‹redacted›', flow: FLOW_ID },
    },
    response: {
      status: 303,
      headers: {
        location: `/authorize/consent?flow=${FLOW_ID}`,
        'set-cookie': 'lab_session=‹redacted›; HttpOnly; Secure; SameSite=Lax; Path=/',
      },
      body: null,
    },
    notes: [
      'Your password goes only to chuncheon.uz — never to Claude or Anthropic.',
      'It is checked against a salted hash and redacted in this log.',
      'Signing in also sets the lab_session cookie, so this dashboard knows you too.',
    ],
  });

  const googleStart = make({
    kind: 'google',
    step: 'google.start',
    title: 'GET /oauth/google/start',
    summary: '302 → accounts.google.com',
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
      headers: browserHeaders({ referer: authorizeUrl }),
      query: { flow: FLOW_ID },
      body: null,
    },
    response: { status: 302, headers: { location: googleAuthUrl }, body: null },
    notes: [
      'You picked "Continue with Google". The server parks the OAuth flow and sends your browser to Google with its own state, nonce and PKCE challenge.',
      'A second OAuth flow starts here: now chuncheon.uz is the client and Google is the authorization server.',
    ],
  });

  const googleRedirect = make({
    kind: 'google',
    step: 'google.redirect',
    title: 'Browser → accounts.google.com',
    summary: "Google's sign-in page",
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
      "Reconstructed: you sign in on Google's own page. chuncheon.uz never sees this request — or your Google password.",
    ],
  });

  // Published just before the callback: the server made this call while handling it.
  const googleToken = make({
    kind: 'google',
    step: 'google.token',
    title: 'POST oauth2.googleapis.com/token',
    summary: '200 · ID token for alice@example.com',
    from: 'oauth',
    to: 'google',
    status: 200,
    duration_ms: 288,
    origin: OUTGOING,
    user,
    flow_id: FLOW_ID,
    request: {
      method: 'POST',
      url: 'https://oauth2.googleapis.com/token',
      headers: {
        host: 'oauth2.googleapis.com',
        'content-type': 'application/x-www-form-urlencoded',
        'user-agent': SERVER_UA,
      },
      body: {
        grant_type: 'authorization_code',
        code: '‹redacted›',
        redirect_uri: `${issuer}/oauth/google/callback`,
        client_id: GOOGLE_CLIENT_ID,
        client_secret: '‹redacted›',
        code_verifier: '‹redacted, 43 chars›',
      },
    },
    response: {
      status: 200,
      headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
      body: {
        access_token: '‹redacted›',
        expires_in: 3599,
        scope: 'openid https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/userinfo.profile',
        token_type: 'Bearer',
        id_token: 'eyJ…‹signature redacted›',
      },
    },
    issued: { id_token: idToken },
    notes: [
      'Server-to-server: chuncheon.uz proves who it is to Google with its client secret (redacted).',
      "The ID token is verified with Google's public keys, and its nonce must match the one sent in google.start.",
      "Google's tokens stay on chuncheon.uz — Claude only ever gets chuncheon.uz's own access token.",
    ],
  });

  const googleCallback = make({
    kind: 'google',
    step: 'google.callback',
    title: 'GET /oauth/google/callback',
    summary: '302 · signed in with Google → consent',
    from: 'client',
    to: 'oauth',
    status: 302,
    duration_ms: 305,
    origin: BROWSER,
    user,
    flow_id: FLOW_ID,
    client_id: CLAUDE_CLIENT_ID,
    client_name: 'Claude',
    request: {
      method: 'GET',
      url: `${issuer}/oauth/google/callback?state=${GOOGLE_STATE}&code=‹redacted›&scope=openid+email+profile`,
      headers: browserHeaders({ referer: 'https://accounts.google.com/' }),
      query: { state: GOOGLE_STATE, code: '‹redacted›', scope: 'openid email profile' },
      body: null,
    },
    response: {
      status: 302,
      headers: {
        location: `/authorize/consent?flow=${FLOW_ID}`,
        'set-cookie': 'lab_session=‹redacted›; HttpOnly; Secure; SameSite=Lax; Path=/',
      },
      body: null,
    },
    notes: [
      'Your browser comes back from Google with a one-time code in the URL.',
      'state is checked against the value saved in google.start, which blocks login CSRF.',
      'While handling this request the server swapped the code for tokens (the google.token event just before this one).',
    ],
  });

  // ---- 4. consent → code → token ----
  const consent = make({
    kind: 'oauth',
    step: 'oauth.consent',
    title: 'POST /authorize/consent · Allow',
    summary: '302 → claude.ai callback with a code',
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
      headers: browserHeaders({ 'content-type': 'application/x-www-form-urlencoded', origin: issuer }),
      body: { flow: FLOW_ID, decision: 'allow' },
    },
    response: { status: 302, headers: { location: callbackUrl }, body: null },
    notes: [
      'You clicked Allow for "Claude" with scope files:read.',
      'The authorization code is short-lived and single-use; iss= lets Claude check which server sent it (RFC 9207).',
    ],
  });

  const callbackRedirect = make({
    kind: 'oauth',
    step: 'oauth.callback_redirect',
    title: 'Browser → claude.ai/api/mcp/auth_callback',
    summary: 'code delivered to Claude',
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
      query: callbackQuery,
      body: null,
    },
    notes: [
      'Reconstructed: your browser follows the 302 to claude.ai. chuncheon.uz never sees this request.',
      'Anthropic now holds the code and the PKCE verifier — the next step is server-to-server.',
    ],
  });

  const tokenExchange = make({
    kind: 'oauth',
    step: 'oauth.token',
    title: 'POST /token · authorization_code',
    summary: `200 · access token for alice (${Math.round(ttl / 60)} min) + refresh token`,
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
        code: '‹redacted›',
        redirect_uri: CALLBACK,
        client_id: CLAUDE_CLIENT_ID,
        code_verifier: '‹redacted, 43 chars›',
        resource: mcpUrl,
      },
    },
    response: {
      status: 200,
      headers: { 'content-type': 'application/json', 'cache-control': 'no-store' },
      body: {
        access_token: 'eyJ…‹signature redacted›',
        token_type: 'Bearer',
        expires_in: ttl,
        refresh_token: '‹redacted›',
        scope: 'files:read',
      },
    },
    issued: { access_token: accessToken, refresh_token: 'rt_‹redacted›' },
    notes: [
      'PKCE verified: SHA-256(code_verifier) matches the code_challenge from /authorize, so only the app that started the flow can redeem the code.',
      'No client secret — Claude is a public client (token_endpoint_auth_method: none).',
      'The access token is a JWT signed by chuncheon.uz with aud = the MCP URL; the MCP endpoint checks it locally.',
    ],
  });

  // ---- 5. the retry, now with a token ----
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
    token: accessToken,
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
    notes: [
      'Claude retried the same call, now with Authorization: Bearer …',
      'The MCP endpoint checked signature, iss, aud, exp and scope itself — no call to the OAuth server needed.',
      'The result goes back to Anthropic, where the model reads it and writes your answer.',
    ],
  });

  const signIn = google ? [googleStart, googleRedirect, googleToken, googleCallback] : [loginPassword];
  return [
    initialize,
    initialized,
    toolsList,
    challenge,
    protectedResource,
    asMetadata,
    cimdFetch,
    authorize,
    ...signIn,
    consent,
    callbackRedirect,
    tokenExchange,
    retry,
  ];
}
