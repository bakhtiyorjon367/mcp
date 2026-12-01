# MCP Auth Lab — frontend ⇄ backend contract

Backend: FastAPI on `:8000` (Python). Frontend: React + Vite + TS + SCSS in `frontend/`,
built to `frontend/dist/`, served by the backend at `/` (assets under `/assets/`).
Production origin: `https://chuncheon.uz` (dev: `http://localhost:8000`).

Everything is same-origin. Auth for `/api/*` is an HttpOnly cookie (`lab_session`) set by the
server-rendered login page — the frontend never sees credentials or raw tokens.

All JSON errors look like `{ "error": "<code>", "detail": "<human message>" }`.

---

## 1. Shared types (copy into `frontend/src/shared/types.ts`)

```ts
export type NodeId = "client" | "anthropic" | "oauth" | "mcp" | "google" | "dashboard";
export type OriginKind = "anthropic" | "openai" | "google" | "claude-code" | "inspector" | "browser" | "script" | "unknown";
// "anthropic" / "openai": the AI provider's cloud (by published IP ranges, else by user-agent). Both are drawn on the
// top node, whose id stays "anthropic"; the UI names it after the newest event's cloud (Anthropic or OpenAI).
export type EventKind = "discovery" | "oauth" | "login" | "google" | "mcp" | "dashboard";

export interface UserRef {
  id: string;
  username: string;
  name: string;
  role: "admin" | "user";
  auth_method: "password" | "google" | null; // how this user authenticated for THIS event
}

export interface Origin {
  kind: OriginKind;
  label: string;            // "Anthropic cloud (claude.ai / Desktop / mobile)", "Chrome on macOS", "Claude Code (your machine)"
  ip: string | null;
  user_agent: string | null;
  client_info: { name: string; version?: string } | null; // MCP clientInfo when known
}

export interface TokenCheck { name: string; ok: boolean; detail: string }
export interface ServerCheck { name: string; ok: boolean | null; detail: string } // ok null = a fact, not a pass/fail
export interface StoredItem { name: string; detail: string }

export interface TokenInspection {
  raw_redacted: string;     // "eyJhbGciOi….eyJpc3MiOi….‹signature redacted, 342 chars›"
  header: Record<string, unknown> | null;
  claims: Record<string, unknown> | null;
  issuer_kind: "self" | "google" | "unknown";
  valid: boolean;
  error: string | null;     // "expired", "bad_signature", "wrong_audience", ...
  checks: TokenCheck[];     // signature, iss, aud, exp, nbf, typ, scope ...
}

export interface EventSummary {
  id: string;               // "evt_…"
  seq: number;              // strictly increasing per server process
  ts: string;               // ISO-8601 UTC
  kind: EventKind;
  step: string;             // see §4 step table, e.g. "mcp.tools/call"
  title: string;            // "tools/call · read_file"
  summary: string;          // "200 · alice · 12,345 chars"
  from: NodeId;             // direction of the REQUEST; the response travels to → from
  to: NodeId;
  observed: boolean;        // true = captured on our server; false = reconstructed hop we can't see
  status: number | null;    // our HTTP status (null when not applicable)
  duration_ms: number | null;
  user: UserRef | null;
  origin: Origin;
  era: "modern" | "legacy" | null;   // MCP protocol era (mcp events only)
  protocol_version: string | null;   // "2026-07-28", "2025-11-25", ...
  mcp_method: string | null;         // "tools/call"
  tool_name: string | null;          // "read_file"
  flow_id: string | null;            // OAuth flow correlation id ("flw_…")
  client_id: string | null;
  client_name: string | null;
  auth: "none" | "valid" | "invalid" | null; // bearer token on this request
}

export interface HttpPart {
  method?: string;          // request only
  url?: string;             // request only (full URL)
  status?: number | null;   // response only
  headers: Record<string, string>;
  query?: Record<string, string>;
  body: unknown;            // parsed JSON / form object / string / null (secrets already redacted)
  body_note?: string;       // "multipart body omitted", "truncated to 64 KB", ...
}

export interface EventFull extends EventSummary {
  request: HttpPart;
  response: HttpPart | null;
  token: TokenInspection | null;      // bearer token presented on the request (if any)
  issued: {                           // tokens minted in this step (/token, google callback)
    access_token?: TokenInspection;
    id_token?: TokenInspection;
    refresh_token?: string;           // redacted string
  } | null;
  checks?: ServerCheck[];             // what the server checked for this request, in order (client_id, PKCE, token aud…)
  stored?: StoredItem[];              // what it created or changed (flow, code, browser session, refresh-token hash…)
  notes: string[];                    // human explanations ("PKCE verified: …", "why 401", …)
}

export interface Settings {
  mcp_auth_mode: "lazy" | "always";               // lazy = sign-in popup only when a protected tool is called
  client_registration: "cimd_and_dcr" | "dcr_only"; // whether AS metadata advertises Client ID Metadata Documents
  access_token_ttl: number;                       // seconds
}

export interface PublicConfig {
  issuer: string;           // "https://chuncheon.uz"
  mcp_url: string;          // "https://chuncheon.uz/mcp"
  google_enabled: boolean;
  max_upload_bytes: number; // 20971520
  allowed_extensions: string[];   // [".txt", ".md"]
  protocol_versions: { modern: string[]; legacy: string[] };
  anthropic_egress_ranges: string[];
  openai_egress: { source: string; prefixes: number; as_of: string | null }; // https://openai.com/chatgpt-connectors.json
  settings: Settings;
}

export interface MeUser {
  id: string; username: string; name: string; email: string | null;
  role: "admin" | "user"; avatar_url: string | null; providers: string[]; created_at: string;
}
export type Me =
  | { authenticated: false }
  | {
      authenticated: true;
      user: MeUser;
      session: { sid: string; auth_method: "password" | "google"; created_at: string; expires_at: string;
                 ip: string | null; user_agent: string | null; origin_label: string };
      token: TokenInspection;                       // the dashboard session JWT (cookie), decoded
      google: { id_token: TokenInspection } | null; // Google's ID token if signed in with Google
    };

export interface FileInfo {
  id: string; name: string; size: number; chars: number; lines: number;
  sha256: string; content_type: string; uploaded_at: string;
}
export interface Quota { used_bytes: number; limit_bytes: number; count: number; max_count: number }
```

---

## 2. Endpoints used by the frontend

| Method & path | Auth | Response |
|---|---|---|
| `GET /api/config` | none | `PublicConfig` |
| `GET /api/me` | cookie optional | `Me` (always 200) |
| `GET /login?next=/` | — | server-rendered login page (link to it; don't fetch) |
| `POST /logout` | cookie | `204`, clears cookie |
| `GET /api/files` | cookie | `{ files: FileInfo[], quota: Quota }` |
| `POST /api/files` | cookie | multipart field `file` → `201 { file: FileInfo }`; errors: `400 invalid_extension / not_utf8 / binary_content / empty_file`, `413 too_large`, `409 quota_exceeded` |
| `GET /api/files/{id}` | cookie | `{ file: FileInfo, preview: string, truncated: boolean }` (preview = first 4000 chars) |
| `GET /api/files/{id}/raw` | cookie | `text/plain; charset=utf-8` download |
| `DELETE /api/files/{id}` | cookie | `204` |
| `GET /api/events?limit=200` | cookie | `{ events: EventSummary[] }` newest first, filtered to what the viewer may see; `401` when signed out |
| `GET /api/events/{id}` | cookie | `EventFull` |
| `DELETE /api/events` | admin | `204` (clears the log) |
| `GET /api/events/stream` | cookie | SSE (see §3); `401` when signed out |
| `GET /api/sessions` | cookie | see below |
| `DELETE /api/sessions/{handle}` | admin | ends another (non-admin) user's browser session: also revokes the refresh tokens issued through it and refuses access tokens with its `sid`; `403` for admin sessions |
| `GET /api/users` | admin | `{ users: LabUser[], notes }` — who may sign in (`LabUser` = `MeUser` + `google_linked`, `has_password`, `files`, `self`, `editable`, `deletable`) |
| `POST /api/users` | admin | `{username, name, email, password, role}` → `201 { user }`; `409` login or email taken, `400` invalid |
| `PATCH /api/users/{id}` | admin | any of `{name, email, password, role}` → `{ user, google_unlinked }`; a new email unlinks Google; other admins and your own role are off limits (`403`) |
| `DELETE /api/users/{id}` | admin | signs the user out everywhere, revokes their app connections, deletes their files and the account; `403` for admins |
| `DELETE /api/connections/{family}` | admin | revokes one app connection (refresh-token family) and its in-date access tokens; `403` for admin connections |
| `GET /api/clients` | cookie | `{ clients: OAuthClientInfo[] }` |
| `POST /api/decode` | none | body `{ token: string }` → `TokenInspection` |
| `GET /api/settings` | none | `Settings` |
| `PUT /api/settings` | admin | body `Partial<Settings>` → `Settings` |

Visibility rule: `role=admin` sees every event; other users see only events attributed to them.

```ts
// GET /api/sessions  — the in-memory session stores, made visible
interface SessionsResponse {
  browser_sessions: { sid_short: string; username: string; auth_method: "password" | "google";
    created_at: string; last_seen: string; ip: string | null; origin_label: string; current: boolean;
    handle?: string /* admins only, and only on other non-admin users' sessions */ }[];
  oauth_flows: { flow_id: string; client_name: string | null; client_id: string;
    status: "started" | "authenticated" | "approved" | "denied" | "completed" | "expired";
    created_at: string; username: string | null; ip: string | null; origin_label: string;
    scope: string; redirect_host: string }[];
  mcp_sessions: { id_short: string; protocol_version: string; client_info: { name: string; version?: string } | null;
    username: string | null; created_at: string; last_seen: string; requests: number }[]; // legacy (initialize-based) only
  // One per app sign-in (a refresh-token family); every refresh rotates the token inside it.
  connections: { family: string; client_name: string | null; client_id: string; username: string;
    status: "active" | "revoked" | "expired"; rotations: number; connected_at: string; last_refresh: string;
    expires_at: string; revocable: boolean }[];
  notes: string[];
}

interface OAuthClientInfo {
  client_id: string; client_name: string | null; registration: "dcr" | "cimd";
  redirect_uris: string[]; token_endpoint_auth_method: string; application_type: string | null;
  declared_auth_method?: string | null; // CIMD: what the document asked for (e.g. ChatGPT's private_key_jwt); enforced is "none"
  created_at: string; last_used_at: string | null; origin_label: string; metadata: Record<string, unknown>;
}
```

---

## 3. Server-Sent Events — `GET /api/events/stream`

```
event: hello
data: {"viewer":{"username":"admin","role":"admin"},"server_time":"2026-11-30T05:00:00Z"}

event: lab-event
data: <EventSummary JSON>

event: settings
data: <Settings JSON>

: keepalive            (comment line every 15 s)
```

- The same event `id` can arrive again later with more data (e.g. `user` filled in after the
  person signs in — "retroactive attribution"). Upsert by `id`. Only animate an event the first
  time its `id` is seen **and** its `ts` is less than ~15 s old.
- Use `EventSource`; it reconnects by itself. Show a Live / Reconnecting / Offline dot.

---

## 4. Steps → diagram edges (right-hand "Remote MCP" triangle)

Direct clients (Claude Code, MCP Inspector, curl) talk to chuncheon.uz from the user's own
machine, so the backend reports them as `from: "client"` instead of `from: "anthropic"`.
That makes the bottom edge (client ⇄ mcp) light up only for direct clients — the key visual
difference between "claude.ai/Desktop/mobile connector" and "Claude Code".

| step | kind | from → to | what it is |
|---|---|---|---|
| `discovery.protected_resource` | discovery | anthropic→mcp | `GET /.well-known/oauth-protected-resource[/mcp]` (RFC 9728) |
| `discovery.authorization_server` | discovery | anthropic→oauth | `GET /.well-known/oauth-authorization-server` or `/openid-configuration` |
| `discovery.jwks` | discovery | anthropic→oauth | `GET /.well-known/jwks.json` |
| `oauth.register` | oauth | anthropic→oauth | `POST /register` — Dynamic Client Registration |
| `oauth.cimd_fetch` | oauth | oauth→anthropic | OUR server fetches Claude's Client ID Metadata Document (outgoing call) |
| `oauth.authorize` | oauth | client→oauth | `GET /authorize` — the sign-in popup, opened in the user's own browser |
| `login.password` | login | client→oauth | `POST /login` with username + password (password redacted) |
| `google.start` | google | client→oauth | `GET /oauth/google/start` → 302 to accounts.google.com |
| `google.redirect` | google | client→google | reconstructed (`observed:false`): browser shows Google's sign-in |
| `google.callback` | google | client→oauth | `GET /oauth/google/callback?code=…` — the browser returning from Google; 302 back to the browser |
| `google.token` | google | oauth→google | OUR server swaps Google's code for tokens (outgoing call, id_token decoded) |

Outgoing calls our server makes while handling a request (`oauth.cimd_fetch` during `/authorize`,
`google.token` during `/oauth/google/callback`) are published just *before* the request event that
triggered them (seq order = completion order).
| `oauth.consent` | oauth | client→oauth | `POST /authorize/consent` (Allow / Deny) → 302 to Claude's redirect_uri |
| `oauth.callback_redirect` | oauth | client→anthropic | reconstructed (`observed:false`): browser delivers `code` to `https://claude.ai/api/mcp/auth_callback` |
| `oauth.token` | oauth | anthropic→oauth | `POST /token` `grant_type=authorization_code` (+ PKCE verifier) |
| `oauth.refresh` | oauth | anthropic→oauth | `POST /token` `grant_type=refresh_token` |
| `oauth.revoke` | oauth | anthropic→oauth | `POST /revoke` |
| `oauth.userinfo` | oauth | anthropic→oauth | `GET /userinfo` |
| `mcp.<method>` | mcp | anthropic→mcp | `POST /mcp`, e.g. `mcp.initialize`, `mcp.server/discover`, `mcp.tools/list`, `mcp.tools/call`, `mcp.notifications/initialized`; a lazy-auth challenge is `mcp.tools/call` with `status: 401` |
| `mcp.http_get`, `mcp.http_delete` | mcp | anthropic→mcp | `GET` / `DELETE /mcp` |
| `mcp.auth_probe` | mcp | anthropic→mcp | empty `POST /mcp` without a token (ChatGPT's "does this need sign-in?" probe) → 401 + `WWW-Authenticate` |
| `mcp.redirected_post` | mcp | anthropic→mcp | `GET /mcp` carrying `Mcp-Method`/JSON headers: a POST a 301 turned into a GET (URL used http:// or www.) → 405 |
| `mcp.wrong_url` | mcp | anthropic→mcp | `POST /` — the client was given the bare domain; 404 JSON-RPC error naming the `/mcp` URL |
| `dashboard.*` | dashboard | dashboard→mcp | uploads, deletes, sign-in/out, `dashboard.session_deleted`, `dashboard.connection_revoked`, `dashboard.user_created/updated/deleted` — listed, never animated |

Hops the server can't observe and the frontend should draw as **ghost** (dashed) hops:

- `client → anthropic` "Your prompt (+ conversation + tool list) goes to Anthropic" — before an
  observed `mcp.tools/call` whose `origin.kind` is `"anthropic"` or `"openai"`.
- `anthropic → client` "Claude's answer streams back to your app" — after it.

---

## 5. MCP endpoint facts the UI explains

- MCP URL: `https://chuncheon.uz/mcp` (Streamable HTTP, POST only).
- The server is **dual-era**: modern `2026-07-28` (stateless — every request carries
  `_meta.io.modelcontextprotocol/protocolVersion`, no `initialize`, no `Mcp-Session-Id`) and legacy
  `2025-11-25 / 2025-06-18 / 2025-03-26` (`initialize` handshake + `Mcp-Session-Id`, held in memory).
- Tools: `whoami` (public), `list_files` and `read_file` (need scope `files:read`).
- Lazy auth (default): `tools/list` and `whoami` work without a token; calling `list_files` without a token
  returns HTTP 401 + `WWW-Authenticate: Bearer … resource_metadata="…/.well-known/oauth-protected-resource/mcp", scope="files:read"`,
  which makes Claude show a **Connect** card → popup → sign in → Claude retries the call.
- Claude's hosted redirect URI: `https://claude.ai/api/mcp/auth_callback`; Claude Code uses
  `http://localhost:<port>/callback` and its CIMD `https://claude.ai/oauth/claude-code-client-metadata`.
