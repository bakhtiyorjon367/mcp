// Shared types — copied verbatim from docs/CONTRACT.md §1 (keep in sync with the backend).

export type NodeId = "client" | "anthropic" | "oauth" | "mcp" | "google" | "dashboard";
export type OriginKind = "anthropic" | "openai" | "google" | "claude-code" | "inspector" | "browser" | "script" | "unknown";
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
  openai_egress: { source: string; prefixes: number; as_of: string | null }; // OpenAI's published ChatGPT-connector list
  settings: Settings;
}

// GET /api/users (admins) — who may sign in at all
export interface LabUser {
  id: string; username: string; name: string; email: string | null; role: "admin" | "user";
  avatar_url: string | null; providers: string[]; created_at: string | null;
  google_linked: boolean; google_linked_at: string | null; has_password: boolean;
  files: number; self: boolean; editable: boolean; deletable: boolean;
}
export interface UsersResponse { users: LabUser[]; notes: string[] }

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

// From CONTRACT.md §2 (exported here so the UI can use them).
// GET /api/sessions  — the in-memory session stores, made visible
export interface SessionsResponse {
  browser_sessions: { sid_short: string; username: string; auth_method: "password" | "google";
    created_at: string; last_seen: string; ip: string | null; origin_label: string; current: boolean;
    handle?: string /* admins, other non-admin users only: DELETE /api/sessions/{handle} */ }[];
  oauth_flows: { flow_id: string; client_name: string | null; client_id: string;
    status: "started" | "authenticated" | "approved" | "denied" | "completed" | "expired";
    created_at: string; username: string | null; ip: string | null; origin_label: string;
    scope: string; redirect_host: string }[];
  mcp_sessions: { id_short: string; protocol_version: string; client_info: { name: string; version?: string } | null;
    username: string | null; created_at: string; last_seen: string; requests: number }[]; // legacy (initialize-based) only
  // One per app sign-in (a refresh-token family); every refresh rotates the token inside it.
  connections: { family: string; client_name: string | null; client_id: string; username: string;
    status: "active" | "revoked" | "expired"; rotations: number; connected_at: string; last_refresh: string;
    expires_at: string; revocable: boolean /* admins: DELETE /api/connections/{family} */ }[];
  notes: string[];
}

export interface OAuthClientInfo {
  client_id: string; client_name: string | null; registration: "dcr" | "cimd";
  redirect_uris: string[]; token_endpoint_auth_method: string; application_type: string | null;
  declared_auth_method?: string | null; // what a metadata document asked for, when this server can't honour it
  created_at: string; last_used_at: string | null; origin_label: string; metadata: Record<string, unknown>;
}
