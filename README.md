# MCP Auth Lab · chuncheon.uz

[![CI/CD](https://github.com/bakhtiyorjon367/mcp/actions/workflows/ci-cd.yml/badge.svg)](https://github.com/bakhtiyorjon367/mcp/actions/workflows/ci-cd.yml)

A small FastAPI app that lets you **watch** how Claude talks to an MCP server and how OAuth sign-in works.
It plays three roles at once and records every request it receives:

| Role | Endpoints |
|---|---|
| **MCP server** (OAuth *resource server*) | `POST /mcp` — tools `whoami`, `list_files`, `read_file` |
| **OAuth 2.1 authorization server** | `/.well-known/*`, `/register`, `/authorize`, `/token`, `/revoke`, `/userinfo` |
| **Dashboard** (React) | `/` — split view: static *local MCP* walkthrough ⟷ live *remote MCP* traffic. Click any arrow to see the payload that travelled on it; click the MCP server for your files |

```
            Anthropic Server                 Left  (static): Claude Desktop ⇄ Anthropic, Desktop ⇄ local stdio MCP.
             /            \                                  Anthropic never talks to a local server.
            /   (Google)   \                Right (live):   Claude app ⇄ Anthropic ⇄ chuncheon.uz. Anthropic's cloud
           /                \                                is the MCP client. OAuth is a part of the MCP server
  Claude app ─ sign-in ─▶ ┌─ chuncheon.uz ──┐              (top-left corner): Claude's browser popup and Anthropic's
                           │ [OAuth]         │              token requests go there; the MCP part only checks tokens.
                           │          [MCP]  │
                           └─────────────────┘
```

## How authentication works here

* **Only registered users can sign in.** An admin adds each person first (Users panel: login, name, email,
  password). Signing in never creates an account, not even with Google. The first time someone uses
  **Continue with Google**, their Google account's *verified* email must match a registered user. Their Google `sub`
  (a permanent account id) is then saved, and later sign-ins are matched by `sub`. Strangers are refused.
* **Two ways to sign in, one kind of token.** The sign-in page offers the login and password, or
  **Continue with Google** (OpenID Connect). Google only proves *who you are*; this server then issues its **own**
  RS256 JWT. Every token the app sees — MCP access tokens, the dashboard session cookie, OIDC ID tokens — is checked
  by one function, `inspect_token()` in `app/tokens.py`. It can verify Google's ID tokens as well, because Google
  publishes a JWKS just like `/.well-known/jwks.json` here. The MCP endpoint never accepts Google's tokens; MCP
  forbids passing tokens through.
* **Lazy authentication (the "popup when the AI calls MCP")** is the default. Claude connects and lists tools
  without signing in. When it calls `list_files` / `read_file`, the server answers **HTTP 401 +
  `WWW-Authenticate: Bearer … resource_metadata=…, scope="files:read"`**. Claude then shows a **Connect** card and
  opens the popup. After sign-in it retries the same call with `Authorization: Bearer <JWT>`.
  Admins can switch to **always** (sign in when connecting) from the dashboard.
* **Client registration:** Claude identifies itself either with a **Client ID Metadata Document** (an `https`
  client_id the server fetches) or **Dynamic Client Registration** (`POST /register`). Choose which from the dashboard.
* **PKCE (S256), `resource` (RFC 8707), `iss` (RFC 9207), refresh-token rotation and replay revocation** are all
  implemented, and explained in each logged event's notes.
* **Sessions are in memory** (`app/store.py`): browser SSO sessions, OAuth flows, auth codes, and legacy MCP
  sessions. A restart wipes them. MongoDB holds users, files (GridFS, since files are up to 20 MB), OAuth clients,
  refresh tokens and the lab settings.
* **Traffic is streamed, not stored.** Each captured request is pushed once, with its full payload, to the dashboards
  allowed to see it (Server-Sent Events). The dashboard shows only what arrives while it is open; a reload starts
  empty. The server keeps the last 300 events in memory for two jobs only: attaching anonymous steps (discovery,
  registration) to the user once they sign in, and filling the gap when a dashboard's connection drops. A restart
  clears that buffer.

### What "different places" look like

| Where you connect from | Who calls `/mcp` and `/token` | Who opens `/authorize` |
|---|---|---|
| claude.ai · Claude Desktop · Claude mobile | Anthropic's cloud (`160.79.104.0/21`, `153.61.208.0/20`) | your browser / in-app browser — real IP + user-agent |
| ChatGPT (web · desktop · mobile) | OpenAI's cloud ([published list](https://openai.com/chatgpt-connectors.json); user-agents `openai-mcp/1.0.0`, `openai-connectors-oauth/1.0`) | your browser; the code goes back to `chatgpt.com` |
| Claude Code | your own machine, directly | your browser; the code returns to `http://localhost:<port>/callback` |

The top of the right-hand triangle is whichever cloud sent the latest traffic: **Anthropic Server** for Claude,
**OpenAI Server** for ChatGPT. Claude Code talks to `/mcp` directly, so its calls show in the live log but have no
arrow on the diagram.

Both cloud clients identify themselves with a Client ID Metadata Document: Claude with
`https://claude.ai/oauth/mcp-oauth-client-metadata`, ChatGPT with `https://chatgpt.com/oauth/client.json`. ChatGPT's
document asks for `private_key_jwt` (a JWT signed with its key) but also accepts `none`. This server only offers `none`,
so ChatGPT, like Claude, is a public client protected by PKCE alone.

### MCP protocol versions

The endpoint is **dual-era**. It accepts **2026-07-28** (stateless: protocol version + capabilities in every
request's `_meta`, the `MCP-Protocol-Version` / `Mcp-Method` / `Mcp-Name` headers, no `initialize`, no session).
It also accepts **2025-11-25 / 2025-06-18 / 2025-03-26**, which use the `initialize` handshake and an
`Mcp-Session-Id` held in memory. The log shows which one each client used.

## Run locally

Needs Python 3.12, Node 22 and a MongoDB on `localhost:27017`.

```bash
python3.12 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
cp .env.example .env    # then set PUBLIC_BASE_URL=http://localhost:8000, TRUST_PROXY_HEADERS=false
(cd frontend && npm install && npm run build)
.venv/bin/uvicorn app.main:app --port 8000          # ONE process: state is in memory
open http://localhost:8000
```

Frontend dev server with hot reload: `cd frontend && npm run dev` (proxies to :8000).
Tests (real server + the official MCP SDK client in both protocol eras): `.venv/bin/pytest -q`.
Claude can't reach `localhost`, but Claude Code can: `claude mcp add --transport http lab http://localhost:8000/mcp`.

## Deploy (freeserver)

`deploy/deploy.sh` builds the frontend, syncs everything except `.env`, `.venv` and `data/` to
`~/apps/mcp-auth-lab` and (re)starts it under pm2 on `127.0.0.1:3020`. nginx (`deploy/nginx-chuncheon.conf`)
terminates TLS for `chuncheon.uz`. `data/jwt_private.pem` on the server is the signing key — keep it, or every
issued token becomes invalid. In production the database is MongoDB Atlas (`MONGO_URL` in the server's `.env`).

### CI/CD (GitHub Actions)

`.github/workflows/ci-cd.yml` runs on every push and pull request:

* **Backend tests**: `pytest` against a MongoDB service container. The tests start the real server and talk to it
  over HTTP, including with the official MCP SDK client in both protocol eras.
* **Frontend build**: `tsc --noEmit` and `vite build`.

On `main`, once both pass, it **deploys**. It runs the same steps as `deploy/deploy.sh`: rsync to the server (never
`.env`, `.venv` or `data/`), `pip install`, `pm2 startOrReload`, then a health check. It signs in with the
`DEPLOY_SSH_KEY` repository secret, a key used only for deploys: `restrict`ed in the server's `authorized_keys`,
comment `github-actions-mcp-deploy`. The server's host key is pinned in the workflow. A deploy restarts the app, so
in-memory sessions end and everyone signs in again.

## Connect Claude or ChatGPT

* **claude.ai / Desktop:** Settings → Connectors → *Add custom connector* → `https://chuncheon.uz/mcp`. Then ask
  "list my files". The Connect card appears, you sign in in the popup, and Claude retries. Connectors added there
  also work in the mobile app.
* **Claude Code:** `claude mcp add --transport http chuncheon https://chuncheon.uz/mcp`, then `/mcp` to sign in.
* **ChatGPT:** Settings → Apps & Connectors → Advanced settings → *Developer mode* on, then *Create* an app with
  MCP server URL `https://chuncheon.uz/mcp` and authentication *OAuth*. ChatGPT signs in right away.

The URL must end in `/mcp`. Given just `https://chuncheon.uz`, a client posts its MCP messages to `/`. The server
answers with a 404 that names the right URL, and the live log shows it as *sent to the wrong URL*.

## Google sign-in (optional)

Google Cloud Console → APIs & Services → Credentials → *Create OAuth client ID* → **Web application**.
Authorized redirect URI: `https://chuncheon.uz/oauth/google/callback`. Put the ID and secret in the server's `.env`
(`GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`), then `pm2 restart mcp-auth-lab`. Add the people who may use it in the
Users panel; each one's Google account links on their first Google sign-in.

## Notes

* Admins can **delete** another user's browser session (Sessions → Browser sessions). The user signs in again,
  and apps connected through that session are cut off too. Admins can also **revoke** a single app connection
  (Sessions → App connections), and only that app has to sign in again. Admin accounts are never deletable there.
* Admins see every captured event. Other users see only events attributed to them. Sign in to the dashboard as
  `admin` to watch the anonymous connect steps too. Token signatures, passwords, client secrets and refresh tokens
  are redacted before an event leaves the server.
* All settings are environment variables; see `.env.example`. `docs/CONTRACT.md` is the frontend ⇄ backend API contract.
