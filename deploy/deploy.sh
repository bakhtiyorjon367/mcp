#!/usr/bin/env bash
# Build the frontend locally, sync the app to the server, install deps, (re)start under pm2.
# Usage: deploy/deploy.sh            (HOST defaults to the `freeserver` ssh alias)
set -euo pipefail
cd "$(dirname "$0")/.."
HOST="${HOST:-freeserver}"
APP_DIR=/home/ubuntu/apps/mcp-auth-lab

(cd frontend && npm ci --no-audit --no-fund && npm run build)

rsync -az --delete \
  --exclude .git --exclude .venv --exclude .env --exclude data/ --exclude '__pycache__' \
  --exclude .pytest_cache --exclude frontend/node_modules --exclude .DS_Store \
  ./ "$HOST:$APP_DIR/"

ssh "$HOST" bash -s <<REMOTE
set -euo pipefail
cd "$APP_DIR"
test -d .venv || python3.12 -m venv .venv
.venv/bin/pip install -q --upgrade pip
.venv/bin/pip install -q -r requirements.txt
pm2 startOrReload deploy/ecosystem.config.js
pm2 save >/dev/null
for i in \$(seq 1 30); do curl -fsS http://127.0.0.1:3020/healthz >/dev/null 2>&1 && break; sleep 1; done
curl -fsS http://127.0.0.1:3020/healthz && echo " · healthy"
REMOTE
