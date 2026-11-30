"""MCP Auth Lab — one FastAPI app that is an OAuth server, an MCP server and a traffic visualizer.

Run:  uvicorn app.main:app --port 8000
"""

from __future__ import annotations

import asyncio
import json
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from . import api, google, mcp, oauth
from .config import config
from .db import Database, seed_users
from .deps import Runtime, origin_of, rt, set_runtime
from .events import CaptureMiddleware, EventHub, app_names, lab, refresh_openai_ranges
from .store import store
from .tokens import KeyRing

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("lab")


@asynccontextmanager
async def lifespan(app: FastAPI):
    db = Database(config)
    await db.init(config)
    created = await seed_users(db, config)
    if created:
        log.info("seeded sample users: %s", ", ".join(created))
    keys = KeyRing(config)
    hub = EventHub(db, config)
    await hub.init()
    saved = await db.settings.find_one({"_id": "lab"})
    if saved:
        store.settings.update({k: v for k, v in saved.items() if k != "_id"})
    set_runtime(Runtime(cfg=config, db=db, keys=keys, hub=hub, mem=store))
    log.info("issuer %s · MCP endpoint %s · Google sign-in %s", config.issuer, config.mcp_resource,
             "on" if config.google_enabled else "off")

    async def sweeper():
        while True:
            await asyncio.sleep(60)
            store.sweep()

    tasks = [asyncio.create_task(sweeper()), asyncio.create_task(refresh_openai_ranges())]
    try:
        yield
    finally:
        for task in tasks:
            task.cancel()
        await db.close()


app = FastAPI(title="MCP Auth Lab", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(CaptureMiddleware, hub_getter=lambda: rt().hub, cfg=config)
app.include_router(oauth.router)
app.include_router(google.router)
app.include_router(mcp.router)
app.include_router(api.router)


@app.get("/healthz", include_in_schema=False)
async def healthz():
    return {"ok": True}


# ---------------------------------------------------------------- the built React app

dist = config.frontend_dist
if (dist / "assets").is_dir():
    app.mount("/assets", StaticFiles(directory=dist / "assets"), name="assets")


@app.get("/", include_in_schema=False)
async def index():
    if (dist / "index.html").is_file():
        return FileResponse(dist / "index.html", headers={"Cache-Control": "no-cache"})
    return HTMLResponse("<h1>MCP Auth Lab</h1><p>The frontend is not built yet: <code>cd frontend && npm run build</code></p>")


@app.post("/", include_in_schema=False)
async def not_the_mcp_endpoint(request: Request):
    """A client that was given the bare domain sends its MCP messages here: answer with the real URL, and log it."""
    message: object = None
    try:
        message = json.loads(await request.body() or b"null")
    except ValueError:
        pass
    message = message if isinstance(message, dict) else {}
    app_name, _ = app_names(origin_of(request)["kind"])
    lab(request).update(
        kind="mcp", step="mcp.wrong_url", to="mcp", mcp_method=message.get("method"),
        title=f"POST / · {message.get('method') or 'request'} sent to the wrong URL",
        summary=f"404 · {app_name} was given {config.public_base_url} — the MCP endpoint is {config.mcp_resource}",
        notes=[
            f"{app_name} sent an MCP message to {config.public_base_url}/. Here / only serves this dashboard; "
            f"the MCP endpoint is {config.mcp_resource}.",
            f"Fix: set the app's server URL to {config.mcp_resource}. The resource metadata says the same, "
            "and the access token's aud claim is that URL.",
        ],
    )
    return JSONResponse({"jsonrpc": "2.0", "id": message.get("id"),
                         "error": {"code": -32601, "message": f"Not an MCP endpoint. Use {config.mcp_resource}"}},
                        status_code=404)


@app.get("/{filename}", include_in_schema=False)
async def root_file(filename: str):
    path = (dist / filename).resolve()
    if path.parent == dist.resolve() and path.is_file() and path.name != "index.html":
        return FileResponse(path)
    return JSONResponse({"error": "not_found", "detail": f"/{filename}"}, status_code=404)
