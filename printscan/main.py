"""FastAPI application factory."""

from __future__ import annotations

import logging
import os
import secrets
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.sessions import SessionMiddleware

from . import __version__
from .config import AppConfig, config_path, load_config
from .database import create_schema, db
from .routers import admin, auth, dashboard, printers, reports, scans, setup, sites
from .web import LoginRequired, render

log = logging.getLogger("printscan")

STATIC_DIR = Path(__file__).parent / "static"
SETUP_EXEMPT_PREFIXES = ("/setup", "/static", "/healthz")
# Set by ``printscan serve`` (unless --no-scheduler) so the portal runs the
# scan schedules in a background thread. Tests and other hosts leave it unset.
SCHEDULER_ENV = "PRINTSCAN_SCHEDULER"


def create_app(config: AppConfig | None = None, *, load_from_disk: bool = True,
               run_scheduler: bool | None = None) -> FastAPI:
    if config is None and load_from_disk:
        config = load_config()
    if run_scheduler is None:
        run_scheduler = os.environ.get(SCHEDULER_ENV) == "1"

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        scheduler = None
        if run_scheduler:
            from .scanner.scheduler import Scheduler

            # Reads the config each time, so it starts working once the setup
            # wizard has installed the app.
            scheduler = Scheduler(lambda: app.state.config.encryption_key
                                  if app.state.config else None)
            scheduler.start()
        app.state.scheduler = scheduler
        yield
        if scheduler is not None:
            scheduler.stop()
        db.dispose()

    app = FastAPI(title="Printer Inventory", version=__version__, lifespan=lifespan,
                  docs_url=None, redoc_url=None, openapi_url=None)
    app.state.config = config

    if config is not None:
        db.configure(config.database_url)
        create_schema(db.engine)
        secret_key = config.secret_key
        app.state.setup_token = None
    else:
        db.dispose()
        # Not installed yet. The session key generated here is the one the
        # wizard saves, so the browser session survives the install.
        secret_key = secrets.token_urlsafe(48)
        app.state.pending_secret_key = secret_key
        app.state.setup_token = secrets.token_hex(4).upper()
        log.warning(
            "Printer Inventory is not set up yet. Open /setup in a browser and enter "
            "setup code %s (config will be written to %s).",
            app.state.setup_token,
            config_path(),
        )
        print(f"\n  Setup code: {app.state.setup_token}  (open /setup in your browser)\n",
              flush=True)

    @app.middleware("http")
    async def setup_guard(request: Request, call_next):
        if not db.ready and not request.url.path.startswith(SETUP_EXEMPT_PREFIXES):
            return RedirectResponse("/setup", status_code=303)
        return await call_next(request)

    # Added after setup_guard so it runs first and the session is available.
    app.add_middleware(SessionMiddleware, secret_key=secret_key,
                       session_cookie="printscan_session", same_site="lax",
                       max_age=12 * 60 * 60)

    @app.exception_handler(LoginRequired)
    async def _login_required(request: Request, exc: LoginRequired):
        return RedirectResponse(f"/login?next={exc.next_url}", status_code=303)

    @app.exception_handler(StarletteHTTPException)
    async def _http_error(request: Request, exc: StarletteHTTPException):
        if exc.status_code in (403, 404, 400):
            titles = {403: "Not allowed", 404: "Not found", 400: "Bad request"}
            return render(request, "error.html", status_code=exc.status_code,
                          title=titles[exc.status_code], detail=exc.detail)
        return HTMLResponse(str(exc.detail), status_code=exc.status_code)

    @app.get("/healthz", include_in_schema=False)
    def healthz():
        return {"status": "ok", "configured": db.ready, "version": __version__}

    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    app.include_router(setup.router)
    app.include_router(auth.router)
    app.include_router(dashboard.router)
    app.include_router(scans.router)
    app.include_router(printers.router)
    app.include_router(sites.router)
    app.include_router(reports.router)
    app.include_router(admin.router)
    return app
