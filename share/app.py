import asyncio
import logging
import mimetypes
import time
from collections import Counter
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from starlette.staticfiles import StaticFiles

from . import api, db, limits, pages, sends, texts
from .api import PRIVATE
from .config import Settings
from .errors import Refused

log = logging.getLogger(__name__)

PURGE_EVERY = 5 * 60

PAGE_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; "
                               "img-src 'self' data:; connect-src 'self'; worker-src 'self'; frame-src 'self'; "
                               "manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    "Cache-Control": "no-cache",
}

# Small container images have no list of file types.
mimetypes.add_type("font/woff2", ".woff2")
mimetypes.add_type("text/javascript", ".js")


def purge(settings: Settings, now: int) -> None:
    conn = db.connect(settings.database)
    try:
        store = db.Store(conn, settings, now)
        sends.purge(store)
        texts.purge(store)
        limits.purge(store)
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")     # the log can still hold rows that were deleted
    finally:
        conn.close()


async def _purge_forever(app: FastAPI) -> None:
    while True:
        try:
            await asyncio.to_thread(purge, app.state.settings, app.state.clock())
        except Exception:
            log.exception("cleaning up failed")
        await asyncio.sleep(PURGE_EVERY)


@asynccontextmanager
async def _lifespan(app: FastAPI):
    task = asyncio.create_task(_purge_forever(app))
    yield
    task.cancel()


def create_app(settings: Settings | None = None, clock=lambda: int(time.time())) -> FastAPI:
    settings = settings or Settings.from_env()
    settings.files.mkdir(parents=True, exist_ok=True)
    db.create(settings.database)

    app = FastAPI(openapi_url=None, lifespan=_lifespan, redirect_slashes=False)
    app.state.settings = settings
    app.state.clock = clock
    app.state.coming_in = Counter()     # chunks that are being uploaded, per send
    app.state.pages = pages.Pages(settings)
    app.add_exception_handler(Refused, api.refused)
    app.include_router(api.router)
    app.include_router(pages.router)
    app.mount("/share/static/{version}", StaticFiles(directory=pages.STATIC))
    if settings.site and (settings.site / "static").is_dir():
        app.mount("/share/site/{version}", StaticFiles(directory=settings.site / "static"))

    version = app.state.pages.version
    static_paths = (f"/share/static/{version}/", f"/share/site/{version}/")

    @app.middleware("http")
    async def headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        path = request.url.path
        if path.startswith("/share/api"):
            response.headers.update(PRIVATE)
        elif path.startswith(static_paths) and response.status_code == 200:
            response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
        elif response.headers.get("content-type", "").startswith("text/html"):
            for name, value in PAGE_HEADERS.items():
                response.headers.setdefault(name, value)
        return response

    return app
