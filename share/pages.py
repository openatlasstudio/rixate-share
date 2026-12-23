"""The HTML pages, in English and (under /nl) in Dutch."""
import hashlib
import json
import re
from pathlib import Path

from fastapi import APIRouter, Depends, Request
from fastapi.responses import FileResponse, RedirectResponse
from jinja2 import ChoiceLoader, Environment, FileSystemLoader, select_autoescape
from starlette.responses import HTMLResponse

from . import sends, texts
from .api import PRIVATE, get_store
from .config import GIB, Settings
from .db import Store

HERE = Path(__file__).parent
STATIC = HERE / "static"
HOME = {"en": "/", "nl": "/nl/"}
LANGUAGE_COOKIE = "rx_lang"
SCRIPT_WORDS = ("form", "upload", "ready", "send", "status", "open", "files", "report", "errors", "units")
BOT = re.compile(r"bot|crawl|spider|slurp|preview|facebookexternalhit|embedly|whatsapp|telegram|discord", re.I)


class Pages:
    def __init__(self, settings: Settings):
        self.settings = settings
        folders = [HERE / "templates"]
        if settings.site:
            folders.insert(0, settings.site / "templates")
        self.env = Environment(loader=ChoiceLoader([FileSystemLoader(f) for f in folders]),
                               autoescape=select_autoescape(["html"]), trim_blocks=True, lstrip_blocks=True)
        self.version = _version(STATIC, settings.site)
        self.words = {lang: self._words(lang) for lang in HOME}
        self.env.globals.update(
            settings=settings, static=f"/share/static/{self.version}", site_static=f"/share/site/{self.version}",
            limits={"files": sends.MAX_FILES, "send": settings.max_send, "big": settings.big_send,
                    "text": texts.MAX_LENGTH, "reason": sends.MAX_REASON},
            keep=list(texts.KEEP), opens=texts.OPENS)

    def _words(self, lang: str) -> dict:
        words = json.loads((HERE / "locales" / f"{lang}.json").read_text("utf-8"))
        extra = self.settings.site / "locales" / f"{lang}.json" if self.settings.site else None
        if extra and extra.is_file():
            words = _merge(words, json.loads(extra.read_text("utf-8")))
        s = self.settings
        return _fill(words, {"app": s.name, "max_send": f"{s.max_send // GIB} GB", "max_files": sends.MAX_FILES,
                             "day_sends": s.day_sends, "day_size": f"{s.day_bytes // GIB} GB",
                             "big_send": f"{s.big_send // GIB} GB"})

    def render(self, template: str, lang: str, path: str, status: int = 200, headers=None, **values) -> HTMLResponse:
        words = self.words[lang]
        html = self.env.get_template(template).render(
            t=words, script_words={key: words[key] for key in SCRIPT_WORDS}, lang=lang, home=HOME[lang],
            base="/nl/share" if lang == "nl" else "/share", other=_other_language(lang, path), **values)
        return HTMLResponse(html, status, headers=headers)


def _version(*folders: Path | None) -> str:
    digest = hashlib.sha256()
    for folder in filter(None, folders):
        for file in sorted(p for p in folder.rglob("*") if p.is_file()):
            digest.update(file.read_bytes())
    return digest.hexdigest()[:12]


def _merge(words: dict, extra: dict) -> dict:
    result = dict(words)
    for key, value in extra.items():
        old = result.get(key)
        if isinstance(old, dict) and isinstance(value, dict):
            result[key] = _merge(old, value)
        elif isinstance(old, list) and isinstance(value, list):
            result[key] = old + value
        else:
            result[key] = value
    return result


def _fill(value, numbers: dict):
    """Put the settings into the texts. Other names in braces are left for the scripts."""
    if isinstance(value, dict):
        return {key: _fill(item, numbers) for key, item in value.items()}
    if isinstance(value, list):
        return [_fill(item, numbers) for item in value]
    if isinstance(value, str):
        return re.sub(r"\{(\w+)\}", lambda m: str(numbers.get(m[1], m[0])), value)
    return value


def _other_language(lang: str, path: str) -> str:
    return (path.removeprefix("/nl") or "/") if lang == "nl" else "/nl" + path


def _wants_dutch(request: Request) -> bool:
    if BOT.search(request.headers.get("user-agent", "")):
        return False
    chosen = request.cookies.get(LANGUAGE_COOKIE)
    if chosen in HOME:
        return chosen == "nl"
    return _first_language(request.headers.get("accept-language", "")) == "nl"


def _first_language(header: str) -> str:
    best, best_q = "", 0.0
    for item in header.split(","):
        tag, _, q = item.partition(";q=")
        try:
            weight = float(q) if q else 1.0
        except ValueError:
            continue
        if weight > best_q:
            best, best_q = tag.strip().lower().split("-")[0], weight
    return best


router = APIRouter()


def page(path: str):
    return router.api_route(path, methods=["GET", "HEAD"])


def _pages(request: Request) -> Pages:
    return request.app.state.pages


def _language(request: Request) -> str:
    return "nl" if request.url.path.startswith("/nl/") else "en"


def _query(request: Request) -> str:
    return f"?{request.url.query}" if request.url.query else ""


@page("/")
def front(request: Request):
    vary = {"Vary": "Accept-Language, Cookie"}
    if _wants_dutch(request):
        return RedirectResponse("/nl/" + _query(request), 302, headers=vary | {"Cache-Control": "no-cache"})
    return _pages(request).render("home.html", "en", "/", headers=vary)


@page("/nl")
def front_without_slash():
    return RedirectResponse("/nl/", 308)


@page("/share/")
@page("/nl/share/")
def home_with_slash(request: Request):
    return RedirectResponse(request.url.path.rstrip("/") + _query(request), 308)


@page("/nl/")
@page("/share")
@page("/nl/share")
def home(request: Request):
    lang = _language(request)
    return _pages(request).render("home.html", lang, HOME[lang])


@page("/share/s/{text_id}")
@page("/nl/share/s/{text_id}")
def text(request: Request, text_id: str, store: Store = Depends(get_store)):
    return _link_page(request, "text.html", text_id, texts.describe(store, text_id))


@page("/share/f/{send_id}")
@page("/nl/share/f/{send_id}")
def files(request: Request, send_id: str, store: Store = Depends(get_store)):
    return _link_page(request, "files.html", send_id, sends.describe(store, send_id))


def _link_page(request: Request, template: str, link_id: str, found: dict | None) -> HTMLResponse:
    if found is None:
        template = "gone.html"
    return _pages(request).render(template, _language(request), request.url.path, 200 if found else 404, PRIVATE,
                                  id=link_id, found=found)


@page("/share/status/{send_id}")
@page("/nl/share/status/{send_id}")
def status(request: Request, send_id: str):
    return _pages(request).render("status.html", _language(request), request.url.path, headers=PRIVATE, id=send_id)


@router.get("/share/dl-sw.js")
def service_worker():
    # Not under /share/static: a service worker only controls pages below its own address.
    return FileResponse(STATIC / "js" / "sw.js", media_type="text/javascript", headers={"Cache-Control": "no-cache"})


@router.get("/share/healthz")
def health(store: Store = Depends(get_store)):
    store.conn.execute("SELECT COUNT(*) FROM meta").fetchone()
    return {"ok": True}
