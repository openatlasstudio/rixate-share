"""The JSON API that the pages use. All of it handles ciphertext only."""
import asyncio
import json
from dataclasses import replace
from pathlib import Path

from fastapi import APIRouter, Depends, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, JSONResponse
from starlette.requests import ClientDisconnect

from . import limits, sends, texts
from .db import Store, connect
from .errors import Refused

# Headers of everything that belongs to a single send
PRIVATE = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer", "X-Robots-Tag": "noindex"}
MAX_BODY = 200_000
WRITE_SIZE = 512 * 1024
MAX_PARALLEL = 6                # chunks of one send at a time; the browser sends three

# Requests per visitor in ten minutes
CREATE_LIMIT = 40
OPEN_LIMIT = 60
STATUS_LIMIT = 120
REPORT_LIMIT = 5


def get_store(request: Request):
    settings = request.app.state.settings
    conn = connect(settings.database)
    try:
        yield Store(conn, settings, request.app.state.clock())
    finally:
        conn.close()


def _own_site(request: Request, media_type: str) -> None:
    """Refuse requests that another website makes in the visitor's browser."""
    headers = request.headers
    sent_type = headers.get("content-type", "").split(";")[0].strip().lower()
    origin = headers.get("origin")
    if (sent_type != media_type or headers.get("sec-fetch-site", "").lower() == "cross-site"
            or origin not in (None, request.app.state.settings.origin)):
        raise Refused("bad_request")


async def read_body(request: Request, limit: int):
    """The body in parts, refused as soon as it is larger than `limit`."""
    length = request.headers.get("content-length", "")
    if length.isdigit() and int(length) > limit:
        raise Refused("bad_size", 413)
    size = 0
    try:
        async for part in request.stream():
            size += len(part)
            if size > limit:
                raise Refused("bad_size", 413)
            yield part
    except ClientDisconnect:            # nobody is left to answer, but this keeps it out of the error log
        raise Refused("bad_request") from None


async def json_body(request: Request) -> dict:
    _own_site(request, "application/json")
    try:
        body = json.loads(b"".join([part async for part in read_body(request, MAX_BODY)]))
        json.dumps(body, ensure_ascii=False).encode()       # fails on half a character, such as "\ud800"
    except (ValueError, RecursionError):
        raise Refused("bad_request") from None
    if not isinstance(body, dict):
        raise Refused("bad_request")
    return body


def _visitor(request: Request, store: Store) -> str:
    return limits.visitor(store, request.client.host if request.client else None)


def limited(action: str, limit: int):
    """Count the request for this visitor and pass on who it was."""
    def check(request: Request, body: dict = Depends(json_body), store: Store = Depends(get_store)) -> str:
        who = _visitor(request, store)
        limits.count(store, action, who, limit)
        return who
    return check


def refused(request: Request, error: Refused) -> JSONResponse:
    return JSONResponse({"error": error.code, **error.extra}, error.status)


router = APIRouter(prefix="/share/api", default_response_class=JSONResponse)


# Text

@router.post("", status_code=201, dependencies=[Depends(limited("text", CREATE_LIMIT))])
def create_text(body: dict = Depends(json_body), store: Store = Depends(get_store)):
    return texts.create(store, body.get("ct"), body.get("ttl"), body.get("pw"), body.get("check"), body.get("opens", 1))


@router.post("/{text_id}/open", dependencies=[Depends(limited("open", OPEN_LIMIT))])
def open_text(text_id: str, body: dict = Depends(json_body), store: Store = Depends(get_store)):
    return texts.open_text(store, text_id, body.get("check"))


@router.post("/{text_id}/delete", dependencies=[Depends(limited("status", STATUS_LIMIT))])
def delete_text(text_id: str, body: dict = Depends(json_body), store: Store = Depends(get_store)):
    return texts.delete(store, text_id, body.get("delete"))


# Files

@router.post("/v2/start", status_code=201)
def start(body: dict = Depends(json_body), store: Store = Depends(get_store),
          who: str = Depends(limited("send", CREATE_LIMIT))):
    return sends.start(store, body, who)


@router.put("/v2/{send_id}/{i}/{j}")
async def put_chunk(request: Request, send_id: str, i: int, j: int, store: Store = Depends(get_store)):
    _own_site(request, "application/octet-stream")
    token = request.headers.get("x-upload-token")
    size = await run_in_threadpool(sends.expect_chunk, store, send_id, token, i, j)
    part = sends.part_file(store, send_id, i, j)
    coming_in = request.app.state.coming_in
    if coming_in[send_id] >= MAX_PARALLEL:
        raise Refused("limited", 429)
    coming_in[send_id] += 1
    try:
        async with asyncio.timeout(sends.UPLOAD_IDLE):
            if await _save_body(request, part, size) != size:
                raise Refused("bad_size")
        # On a slow connection a chunk takes minutes, so look at the clock again.
        store = replace(store, now=request.app.state.clock())
        await run_in_threadpool(sends.add_chunk, store, send_id, i, j, part)
    except (FileNotFoundError, TimeoutError):       # the send was deleted in the meantime, or this took too long
        raise Refused("gone", 404) from None
    finally:
        part.unlink(missing_ok=True)
        coming_in[send_id] -= 1
        if not coming_in[send_id]:
            del coming_in[send_id]
    return {"ok": True}


async def _save_body(request: Request, path: Path, limit: int) -> int:
    waiting = bytearray()
    with path.open("wb") as file:
        async for part in read_body(request, limit):
            waiting += part
            if len(waiting) >= WRITE_SIZE:
                await run_in_threadpool(file.write, waiting)
                waiting = bytearray()
        file.write(waiting)
        return file.tell()


@router.post("/v2/{send_id}/finish")
def finish(send_id: str, body: dict = Depends(json_body), store: Store = Depends(get_store)):
    return sends.finish(store, send_id, body.get("upload_token"))


@router.post("/v2/{send_id}/open", dependencies=[Depends(limited("open", OPEN_LIMIT))])
def open_send(send_id: str, body: dict = Depends(json_body), store: Store = Depends(get_store)):
    return sends.open_send(store, send_id, body.get("check"), body.get("download_token"))


@router.get("/v2/{send_id}/{i}/{j}")
def get_chunk(request: Request, send_id: str, i: int, j: int, store: Store = Depends(get_store, scope="function")):
    path = sends.chunk_for_download(store, send_id, request.headers.get("x-download-token"), i, j)
    return FileResponse(path, media_type="application/octet-stream")


@router.post("/v2/{send_id}/done")
def done(send_id: str, body: dict = Depends(json_body), store: Store = Depends(get_store)):
    return sends.done(store, send_id, body.get("download_token"))


@router.post("/v2/{send_id}/status", dependencies=[Depends(limited("status", STATUS_LIMIT))])
def status(send_id: str, body: dict = Depends(json_body), store: Store = Depends(get_store)):
    return sends.status(store, send_id, body.get("status_token"))


@router.post("/v2/{send_id}/delete", dependencies=[Depends(limited("status", STATUS_LIMIT))])
def delete(send_id: str, body: dict = Depends(json_body), store: Store = Depends(get_store)):
    return sends.delete(store, send_id, body.get("status_token"))


@router.post("/v2/{send_id}/report", dependencies=[Depends(limited("report", REPORT_LIMIT))])
def report(send_id: str, body: dict = Depends(json_body), store: Store = Depends(get_store)):
    return sends.report(store, send_id, body.get("check"), body.get("reason"))
