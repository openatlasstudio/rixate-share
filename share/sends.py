"""File sends: encrypted chunks on disk, one row per send and one row per time the link was opened.

    uploading -> ready -> downloaded | deleted | reported | expired

A send stays `ready` while its link can be opened or somebody is still downloading.
"""
import base64
import binascii
import json
import logging
import re
import secrets
import shutil
from pathlib import Path

from . import stats, tokens
from .db import Store, transaction
from .errors import Refused
from .texts import KEEP, OPENS

log = logging.getLogger(__name__)

HOUR = 3600
DAY = 24 * HOUR

CHUNK = 8 * 1024 * 1024         # bytes of a file per chunk
TAG = 16                        # AES-GCM adds this to every chunk
MAX_FILES = 20
MAX_MANIFEST = 64 * 1024
MAX_REASON = 500

UPLOAD_TIME = 12 * HOUR
UPLOAD_IDLE = 15 * 60           # an upload without a new chunk for this long is over
DOWNLOAD_TIME = 12 * HOUR       # after opening the link
KEEP_ROW = 7 * DAY              # the status page works this long after a send was closed
KEEP_SENDER = 25 * HOUR         # the daily limit looks back 24 hours
KEEP_REPORT = 90 * DAY

LIVE = "('uploading', 'ready')"
SALT = re.compile(r"[A-Za-z0-9_-]{22}")


# Starting

def start(store: Store, body: dict, sender: str) -> dict:
    keep, opens, salt = body.get("ttl"), body.get("opens", 1), body.get("pw_salt")
    if not isinstance(keep, str) or keep not in KEEP:
        raise Refused("invalid_ttl")
    if type(opens) is not int or opens not in OPENS:
        raise Refused("invalid_opens")
    if not isinstance(body.get("has_password"), bool):
        raise Refused("invalid_password")
    if not body["has_password"]:
        salt = None
    elif not isinstance(salt, str) or not SALT.fullmatch(salt):
        raise Refused("invalid_salt")
    check_hash = tokens.check_hash(body.get("check"))
    if check_hash is None:
        raise Refused("invalid_check")
    if not _is_manifest(body.get("manifest")):
        raise Refused("invalid_manifest")
    files = _read_files(body.get("files"), store.settings.max_send)
    size = sum(f["cipher_size"] for f in files)
    if KEEP[keep] > DAY and plain_size(files) > store.settings.big_send:
        raise Refused("ttl_big")

    send_id, upload_token, status_token = tokens.new_id(), tokens.new_token(), tokens.new_token()
    with transaction(store.conn) as db:
        _check_day(store, sender, plain_size(files))
        _check_room(store, size)
        if not store.has_room(size):
            raise Refused("full", 507)
        db.execute(
            "INSERT INTO sends(id, state, created_at, expires_at, keep, max_opens, size, files, manifest, salt, "
            "check_hash, upload_hash, status_hash, sender) VALUES (?, 'uploading', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (send_id, store.now, store.now + UPLOAD_TIME, KEEP[keep], opens, size, json.dumps(files), body["manifest"],
             salt, check_hash, tokens.digest(upload_token), tokens.digest(status_token), sender))
        stats.add(store, "send_started")
        (store.files / send_id).mkdir()
    return {"sid": send_id, "upload_token": upload_token, "status_token": status_token}


def _is_manifest(value) -> bool:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        return False
    try:
        return len(base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))) <= MAX_MANIFEST
    except binascii.Error:
        return False


def _read_files(files, max_send: int) -> list[dict]:
    if not isinstance(files, list) or not 1 <= len(files) <= MAX_FILES:
        raise Refused("invalid_files")
    result = []
    for file in files:
        chunks, size = (file.get("chunks"), file.get("cipher_size")) if isinstance(file, dict) else (None, None)
        if type(chunks) is not int or type(size) is not int or chunks < 1:
            raise Refused("invalid_files")
        # Every chunk is full except the last. Only an empty file has an empty chunk.
        plain = size - TAG * chunks
        if plain < 0 or chunks != max(1, -(-plain // CHUNK)):
            raise Refused("invalid_files")
        result.append({"chunks": chunks, "cipher_size": size})
    if plain_size(result) > max_send:
        raise Refused("too_big", 413)
    return result


def _check_day(store: Store, sender: str, size: int) -> None:
    # A send that was cancelled before its first chunk does not count.
    earlier = store.conn.execute(
        f"SELECT files FROM sends WHERE sender = ? AND created_at > ? AND (state IN {LIVE} OR last_chunk_at IS NOT NULL)",
        (sender, store.now - DAY)).fetchall()
    if len(earlier) >= store.settings.day_sends:
        raise Refused("limit_sends", 429)
    if sum(plain_size(json.loads(row["files"])) for row in earlier) + size > store.settings.day_bytes:
        raise Refused("limit_bytes", 429)


def _check_room(store: Store, size: int) -> None:
    """Refuse `size` more bytes when they do not fit in the capacity.

    An upload only counts for what has arrived. If it counted in full, a few visitors could keep everybody out by
    starting large uploads and never finishing them.
    """
    stored = store.conn.execute(f"SELECT COALESCE(SUM(arrived), 0) FROM sends WHERE state IN {LIVE}").fetchone()[0]
    if stored + size > store.settings.capacity:
        raise Refused("full", 507)


def plain_size(files: list[dict]) -> int:
    return sum(f["cipher_size"] - TAG * f["chunks"] for f in files)


def chunk_size(file: dict, j: int) -> int:
    full = CHUNK + TAG
    return full if j < file["chunks"] - 1 else file["cipher_size"] - full * j


# Uploading

def _find(store: Store, send_id: str):
    row = store.conn.execute("SELECT * FROM sends WHERE id = ?", (send_id,)).fetchone()
    if row is None:
        raise Refused("not_found", 404)
    return row


def _uploading(store: Store, send_id: str, token):
    row = _find(store, send_id)
    if not tokens.matches(token, row["upload_hash"]):
        raise Refused("bad_token", 403)
    seen = row["last_chunk_at"] or row["created_at"]
    if row["state"] != "uploading" or row["expires_at"] <= store.now or seen <= store.now - UPLOAD_IDLE:
        raise Refused("gone", 404)
    return row


def _file(row, i: int, j: int) -> dict:
    files = json.loads(row["files"])
    if not 0 <= i < len(files) or not 0 <= j < files[i]["chunks"]:
        raise Refused("not_found", 404)
    return files[i]


def expect_chunk(store: Store, send_id: str, token, i: int, j: int) -> int:
    """The exact size chunk j of file i must have."""
    size = chunk_size(_file(_uploading(store, send_id, token), i, j), j)
    if not store.has_room(size):
        raise Refused("full", 507)
    return size


def part_file(store: Store, send_id: str, i: int, j: int) -> Path:
    """Where chunk j of file i is written while it comes in."""
    return store.files / send_id / f"{i}_{j}.{secrets.token_hex(4)}.part"


def add_chunk(store: Store, send_id: str, i: int, j: int, part: Path) -> None:
    """Make a chunk that has arrived completely part of the send."""
    target = store.files / send_id / f"{i}_{j}"
    with transaction(store.conn) as db:
        size = 0 if target.exists() else part.stat().st_size
        _check_room(store, size)
        found = db.execute("UPDATE sends SET last_chunk_at = ?, arrived = arrived + ? "
                           "WHERE id = ? AND state = 'uploading'", (store.now, size, send_id)).rowcount
        if not found:
            raise Refused("gone", 404)
        part.replace(target)


def finish(store: Store, send_id: str, token) -> dict:
    row = _find(store, send_id)
    if row["state"] == "ready" and tokens.matches(token, row["upload_hash"]):
        return {"ok": True, "expires_at": row["expires_at"]}        # the first answer got lost
    row = _uploading(store, send_id, token)
    missing = [[i, j] for i, file in enumerate(json.loads(row["files"])) for j in range(file["chunks"])
               if _size_of(store.files / send_id / f"{i}_{j}") != chunk_size(file, j)]
    if missing:
        raise Refused("incomplete", 409, missing=missing[:20])
    expires_at = store.now + row["keep"]
    with transaction(store.conn) as db:
        done = db.execute("UPDATE sends SET state = 'ready', expires_at = ? WHERE id = ? AND state = 'uploading'",
                          (expires_at, send_id)).rowcount
        if done:
            stats.add(store, "send_finished")
            stats.add(store, "bytes", row["size"])
    if not done:
        raise Refused("gone", 404)
    return {"ok": True, "expires_at": expires_at}


def _size_of(path: Path) -> int | None:
    try:
        return path.stat().st_size
    except FileNotFoundError:
        return None


# Opening

def _openings(store: Store, send_id: str):
    return store.conn.execute("SELECT * FROM openings WHERE send_id = ? ORDER BY opened_at", (send_id,)).fetchall()


def _can_open(store: Store, row, openings) -> bool:
    return row["state"] == "ready" and row["expires_at"] > store.now and len(openings) < row["max_opens"]


def _is_running(store: Store, opening) -> bool:
    return opening["done_at"] is None and opening["expires_at"] > store.now


def describe(store: Store, send_id: str) -> dict | None:
    """What the page needs before the visitor opens the send. Looking does not use up the link.

    The page is also shown while somebody is downloading, because that may be a reload by the same visitor.
    """
    row = store.conn.execute("SELECT * FROM sends WHERE id = ? AND state = 'ready'", (send_id,)).fetchone()
    if row is None:
        return None
    openings = _openings(store, send_id)
    if not _can_open(store, row, openings) and not any(_is_running(store, o) for o in openings):
        return None
    return {"last": row["max_opens"] - len(openings) <= 1}


def _check_key(row, check) -> None:
    if not tokens.matches(check, row["check_hash"]):
        raise Refused("wrong_key", 409)


def open_send(store: Store, send_id: str, check, token) -> dict:
    """Use the link once. A link with a damaged key is refused and does not count.

    The browser makes the download token. When the answer got lost, it can ask again with the same token.
    """
    if not tokens.is_id(token):
        raise Refused("invalid_token")
    with transaction(store.conn) as db:
        row = db.execute("SELECT * FROM sends WHERE id = ?", (send_id,)).fetchone()
        if row is None or row["state"] != "ready":
            raise Refused("gone", 404)
        openings = _openings(store, send_id)
        known = any(o["token_hash"] == tokens.digest(token) and _is_running(store, o) for o in openings)
        if not known and not _can_open(store, row, openings):
            raise Refused("gone", 404)
        _check_key(row, check)
        if not known:
            added = db.execute("INSERT OR IGNORE INTO openings VALUES (?, ?, ?, ?, NULL)",
                               (tokens.digest(token), send_id, store.now, store.now + DOWNLOAD_TIME)).rowcount
            if not added:               # a token of an earlier visit
                raise Refused("gone", 404)
            stats.add(store, "send_opened")
    return {"manifest": row["manifest"], "files": json.loads(row["files"]), "has_password": row["salt"] is not None,
            "pw_salt": row["salt"]}


def _opening(store: Store, send_id: str, token):
    if not isinstance(token, str) or len(token) > 200:
        raise Refused("bad_token", 403)
    opening = store.conn.execute("SELECT * FROM openings WHERE token_hash = ? AND send_id = ?",
                                 (tokens.digest(token), send_id)).fetchone()
    if opening is None:
        raise Refused("bad_token", 403)
    return opening


def chunk_for_download(store: Store, send_id: str, token, i: int, j: int) -> Path:
    row = _find(store, send_id)
    opening = _opening(store, send_id, token)
    _file(row, i, j)
    path = store.files / send_id / f"{i}_{j}"
    if row["state"] != "ready" or not _is_running(store, opening) or not path.is_file():
        raise Refused("gone", 404)
    return path


def done(store: Store, send_id: str, token) -> dict:
    """A download is complete. The files go when the link is used up and nobody else is downloading."""
    with transaction(store.conn) as db:
        row = _find(store, send_id)
        opening = _opening(store, send_id, token)
        if opening["done_at"] is not None:
            return {"ok": True, "deleted": row["state"] != "ready"}     # the first answer got lost
        if row["state"] != "ready" or not _is_running(store, opening):
            raise Refused("gone", 404)
        db.execute("UPDATE openings SET done_at = ? WHERE token_hash = ?", (store.now, opening["token_hash"]))
        stats.add(store, "send_downloaded")
        openings = _openings(store, send_id)
        over = not _can_open(store, row, openings) and not any(_is_running(store, o) for o in openings)
        if over:
            _close(store, send_id, "downloaded")
    if over:
        _remove(store.files / send_id)
    return {"ok": True, "deleted": over}


# Status, deleting and reporting

def status(store: Store, send_id: str, token) -> dict:
    row = _find(store, send_id)
    if not tokens.matches(token, row["status_hash"]):
        raise Refused("bad_token", 403)
    openings = _openings(store, send_id)
    state = row["state"]
    if state == "uploading" and row["expires_at"] <= store.now:
        state = "expired"
    elif state == "ready" and not _can_open(store, row, openings):
        state = "opened" if any(_is_running(store, o) for o in openings) else "expired"
    elif state == "reported":
        state = "deleted"               # the sender does not learn that the receiver reported them
    expires_at = min(row["expires_at"], store.now) if state == "expired" else row["expires_at"]
    files = json.loads(row["files"])
    finished = [o["done_at"] for o in openings if o["done_at"] is not None]
    return {
        "state": state,
        "created_at": row["created_at"],
        "expires_at": None if state == "uploading" else expires_at,
        "opened_at": openings[0]["opened_at"] if openings else None,
        "last_opened_at": openings[-1]["opened_at"] if openings else None,
        "done_at": max(finished) if finished else None,
        "opens": len(openings),
        "max_opens": row["max_opens"],
        "files": len(files),
        "total_size": plain_size(files),
    }


def delete(store: Store, send_id: str, token) -> dict:
    with transaction(store.conn):
        row = _find(store, send_id)
        if not tokens.matches(token, row["status_hash"]):
            raise Refused("bad_token", 403)
        if row["state"] not in ("uploading", "ready"):
            if row["state"] in ("deleted", "reported"):
                return {"deleted": True}
            raise Refused("gone", 409)
        _close(store, send_id, "deleted")
        stats.add(store, "send_deleted")
    _remove(store.files / send_id)
    return {"deleted": True}


def report(store: Store, send_id: str, check, reason) -> dict:
    """Somebody who received the link reports it. The files are deleted at once.

    The id alone is not enough, because it can show up in the logs of a proxy.
    """
    if not isinstance(reason, str) or not reason.strip() or len(reason) > MAX_REASON:
        raise Refused("invalid_reason")
    with transaction(store.conn) as db:
        row = _find(store, send_id)
        if row["state"] not in ("uploading", "ready"):
            raise Refused("gone", 404)
        _check_key(row, check)
        _close(store, send_id, "reported")
        db.execute("INSERT INTO reports(send_id, reason, at) VALUES (?, ?, ?)",
                   (send_id, reason.strip(), store.now))
        stats.add(store, "send_reported")
    _remove(store.files / send_id)
    return {"ok": True}


def _close(store: Store, send_id: str, state: str) -> None:
    """Keep only what the status page shows."""
    store.conn.execute("UPDATE sends SET state = ?, expires_at = MIN(expires_at, ?), manifest = '', salt = NULL, "
                       "check_hash = '', upload_hash = '' WHERE id = ?", (state, store.now, send_id))


# Cleaning up

def purge(store: Store) -> None:
    now = store.now
    with transaction(store.conn) as db:
        over = db.execute(
            "SELECT id FROM sends WHERE state = 'uploading' AND "
            "(expires_at <= :now OR COALESCE(last_chunk_at, created_at) <= :idle) "
            "UNION ALL "
            "SELECT id FROM sends WHERE state = 'ready' "
            "AND (expires_at <= :now OR max_opens <= (SELECT COUNT(*) FROM openings WHERE send_id = sends.id)) "
            "AND NOT EXISTS (SELECT 1 FROM openings WHERE send_id = sends.id AND done_at IS NULL AND expires_at > :now)",
            {"now": now, "idle": now - UPLOAD_IDLE}).fetchall()
        for row in over:
            _close(store, row["id"], "expired")
        db.execute(f"DELETE FROM sends WHERE state NOT IN {LIVE} AND expires_at <= ?", (now - KEEP_ROW,))
        db.execute("UPDATE sends SET sender = '' WHERE sender != '' AND created_at <= ?", (now - KEEP_SENDER,))
        db.execute("DELETE FROM reports WHERE at <= ?", (now - KEEP_REPORT,))
    _sweep(store)


def _sweep(store: Store) -> None:
    """Remove the files of closed sends, also when an earlier attempt failed."""
    folders = [f for f in store.files.iterdir() if tokens.is_id(f.name) and f.is_dir() and not f.is_symlink()]
    states = dict(map(tuple, store.conn.execute("SELECT id, state FROM sends")))
    for folder in folders:
        state = states.get(folder.name)
        if state in ("uploading", "ready"):
            continue
        # Without a row the database may be a restored copy. Leave time to notice that.
        if state is None and _modified(folder) > store.now - 8 * DAY:
            continue
        _remove(folder)


def _modified(folder: Path) -> float:
    try:
        return folder.stat().st_mtime
    except FileNotFoundError:
        return 0


def _remove(folder: Path) -> None:
    try:
        shutil.rmtree(folder)
    except FileNotFoundError:
        pass
    except OSError as error:
        log.warning("could not remove %s, will try again: %s", folder.name, error)
