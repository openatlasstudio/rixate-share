"""Passwords and short texts: a row of ciphertext that disappears when its link has been used up."""
import re

from . import stats, tokens
from .db import Store, transaction
from .errors import Refused

KEEP = {"1h": 3600, "24h": 86400, "7d": 7 * 86400}
OPENS = (1, 5, 20)
MAX_LENGTH = 10_000             # characters in the text box
MAX_CIPHERTEXT = 60_000         # the same text as base64url, when every character takes four bytes
CIPHERTEXT = re.compile(r"[A-Za-z0-9_-]+")


def create(store: Store, ciphertext, keep, has_password, check, opens) -> dict:
    if not isinstance(ciphertext, str) or len(ciphertext) > MAX_CIPHERTEXT or not CIPHERTEXT.fullmatch(ciphertext):
        raise Refused("invalid_ciphertext")
    if not isinstance(keep, str) or keep not in KEEP:
        raise Refused("invalid_ttl")
    if type(opens) is not int or opens not in OPENS:
        raise Refused("invalid_opens")
    check_hash = tokens.check_hash(check)
    if check_hash is None:
        raise Refused("invalid_check")
    if not store.has_room(len(ciphertext)):
        raise Refused("full", 507)
    text_id, delete_token = tokens.new_id(), tokens.new_token()
    expires_at = store.now + KEEP[keep]
    with transaction(store.conn) as db:
        db.execute("INSERT INTO texts VALUES (?, ?, ?, ?, ?, ?, ?)",
                   (text_id, ciphertext, bool(has_password), check_hash, tokens.digest(delete_token), expires_at,
                    opens))
        stats.add(store, "text_created")
    return {"id": text_id, "delete": delete_token, "expires_at": expires_at}


def _find(store: Store, text_id):
    row = store.conn.execute("SELECT * FROM texts WHERE id = ? AND expires_at > ?", (text_id, store.now)).fetchone()
    if row is None:
        raise Refused("gone", 404)
    return row


def describe(store: Store, text_id: str) -> dict | None:
    """What the page needs before the visitor opens the text. Looking does not use up the link."""
    try:
        row = _find(store, text_id)
    except Refused:
        return None
    return {"last": row["opens_left"] == 1}


def open_text(store: Store, text_id: str, check) -> dict:
    """Return the ciphertext, and delete it when this was the last time the link works.

    A link with a damaged key is refused and does not count.
    """
    with transaction(store.conn) as db:
        row = _find(store, text_id)
        if not tokens.matches(check, row["check_hash"]):
            raise Refused("wrong_key", 409)
        if row["opens_left"] > 1:
            db.execute("UPDATE texts SET opens_left = opens_left - 1 WHERE id = ?", (text_id,))
        else:
            db.execute("DELETE FROM texts WHERE id = ?", (text_id,))
        stats.add(store, "text_opened")
    return {"ct": row["ciphertext"], "pw": bool(row["has_password"]), "left": row["opens_left"] - 1}


def delete(store: Store, text_id: str, token) -> dict:
    with transaction(store.conn) as db:
        row = _find(store, text_id)
        if not tokens.matches(token, row["delete_hash"]):
            raise Refused("bad_token", 403)
        db.execute("DELETE FROM texts WHERE id = ?", (text_id,))
    return {"deleted": True}


def purge(store: Store) -> None:
    store.conn.execute("DELETE FROM texts WHERE expires_at <= ?", (store.now,))
