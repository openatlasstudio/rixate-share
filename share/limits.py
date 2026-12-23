"""Limits per visitor. An address is stored as a keyed hash and only for as long as a limit looks back."""
import hashlib
import hmac
import ipaddress
import secrets

from .db import Store, transaction
from .errors import Refused

WINDOW = 10 * 60


def network(address: str | None) -> str:
    """One visitor: an IPv4 address, or a /64 for IPv6, because a connection usually gets a whole /64."""
    try:
        ip = ipaddress.ip_address(address or "")
    except ValueError:
        return address or "unknown"
    if ip.version == 4:
        return str(ip)
    if ip.ipv4_mapped:
        return str(ip.ipv4_mapped)
    return str(ipaddress.ip_network((ip, 64), strict=False))


def visitor(store: Store, address: str | None) -> str:
    secret = _secret(store)
    return hmac.new(secret.encode(), network(address).encode(), hashlib.sha256).hexdigest()[:32]


def _secret(store: Store) -> str:
    query = "SELECT value FROM meta WHERE key = 'secret'"
    row = store.conn.execute(query).fetchone()
    if row is None:
        store.conn.execute("INSERT OR IGNORE INTO meta VALUES ('secret', ?)", (secrets.token_urlsafe(32),))
        row = store.conn.execute(query).fetchone()
    return row["value"]


def count(store: Store, action: str, who: str, limit: int) -> None:
    """Count one attempt, or refuse it when there were `limit` in the last ten minutes."""
    key = f"{action}:{who}"
    with transaction(store.conn) as db:
        recent = db.execute("SELECT COUNT(*) FROM hits WHERE key = ? AND at > ?",
                            (key, store.now - WINDOW)).fetchone()[0]
        if recent < limit:
            db.execute("INSERT INTO hits VALUES (?, ?)", (key, store.now))
    if recent >= limit:
        raise Refused("limited", 429)


def purge(store: Store) -> None:
    store.conn.execute("DELETE FROM hits WHERE at <= ?", (store.now - WINDOW,))
