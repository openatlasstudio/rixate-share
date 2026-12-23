"""Daily totals. Numbers only: no ids, addresses or sizes of single sends."""
from datetime import datetime, timedelta, timezone

from .db import Store

NAMES = ("text_created", "text_opened", "send_started", "send_finished", "send_opened", "send_downloaded",
         "send_deleted", "send_reported", "bytes")


def _day(now: int) -> datetime:
    return datetime.fromtimestamp(now, timezone.utc)


def add(store: Store, name: str, n: int = 1) -> None:
    store.conn.execute("INSERT INTO counters VALUES (?, ?, ?) ON CONFLICT(day, name) DO UPDATE SET n = n + excluded.n",
                       (_day(store.now).date().isoformat(), name, n))


def totals(store: Store, days: int | None = None) -> dict[str, int]:
    first = (_day(store.now) - timedelta(days=days - 1)).date().isoformat() if days else ""
    rows = store.conn.execute("SELECT name, SUM(n) FROM counters WHERE day >= ? GROUP BY name", (first,))
    return dict.fromkeys(NAMES, 0) | dict(map(tuple, rows))
