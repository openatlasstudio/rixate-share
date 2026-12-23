"""Look at a running installation: python -m share stats | reports"""
import sys
import time
from datetime import datetime

from . import stats
from .config import Settings
from .db import Store, connect


def show_stats(store: Store) -> None:
    periods = [stats.totals(store, days) for days in (1, 7, 30, None)]
    print(f"{'':16}{'today':>14}{'7 days':>14}{'30 days':>14}{'all':>14}")
    for name in stats.NAMES:
        print(f"{name:16}" + "".join(f"{period[name]:14,}" for period in periods))


def show_reports(store: Store) -> None:
    for row in store.conn.execute("SELECT * FROM reports ORDER BY at DESC"):
        # Anybody can write a report, so do not let it send commands to the terminal.
        reason = "".join(c if c.isprintable() else " " for c in row["reason"])
        print(datetime.fromtimestamp(row["at"]).strftime("%Y-%m-%d %H:%M"), row["send_id"], reason)


def main() -> None:
    commands = {"stats": show_stats, "reports": show_reports}
    command = commands.get(sys.argv[1]) if len(sys.argv) == 2 else None
    if command is None:
        sys.exit(__doc__)
    settings = Settings.from_env()
    if not settings.database.is_file():
        sys.exit(f"There is no database at {settings.database}. Is SHARE_DATA set?")
    conn = connect(settings.database)
    command(Store(conn, settings, int(time.time())))
    conn.close()


if __name__ == "__main__":
    main()
