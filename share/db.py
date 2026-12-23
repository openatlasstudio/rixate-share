"""The SQLite database: tokens, sizes and times. Files are stored next to it, see sends.py."""
import shutil
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from .config import MIN_FREE, Settings

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS texts (
    id TEXT PRIMARY KEY,
    ciphertext TEXT NOT NULL,
    has_password INTEGER NOT NULL,
    check_hash TEXT NOT NULL,
    delete_hash TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    opens_left INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS texts_expires ON texts(expires_at);
CREATE TABLE IF NOT EXISTS sends (
    id TEXT PRIMARY KEY,
    state TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    last_chunk_at INTEGER,
    keep INTEGER NOT NULL,
    max_opens INTEGER NOT NULL,
    size INTEGER NOT NULL,
    arrived INTEGER NOT NULL DEFAULT 0,
    files TEXT NOT NULL,
    manifest TEXT NOT NULL,
    salt TEXT,
    check_hash TEXT NOT NULL,
    upload_hash TEXT NOT NULL,
    status_hash TEXT NOT NULL,
    sender TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS sends_state ON sends(state, expires_at);
CREATE INDEX IF NOT EXISTS sends_sender ON sends(sender, created_at);
CREATE TABLE IF NOT EXISTS openings (
    token_hash TEXT PRIMARY KEY,
    send_id TEXT NOT NULL REFERENCES sends(id) ON DELETE CASCADE,
    opened_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    done_at INTEGER
);
CREATE INDEX IF NOT EXISTS openings_send ON openings(send_id);
CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY,
    send_id TEXT NOT NULL,
    reason TEXT NOT NULL,
    at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS hits (
    key TEXT NOT NULL,
    at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS hits_key ON hits(key, at);
CREATE TABLE IF NOT EXISTS counters (
    day TEXT NOT NULL,
    name TEXT NOT NULL,
    n INTEGER NOT NULL,
    PRIMARY KEY (day, name)
);
"""


@dataclass(frozen=True)
class Store:
    """What one request works with. `now` is fixed, so every check in a request uses the same time."""
    conn: sqlite3.Connection
    settings: Settings
    now: int

    @property
    def files(self) -> Path:
        return self.settings.files

    def has_room(self, size: int) -> bool:
        return free_space(self.files) - size >= MIN_FREE


def free_space(folder: Path) -> int:
    return shutil.disk_usage(folder).free


def connect(path: Path) -> sqlite3.Connection:
    # A request may move between worker threads, but only one thread uses the connection at a time.
    conn = sqlite3.connect(path, timeout=30, isolation_level=None, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA secure_delete=ON")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def create(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = connect(path)
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript(SCHEMA)
    finally:
        conn.close()


@contextmanager
def transaction(conn: sqlite3.Connection):
    """Takes the write lock at the start, so a check and the change that depends on it cannot be split."""
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield conn
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    conn.execute("COMMIT")
