"""Settings, read from environment variables. The README lists them."""
import os
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

GIB = 1024 ** 3
MIN_FREE = 5 * GIB              # never fill the disk further than this


@dataclass(frozen=True)
class Settings:
    url: str = "http://localhost:8000"      # public address, without a trailing slash
    data: Path = Path("data")               # database and encrypted files
    name: str = "Rixate Share"
    source_url: str = "https://github.com/openatlasstudio/rixate-share"
    contact: str = ""                       # e-mail address in the footer
    capacity: int = 85 * GIB                # total size of all stored files
    max_send: int = 20 * GIB                # one send
    day_sends: int = 20                     # sends per visitor in 24 hours
    day_bytes: int = 20 * GIB               # and their total size
    big_send: int = 5 * GIB                 # above this size, files are kept for 24 hours at most
    site: Path | None = None                # extra templates, texts and files of one installation

    @property
    def origin(self) -> str:
        parts = urlsplit(self.url)
        return f"{parts.scheme}://{parts.netloc}"

    @property
    def database(self) -> Path:
        return self.data / "share.db"

    @property
    def files(self) -> Path:
        return self.data / "files"

    @classmethod
    def from_env(cls) -> "Settings":
        env = os.environ
        site = env.get("SHARE_SITE")
        return cls(
            url=env.get("SHARE_URL", cls.url).rstrip("/"),
            data=Path(env.get("SHARE_DATA", cls.data)),
            name=env.get("SHARE_NAME", cls.name),
            source_url=env.get("SHARE_SOURCE_URL", cls.source_url),
            contact=env.get("SHARE_CONTACT", cls.contact),
            capacity=int(env.get("SHARE_CAPACITY_GB", cls.capacity // GIB)) * GIB,
            max_send=int(env.get("SHARE_MAX_SEND_GB", cls.max_send // GIB)) * GIB,
            day_sends=int(env.get("SHARE_DAY_SENDS", cls.day_sends)),
            day_bytes=int(env.get("SHARE_DAY_GB", cls.day_bytes // GIB)) * GIB,
            big_send=int(env.get("SHARE_BIG_SEND_GB", cls.big_send // GIB)) * GIB,
            site=Path(site) if site else None,
        )
