"""Random ids and tokens. The database only holds the SHA-256 of a token."""
import hashlib
import hmac
import re
import secrets

ID = re.compile(r"[A-Za-z0-9_-]{22}")


def new_id() -> str:
    return secrets.token_urlsafe(16)


def new_token() -> str:
    return secrets.token_urlsafe(24)


def is_id(value) -> bool:
    return isinstance(value, str) and ID.fullmatch(value) is not None


def digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def matches(token, stored: str | None) -> bool:
    if not stored or not isinstance(token, str) or not 0 < len(token) <= 200:
        return False
    return hmac.compare_digest(digest(token), stored)


def check_hash(check) -> str | None:
    """The browser derives a check value from the key in the link. It has the same form as an id."""
    return digest(check) if is_id(check) else None
