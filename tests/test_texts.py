import pytest
from conftest import CHECK

from share import db
from share.config import MIN_FREE

BODY = {"ct": "AbC_-123", "ttl": "24h", "pw": False, "check": CHECK}


def create(site, status=201, **changes):
    return site.post("", BODY | changes, status)


def read(site, text, status=200, check=CHECK):
    return site.post(f"/{text['id']}/open", {"check": check}, status)


def test_a_text_can_be_read_once(site):
    text = create(site, pw=True)
    assert text["expires_at"] == site.time + 86400
    assert read(site, text) == {"ct": "AbC_-123", "pw": True, "left": 0}
    assert read(site, text, 404) == {"error": "gone"}
    assert site.rows("SELECT * FROM texts") == []


def test_a_text_for_several_people(site):
    text = create(site, opens=5)
    assert [read(site, text)["left"] for _ in range(5)] == [4, 3, 2, 1, 0]
    read(site, text, 404)


def test_a_damaged_link_leaves_the_text_in_place(site):
    text = create(site)
    for check in ("x" * 22, "", None):
        assert read(site, text, 409, check) == {"error": "wrong_key"}
    read(site, text)


def test_a_text_expires(site):
    text = create(site, ttl="1h")
    site.time += 3600
    read(site, text, 404)
    assert len(site.rows("SELECT * FROM texts")) == 1
    site.purge()
    assert site.rows("SELECT * FROM texts") == []


def test_the_sender_can_delete_a_text(site):
    text = create(site)
    assert site.post(f"/{text['id']}/delete", {"delete": "x"}, 403) == {"error": "bad_token"}
    assert site.post(f"/{text['id']}/delete", {"delete": text["delete"]}) == {"deleted": True}
    read(site, text, 404)


def test_the_database_holds_no_tokens(site):
    text = create(site)
    dump = str(site.rows("SELECT * FROM texts"))
    assert text["delete"] not in dump and CHECK not in dump


@pytest.mark.parametrize("changes, code", [
    ({"ct": ""}, "invalid_ciphertext"),
    ({"ct": "a=b"}, "invalid_ciphertext"),
    ({"ct": "abc\n"}, "invalid_ciphertext"),
    ({"ct": 5}, "invalid_ciphertext"),
    ({"ct": "a" * 60_001}, "invalid_ciphertext"),
    ({"ttl": "2h"}, "invalid_ttl"),
    ({"ttl": {}}, "invalid_ttl"),
    ({"check": None}, "invalid_check"),
    ({"opens": 3}, "invalid_opens"),
    ({"opens": True}, "invalid_opens"),
])
def test_everything_is_checked(site, changes, code):
    assert create(site, 400, **changes) == {"error": code}


def test_texts_are_refused_when_the_disk_is_almost_full(site, monkeypatch):
    monkeypatch.setattr(db, "free_space", lambda folder: MIN_FREE + 2)
    assert site.post("", {"ct": "abc", "ttl": "1h", "pw": False, "check": CHECK}, 507) == {"error": "full"}


def test_the_longest_text_fits(site):
    # 10,000 characters of four bytes, with a password: version, salt, iv and tag around it.
    size = 1 + 16 + 12 + 40_000 + 16
    create(site, ct="a" * -(-size * 4 // 3))
