import asyncio
import json
import os
import threading

import httpx
import pytest
from conftest import CHECK, MIB, cipher

from share import db, sends, tokens
from share.config import GIB
from share.errors import Refused

HOUR, DAY = 3600, 86400


def test_from_upload_to_download(site):
    send = site.start(sizes=[5, 0, sends.CHUNK + 1])
    contents = {(0, 0): b"a" * 21, (1, 0): b"b" * 16, (2, 0): b"c" * (sends.CHUNK + 16), (2, 1): b"d" * 17}
    for (i, j), data in contents.items():
        site.put(send, i, j, data)
    assert site.status(send)["state"] == "uploading"
    assert site.finish(send) == {"ok": True, "expires_at": site.time + DAY}
    assert site.status(send)["state"] == "ready"

    opened = site.open(send)
    assert [f["chunks"] for f in opened["files"]] == [1, 1, 2]
    assert opened["has_password"] is False and opened["pw_salt"] is None
    status = site.status(send)
    assert (status["state"], status["opened_at"], status["files"], status["total_size"]) == \
        ("opened", site.time, 3, 5 + sends.CHUNK + 1)
    for (i, j), data in contents.items():
        response = site.get(send, opened, i, j)
        assert response.content == data
        assert response.headers["cache-control"] == "no-store"

    site.time += 60
    assert site.done(send, opened) == {"ok": True, "deleted": True}
    assert not site.folder(send).exists()
    status = site.status(send)
    assert (status["state"], status["done_at"]) == ("downloaded", site.time)
    assert site.get(send, opened).status_code == 404


def test_password_salt_is_returned(site):
    send = site.send(has_password=True, pw_salt="s" * 22)
    opened = site.open(send)
    assert (opened["has_password"], opened["pw_salt"]) == (True, "s" * 22)


def test_the_database_holds_no_tokens(site):
    send = site.send()
    opened = site.open(send)
    dump = str(site.rows("SELECT * FROM sends") + site.rows("SELECT * FROM openings"))
    for secret in (send["upload_token"], send["status_token"], opened["download_token"], CHECK, "testclient"):
        assert secret not in dump


# Opening

def test_a_damaged_link_does_not_use_up_the_send(site):
    send = site.send()
    for check in ("x" * 22, "", None, 5, CHECK[:-1]):
        assert site.open(send, 409, check) == {"error": "wrong_key"}
    assert site.status(send)["state"] == "ready"
    site.open(send)
    site.open(send, 404)


def test_only_one_of_many_simultaneous_visitors_gets_in(site):
    send = site.send()
    results = []

    def visit():
        store = site.store
        try:
            results.append(sends.open_send(store, send["sid"], CHECK, tokens.new_id()))
        except Refused as error:
            results.append(error.code)
        finally:
            store.conn.close()

    threads = [threading.Thread(target=visit) for _ in range(12)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert results.count("gone") == 11


def test_opening_can_be_repeated_when_the_answer_got_lost(site):
    send, token = site.send(opens=5), "t" * 22
    first = site.open(send, token=token)
    assert site.open(send, token=token) == first
    assert site.status(send)["opens"] == 1
    site.done(send, first)
    site.open(send, 404, token=token)
    site.open(site.send(), 404, token=token)
    for wrong in ("short", 5, "t" * 23):
        assert site.open(send, 400, token=wrong) == {"error": "invalid_token"}


def test_five_people_can_use_one_link(site):
    send = site.send(opens=5)
    visits = [site.open(send) for _ in range(5)]
    assert len({v["download_token"] for v in visits}) == 5
    site.open(send, 404)
    status = site.status(send)
    assert (status["state"], status["opens"], status["max_opens"]) == ("opened", 5, 5)
    for visit in visits[:4]:
        assert site.done(send, visit)["deleted"] is False
    assert site.get(send, visits[0]).status_code == 404
    assert site.get(send, visits[4]).status_code == 200
    assert site.done(send, visits[4])["deleted"] is True
    assert not site.folder(send).exists()
    assert site.status(send)["state"] == "downloaded"


def test_a_link_for_several_people_stays_open_after_a_download(site):
    send = site.send(opens=5)
    assert site.done(send, site.open(send)) == {"ok": True, "deleted": False}
    status = site.status(send)
    assert (status["state"], status["opens"], status["done_at"]) == ("ready", 1, site.time)
    site.time += DAY
    site.open(send, 404)
    site.purge()
    assert not site.folder(send).exists()
    assert site.status(send)["state"] == "expired"


def test_a_running_download_may_pass_the_storage_time(site):
    send = site.send(opens=5, ttl="1h")
    first = site.open(send)
    site.time += HOUR - 1
    last = site.open(send)
    site.time += 2
    site.purge()
    assert site.status(send)["state"] == "opened"
    assert site.get(send, first).status_code == 200
    site.done(send, first)
    assert site.done(send, last)["deleted"] is True


@pytest.mark.parametrize("opens", [0, 2, 21, -1, "5", None, True, 5.0])
def test_number_of_opens_is_checked(site, opens):
    assert site.start(status=400, opens=opens) == {"error": "invalid_opens"}


def test_one_download_token_does_not_fit_another_send(site):
    one, other = site.send(), site.send()
    opened = site.open(one)
    site.open(other)
    assert site.get(other, opened).status_code == 403
    site.done(other, opened, 403)


def test_wrong_tokens(site):
    send = site.send()
    opened = site.open(send)
    assert site.get(send, {"download_token": "x"}).status_code == 403
    assert site.http.get(f"/share/api/v2/{send['sid']}/0/0").status_code == 403
    site.done(send, {"download_token": None}, 403)
    site.status(send | {"status_token": "x"}, 403)
    site.status(send | {"status_token": send["upload_token"]}, 403)
    site.delete(send | {"status_token": opened["download_token"]}, 403)
    site.finish(send | {"upload_token": "x"}, 403)
    assert site.status(send | {"sid": "z" * 22}, 404) == {"error": "not_found"}


def test_done_can_be_repeated(site):
    send = site.send()
    opened = site.open(send)
    assert site.done(send, opened)["deleted"] is True
    assert site.done(send, opened)["deleted"] is True
    site.done(send, {"download_token": "x"}, 403)


def test_an_opened_send_disappears_after_twelve_hours(site):
    send = site.send(ttl="7d")
    opened = site.open(send)
    site.time += 12 * HOUR - 1
    site.purge()
    assert site.get(send, opened).status_code == 200
    site.time += 1
    assert site.get(send, opened).status_code == 404
    site.done(send, opened, 404)
    assert site.status(send)["expires_at"] == site.time
    closed = site.time
    site.purge()
    assert not site.folder(send).exists()
    site.time += 60
    status = site.status(send)
    assert (status["state"], status["expires_at"]) == ("expired", closed)


# Uploading

def test_chunks_must_have_the_right_size(site):
    send = site.start(sizes=[sends.CHUNK + 5])
    site.put(send, 0, 0, b"x" * 21, 400)
    assert site.put(send, 0, 1, b"x" * 22, 413) == {"error": "bad_size"}
    assert site.put(send, 0, 1, b"x" * 20, 400) == {"error": "bad_size"}
    site.put(send, 0, 2, status=404)
    site.put(send, 1, 0, status=404)
    site.put(send, 0, -1, status=404)
    site.put(send, 0, 1, token="wrong", status=403)
    assert list(site.folder(send).iterdir()) == []


def test_a_body_without_a_length_is_cut_off(site):
    send = site.start()
    read = []

    def endless():
        for n in range(1000):
            read.append(n)
            yield b"x" * 1024

    response = site.http.put(f"/share/api/v2/{send['sid']}/0/0", content=endless(), headers={
        "Content-Type": "application/octet-stream", "X-Upload-Token": send["upload_token"]})
    assert response.status_code == 413
    assert list(site.folder(send).iterdir()) == []


def test_finish_reports_missing_chunks(site):
    send = site.start(sizes=[sends.CHUNK * 30])
    site.put(send, 0, 1, b"x" * (sends.CHUNK + sends.TAG))
    answer = site.finish(send, 409)
    assert answer["error"] == "incomplete"
    assert answer["missing"] == [[0, j] for j in [0, *range(2, 21)]]
    site.open(send, 404)


def test_finish_can_be_repeated(site):
    send = site.start()
    site.put(send)
    first = site.finish(send)
    site.time += 30
    assert site.finish(send) == first
    site.put(send, status=404)


def test_a_chunk_can_be_sent_again(site):
    send = site.start()
    site.put(send, data=b"1" * 21)
    site.put(send, data=b"2" * 21)
    site.finish(send)
    assert site.get(send, site.open(send)).content == b"2" * 21


def test_a_chunk_for_a_deleted_send_leaves_nothing_behind(site):
    send = site.start()

    def body():
        yield b"x" * 20
        site.delete(send)
        yield b"x"

    assert site.put(send, data=body(), status=404) == {"error": "gone"}
    site.purge()
    assert not site.folder(send).exists()


def test_a_chunk_that_arrives_late_does_not_change_a_finished_send(site):
    send = site.start()
    site.put(send, data=b"1" * 21)

    def body():
        yield b"2" * 20
        site.finish(send)
        yield b"2"

    assert site.put(send, data=body(), status=404) == {"error": "gone"}
    assert site.get(send, site.open(send)).content == b"1" * 21
    assert [f.name for f in site.folder(send).iterdir()] == ["0_0"]


def test_a_chunk_that_takes_too_long(site, monkeypatch):
    monkeypatch.setattr(sends, "UPLOAD_IDLE", 0.05)
    send = site.start()

    async def body():
        yield b"x" * 20
        await asyncio.sleep(1)

    async def upload():
        transport = httpx.ASGITransport(site.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as http:
            return await http.put(f"/share/api/v2/{send['sid']}/0/0", content=body(), headers={
                "Content-Type": "application/octet-stream", "X-Upload-Token": send["upload_token"]})

    assert asyncio.run(upload()).json() == {"error": "gone"}
    assert list(site.folder(send).iterdir()) == []


def test_a_few_chunks_at_a_time(site):
    send = site.start(sizes=[5] * 8)
    answers = []

    def nested(i):
        yield b"x" * 20
        if i < 7:
            answers.append(site.http.put(f"/share/api/v2/{send['sid']}/{i + 1}/0", content=nested(i + 1), headers={
                "Content-Type": "application/octet-stream", "X-Upload-Token": send["upload_token"]}).status_code)
        yield b"x"

    site.put(send, data=nested(0))
    assert answers == [429, 200, 200, 200, 200, 200]
    site.put(send, 7)
    assert not site.app.state.coming_in


def test_a_slow_chunk_counts_from_when_it_has_arrived(site):
    send = site.start(sizes=[5, 5])

    def body():
        yield b"x" * 20
        site.time += 10 * 60
        yield b"x"

    site.put(send, 0, data=body())
    site.time += 10 * 60
    site.put(send, 1)
    site.finish(send)


def test_an_idle_upload_ends(site):
    send = site.start(sizes=[sends.CHUNK, 5])
    for _ in range(3):
        site.time += 14 * 60
        site.put(send, 1)
        site.purge()
    assert site.status(send)["state"] == "uploading"
    site.time += 15 * 60
    site.put(send, 1, status=404)
    site.finish(send, 404)
    site.purge()
    assert site.status(send)["state"] == "expired"
    assert not site.folder(send).exists()


def test_an_upload_takes_twelve_hours_at_most(site):
    send = site.start()
    for _ in range(12 * 5 - 1):
        site.time += 12 * 60
        site.put(send)
    site.time += 12 * 60
    site.put(send, status=404)


@pytest.mark.parametrize("changes, code", [
    ({"ttl": "30d"}, "invalid_ttl"),
    ({"ttl": ["24h"]}, "invalid_ttl"),
    ({"check": "short"}, "invalid_check"),
    ({"check": None}, "invalid_check"),
    ({"has_password": 1}, "invalid_password"),
    ({"has_password": True}, "invalid_salt"),
    ({"has_password": True, "pw_salt": "s" * 23}, "invalid_salt"),
    ({"manifest": ""}, "invalid_manifest"),
    ({"manifest": "a b"}, "invalid_manifest"),
    ({"manifest": "a"}, "invalid_manifest"),
    ({"manifest": "a" * 87_384}, "invalid_manifest"),
    ({"files": []}, "invalid_files"),
    ({"files": {}}, "invalid_files"),
    ({"files": [5]}, "invalid_files"),
    ({"files": [cipher(5)] * 21}, "invalid_files"),
    ({"files": [{"chunks": 0, "cipher_size": 0}]}, "invalid_files"),
    ({"files": [{"chunks": 1, "cipher_size": 15}]}, "invalid_files"),
    ({"files": [{"chunks": 2, "cipher_size": 37}]}, "invalid_files"),
    ({"files": [{"chunks": 1, "cipher_size": sends.CHUNK + 17}]}, "invalid_files"),
    ({"files": [{"chunks": True, "cipher_size": 21}]}, "invalid_files"),
    ({"files": [{"chunks": 1, "cipher_size": 21.0}]}, "invalid_files"),
])
def test_start_checks_everything(site, changes, code):
    assert site.start(status=400, **changes) == {"error": code}
    assert site.rows("SELECT * FROM sends") == [] and list(site.settings.files.iterdir()) == []


# Limits

def test_default_limits(site):
    assert site.start(sizes=[20 * GIB + 1], status=413) == {"error": "too_big"}
    assert site.start(sizes=[10 * GIB, 10 * GIB + 1], status=413) == {"error": "too_big"}
    assert site.start(sizes=[5 * GIB + 1], ttl="7d", status=400) == {"error": "ttl_big"}
    site.start(sizes=[5 * GIB], ttl="7d")
    assert site.start(sizes=[15 * GIB + 1], status=429) == {"error": "limit_bytes"}
    site.start(sizes=[15 * GIB])


def test_the_largest_send_fits_in_a_day(site):
    site.start(sizes=[20 * GIB])


def test_sends_per_day(make_site):
    site = make_site(day_sends=3)
    for _ in range(3):
        site.send()
    assert site.start(status=429) == {"error": "limit_sends"}
    site.time += DAY - 1
    site.start(status=429)
    site.time += 1
    site.start()


def test_a_send_cancelled_before_its_first_chunk_does_not_count(make_site):
    site = make_site(day_sends=1)
    for _ in range(3):
        site.delete(site.start())
    send = site.start()
    site.put(send)
    site.delete(send)
    assert site.start(status=429) == {"error": "limit_sends"}


def test_full_storage(make_site, monkeypatch):
    site = make_site(capacity=100)
    site.send(sizes=[5])
    site.send(sizes=[5])
    assert site.start(sizes=[43], status=507) == {"error": "full"}
    site.start(sizes=[42])
    monkeypatch.setattr(db, "free_space", lambda folder: 5 * GIB + 20)
    assert site.start(sizes=[5], status=507) == {"error": "full"}


def test_chunks_are_refused_when_the_disk_is_almost_full(site, monkeypatch):
    send = site.start()
    monkeypatch.setattr(db, "free_space", lambda folder: 5 * GIB + 20)
    assert site.put(send, status=507) == {"error": "full"}
    monkeypatch.setattr(db, "free_space", lambda folder: 5 * GIB + 21)
    site.put(send)


def test_starting_uploads_claims_no_storage(make_site):
    site = make_site(day_bytes=200 * GIB)
    for _ in range(8):
        site.start(sizes=[20 * GIB])
    site.start(sizes=[20 * GIB])


def test_the_capacity_is_never_passed(make_site):
    site = make_site(capacity=50)
    first, second = site.start(sizes=[5, 5]), site.start(sizes=[5, 5])
    site.put(first, 0)
    site.put(first, 0)                  # the same chunk again does not count twice
    site.put(second, 0)
    assert site.put(first, 1, status=507) == {"error": "full"}
    assert [f.name for f in site.folder(first).iterdir()] == ["0_0"]
    site.delete(second)
    site.put(first, 1)
    site.finish(first)
    assert site.start(sizes=[5], status=507) == {"error": "full"}
    site.delete(first)
    site.start(sizes=[5])


# Deleting, reporting and cleaning up

def test_the_sender_can_delete(site):
    send = site.send()
    opened = site.open(send)
    assert site.delete(send) == {"deleted": True}
    assert site.delete(send) == {"deleted": True}
    assert not site.folder(send).exists()
    assert site.get(send, opened).status_code == 404
    assert site.status(send)["state"] == "deleted"


def test_deleting_a_reported_send_looks_the_same(site):
    send = site.send()
    site.report(send)
    assert site.delete(send) == {"deleted": True}


def test_an_expired_send_cannot_be_deleted_again(site):
    send = site.send()
    site.done(send, site.open(send))
    assert site.delete(send, 409) == {"error": "gone"}
    assert site.status(send)["state"] == "downloaded"


def test_a_report_deletes_the_files(site):
    send = site.send(opens=5)
    opened = site.open(send)
    assert site.report(send, reason="  malware  ") == {"ok": True}
    assert not site.folder(send).exists()
    site.open(send, 404)
    assert site.get(send, opened).status_code == 404
    assert site.status(send)["state"] == "deleted"
    assert site.rows("SELECT send_id, reason FROM reports") == [{"send_id": send["sid"], "reason": "malware"}]
    site.report(send, 404)


def test_a_report_needs_the_key(site):
    send = site.send()
    assert site.report(send, 409, check="") == {"error": "wrong_key"}
    assert site.report(send, 400, reason=" ") == {"error": "invalid_reason"}
    assert site.report(send, 400, reason="x" * 501) == {"error": "invalid_reason"}
    assert site.report(send, 400, reason=["x"]) == {"error": "invalid_reason"}
    assert site.status(send)["state"] == "ready"


def test_what_is_kept_and_for_how_long(site):
    send = site.send()
    opened = site.open(send)
    site.report(send)
    row = site.rows("SELECT * FROM sends")[0]
    assert row["sender"]
    assert [row[name] for name in ("manifest", "salt", "check_hash", "upload_hash")] == ["", None, "", ""]
    site.time += 25 * HOUR
    site.purge()
    assert site.rows("SELECT sender FROM sends") == [{"sender": ""}]
    assert site.rows("SELECT * FROM hits") == []
    site.time += 7 * DAY - 25 * HOUR - 1
    site.purge()
    assert site.status(send)["state"] == "deleted"
    site.time += 1
    site.purge()
    assert site.rows("SELECT * FROM sends") == [] and site.rows("SELECT * FROM openings") == []
    site.done(send, opened, 404)
    assert len(site.rows("SELECT * FROM reports")) == 1
    site.time += 83 * DAY
    site.purge()
    assert site.rows("SELECT * FROM reports") == []


def test_a_failed_removal_is_tried_again(site, monkeypatch, caplog):
    send = site.send()
    rmtree = sends.shutil.rmtree

    def fail(folder):
        raise PermissionError("busy")

    monkeypatch.setattr(sends.shutil, "rmtree", fail)
    site.delete(send)
    assert "could not remove" in caplog.text and site.folder(send).exists()
    monkeypatch.setattr(sends.shutil, "rmtree", rmtree)
    site.purge()
    assert not site.folder(send).exists()


def test_unknown_folders_are_only_removed_when_old(site):
    files = site.settings.files
    recent, old, other = files / ("r" * 22), files / ("o" * 22), files / "lost+found"
    for folder in (recent, old, other):
        folder.mkdir()
        os.utime(folder, (site.time, site.time))
    for folder in (old, other):
        os.utime(folder, (site.time - 9 * DAY, site.time - 9 * DAY))
    send = site.send()
    os.utime(site.folder(send), (0, 0))
    site.purge()
    assert recent.exists() and other.exists() and site.folder(send).exists() and not old.exists()


def test_files_are_not_kept_in_the_database(site):
    send = site.send()
    row = site.rows("SELECT * FROM sends")[0]
    assert json.loads(row["files"]) == [{"chunks": 1, "cipher_size": 21}]
    assert [f.name for f in site.folder(send).iterdir()] == ["0_0"]
    assert site.folder(send).stat().st_size < MIB


def test_old_databases_open_again(site):
    db.create(site.settings.database)
    db.create(site.settings.database)
    site.send()
