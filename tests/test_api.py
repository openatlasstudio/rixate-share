import sqlite3
import threading
import time

import pytest
from conftest import CHECK, Site

from share import db, limits, stats
from share.__main__ import main

TEXT = {"ct": "abc", "ttl": "1h", "pw": False, "check": CHECK}


@pytest.mark.parametrize("address, network", [
    ("203.0.113.7", "203.0.113.7"),
    ("::ffff:203.0.113.7", "203.0.113.7"),
    ("2001:db8:1:2:3::4", "2001:db8:1:2::/64"),
    (None, "unknown"),
    ("testclient", "testclient"),
])
def test_one_visitor_per_network(address, network):
    assert limits.network(address) == network


@pytest.mark.parametrize("path, body, limit", [
    ("", TEXT, 40),
    ("/v2/start", {}, 40),
    ("/" + "a" * 22 + "/open", {}, 60),
    ("/v2/" + "a" * 22 + "/open", {}, 60),
    ("/v2/" + "a" * 22 + "/status", {}, 120),
    ("/v2/" + "a" * 22 + "/report", {}, 5),
])
def test_requests_are_limited(site, path, body, limit):
    for _ in range(limit):
        assert site.http.post(f"/share/api{path}", json=body).status_code != 429
    assert site.post(path, body, 429) == {"error": "limited"}
    site.time += 600
    assert site.http.post(f"/share/api{path}", json=body).status_code != 429


def test_simultaneous_requests_cannot_pass_the_limit(site):
    refused = []

    def request():
        store = site.store
        try:
            limits.count(store, "test", "somebody", 5)
        except limits.Refused:
            refused.append(1)
        finally:
            store.conn.close()

    threads = [threading.Thread(target=request) for _ in range(20)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(refused) == 15


@pytest.mark.parametrize("headers", [
    {"Content-Type": "text/plain"},
    {"Content-Type": "application/x-www-form-urlencoded"},
    {"Content-Type": "application/json", "Sec-Fetch-Site": "cross-site"},
    {"Content-Type": "application/json", "Origin": "https://evil.example"},
    {"Content-Type": "application/json", "Origin": "null"},
])
def test_other_websites_cannot_use_the_api(site, headers):
    response = site.http.post("/share/api", content='{"ct": "abc"}', headers=headers)
    assert (response.status_code, response.json()) == (400, {"error": "bad_request"})


def test_our_own_pages_can(site):
    site.post("", TEXT, 201, **{"Origin": "http://testserver", "Sec-Fetch-Site": "same-origin"})


def test_chunks_from_other_websites_are_refused(site):
    send = site.start()
    for headers in ({"Content-Type": "text/plain"}, {"Origin": "https://evil.example"}):
        headers = {"Content-Type": "application/octet-stream", "X-Upload-Token": send["upload_token"]} | headers
        response = site.http.put(f"/share/api/v2/{send['sid']}/0/0", content=b"x" * 21, headers=headers)
        assert response.json() == {"error": "bad_request"}


@pytest.mark.parametrize("content", [b"", b"[]", b"5", b"{", b"\xff", b"[" * 100_000, b'{"ct": "\\ud800"}'])
def test_broken_json(site, content):
    response = site.http.post("/share/api", content=content, headers={"Content-Type": "application/json"})
    assert (response.status_code, response.json()) == (400, {"error": "bad_request"})


def test_a_large_body_is_refused(site):
    assert site.post("", {"ct": "a" * 200_000}, 413) == {"error": "bad_size"}


def test_answers_are_not_cached(site):
    for response in (site.http.post("/share/api", json=TEXT), site.http.post("/share/api", json={})):
        assert response.headers["cache-control"] == "no-store"


def test_a_failed_change_is_undone(site):
    store = site.store
    with pytest.raises(sqlite3.IntegrityError), db.transaction(store.conn) as conn:
        conn.execute("INSERT INTO meta VALUES ('a', '1')")
        conn.execute("INSERT INTO meta VALUES ('a', '2')")
    assert store.conn.execute("SELECT COUNT(*) FROM meta WHERE key = 'a'").fetchone()[0] == 0
    store.conn.close()


def test_a_header_with_many_ranges_does_not_keep_the_server_busy(site):
    ranges = ",".join(f"{n}-{n}" for n in range(0, 12_000, 2))
    started = time.perf_counter()
    site.http.get("/share/dl-sw.js", headers={"Range": f"bytes={ranges}"})
    assert time.perf_counter() - started < 1


def test_the_commands(site, monkeypatch, capsys):
    monkeypatch.setenv("SHARE_DATA", str(site.settings.data))
    site.report(site.send(), reason="bad\x1b[2J\nfake line")
    for command in ("stats", "reports"):
        monkeypatch.setattr("sys.argv", ["share", command])
        main()
    output = capsys.readouterr().out
    assert "send_reported" in output and "bad [2J fake line" in output and "\x1b" not in output
    monkeypatch.setenv("SHARE_DATA", str(site.settings.data / "elsewhere"))
    with pytest.raises(SystemExit, match="no database"):
        main()


def test_statistics(site):
    site.done(send := site.send(), site.open(send))
    site.time += 5 * 86400
    site.delete(site.send())
    store = site.store
    today, week = stats.totals(store, 1), stats.totals(store, 7)
    store.conn.close()
    assert (today["send_finished"], today["send_opened"], today["send_deleted"], today["bytes"]) == (1, 0, 1, 21)
    assert (week["send_finished"], week["send_opened"], week["send_downloaded"], week["bytes"]) == (2, 1, 1, 42)


def test_cleaning_up_runs_by_itself(tmp_path, monkeypatch):
    monkeypatch.setattr("share.app.PURGE_EVERY", 0.01)
    site = Site(tmp_path)
    cleaned = threading.Event()
    monkeypatch.setattr("share.app.purge", lambda settings, now: cleaned.set())
    with site.http:
        assert cleaned.wait(5)
