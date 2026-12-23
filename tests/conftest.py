import base64
import secrets
from dataclasses import replace

import pytest
from fastapi.testclient import TestClient

from share import db, sends
from share.app import create_app, purge
from share.config import Settings

CHECK = "c" * 22
MIB = 1024 * 1024


class Site:
    """A running installation with a clock that the test controls."""

    def __init__(self, path, **settings):
        self.settings = replace(Settings(url="http://testserver", data=path), **settings)
        self.time = 1_800_000_000
        self.app = create_app(self.settings, clock=lambda: self.time)
        self.http = TestClient(self.app)

    @property
    def store(self):
        return db.Store(db.connect(self.settings.database), self.settings, self.time)

    def rows(self, query, *values):
        conn = db.connect(self.settings.database)
        try:
            return [dict(row) for row in conn.execute(query, values)]
        finally:
            conn.close()

    def folder(self, send):
        return self.settings.files / send["sid"]

    def purge(self):
        purge(self.settings, self.time)

    def post(self, path, body, status=200, **headers):
        response = self.http.post(f"/share/api{path}", json=body, headers=headers)
        assert response.status_code == status, response.text
        return response.json()

    def start(self, sizes=(5,), status=201, **changes):
        body = {
            "ttl": "24h", "has_password": False, "check": CHECK,
            "manifest": base64.urlsafe_b64encode(b"manifest").decode().rstrip("="),
            "files": [cipher(size) for size in sizes],
        }
        return self.post("/v2/start", body | changes, status)

    def put(self, send, i=0, j=0, data=b"x" * (5 + sends.TAG), status=200, token=None):
        headers = {"Content-Type": "application/octet-stream", "X-Upload-Token": token or send["upload_token"]}
        response = self.http.put(f"/share/api/v2/{send['sid']}/{i}/{j}", content=data, headers=headers)
        assert response.status_code == status, response.text
        return response.json()

    def get(self, send, opened, i=0, j=0):
        return self.http.get(f"/share/api/v2/{send['sid']}/{i}/{j}",
                             headers={"X-Download-Token": opened["download_token"]})

    def finish(self, send, status=200):
        return self.post(f"/v2/{send['sid']}/finish", {"upload_token": send["upload_token"]}, status)

    def send(self, **changes):
        """A finished send with one file of five bytes."""
        send = self.start(**changes)
        self.put(send)
        self.finish(send)
        return send

    def open(self, send, status=200, check=CHECK, token=None):
        token = token or secrets.token_urlsafe(16)
        answer = self.post(f"/v2/{send['sid']}/open", {"check": check, "download_token": token}, status)
        return answer | {"download_token": token} if status == 200 else answer

    def done(self, send, opened, status=200):
        return self.post(f"/v2/{send['sid']}/done", {"download_token": opened["download_token"]}, status)

    def status(self, send, status=200):
        return self.post(f"/v2/{send['sid']}/status", {"status_token": send["status_token"]}, status)

    def delete(self, send, status=200):
        return self.post(f"/v2/{send['sid']}/delete", {"status_token": send["status_token"]}, status)

    def report(self, send, status=200, check=CHECK, reason="phishing"):
        return self.post(f"/v2/{send['sid']}/report", {"check": check, "reason": reason}, status)

    def page(self, send, prefix=""):
        return self.http.get(f"{prefix}/share/f/{send['sid']}")


def cipher(size):
    chunks = max(1, -(-size // sends.CHUNK))
    return {"chunks": chunks, "cipher_size": size + sends.TAG * chunks}


@pytest.fixture
def make_site(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "free_space", lambda folder: 100 * 1024 * MIB)
    return lambda **settings: Site(tmp_path, **settings)


@pytest.fixture
def site(make_site):
    return make_site()
