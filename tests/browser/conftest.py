import os
import threading
import time
from dataclasses import replace

import pytest

playwright = pytest.importorskip("playwright.sync_api")
uvicorn = pytest.importorskip("uvicorn")

from share.app import create_app  # noqa: E402
from share.config import Settings  # noqa: E402

# Browsers log every refused request, and Firefox also logs a download that was broken off.
EXPECTED = ("Failed to load resource", "ServiceWorker")
BROWSERS = os.environ.get("BROWSERS", "chromium,firefox,webkit").split(",")


class Server:
    def __init__(self, path):
        self.app = create_app(replace(Settings(data=path), day_sends=1000))
        self.server = uvicorn.Server(uvicorn.Config(self.app, port=0, log_level="warning"))
        self.thread = threading.Thread(target=self.server.run)
        self.thread.start()
        while not self.server.started:
            time.sleep(0.05)
        port = self.server.servers[0].sockets[0].getsockname()[1]
        self.url = f"http://localhost:{port}"
        self.app.state.settings = replace(self.app.state.settings, url=self.url)
        self.settings = self.app.state.settings

    def stop(self):
        self.server.should_exit = True
        self.thread.join()


@pytest.fixture(scope="session")
def server(tmp_path_factory):
    # This many visits from one address would otherwise reach the limit.
    from share import limits
    limits.WINDOW = 0
    server = Server(tmp_path_factory.mktemp("data"))
    yield server
    server.stop()


@pytest.fixture(scope="session", params=BROWSERS)
def browser(request):
    with playwright.sync_playwright() as p:
        if request.param == "moz-firefox":          # the Firefox that is installed on this computer
            browser = p.firefox.launch(channel="moz-firefox")
        else:
            browser = getattr(p, request.param).launch()
        yield browser
        browser.close()


@pytest.fixture
def new_context(browser, server):
    """Makes a separate visitor. Fails the test when a page reports an error."""
    contexts, problems = [], []

    def check(problem):
        if not any(text in problem for text in EXPECTED):
            problems.append(problem)

    def new(**options):
        context = browser.new_context(base_url=server.url, **{"locale": "en-GB", **options})
        context.set_default_timeout(20000)
        context.on("weberror", lambda error: check(str(error.error)))
        context.on("console", lambda message: check(message.text) if message.type == "error" else None)
        contexts.append(context)
        return context

    yield new
    for context in contexts:
        context.close()
    assert not problems


@pytest.fixture
def sender(new_context):
    return new_context().new_page()


@pytest.fixture
def receiver(new_context):
    return new_context().new_page()
