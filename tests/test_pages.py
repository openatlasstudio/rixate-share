import json
import re

import pytest
from conftest import CHECK

from share import pages

HOME = ["/", "/nl/", "/share", "/nl/share"]


def words(lang):
    return json.loads((pages.HERE / "locales" / f"{lang}.json").read_text("utf-8"))


def shape(value):
    if isinstance(value, dict):
        return {key: shape(item) for key, item in value.items()}
    if isinstance(value, list):
        return [shape(item) for item in value]
    return sorted(re.findall(r"\{\w+\}", value))


def test_both_languages_have_the_same_texts():
    assert shape(words("en")) == shape(words("nl"))


@pytest.mark.parametrize("path", HOME)
def test_home(site, path):
    response = site.http.get(path)
    lang = "nl" if path.startswith("/nl") else "en"
    assert response.status_code == 200
    assert f'<html lang="{lang}">' in response.text
    home = "/nl/" if lang == "nl" else "/"
    assert f'<link rel="canonical" href="http://testserver{home}">' in response.text
    assert "noindex" not in response.text
    assert "20 GB" in response.text
    visible = response.text.split('<script type="application/json"')[0]
    assert not re.search(r"\{\w+\}|Undefined", visible)


def test_all_files_of_a_page_exist(site):
    for path in ("/", "/nl/share/status/" + "a" * 22):
        html = site.http.get(path).text
        files = re.findall(r'(?:src|href)="(/share/static/[^"]+)"', html)
        assert len(files) >= 4
        for file in files:
            response = site.http.get(file)
            assert response.status_code == 200
            assert response.headers["cache-control"] == "public, max-age=31536000, immutable"


def test_scripts_only_import_what_exists():
    for script in (pages.STATIC / "js").glob("*.js"):
        for name in re.findall(r'from "\./([^"]+)"', script.read_text("utf-8")):
            assert (script.parent / name).is_file(), (script.name, name)


def test_scripts_only_use_ids_and_texts_that_exist(site):
    templates = "".join(f.read_text("utf-8") for f in (pages.HERE / "templates").glob("*.html"))
    ids = set(re.findall(r'\bid="([\w-]+)"', templates))
    for script in (pages.STATIC / "js").glob("*.js"):
        code = script.read_text("utf-8")
        assert set(re.findall(r'byId\("([\w-]+)"\)', code)) <= ids, script.name
        for section, key in re.findall(r"\bwords\.(\w+)\.(\w+)", code):
            assert section in pages.SCRIPT_WORDS and key in words("en")[section], (script.name, section, key)


@pytest.mark.parametrize("headers, target", [
    ({"Accept-Language": "nl-NL,nl;q=0.9,en;q=0.8"}, "/nl/"),
    ({"Accept-Language": "en;q=0.5,nl;q=0.9"}, "/nl/"),
    ({"Accept-Language": "en-US,nl;q=0.9"}, None),
    ({"Accept-Language": "nl;q=x, de"}, None),
    ({}, None),
    ({"Accept-Language": "nl", "Cookie": "rx_lang=en"}, None),
    ({"Accept-Language": "en", "Cookie": "rx_lang=nl"}, "/nl/"),
    ({"Accept-Language": "nl", "User-Agent": "Mozilla/5.0 (compatible; Googlebot/2.1)"}, None),
])
def test_the_front_page_follows_the_browser_language(site, headers, target):
    response = site.http.get("/", headers=headers, follow_redirects=False)
    assert response.headers.get("location") == target
    assert response.status_code == (302 if target else 200)
    assert response.headers["vary"] == "Accept-Language, Cookie"


def test_the_redirect_keeps_the_query(site):
    response = site.http.get("/?type=text", headers={"Accept-Language": "nl"}, follow_redirects=False)
    assert response.headers["location"] == "/nl/?type=text"


def test_link_pages_are_private(site):
    send = site.send()
    text = site.post("", {"ct": "abc", "ttl": "1h", "pw": False, "check": CHECK}, 201)
    for path in (f"/share/f/{send['sid']}", f"/nl/share/s/{text['id']}", f"/share/status/{send['sid']}"):
        response = site.http.get(path)
        assert response.status_code == 200
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["referrer-policy"] == "no-referrer"
        assert response.headers["x-robots-tag"] == "noindex"


def test_looking_at_a_page_does_not_use_up_the_link(site):
    send = site.send()
    for _ in range(3):
        assert "You can download them once" in site.page(send).text
    assert "één keer downloaden" in site.page(send, "/nl").text
    assert site.status(send)["state"] == "ready"


def test_the_page_survives_a_reload_during_the_download(site):
    send = site.send()
    opened = site.open(send)
    assert site.page(send).status_code == 200
    site.done(send, opened)
    assert site.page(send).status_code == 404


def test_page_of_a_link_for_several_people(site):
    send = site.send(opens=5)
    assert "You can download them here" in site.page(send).text
    for _ in range(4):
        site.open(send)
    assert "You can download them once" in site.page(send).text


@pytest.mark.parametrize("path", ["/share/f/nothing", "/nl/share/s/" + "a" * 22, "/share/f/<b>"])
def test_unknown_links(site, path):
    response = site.http.get(path)
    assert response.status_code == 404
    assert ("werkt niet meer" if path.startswith("/nl") else "no longer works") in response.text
    assert "<b>" not in response.text


def test_other_ways_to_ask_for_a_page(site):
    for path in ("/share", "/nl/share"):
        response = site.http.get(f"{path}/?type=text", follow_redirects=False)
        assert (response.status_code, response.headers["location"]) == (308, f"{path}?type=text")
    for path in ("/", "/share", f"/share/f/{site.send()['sid']}"):
        response = site.http.head(path)
        assert (response.status_code, response.content) == (200, b"")


def test_security_headers(site):
    for path in ("/", "/share/f/x", "/share/status/x"):
        policy = site.http.get(path).headers["content-security-policy"]
        assert "unsafe" not in policy and "script-src 'self'" in policy and "frame-ancestors 'none'" in policy
    assert site.http.get("/share/healthz").headers["x-content-type-options"] == "nosniff"


def test_no_inline_code(site):
    html = site.http.get("/").text + site.http.get("/share/f/x").text + site.http.get("/share/status/x").text
    assert not re.search(r"<style|\sstyle=|\son\w+=", html)
    assert all('src="' in tag or 'type="application/json"' in tag for tag in re.findall(r"<script[^>]*>", html))


def test_service_worker(site):
    response = site.http.get("/share/dl-sw.js")
    assert response.headers["content-type"].startswith("text/javascript")
    assert response.headers["cache-control"] == "no-cache"


def test_an_installation_can_add_its_own_parts(make_site, tmp_path):
    own = tmp_path / "own"
    for folder in ("templates/site", "locales", "static"):
        (own / folder).mkdir(parents=True)
    (own / "templates/site/header.html").write_text('<img src="{{ site_static }}/logo.svg">')
    (own / "static/logo.svg").write_text("<svg/>")
    (own / "locales/en.json").write_text(json.dumps({"home": {"h1": "Hello from {app}"}, "faq": {"items": [["Q", "A"]]}}))
    site = make_site(site=own, name="My files", contact="me@example.com")
    html = site.http.get("/").text
    assert "Hello from My files" in html and "mailto:me@example.com" in html
    assert "How much can I send?" in html and "<summary>Q</summary>" in html
    logo = re.search(r'<img src="([^"]+)">', html)[1]
    assert site.http.get(logo).text == "<svg/>"


def test_health(site):
    assert site.http.get("/share/healthz").json() == {"ok": True}
