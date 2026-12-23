import io
import re
import zipfile

import httpx
import pytest
from playwright.sync_api import expect

MIB = 1024 * 1024
SMALL = {"name": "notes.txt", "mimeType": "text/plain", "buffer": b"hello"}
EMPTY = {"name": "empty.txt", "mimeType": "text/plain", "buffer": b""}
LARGE = {"name": "större photo.bin", "mimeType": "", "buffer": bytes(range(256)) * (4096 * 20) + b"end"}


def send(page, files, *, password="", opens="1", keep="24h"):
    page.goto("/share")
    page.set_input_files("#picker", files)
    options(page, password, opens, keep)
    page.click("#create")
    expect(page.locator("#ready")).to_be_visible(timeout=60000)
    return page.input_value("#link"), page.input_value("#status-link")


def send_text(page, text, *, password="", opens="1", keep="24h"):
    page.goto("/share?type=text")
    page.fill("#text", text)
    options(page, password, opens, keep)
    page.click("#create")
    expect(page.locator("#ready")).to_be_visible()
    return page.input_value("#link")


def options(page, password, opens, keep):
    page.check(f'[name="opens"][value="{opens}"]', force=True)
    page.check(f'[name="keep"][value="{keep}"]', force=True)
    if password:
        page.click("summary >> text=Set an extra password")
        page.fill("#password", password)


def download(page, button):
    with page.expect_download(timeout=60000) as info:
        page.click(button)
    name = info.value.suggested_filename
    with open(info.value.path(), "rb") as file:
        return name, file.read()


def state(page, status_link):
    page.goto("about:blank")
    page.goto(status_link)
    expect(page.locator("#result")).to_be_visible()
    return page.inner_text("#state")


def test_one_file(sender, receiver):
    link, status = send(sender, [LARGE])
    assert "1 file · 20 MB · available until" in sender.inner_text("#summary")
    receiver.goto(link)
    assert state(sender, status) == "Not opened yet"
    receiver.click("#view")
    expect(receiver.locator("#files-title")).to_have_text("1 file · 20 MB")
    assert state(sender, status) == "Opened"
    expect(receiver.locator("#file-list .name")).to_have_text(LARGE["name"])
    name, contents = download(receiver, "#file-list button")
    # Playwright's WebKit for Windows only reads the plain version of a file name.
    assert name in (LARGE["name"], "st_rre photo.bin")
    assert contents == LARGE["buffer"]
    expect(receiver.locator("#done-text")).to_contain_text("deleted from our server")
    assert "#" not in receiver.url
    assert state(sender, status) == "Opened"
    assert "(deleted)" in sender.inner_text("#facts")
    receiver.goto(link)
    expect(receiver.locator("h1")).to_have_text("This link no longer works")


def test_several_files_with_a_password(sender, receiver):
    link, _ = send(sender, [LARGE, SMALL, EMPTY], password="pässword 1")
    receiver.goto(link)
    receiver.click("#view")
    receiver.fill("#password", "wrong")
    receiver.click("#unlock")
    expect(receiver.locator("#password-error")).to_be_visible()
    receiver.fill("#password", "pässword 1")
    receiver.press("#password", "Enter")
    expect(receiver.locator("#file-list li")).to_have_count(3)
    assert download(receiver, '[aria-label="Download: notes.txt"]') == ("notes.txt", b"hello")
    expect(receiver.locator("#done")).to_be_hidden()
    name, contents = download(receiver, "#download-all")
    assert name == "files.zip"
    with zipfile.ZipFile(io.BytesIO(contents)) as archive:
        assert archive.testzip() is None
        assert {i.filename: archive.read(i) for i in archive.infolist()} == {
            f["name"]: f["buffer"] for f in (LARGE, SMALL, EMPTY)}
    expect(receiver.locator("#done")).to_be_visible()


def test_downloading_one_by_one_completes_the_send(sender, receiver):
    link, status = send(sender, [SMALL, EMPTY])
    receiver.goto(link)
    receiver.click("#view")
    assert download(receiver, "#file-list li:nth-child(1) button")[1] == b"hello"
    assert download(receiver, "#file-list li:nth-child(2) button")[1] == b""
    expect(receiver.locator("#done")).to_be_visible()
    assert "Downloaded on" in (state(sender, status) and sender.inner_text("#facts"))


def test_a_file_in_a_failed_zip_is_not_done(sender, receiver):
    link, status = send(sender, [LARGE, SMALL])
    receiver.goto(link)
    receiver.click("#view")
    receiver.route("**/share/api/v2/*/1/0", lambda route: route.fulfill(body=b"x" * 21), times=1)
    receiver.click("#download-all")
    expect(receiver.locator("#files-error")).to_contain_text("could not be decrypted")
    expect(receiver.locator("#file-list .size")).to_have_text(["20 MB", "1 kB"])
    assert download(receiver, "#file-list li:nth-child(2) button")[1] == b"hello"
    expect(receiver.locator("#file-list .size")).to_have_text(["20 MB", "1 kB · downloaded"])
    expect(receiver.locator("#done")).to_be_hidden()
    assert state(sender, status) == "Opened"
    assert download(receiver, "#file-list li:nth-child(1) button")[1] == LARGE["buffer"]
    expect(receiver.locator("#done-text")).to_contain_text("deleted from our server")


def test_opening_again_after_a_lost_answer(sender, receiver):
    link, _ = send(sender, [SMALL])
    receiver.goto(link)

    def lose(route):
        request = route.request
        httpx.post(request.url, content=request.post_data_buffer, headers={"Content-Type": "application/json"})
        route.abort()

    receiver.route("**/open", lose, times=1)
    receiver.click("#view")
    expect(receiver.locator("#error")).to_contain_text("connection")
    receiver.click("#view")
    assert download(receiver, "#file-list button")[1] == b"hello"


@pytest.mark.parametrize("failures, message", [(1, "deleted from our server"), (9, "could not reach the server")])
def test_the_end_of_a_download_is_reported_again(sender, receiver, failures, message):
    link, _ = send(sender, [SMALL])
    receiver.goto(link)
    receiver.click("#view")
    receiver.route("**/done", lambda route: route.abort(), times=failures)
    assert download(receiver, "#file-list button")[1] == b"hello"
    expect(receiver.locator("#done-text")).to_contain_text(message, timeout=20000)


def test_without_a_service_worker(sender, new_context):
    link, _ = send(sender, [LARGE, SMALL])
    page = new_context(service_workers="block").new_page()
    page.goto(link)
    page.click("#view")
    name, contents = download(page, "#download-all")
    assert zipfile.ZipFile(io.BytesIO(contents)).read(LARGE["name"]) == LARGE["buffer"]
    expect(page.locator("#done")).to_be_visible()
    assert download(page, "#save-again button")[1] == contents


def test_a_link_for_several_people(sender, new_context):
    link, status = send(sender, [SMALL], opens="5")
    assert "works 5 times" in sender.inner_text("#summary")
    for n in range(1, 3):
        page = new_context().new_page()
        page.goto(link)
        page.click("#view")
        assert download(page, "#file-list button")[1] == b"hello"
        expect(page.locator("#done-text")).to_contain_text("for the other recipients")
        assert state(sender, status) == f"Opened {n} of 5 times"
    sender.on("dialog", lambda dialog: dialog.accept())
    sender.click("#delete")
    expect(sender.locator("#state")).to_have_text("Deleted")
    page.goto(link)
    expect(page.locator("h1")).to_have_text("This link no longer works")


def test_a_reload_after_opening(sender, receiver):
    link, _ = send(sender, [SMALL], password="secret")
    receiver.goto(link)
    receiver.click("#view")
    expect(receiver.locator("#password-form")).to_be_visible()
    receiver.reload()
    receiver.fill("#password", "secret")
    receiver.click("#unlock")
    assert download(receiver, "#file-list button")[1] == b"hello"


def test_a_damaged_link(sender, receiver):
    link, status = send(sender, [SMALL])
    receiver.goto(link.split("#")[0])
    expect(receiver.locator("#error")).to_contain_text("incomplete")
    expect(receiver.locator("#view")).to_be_disabled()
    address, key = link.split("#")
    wrong = ("B" if key[0] == "A" else "A") + key[1:]
    receiver.goto(f"{address}#{wrong}")         # the page notices this and loads again
    expect(receiver.locator("#view")).to_be_enabled()
    receiver.click("#view")
    expect(receiver.locator("#error")).to_contain_text("not correct")
    assert state(sender, status) == "Not opened yet"
    receiver.goto(link)
    expect(receiver.locator("#error")).to_be_hidden()
    receiver.click("#view")
    expect(receiver.locator("#file-list li")).to_have_count(1)


def test_somebody_else_was_first(sender, receiver, new_context):
    link, _ = send(sender, [SMALL])
    receiver.goto(link)
    other = new_context().new_page()
    other.goto(link)
    other.click("#view")
    expect(other.locator("#files")).to_be_visible()
    receiver.click("#view")
    expect(receiver.locator("#gone")).to_be_visible()
    assert receiver.evaluate("document.activeElement.id") == "gone-title"
    expect(receiver.locator("#closed")).to_be_hidden()


def test_reporting(sender, receiver):
    link, status = send(sender, [SMALL])
    receiver.goto(link)
    receiver.click("#report-open")
    receiver.click("#report-back")
    expect(receiver.locator("#report")).to_be_hidden()
    receiver.click("#report-open")
    receiver.fill("#explanation", "looks strange")
    receiver.click("#report-send")
    expect(receiver.locator("#report-result")).to_contain_text("Thank you")
    expect(receiver.locator("#closed")).to_be_hidden()
    assert state(sender, status) == "Deleted"


def test_deleting_right_after_sending(sender, receiver):
    link, _ = send(sender, [SMALL])
    sender.click("#delete")
    expect(sender.locator("#ready-note")).to_contain_text("no longer works")
    expect(sender.locator("#pass-on")).to_be_hidden()
    receiver.goto(link)
    expect(receiver.locator("h1")).to_have_text("This link no longer works")


def test_deleting_a_link_that_was_used(sender, receiver):
    link, _ = send(sender, [SMALL])
    receiver.goto(link)
    receiver.click("#view")
    download(receiver, "#file-list button")
    expect(receiver.locator("#done")).to_be_visible()
    sender.click("#delete")
    expect(sender.locator("#ready-note")).to_contain_text("had already stopped working")
    expect(sender.locator("#pass-on")).to_be_hidden()


@pytest.mark.parametrize("password", ["", "geheim ✓"])
def test_text(sender, receiver, password):
    text = "Wifi: é€😀 <b>\nsecond line"
    link = send_text(sender, text, password=password)
    receiver.goto(link)
    receiver.click("#show")
    if password:
        receiver.fill("#password", "wrong")
        receiver.click("#unlock")
        expect(receiver.locator("#password-error")).to_be_visible()
        receiver.fill("#password", password)
        receiver.click("#unlock")
    expect(receiver.locator("#content")).to_have_text(text)
    assert receiver.locator("#content").text_content() == text
    expect(receiver.locator("#deleted")).to_be_visible()
    assert "#" not in receiver.url
    receiver.goto(link)
    expect(receiver.locator("h1")).to_have_text("This link no longer works")


def test_text_for_several_people(sender, new_context):
    link = send_text(sender, "code 1234", opens="5")
    for _ in range(2):
        page = new_context().new_page()
        page.goto(link)
        page.click("#show")
        expect(page.locator("#content")).to_have_text("code 1234")
        expect(page.locator("#deleted")).to_be_hidden()


def test_text_with_a_damaged_link(sender, receiver):
    link = send_text(sender, "x")
    receiver.goto(link[:-1])
    expect(receiver.locator("#show")).to_be_disabled()
    receiver.goto(link)
    expect(receiver.locator("#show")).to_be_enabled()
    receiver.click("#show")
    expect(receiver.locator("#content")).to_have_text("x")


def test_text_can_be_deleted(sender, receiver):
    link = send_text(sender, "x")
    sender.click("#delete")
    expect(sender.locator("#ready-note")).to_contain_text("no longer works")
    receiver.goto(link)
    expect(receiver.locator("h1")).to_have_text("This link no longer works")


def test_choosing_files(sender):
    sender.goto("/share")
    expect(sender.locator("#create")).to_be_disabled()
    with sender.expect_file_chooser() as chooser:
        sender.click("#drop")
    chooser.value.set_files([SMALL, EMPTY])
    expect(sender.locator("#picked li")).to_have_count(2)
    expect(sender.locator("#create")).to_be_enabled()
    sender.click('[aria-label="Remove notes.txt"]')
    sender.click('[aria-label="Remove empty.txt"]')
    expect(sender.locator("#drop")).to_be_focused()
    expect(sender.locator("#create")).to_be_disabled()
    sender.set_input_files("#picker", [SMALL | {"name": f"{n}.txt"} for n in range(21)])
    expect(sender.locator("#error")).to_contain_text("up to 20 files")
    expect(sender.locator("#create")).to_be_disabled()
    sender.click('[aria-label="Remove 0.txt"]')
    expect(sender.locator("#error")).to_be_hidden()
    expect(sender.locator("#create")).to_be_enabled()


# A file of several gigabytes, without the gigabytes.
FAKE = """size => {
  const file = new File(["x"], "video.mov");
  Object.defineProperty(file, "size", { value: size });
  const event = new Event("drop", { bubbles: true, cancelable: true });
  event.dataTransfer = { items: [{ kind: "file", getAsFile: () => file, webkitGetAsEntry: () => null }] };
  document.getElementById("files-part").dispatchEvent(event);
}"""


def test_large_files(sender):
    sender.goto("/share")
    sender.check('[name="keep"][value="7d"]', force=True)
    sender.evaluate(FAKE, 6 * 1024 * MIB)
    expect(sender.locator("#keep-note")).to_have_text("Above 5 GB we keep the files for 24 hours at most.")
    expect(sender.locator('[name="keep"][value="7d"]')).to_be_disabled()
    expect(sender.locator('[name="keep"][value="24h"]')).to_be_checked()
    sender.click("text=Password or text")
    expect(sender.locator('[name="keep"][value="7d"]')).to_be_enabled()
    expect(sender.locator("#keep-note")).to_be_hidden()
    sender.click("[data-kind=files]")
    sender.evaluate(FAKE, 15 * 1024 * MIB)
    expect(sender.locator("#error")).to_contain_text("more than 20 GB")
    expect(sender.locator("#create")).to_be_disabled()


def test_folders_are_refused(sender):
    sender.goto("/share")
    sender.evaluate(FAKE.replace("() => null", "() => ({ isDirectory: true })"), 1)
    expect(sender.locator("#error")).to_contain_text("folder")
    expect(sender.locator("#picked li")).to_have_count(0)


def test_empty_text(sender):
    sender.goto("/share?type=text")
    sender.fill("#text", "  ")
    expect(sender.locator("#counter")).to_have_text("2 of 10,000 characters")
    sender.click("#create")
    expect(sender.locator("#error")).to_contain_text("Type or paste")
    expect(sender.locator("#create")).to_be_enabled()


def test_cancelling(sender):
    sender.goto("/share")
    sender.route("**/share/api/v2/*/0/1", lambda route: None)
    sender.set_input_files("#picker", [LARGE])
    sender.click("#create")
    expect(sender.locator("#upload-percent")).not_to_have_text("0%")
    with sender.expect_request("**/delete"):
        sender.click("#cancel")
    expect(sender.locator("#error")).to_contain_text("Sending was stopped")
    expect(sender.locator("#picked li")).to_have_count(1)
    expect(sender.locator("#create")).to_be_enabled()


def test_cancelling_at_the_very_end(sender):
    sender.goto("/share")
    sender.route("**/finish", lambda route: None)
    sender.set_input_files("#picker", [SMALL])
    with sender.expect_request("**/finish"):
        sender.click("#create")
    with sender.expect_request("**/delete"):
        sender.click("#cancel")
    expect(sender.locator("#error")).to_contain_text("Sending was stopped")
    expect(sender.locator("#ready")).to_be_hidden()


def test_a_long_interruption_at_the_end(sender):
    sender.goto("/share")
    offline = [True]
    sender.route("**/finish", lambda route: route.abort() if offline[0] else route.continue_())
    sender.set_input_files("#picker", [SMALL])
    sender.click("#create")
    expect(sender.locator("#paused")).to_be_visible(timeout=20000)
    offline[0] = False
    sender.evaluate("window.dispatchEvent(new Event('online'))")
    expect(sender.locator("#ready")).to_be_visible()


def test_a_lost_connection_during_the_upload(sender, receiver):
    sender.goto("/share")
    failures = []

    def fail_twice(route):
        failures.append(1)
        if len(failures) == 1:
            route.abort()
        elif len(failures) == 2:
            route.fulfill(status=502, body="bad gateway")
        else:
            route.continue_()

    sender.route("**/share/api/v2/*/0/0", fail_twice)
    sender.set_input_files("#picker", [LARGE])
    sender.click("#create")
    expect(sender.locator("#ready")).to_be_visible(timeout=30000)
    receiver.goto(sender.input_value("#link"))
    receiver.click("#view")
    assert download(receiver, "#file-list button")[1] == LARGE["buffer"]
    assert len(failures) == 3


def test_a_long_interruption_shows_a_message(sender):
    sender.goto("/share")
    offline = [True]
    sender.route("**/share/api/v2/*/0/0", lambda route: route.abort() if offline[0] else route.continue_())
    sender.set_input_files("#picker", [SMALL])
    sender.click("#create")
    expect(sender.locator("#paused")).to_be_visible(timeout=20000)
    offline[0] = False
    sender.evaluate("window.dispatchEvent(new Event('online'))")
    expect(sender.locator("#ready")).to_be_visible()


def test_errors_of_the_server(sender):
    sender.goto("/share")
    sender.set_input_files("#picker", [SMALL])
    for code, message in {"full": "storage is full", "limit_sends": "1000 times a day", "limit_bytes": "20 GB",
                          "limited": "Too many attempts", "bad_request": "did not succeed"}.items():
        sender.route("**/v2/start", lambda route: route.fulfill(status=400, json={"error": code}), times=1)
        sender.click("#create")
        expect(sender.locator("#error")).to_contain_text(message)


def test_damaged_files(sender, receiver):
    link, status = send(sender, [SMALL])
    receiver.goto(link)
    receiver.click("#view")
    receiver.route("**/share/api/v2/*/0/0", lambda route: route.fulfill(body=b"x" * 21), times=1)
    receiver.click("#file-list button")
    expect(receiver.locator("#files-error")).to_contain_text("could not be decrypted")
    assert state(sender, status) == "Opened"
    assert download(receiver, "#file-list button")[1] == b"hello"


def test_deleted_during_the_download(sender, receiver):
    link, _ = send(sender, [SMALL])
    receiver.goto(link)
    receiver.click("#view")
    expect(receiver.locator("#files")).to_be_visible()
    sender.click("#delete")
    expect(sender.locator("#ready-note")).to_contain_text("no longer works")
    receiver.click("#file-list button")
    expect(receiver.locator("#files-error")).to_contain_text("no longer available")
    expect(receiver.locator("#file-list button")).to_be_disabled()


def test_dangerous_file_names(sender, receiver):
    link, _ = send(sender, [SMALL | {"name": "<img src=x onerror=alert(1)>.txt"}, SMALL | {"name": "a\u202egpj.exe"}])
    receiver.goto(link)
    receiver.click("#view")
    expect(receiver.locator("#file-list .name")).to_have_text(["_img src=x onerror=alert(1)_.txt", "agpj.exe"])


def test_a_long_name_with_an_emoji(sender, receiver):
    link, _ = send(sender, [SMALL | {"name": "a" * 175 + "😀.txt"}])
    receiver.goto(link)
    receiver.click("#view")
    assert download(receiver, "#file-list button") == ("a" * 175 + ".txt", b"hello")


def test_passing_the_link_on(sender):
    link, _ = send(sender, [SMALL], password="secret")
    message = sender.evaluate("decodeURIComponent(document.getElementById('send-mail').href)")
    assert message.startswith("mailto:?subject=Something I shared with you&body=I shared something with you via Rixate Share.")
    assert link in message and "password to open it separately" in message and "secret" not in message
    for app in ("whatsapp", "telegram", "teams"):
        assert link in sender.evaluate(f"decodeURIComponent(document.getElementById('send-{app}').href)")
    sender.click("#send-qr")
    expect(sender.locator("#qr-code svg")).to_be_visible()
    sender.click("#send-qr")
    expect(sender.locator("#qr")).to_be_hidden()


def test_the_key_never_leaves_the_browser(sender, receiver):
    requests = []
    for page in (sender, receiver):
        page.context.on("request", lambda r: requests.append(f"{r.url} {r.headers} {r.post_data_buffer}"))
    link, status = send(sender, [SMALL | {"name": "salary.txt"}], password="secret")
    receiver.goto(link)
    receiver.click("#view")
    receiver.fill("#password", "secret")
    receiver.click("#unlock")
    download(receiver, "#file-list button")
    expect(receiver.locator("#done")).to_be_visible()
    key = link.split("#")[1]
    assert len(requests) > 10
    for request in requests:
        assert key not in request and "secret" not in request and "salary" not in request


def test_status_link(sender, receiver):
    _, status = send(sender, [SMALL])
    receiver.goto(status.split("#")[0])
    expect(receiver.locator("#error")).to_contain_text("incomplete")
    receiver.goto(status[:-1])
    expect(receiver.locator("#error")).to_contain_text("no status")
    expect(receiver.locator("#delete")).to_be_hidden()


def test_changing_the_language_keeps_the_key(sender, receiver):
    link, _ = send(sender, [SMALL])
    receiver.goto(link)
    receiver.click("text=Nederlands")
    expect(receiver.locator("h1")).to_have_text("Iemand stuurde je bestanden")
    assert receiver.url == link.replace("/share/", "/nl/share/")
    receiver.click("text=Bestanden bekijken")
    expect(receiver.locator("#files-title")).to_have_text(re.compile("1 bestand"))
    receiver.goto("/")
    expect(receiver.locator("html")).to_have_attribute("lang", "nl")


@pytest.mark.parametrize("width", [320, 390, 768, 1280])
@pytest.mark.parametrize("prefix", ["", "/nl"])
def test_nothing_sticks_out(sender, new_context, width, prefix):
    page = new_context(viewport={"width": width, "height": 720}).new_page()

    def check():
        assert page.evaluate("document.documentElement.scrollWidth") <= width

    page.goto(f"{prefix}/share")
    check()
    name = "a_very_long_name_without_any_spaces_" * 4 + ".txt"
    page.set_input_files("#picker", [SMALL | {"name": name}, SMALL])
    page.click("details:not(.question) summary")
    check()
    page.click("#create")
    expect(page.locator("#ready")).to_be_visible()
    page.click("#send-qr")
    check()
    link, status = page.input_value("#link"), page.input_value("#status-link")
    page.goto(status)
    expect(page.locator("#result")).to_be_visible()
    check()
    page.goto(link)
    page.click("#report-open")
    check()
    page.click("#view")
    expect(page.locator("#files")).to_be_visible()
    check()
    page.goto(f"{prefix}/share/f/nothing")
    check()
