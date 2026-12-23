"""Browser checks for large files, QR pairing, trust, offline use, themes and languages."""

import hashlib
import logging
import os
import re
import sys
import tempfile
from contextlib import closing
from http.server import ThreadingHTTPServer
from pathlib import Path
from threading import Thread

from flask import request
from playwright.sync_api import expect, sync_playwright
from werkzeug.serving import make_server

from relay import connect, create_app
from relay.limits import CHUNK

from .browser import PASSPHRASE, register

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import local_client  # noqa: E402

LARGE = bytes(range(256)) * (CHUNK * 2 // 256 + 40)


class Relay:
    def __init__(self, folder, **settings):
        for name, value in settings.items():
            os.environ["PAIRRIGHT_" + name] = value
        self.app = create_app(folder)
        for name in settings:
            del os.environ["PAIRRIGHT_" + name]
        self.changed = {}
        self.app.after_request(self.tamper)
        self.server = make_server("127.0.0.1", 0, self.app, threaded=True)
        Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}/"

    def tamper(self, response):
        if request.path in self.changed:
            response.direct_passthrough = False
            response.data = self.changed[request.path](response.data)
        return response

    def run(self, *args):
        return self.app.test_cli_runner().invoke(args=args).output

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def finish_pairing(sender, receiver):
    expect(receiver.locator("#waitingDigits")).to_be_visible(timeout=10000)
    expect(sender.locator("#compare")).to_have_text(
        re.sub(r"\s+", " ", receiver.inner_text("#waitingDigits")), timeout=10000
    )
    sender.check("#matched")
    sender.click("#approve")
    expect(sender.locator("#note")).to_contain_text("Encrypted and sent", timeout=30000)


def pairing_link(sender):
    """Read the link from the QR code on screen with the bundled decoder."""
    expect(sender.locator("#qr svg")).to_be_visible()
    picture = sender.locator("#qr svg").screenshot(scale="css")
    link = sender.evaluate(
        """async (bytes) => {
          const { decodeQR } = await import("/static/vendor/qr-decode.js");
          const bitmap = await createImageBitmap(new Blob([new Uint8Array(bytes)]));
          const canvas = new OffscreenCanvas(bitmap.width, bitmap.height);
          const context = canvas.getContext("2d");
          context.drawImage(bitmap, 0, 0);
          return decodeQR(context.getImageData(0, 0, bitmap.width, bitmap.height));
        }""",
        list(picture),
    )
    return link, picture


def large_file_by_qr(asha, bibek, relay):
    asha.locator("#file").set_input_files(
        [{"name": "trek.mp4", "mimeType": "video/mp4", "buffer": LARGE}]
    )
    asha.click("#invite")
    link, picture = pairing_link(asha)
    assert link.startswith(relay.url + "#pair=")
    # The scanner also accepts a picture when no camera is available.
    bibek.click("[data-page=receive]")
    bibek.click("#scan")
    bibek.locator("#content input[type=file]").set_input_files(
        {"name": "code.png", "mimeType": "image/png", "buffer": picture}
    )
    expect(bibek.locator("#linked")).to_be_visible()
    bibek.click("#join button[type=submit], #join .actions button:first-child")
    expect(bibek.locator("#senderTrust")).to_contain_text("match the QR code")
    expect(asha.locator("#peerTrust")).to_contain_text("first pairing")
    finish_pairing(asha, bibek)
    expect(asha.locator("#track")).to_have_attribute("data-stage", "done")
    bibek.get_by_role("button", name="Open and verify").click(timeout=12000)
    expect(bibek.locator("#content")).to_contain_text(
        "Signed verification receipt sent.", timeout=30000
    )
    expect(bibek.locator(".fileHash code")).to_have_text(
        hashlib.sha256(LARGE).hexdigest()
    )
    with bibek.expect_download() as saved:
        bibek.click("#content a.download")
    assert saved.value.path().read_bytes() == LARGE
    bibek.click("#close")


def wrong_sender_is_stopped(asha, bibek):
    asha.click("[data-kind=text]")
    asha.fill("#message", "hello")
    asha.click("#invite")
    link, _ = pairing_link(asha)
    changed = link[:-1] + ("0" if link[-1] != "0" else "1")
    bibek.evaluate("(hash) => (location.hash = hash)", changed.split("#")[1])
    expect(bibek.locator("#linked")).to_be_visible()
    assert "#" not in bibek.url
    bibek.get_by_role("button", name="Join transfer").click()
    expect(bibek.locator("#error")).to_contain_text("do not match the QR code")
    expect(asha.locator("#note")).to_contain_text(
        "Your selection is still here", timeout=10000
    )


def security_page(page):
    page.click("[data-page=security]")
    expect(page.locator("#verdictTitle")).to_have_text("1 thing to take care of")
    expect(page.locator("#checksIdentity [data-state=warn]")).to_contain_text(
        "Key backup"
    )
    page.click("#profile")
    with page.expect_download():
        page.click("#content a.download")
    with page.expect_download() as exported:
        page.get_by_text("Download X.509 certificates").click()
    chain = exported.value.path().read_bytes()
    assert chain.count(b"BEGIN CERTIFICATE") == 3
    page.get_by_text("Verify a public certificate").click()
    choose = page.get_by_label("PairRight public certificate")
    pem = {"name": "x.pem", "mimeType": "application/x-pem-file"}
    choose.set_input_files({**pem, "buffer": chain})
    expect(page.locator("#content")).to_contain_text("Valid certificate for @asha")
    broken = chain.replace(chain[60:64], b"AAAA", 1)
    choose.set_input_files({**pem, "buffer": broken})
    expect(page.locator("#content")).to_contain_text("Could not verify")
    page.click("#close")
    page.click("#recheck")
    expect(page.locator("#verdictTitle")).to_have_text("Everything checks out")
    expect(page.locator("#contacts")).to_contain_text("@bibek")
    expect(page.locator("#activity")).to_contain_text("Compared digits with @bibek")


def key_change_warning(asha, bibek):
    bibek.click("#profile")
    bibek.get_by_text("Rotate or revoke keys").click()
    bibek.fill("#content input[type=password]", PASSPHRASE)
    bibek.once("dialog", lambda dialog: dialog.accept())
    bibek.get_by_role("button", name="Rotate keys").click()
    expect(bibek.locator("#note")).to_contain_text("renewed", timeout=20000)
    asha.click("[data-page=send]")
    asha.click("[data-kind=text]")
    asha.fill("#message", "again")
    asha.click("#invite")
    expect(asha.locator("#code")).not_to_be_empty()
    bibek.click("[data-page=receive]")
    bibek.fill("#pair", asha.inner_text("#code"))
    bibek.get_by_role("button", name="Join transfer").click()
    expect(asha.locator(".trust.changed")).to_contain_text(
        "are different", timeout=9000
    )
    finish_pairing(asha, bibek)


def appearance(page, width):
    """Both languages and themes stay within the screen on every page."""
    for language, heading in (("ne", "सुरक्षा"), ("en", "Security")):
        page.click("#openSettings")
        page.click(f"[data-language={language}]")
        page.click("#themes [data-theme=dark]")
        ground = page.evaluate("getComputedStyle(document.body).backgroundColor")
        page.click("#themes [data-theme=light]")
        assert page.evaluate("document.documentElement.dataset.theme") == "light"
        page.keyboard.press("Escape")
        for target in ("send", "receive", "history", "security"):
            page.click(f"[data-page={target}]")
            fits = "document.documentElement.scrollWidth <= window.innerWidth"
            assert page.evaluate(fits), (width, language, target)
        expect(page.locator("#pageTitle")).to_have_text(heading)
        assert page.evaluate("document.documentElement.lang") == language
        assert ground
    page.wait_for_function("document.fonts.check('16px Anek')")


def offline_and_updates(client, relay):
    page = client(900)
    page.evaluate("navigator.serviceWorker.ready.then(() => true)")
    page.reload()
    assert page.evaluate("!!navigator.serviceWorker.controller")
    page.context.set_offline(True)
    page.reload()
    expect(page.locator("#submitAuth")).to_be_visible()
    expect(page.locator("#error")).to_contain_text("cannot be reached")
    page.context.set_offline(False)
    # A changed script does not reach a browser that already holds a checked copy.
    relay.changed["/static/app.js"] = lambda data: data + b"\nwindow.injected = true;"
    page.reload()
    expect(page.locator("#submitAuth")).to_be_enabled()
    assert page.evaluate("window.injected") is None
    relay.changed.clear()
    # A first visit refuses it because the page pins every script by digest, including
    # modules that only other modules load.
    for path in ("app.js", "crypto.js", "x509.js", "theme.js"):
        relay.changed["/static/" + path] = lambda data: (
            data + b"\nwindow.injected = true;"
        )
        fresh = client(900)
        fresh.wait_for_timeout(300)
        assert fresh.evaluate("window.injected") is None, path
        relay.changed.clear()
    # A complete new version waits until the person accepts it.
    relay.changed["/sw.js"] = lambda data: data.replace(
        b'const VERSION = "', b'const VERSION = "next-'
    )
    page.reload()
    expect(page.locator("#update")).to_be_visible(timeout=10000)
    with page.expect_navigation():
        page.click("#applyUpdate")
    assert page.evaluate("caches.keys()")[0].startswith("pairright-next-")
    relay.changed.clear()


def controlled_enrollment(client):
    with tempfile.TemporaryDirectory() as folder:
        relay = Relay(folder, ENROLLMENT="token")
        page = client(420, relay.url)
        expect(page.locator("#token")).to_be_visible()
        page.fill("#token", relay.run("enroll-token").strip())
        register(page, "chandra")
        relay.close()
    with tempfile.TemporaryDirectory() as folder:
        relay = Relay(folder, ENROLLMENT="approval")
        page = client(420, relay.url)
        page.fill("#name", "deepa")
        page.fill("#password", PASSPHRASE)
        page.fill("#confirm", PASSPHRASE)
        page.click("#submitAuth")
        expect(page.locator("#dialogTitle")).to_have_text(
            "Waiting for approval", timeout=20000
        )
        fingerprint = page.inner_text("#content code")
        page.click("#close")
        output = relay.run("approve", "deepa", "--fingerprint", fingerprint)
        assert "Approved" in output
        page.click("[data-mode=unlock]")
        page.fill("#name", "deepa")
        page.fill("#password", PASSPHRASE)
        page.click("#submitAuth")
        expect(page.locator("#profile")).to_have_text("@deepa", timeout=20000)
        relay.close()


def local_copy(client, relay):
    """The app from a checked bundle works against a relay that serves other code."""
    _, _, files = local_client.load_client()
    server = ThreadingHTTPServer(
        ("127.0.0.1", 0), local_client.handler(relay.url.rstrip("/"), files)
    )
    Thread(target=server.serve_forever, daemon=True).start()
    relay.changed["/static/app.js"] = lambda data: b"window.injected = true;"
    page = client(1000, f"http://127.0.0.1:{server.server_port}/")
    register(page, "esha")
    page.click("[data-page=security]")
    expect(page.locator("#verdictTitle")).to_have_text(
        "1 thing to take care of", timeout=10000
    )
    assert page.evaluate("window.injected") is None
    relay.changed.clear()
    server.shutdown()
    server.server_close()


def main():
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    errors = []
    with tempfile.TemporaryDirectory() as folder, sync_playwright() as pw:
        relay = Relay(folder)
        browser = pw.chromium.launch(executable_path=os.getenv("CHROME_PATH"))

        def client(width, url=relay.url, **options):
            context = browser.new_context(
                viewport={"width": width, "height": 850}, **options
            )
            page = context.new_page()
            page.on("pageerror", lambda exc: errors.append(str(exc)))
            page.goto(url)
            return page

        try:
            asha, bibek = client(1280), client(390)
            register(asha, "asha")
            register(bibek, "bibek")
            large_file_by_qr(asha, bibek, relay)
            wrong_sender_is_stopped(asha, bibek)
            security_page(asha)
            key_change_warning(asha, bibek)
            with closing(connect(relay.app.config["DATABASE"])) as db:
                raw = db.serialize()
            assert LARGE[:4096] not in raw and b"trek.mp4" not in raw
            for width in (320, 390, 768, 1024):
                bibek.set_viewport_size({"width": width, "height": 800})
                appearance(bibek, width)
            still = client(390, reduced_motion="reduce")
            style = (
                "getComputedStyle(document.querySelector('button')).transitionDuration"
            )
            assert float(still.evaluate(style).split("s")[0]) < 0.001
            offline_and_updates(client, relay)
            controlled_enrollment(client)
            local_copy(client, relay)
            assert not errors, errors
            print(
                "PASS: large files, QR pairing, key warnings, security checks, "
                "offline copy, updates, enrollment, local client, themes and languages"
            )
        finally:
            browser.close()
            relay.close()


if __name__ == "__main__":
    main()
