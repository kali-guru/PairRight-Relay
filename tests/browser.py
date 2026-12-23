"""Exercise the actual browser UI against a disposable local relay."""

import hashlib
import json
import os
import sqlite3
import tempfile
from pathlib import Path
from threading import Thread

import pytest
from playwright.sync_api import expect, sync_playwright
from werkzeug.serving import make_server

from relay import create_app, pki
from relay.receipt import verify_export

PASSPHRASE = "local demo test phrase only"
TEXT = "Only the recipient should see this. नमस्ते!"
FILE = b"%PDF-1.4\nMy local test document.\n%%EOF"


def register(page, name):
    page.fill("#name", name)
    page.fill("#password", PASSPHRASE)
    page.fill("#confirm", PASSPHRASE)
    page.click("#submitAuth")
    expect(page.locator("#profile")).to_have_text("@" + name, timeout=20000)


def pair_and_send(sender, receiver, root, direct=False):
    receiver.click("[data-page=receive]")
    code = None
    if direct:
        receiver.click("#visibility")
        expect(receiver.locator("#visibilityState")).to_contain_text("Visible")
        person = sender.get_by_role("button", name="Request transfer to @alice")
        person.click(timeout=10000)
        expect(receiver.locator("#count")).to_have_text("1", timeout=10000)
        receiver.get_by_role("button", name="Decline").click()
        expect(sender.locator("#selection")).to_contain_text(
            "2 selected", timeout=10000
        )
        person.click()
        receiver.get_by_role("button", name="Accept", exact=True).click(timeout=10000)
        expect(receiver.locator("#visibilityState")).to_have_text("Hidden")
    else:
        sender.get_by_role("button", name="Create pairing code").click()
        expect(sender.locator("#code")).to_be_visible()
        code = sender.inner_text("#code")
        receiver.fill("#pair", code)
        receiver.get_by_role("button", name="Join transfer").click()
    expect(receiver.locator("#waitingDigits")).to_be_visible()
    expect(sender.locator("#compare")).to_have_text(
        receiver.inner_text("#waitingDigits"), timeout=10000
    )
    expect(sender.locator("#approve")).to_be_disabled()
    sender.check("#matched")
    sender.click("#approve")
    expect(sender.locator("#note")).to_contain_text("Encrypted and sent", timeout=20000)
    expect(receiver.locator("#count")).to_have_text("1", timeout=12000)
    receiver.get_by_role("button", name="Open and verify").first.click(timeout=12000)
    expect(receiver.locator("#content")).to_contain_text(
        "Signed verification receipt sent."
    )
    expect(receiver.locator("#count")).to_be_hidden()
    sender.click("#allSent")
    sender.fill("#search", "no_such_user")
    expect(sender.locator("#history")).to_contain_text("No transfers match")
    sender.fill("#search", receiver.inner_text("#profile"))
    sender.get_by_role("button", name="Check signed receipt").first.click(timeout=12000)
    expect(sender.locator("#dialogTitle")).to_have_text("Verified receipt")
    with sender.expect_download() as exported:
        sender.click("#content a")
    evidence = exported.value.path().read_bytes()
    assert verify_export(evidence, root)[:2] == (
        sender.inner_text("#profile")[1:],
        receiver.inner_text("#profile")[1:],
    )
    with pytest.raises(pki.Rejected):
        verify_export(evidence, "0" * 64)
    modified = json.loads(evidence)
    modified["transfer"]["digest"] = "0" * 64
    with pytest.raises(pki.Rejected):
        verify_export(json.dumps(modified).encode(), root)
    sender.click("#close")
    return code


def main():
    errors = []
    with tempfile.TemporaryDirectory() as folder, sync_playwright() as pw:
        app = create_app(folder)
        root = pki.digest(pki.decode(app.config["ROOT_KEY"]))
        server = make_server("127.0.0.1", 0, app, threaded=True)
        Thread(target=server.serve_forever, daemon=True).start()
        browser = pw.chromium.launch(executable_path=os.getenv("CHROME_PATH"))

        def client(width):
            page = browser.new_context(
                viewport={"width": width, "height": 850}
            ).new_page()
            page.on("pageerror", lambda exc: errors.append(str(exc)))
            page.goto(f"http://127.0.0.1:{server.server_port}/")
            return page

        try:
            alice, bob = client(1300), client(375)
            register(alice, "alice")
            register(bob, "bob")
            alice.click("[data-kind=text]")
            alice.fill("#message", TEXT)
            code = pair_and_send(alice, bob, root)
            expect(bob.locator("#content pre")).to_have_text(TEXT)
            bob.click("#close")
            bob.click("[data-page=send]")
            bob.locator("#file").set_input_files(
                [
                    {
                        "name": "secret-document.pdf",
                        "mimeType": "application/pdf",
                        "buffer": FILE,
                    },
                    {
                        "name": "notes.txt",
                        "mimeType": "text/plain",
                        "buffer": b"file number two",
                    },
                ]
            )
            bob.get_by_role("button", name="Preview notes.txt").click()
            expect(bob.locator(".filePanel pre")).to_have_text("file number two")
            expect(bob.locator("#content a.download")).to_have_count(0)
            bob.click("#close")
            assert bob.evaluate("document.body.scrollWidth <= window.innerWidth")
            bob.locator("#file").set_input_files(
                {"name": "extra.txt", "mimeType": "text/plain", "buffer": b"unwanted"}
            )
            bob.get_by_role("button", name="Remove extra.txt").click()
            expect(bob.locator("#total")).to_contain_text("2 selected")
            pair_and_send(bob, alice, root, direct=True)
            expect(alice.locator(".filePanel")).to_have_count(2)
            expect(alice.locator(".fileHash code").first).to_have_text(
                hashlib.sha256(FILE).hexdigest()
            )
            expect(alice.get_by_text("Open PDF in a new tab")).to_have_attribute(
                "target", "_blank"
            )
            alice.locator(".filePanel summary").last.click()
            expect(alice.locator(".filePanel pre")).to_have_text("file number two")
            with alice.expect_download() as second:
                alice.locator(".filePanel a.download").last.click()
            assert second.value.path().read_bytes() == b"file number two"
            with alice.expect_download() as d:
                alice.locator("#content a.download").first.click()
            assert d.value.suggested_filename == "secret-document.pdf"
            assert d.value.path().read_bytes() == FILE
            alice.click("#close")
            for page in [alice, bob]:
                assert page.evaluate("document.body.scrollWidth <= window.innerWidth")
            alice.click("#profile")
            with alice.expect_download() as public:
                alice.click("#content .publicLink")
            cert_path = Path(folder) / "public.json"
            public.value.save_as(cert_path)
            alice.get_by_text("Verify a public certificate").click()
            cert_input = alice.get_by_label("PairRight public certificate")
            cert_input.set_input_files(
                {"name": "document.pdf", "mimeType": "application/pdf", "buffer": FILE}
            )
            expect(alice.locator("#content")).to_contain_text("A PDF is a document")
            cert_input.set_input_files(cert_path)
            expect(alice.locator("#content")).to_contain_text(
                "Valid certificate for @alice"
            )
            with alice.expect_download() as backup:
                alice.click("#content a.download")
            saved = Path(folder) / "alice.pairright"
            backup.value.save_as(saved)
            assert PASSPHRASE.encode() not in saved.read_bytes()
            alice.click("#close")
            alice.click("#lock")
            expect(alice.locator("#formTitle")).to_have_text("Welcome back")
            alice.fill("#password", PASSPHRASE)
            alice.click("#submitAuth")
            expect(alice.locator("#workspace")).to_be_visible()
            restored = client(420)
            restored.click("#restore")
            restored.locator("#backup").set_input_files(saved)
            restored.fill("#password", PASSPHRASE)
            restored.click("#submitAuth")
            expect(restored.locator("#profile")).to_have_text("@alice")
            restored.click("[data-page=receive]")
            restored.get_by_role("button", name="Open again").click()
            expect(restored.locator("#content")).to_contain_text("secret-document.pdf")
            restored.click("#close")
            db = sqlite3.connect(Path(folder) / "relay.sqlite3")
            assert db.execute(
                "SELECT count(*) FROM transfers WHERE receipt IS NOT NULL"
            ).fetchone() == (2,)
            raw = db.serialize()
            db.close()
            for item in [
                TEXT.encode(),
                FILE,
                b"secret-document.pdf",
                b"notes.txt",
                b"file number two",
                PASSPHRASE.encode(),
                code.replace(" ", "").encode(),
            ]:
                assert item not in raw, "Plaintext appeared in SQLite"
            restored.click("#profile")
            restored.get_by_text("Rotate or revoke keys").click()
            restored.fill("#content input[type=password]", PASSPHRASE)
            restored.once("dialog", lambda dialog: dialog.accept())
            restored.get_by_role("button", name="Rotate keys").click()
            expect(restored.locator("#note")).to_contain_text(
                "Certificate renewed", timeout=20000
            )
            restored.click("[data-page=history]")
            expect(restored.locator("#history")).to_contain_text("No transfers")
            restored.click("#profile")
            restored.get_by_text("Key history (2)").click()
            expect(restored.locator("#content")).to_contain_text("retired")
            assert not errors, errors
            print(
                "PASS: two-way browser exchange, approvals, signed receipts, file bytes, local unlock, restore, mobile width and storage checks"
            )
        finally:
            browser.close()
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    main()
