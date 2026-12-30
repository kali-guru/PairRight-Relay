"""The served client, its manifest and the two tools that check it."""

import hashlib
import json
import re
import shutil
import subprocess
import sys
import tarfile
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from threading import Thread

import pytest
from werkzeug.serving import make_server

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import build_client
import local_client
import verify_client


def serve(server):
    Thread(target=server.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{server.server_port}"


@pytest.fixture
def relay(app):
    server = make_server("127.0.0.1", 0, app, threaded=True)
    yield serve(server)
    server.shutdown()


def test_generated_files_are_current():
    for path, data in build_client.build().items():
        assert path.read_bytes() == data, f"Run scripts/build_client.py for {path.name}"


def test_relay_serves_exact_manifest_files(app):
    client = app.test_client()
    manifest = client.get("/client-manifest.json").get_json()
    for path, digest in manifest["files"].items():
        response = client.get(path)
        assert response.status_code == 200, path
        assert hashlib.sha256(response.data).hexdigest() == digest, path
    kinds = {"/sw.js": "javascript", "/manifest.webmanifest": "manifest+json"}
    for path, kind in kinds.items():
        assert kind in client.get(path).content_type


def test_page_uses_only_listed_files_without_inline_code(app):
    page = app.test_client().get("/").get_data(as_text=True)
    listed = app.test_client().get("/client-manifest.json").get_json()["files"]
    head = page[: page.index("</head>")]
    for link in re.findall(r'(?:src|href)="(/[^"]*)"', page):
        assert link in listed, link
    inline = re.findall(r"<script(?![^>]*\bsrc=)[^>]*>", page)
    assert inline == ['<script type="importmap">']
    assert not re.search(r"<style|\son\w+=|\sstyle=", page)
    assert "//" not in re.sub(r"<!--.*?-->|sha384-[^\"]+", "", head, flags=re.DOTALL)
    for line in re.findall(r"<script[^>]*\bsrc=[^>]*>", head):
        assert "integrity=" in line
    pins = json.loads(re.search(r'importmap">(.*?)</script>', head)[1])["integrity"]
    modules = {p for p in listed if p.endswith(".js")} - {"/sw.js", "/static/theme.js"}
    assert set(pins) == modules


def test_installable_manifest_and_icons(app):
    client = app.test_client()
    manifest = client.get("/manifest.webmanifest").get_json(force=True)
    assert manifest["display"] == "standalone" and manifest["scope"] == "/"
    for icon in manifest["icons"]:
        data = client.get(icon["src"]).data
        width, height = (int.from_bytes(data[i : i + 4], "big") for i in (16, 20))
        assert f"{width}x{height}" == icon["sizes"]


def test_verifier_accepts_release_and_reports_changes(relay, tmp_path):
    source = ROOT / "relay/static/client-manifest.json"
    manifest, digest = verify_client.read_manifest(source)
    assert verify_client.verify(relay, manifest) == []
    changed = {**manifest, "files": {**manifest["files"], "/static/app.js": "0" * 64}}
    changed["files"]["/static/missing.js"] = "0" * 64
    problems = verify_client.verify(relay, changed)
    assert len(problems) == 2 and "/static/app.js is different." in problems
    command = [sys.executable, "scripts/verify_client.py", relay]
    good = subprocess.run(
        [*command, "--digest", digest.upper()],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert good.returncode == 0 and digest in good.stdout
    wrong = subprocess.run([*command, "--digest", "0" * 64], cwd=ROOT, check=False)
    assert wrong.returncode == 2
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(changed))
    bad = subprocess.run([*command, "--manifest", path], cwd=ROOT, check=False)
    assert bad.returncode == 1


@pytest.mark.parametrize(
    "address",
    [
        "http://share.example.org",
        "https://share.example.org/path",
        "ftp://example.org",
        "https://user@example.org",
        "example.org",
    ],
)
def test_verifier_requires_secure_relay_address(address):
    with pytest.raises(verify_client.Problem):
        verify_client.relay_origin(address)


@pytest.mark.parametrize("path", ["/../secret", "relative.js", "/a b"])
def test_manifest_paths_are_restricted(tmp_path, path):
    source = tmp_path / "manifest.json"
    source.write_text(json.dumps({"algorithm": "sha256", "files": {path: "0" * 64}}))
    with pytest.raises(verify_client.Problem):
        verify_client.read_manifest(source)


def test_bundle_is_reproducible_and_rejects_modified_files(tmp_path):
    first = build_client.archive(tmp_path / "one")
    second = build_client.archive(tmp_path / "two")
    assert first.read_bytes() == second.read_bytes()
    with tarfile.open(first) as tar:
        tar.extractall(tmp_path, filter="data")
    folder = next(tmp_path.glob("pairright-client-v*"))
    script = folder / "static/app.js"
    script.write_text(script.read_text() + "\n// changed")
    result = subprocess.run(
        [sys.executable, "local_client.py", "--relay", "https://share.example.org"],
        cwd=folder,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert result.returncode == 2 and "app.js does not match" in result.stderr
    shutil.rmtree(folder)


def test_local_client_serves_own_files_and_forwards_api(relay):
    _, _, files = local_client.load_client()
    server = ThreadingHTTPServer(("127.0.0.1", 0), local_client.handler(relay, files))
    origin = serve(server)

    def call(path, data=None, **headers):
        request = urllib.request.Request(
            origin + path,
            data=data,
            headers={"Content-Type": "application/json", **headers},
        )
        try:
            with urllib.request.urlopen(request) as response:
                return response.status, response.read()
        except urllib.error.HTTPError as error:
            return error.code, error.read()

    try:
        assert call("/")[1] == files["/"]
        assert call("/pki/authority.crt")[1].startswith(b"-----BEGIN CERTIFICATE")
        app_header = {"X-PairRight": "1"}
        status, body = call("/api/root", b"{}", **app_header)
        assert status == 200 and json.loads(body)["root"]
        assert call("/api/list", b"{}", **app_header)[0] == 401
        assert call("/api/root", b"{}")[0] == 403
        assert call("/api/../root", b"{}", **app_header)[0] == 403
        assert call("/health")[0] == 404
        cross = {**app_header, "Sec-Fetch-Site": "cross-site"}
        assert call("/api/root", b"{}", **cross)[0] == 403
        assert call("/", Host="attacker.example")[0] == 403
    finally:
        server.shutdown()
        server.server_close()
