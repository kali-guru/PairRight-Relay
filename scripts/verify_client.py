"""Compare the app that a relay serves with the client manifest from a signed release.

Needs only Python. Run it from an extracted client bundle or a source checkout.
A relay could answer this tool honestly and someone else dishonestly. To avoid
trusting served code at all, use local_client.py from the same bundle.
"""

import argparse
import base64
import hashlib
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
LOOPBACK = {"127.0.0.1", "localhost", "::1"}
LIMIT = 8 * 1024**2


class Problem(Exception):
    pass


def client_folder():
    """Return the static folder and page in a bundle or in the repository."""
    for static, page in (
        (HERE / "static", HERE / "index.html"),
        (HERE.parent / "relay/static", HERE.parent / "relay/templates/index.html"),
    ):
        if static.is_dir() and page.is_file():
            return static, page
    raise Problem("Client files were not found beside this script.")


def read_manifest(path):
    raw = path.read_bytes()
    manifest = json.loads(raw)
    files = manifest.get("files")
    if (
        manifest.get("algorithm") != "sha256"
        or not isinstance(files, dict)
        or not files
    ):
        raise Problem("Unknown manifest format.")
    for name, digest in files.items():
        if not re.fullmatch(r"/[A-Za-z0-9._/-]*", name) or ".." in name:
            raise Problem(f"Unexpected path {name!r} in the manifest.")
        if not re.fullmatch(r"[0-9a-f]{64}", str(digest)):
            raise Problem(f"Invalid digest for {name}.")
    return manifest, hashlib.sha256(raw).hexdigest()


def relay_origin(value):
    url = urllib.parse.urlsplit(value)
    secure = url.scheme == "https" or (
        url.scheme == "http" and url.hostname in LOOPBACK
    )
    if not secure or not url.netloc or url.username or url.path not in ("", "/"):
        raise Problem(
            "Use the HTTPS address of the relay, such as https://share.example.org."
        )
    return f"{url.scheme}://{url.netloc}"


def script_policy(page):
    """The page may run its own files and the one import map that pins them."""
    maps = re.findall(rb'<script type="importmap">(.*?)</script>', page, re.DOTALL)
    if len(maps) != 1:
        raise Problem("The page must contain exactly one import map.")
    digest = base64.b64encode(hashlib.sha256(maps[0]).digest()).decode()
    return f"script-src 'self' 'sha256-{digest}'"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


opener = urllib.request.build_opener(NoRedirect)


def fetch(url):
    request = urllib.request.Request(url, headers={"Cache-Control": "no-cache"})
    with opener.open(request, timeout=20) as response:
        data = response.read(LIMIT + 1)
        if len(data) > LIMIT:
            raise Problem(f"{url} is unexpectedly large.")
        return data, response.headers


def verify(origin, manifest):
    """Return a list of differences between the relay and the manifest."""
    problems = []
    for path, expected in manifest["files"].items():
        try:
            data, headers = fetch(origin + path)
        except (urllib.error.URLError, OSError) as error:
            problems.append(f"{path} could not be fetched ({error}).")
            continue
        if hashlib.sha256(data).hexdigest() != expected:
            problems.append(f"{path} is different.")
        if path == "/":
            policy = headers.get("Content-Security-Policy", "")
            rules = [rule.strip() for rule in policy.split(";")]
            if (
                "default-src 'self'" not in rules
                or script_policy(data) not in rules
                or policy.count("script-src") != 1
            ):
                problems.append("The page does not restrict scripts to its own files.")
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("relay", help="Address, such as https://share.example.org")
    parser.add_argument("--manifest", type=Path, help="Manifest from a signed release")
    parser.add_argument("--digest", help="Expected client digest from the release page")
    args = parser.parse_args()
    try:
        path = args.manifest or client_folder()[0] / "client-manifest.json"
        manifest, digest = read_manifest(path)
        if args.digest and "".join(args.digest.split()).lower() != digest:
            raise Problem("The manifest does not match the digest you supplied.")
        problems = verify(relay_origin(args.relay), manifest)
    except (Problem, OSError, ValueError) as error:
        parser.exit(2, f"Could not verify. {error}\n")
    print(f"Client {manifest['version']}, digest {digest}")
    if problems:
        parser.exit(1, "\n".join(["Do not use this relay page.", *problems, ""]))
    print(f"All {len(manifest['files'])} files match.")


if __name__ == "__main__":
    main()
