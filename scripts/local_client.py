"""Run a checked copy of the app on this computer and connect it to a relay.

The relay then handles only encrypted packages and public data. It never supplies the
JavaScript that uses your keys. Needs only Python. Keys are saved for this local
address, so restore your encrypted backup here the first time.
"""

import argparse
import hashlib
import mimetypes
import re
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import verify_client
from verify_client import Problem, opener

MAX_BODY = 37 * 1024**2
POLICY = {
    "Content-Security-Policy": "default-src 'self'; {scripts}; frame-ancestors 'none'; object-src 'none'; "
    "base-uri 'none'; form-action 'self'; img-src 'self' blob:; media-src 'self' blob:",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "X-Frame-Options": "DENY",
    "Permissions-Policy": "camera=(self), microphone=(), geolocation=(), payment=(), usb=()",
    "Cache-Control": "no-store",
}
FORWARD = (
    "Content-Type",
    "Cookie",
    "X-PairRight",
    "X-PairRight-Actor",
    "X-PairRight-Transfer",
    "X-PairRight-Part",
)
ROOT_FILES = {"/sw.js", "/manifest.webmanifest"}
TYPES = {".js": "text/javascript", ".webmanifest": "application/manifest+json"}


def load_client(expected=None):
    """Read every file once and refuse to start unless all digests match."""
    static, page = verify_client.client_folder()
    source = static / "client-manifest.json"
    manifest, digest = verify_client.read_manifest(source)
    if expected and "".join(expected.split()).lower() != digest:
        raise Problem("The manifest does not match the digest you supplied.")
    files = {"/client-manifest.json": source.read_bytes()}
    for path, wanted in manifest["files"].items():
        if path == "/":
            file = page
        elif path in ROOT_FILES:
            file = static / path[1:]
        else:
            file = static / path.removeprefix("/static/")
        data = file.read_bytes()
        if hashlib.sha256(data).hexdigest() != wanted:
            raise Problem(f"{file.name} does not match the manifest.")
        files[path] = data
    return manifest, digest, files


def handler(relay, files):
    scripts = verify_client.script_policy(files["/"])
    headers = {
        name: value.replace("{scripts}", scripts) for name, value in POLICY.items()
    }

    class Client(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "PairRightClient"

        def log_message(self, *args):
            pass

        def reply(self, status, data, kind, extra=()):
            self.send_response(status)
            for name, value in {**headers, "Content-Type": kind, **dict(extra)}.items():
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def refuse(self, status, message):
            self.close_connection = True
            self.reply(status, b'{"error":"%s"}' % message.encode(), "application/json")

        def allowed(self):
            # Another website must not reach the relay session through this port.
            port = self.server.server_port
            return self.headers.get("Host") in (
                f"127.0.0.1:{port}",
                f"localhost:{port}",
            )

        def do_GET(self):
            path = self.path.partition("?")[0]
            if not self.allowed():
                self.refuse(403, "Open the local address shown in the terminal.")
            elif path in files:
                suffix = Path(path).suffix
                kind = TYPES.get(suffix) or mimetypes.guess_type(path)[0] or "text/html"
                if kind.startswith("text/"):
                    kind += "; charset=utf-8"
                self.reply(200, files[path], kind)
            elif path in ("/pki/authority.crt", "/pki/authority.crl"):
                self.forward(path, None)
            else:
                self.refuse(404, "Not found.")

        def do_POST(self):
            length = self.headers.get("Content-Length", "")
            if (
                not self.allowed()
                or self.headers.get("X-PairRight") != "1"
                or self.headers.get("Sec-Fetch-Site", "same-origin") != "same-origin"
                or not re.fullmatch("/api/[a-z-]+", self.path)
            ):
                self.refuse(403, "Use the PairRight app on this origin.")
            elif not length.isascii() or not length.isdigit() or int(length) > MAX_BODY:
                self.refuse(413, "This request is too large.")
            else:
                self.forward(self.path, self.rfile.read(int(length)))

        def forward(self, path, body):
            passed = {n: self.headers[n] for n in FORWARD if self.headers.get(n)}
            request = urllib.request.Request(relay + path, data=body, headers=passed)
            try:
                response = opener.open(request, timeout=180)
            except urllib.error.HTTPError as error:
                response = error
            except OSError:
                self.refuse(502, "Relay unavailable. Try again later.")
                return
            with response:
                data = response.read(MAX_BODY)
                extra = []
                for cookie in response.headers.get_all("Set-Cookie") or []:
                    # Loopback pages use http, where some browsers drop Secure cookies.
                    extra.append(
                        (
                            "Set-Cookie",
                            re.sub(r";\s*Secure", "", cookie, flags=re.IGNORECASE),
                        )
                    )
                kind = response.headers.get("Content-Type", "application/octet-stream")
                self.reply(response.status, data, kind, extra)

    return Client


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--relay", required=True, help="https://share.example.org")
    parser.add_argument("--port", type=int, default=8090)
    parser.add_argument("--digest", help="Expected client digest from the release page")
    args = parser.parse_args()
    try:
        relay = verify_client.relay_origin(args.relay)
        manifest, digest, files = load_client(args.digest)
        server = ThreadingHTTPServer(("127.0.0.1", args.port), handler(relay, files))
    except (Problem, OSError, ValueError) as error:
        parser.exit(2, f"Could not start. {error}\n")
    print(f"Client {manifest['version']}, digest {digest}")
    print(f"Open http://127.0.0.1:{server.server_port} to use {relay}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.server_close()


if __name__ == "__main__":
    main()
