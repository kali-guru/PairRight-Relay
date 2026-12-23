"""Application factory for the single-host relay."""

import base64
import hashlib
import os
import re
import secrets
import sqlite3
import threading
from contextlib import closing
from pathlib import Path

from flask import Flask, Response, g, jsonify, request, send_from_directory
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix

from . import cli, pki, x509
from .api import api as routes
from .limits import CHUNK, TAG, Limits


def connect(path):
    db = sqlite3.connect(path, timeout=10)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    return db


def purge_expired(db):
    """Apply the same expiry policy on requests, scheduled runs and manual cleanup."""
    stamp = pki.now()
    for table in (
        "sessions",
        "challenges",
        "rates",
        "availability",
        "offers",
        "tokens",
        "applications",
    ):
        db.execute(f"DELETE FROM {table} WHERE expires<=?", (stamp,))
    return db.execute("DELETE FROM transfers WHERE expires<=?", (stamp,)).rowcount


def upgrade(db, root, origin):
    """Add newer columns in place and certify accounts that predate X.509 support."""
    for table, columns in {
        "certs": ("x509_sign TEXT", "x509_wrap TEXT", "ended INTEGER", "reason TEXT"),
        "challenges": ("wrap TEXT", "secret BLOB"),
        "transfers": ("bytes INTEGER NOT NULL DEFAULT 0", "plain INTEGER"),
    }.items():
        present = {row["name"] for row in db.execute(f"PRAGMA table_info({table})")}
        for column in columns:
            if column.split()[0] not in present:
                db.execute(f"ALTER TABLE {table} ADD COLUMN {column}")
    db.execute(
        "UPDATE transfers SET bytes=length(ciphertext) WHERE bytes=0 AND ciphertext IS NOT NULL"
    )
    for row in db.execute("SELECT * FROM certs WHERE x509_sign IS NULL").fetchall():
        pair = x509.issue_pair(root, dict(row), origin)
        db.execute(
            "UPDATE certs SET x509_sign=?, x509_wrap=? WHERE id=?",
            (pair["x509_sign"], pair["x509_wrap"], row["id"]),
        )
    db.commit()


def script_policy():
    """Allow our own files and the one inline import map that pins their digests."""
    page = Path(__file__).with_name("templates") / "index.html"
    pins = re.search(rb'<script type="importmap">(.*?)</script>', page.read_bytes())
    digest = base64.b64encode(hashlib.sha256(pins[1]).digest()).decode()
    return f"script-src 'self' 'sha256-{digest}'"


def read_configuration():
    enrollment = os.environ.get("PAIRRIGHT_ENROLLMENT") or "open"
    if enrollment not in ("open", "token", "approval", "closed"):
        raise RuntimeError(
            "PAIRRIGHT_ENROLLMENT must be open, token, approval or closed."
        )
    origin = os.environ.get("PAIRRIGHT_ORIGIN") or None
    if origin and not re.fullmatch(r"https?://[A-Za-z0-9.-]+(:\d{1,5})?", origin):
        raise RuntimeError(
            "PAIRRIGHT_ORIGIN must be an origin such as https://share.example.org."
        )
    return enrollment, origin


def create_app(data_dir=None):
    app = Flask(__name__)
    enrollment, origin = read_configuration()
    scripts = script_policy()
    limits = Limits.from_environment()
    folder = Path(data_dir or os.environ.get("PAIRRIGHT_DATA", "data")).resolve()
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = folder / "relay.sqlite3"
    configured = os.environ.get("PAIRRIGHT_CA_PASSWORD")
    if configured is None and os.getenv("PAIRRIGHT_HTTPS") == "1":
        raise RuntimeError("Supply PAIRRIGHT_CA_PASSWORD for the HTTPS deployment.")
    if configured is None:
        # Local demo only. A mounted secret outside the data directory is preferable.
        secret = folder / "local-unlock.key"
        if not secret.exists():
            if (folder / "authority.pem").exists():
                raise RuntimeError("Supply the original PAIRRIGHT_CA_PASSWORD.")
            with secret.open("xb") as out:
                out.write(secrets.token_bytes(48))
            secret.chmod(0o600)
        password = secret.read_bytes()
    else:
        password = configured.encode()
    if len(password) < 32:
        raise RuntimeError("Use at least 32 bytes for PAIRRIGHT_CA_PASSWORD.")
    root = pki.load_root(folder, password, path.exists())
    (folder / "authority.pem").chmod(0o600)
    authority = x509.load_authority(folder, root)
    app.config.update(
        MAX_CONTENT_LENGTH=36 * 1024**2,
        DATABASE=path,
        SECURE=os.getenv("PAIRRIGHT_HTTPS") == "1",
        ROOT=root,
        ROOT_KEY=pki.spki(root.public_key()),
        AUTHORITY=authority.public_bytes(pki.ser.Encoding.DER),
        FOLDER=folder,
        LIMITS=limits,
        ENROLLMENT=enrollment,
        ORIGIN=origin,
    )
    if os.getenv("PAIRRIGHT_PROXY") == "1":
        # Only when a trusted reverse proxy is the sole way to reach this server.
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1)
    uploads = threading.BoundedSemaphore(limits.uploads)
    fingerprint = pki.digest(pki.decode(app.config["ROOT_KEY"]))
    db = connect(path)
    db.executescript(Path(__file__).with_name("schema.sql").read_text())
    known = db.execute("SELECT fingerprint FROM authorities").fetchone()
    if known is None:
        db.execute("INSERT INTO authorities VALUES(?)", (fingerprint,))
        db.commit()
    elif known[0] != fingerprint:
        raise RuntimeError("The relay database and root key do not match.")
    upgrade(db, root, origin)
    db.close()
    app.register_blueprint(routes)

    @app.before_request
    def begin():
        if request.blueprint != "api":
            return
        pki.require(
            request.headers.get("X-PairRight") == "1"
            and request.headers.get("Sec-Fetch-Site", "same-origin") == "same-origin",
            "Use the PairRight app on this origin.",
            403,
        )
        upload = request.endpoint in ("api.send", "api.part_upload")
        if upload:
            # Bound memory before reading a body. The browser waits and retries.
            pki.require(
                uploads.acquire(blocking=False),
                "The relay is busy with other uploads. Please try again.",
                503,
            )
            g.slot = True
        if request.endpoint == "api.part_upload":
            pki.require(
                request.mimetype == "application/octet-stream",
                "Expected binary data.",
                415,
            )
            request.max_content_length = CHUNK + TAG
            # Read the complete body before opening the write transaction.
            g.part = request.get_data()
            position = request.headers.get("X-PairRight-Part", "")
            g.body = {
                "actor": request.headers.get("X-PairRight-Actor"),
                "id": request.headers.get("X-PairRight-Transfer"),
                "position": int(position)
                if re.fullmatch("[0-9]{1,6}", position, re.ASCII)
                else None,
            }
        else:
            pki.require(request.is_json, "Expected JSON.", 415)
            if not upload:
                request.max_content_length = 16384
            g.body = request.get_json()
            pki.require(type(g.body) is dict, "Expected a JSON object.")
        g.db = connect(path)
        # Authorize and change state in one transaction, including single-use codes.
        g.db.execute("BEGIN IMMEDIATE")
        purge_expired(g.db)

    @app.after_request
    def finish(response):
        if "db" in g and response.status_code < 400:
            g.db.commit()
        response.headers.update(
            {
                "Content-Security-Policy": f"default-src 'self'; {scripts}; "
                "frame-ancestors 'none'; object-src 'none'; "
                "base-uri 'none'; form-action 'self'; img-src 'self' blob:; media-src 'self' blob:",
                "Referrer-Policy": "no-referrer",
                "X-Content-Type-Options": "nosniff",
                "Cross-Origin-Opener-Policy": "same-origin",
                "Cross-Origin-Resource-Policy": "same-origin",
                "X-Frame-Options": "DENY",
                "Permissions-Policy": "camera=(self), microphone=(), geolocation=(), payment=(), usb=()",
                "Cache-Control": "no-store",
            }
        )
        if app.config["SECURE"]:
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
        return response

    @app.teardown_request
    def close_db(exc):
        if g.pop("slot", False):
            uploads.release()
        if "db" in g:
            g.db.close()

    @app.errorhandler(pki.Rejected)
    def rejected(error):
        return jsonify(error=str(error)), error.status

    @app.errorhandler(HTTPException)
    def http_error(error):
        return jsonify(error=error.description), error.code

    # The client is served byte for byte, so anyone can compare it with a release.
    # These paths sit at the root because a service worker only controls paths below it.
    @app.get("/")
    def home():
        return send_from_directory(app.root_path, "templates/index.html")

    @app.get("/sw.js")
    @app.get("/client-manifest.json")
    def client_file():
        return send_from_directory(app.static_folder, request.path[1:])

    @app.get("/manifest.webmanifest")
    def web_manifest():
        return send_from_directory(
            app.static_folder,
            "manifest.webmanifest",
            mimetype="application/manifest+json",
        )

    @app.get("/health")
    def health():
        return jsonify(status="ok")

    @app.get("/pki/authority.crt")
    def authority_certificate():
        """The root certificate for standard tools. Compare its key fingerprint first."""
        return Response(
            authority.public_bytes(pki.ser.Encoding.PEM),
            mimetype="application/x-pem-file",
        )

    crl = {}
    crl_lock = threading.Lock()

    @app.get("/pki/authority.crl")
    def authority_crl():
        with closing(connect(path)) as db, crl_lock:
            rows = db.execute(
                "SELECT id,ended,reason FROM certs WHERE state!='active' AND end+?>? ORDER BY rowid",
                (30 * 86400, pki.now()),
            ).fetchall()
            key = (pki.now() // 60, len(rows), rows[-1]["id"] if rows else None)
            if crl.get("key") != key:
                crl.update(key=key, der=x509.revocation_list(root, rows))
            return Response(crl["der"], mimetype="application/pkix-crl")

    cli.register(app, connect, purge_expired)

    if os.getenv("PAIRRIGHT_SWEEP") == "1":
        # In the single-worker container, also purge on idle installations.
        def sweep():
            stop = threading.Event()
            while not stop.wait(60):
                try:
                    with closing(connect(path)) as db, db:
                        purge_expired(db)
                except sqlite3.Error:
                    app.logger.exception("Expiry sweep failed")

        threading.Thread(target=sweep, daemon=True).start()
    return app
