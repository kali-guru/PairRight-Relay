"""Application factory for the single-host relay."""

import os
import secrets
import sqlite3
import threading
from contextlib import closing
from pathlib import Path

import click
from flask import Flask, g, jsonify, render_template, request
from werkzeug.exceptions import HTTPException

from . import pki
from .api import api as routes
from .api import invalidate


def connect(path):
    db = sqlite3.connect(path, timeout=10)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    return db


def purge_expired(db):
    """Apply the same expiry policy on requests, scheduled runs and manual cleanup."""
    stamp = pki.now()
    for table in ("sessions", "challenges", "rates", "availability", "offers"):
        db.execute(f"DELETE FROM {table} WHERE expires<=?", (stamp,))
    return db.execute("DELETE FROM transfers WHERE expires<=?", (stamp,)).rowcount


def create_app(data_dir=None):
    app = Flask(__name__)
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
    app.config.update(
        MAX_CONTENT_LENGTH=36 * 1024**2,
        DATABASE=path,
        SECURE=os.getenv("PAIRRIGHT_HTTPS") == "1",
        ROOT=root,
        ROOT_KEY=pki.spki(root.public_key()),
    )
    fingerprint = pki.digest(pki.decode(app.config["ROOT_KEY"]))
    db = connect(path)
    db.executescript(Path(__file__).with_name("schema.sql").read_text())
    known = db.execute("SELECT fingerprint FROM authorities").fetchone()
    if known is None:
        db.execute("INSERT INTO authorities VALUES(?)", (fingerprint,))
        db.commit()
    elif known[0] != fingerprint:
        raise RuntimeError("The relay database and root key do not match.")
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
        pki.require(request.is_json, "Expected JSON.", 415)
        if not request.path.endswith("/send"):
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
                "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; object-src 'none'; "
                "base-uri 'none'; form-action 'self'; img-src 'self' blob:; media-src 'self' blob:",
                "Referrer-Policy": "no-referrer",
                "X-Content-Type-Options": "nosniff",
                "Cross-Origin-Opener-Policy": "same-origin",
                "Cross-Origin-Resource-Policy": "same-origin",
                "X-Frame-Options": "DENY",
                "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
                "Cache-Control": "no-store",
            }
        )
        if app.config["SECURE"]:
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
        return response

    @app.teardown_request
    def close_db(exc):
        if "db" in g:
            g.db.close()

    @app.errorhandler(pki.Rejected)
    def rejected(error):
        return jsonify(error=str(error)), error.status

    @app.errorhandler(HTTPException)
    def http_error(error):
        return jsonify(error=error.description), error.code

    @app.get("/")
    def home():
        return render_template("index.html")

    @app.get("/health")
    def health():
        return jsonify(status="ok")

    @app.cli.command("revoke")
    @click.argument("name")
    def revoke(name):
        """Disable a lost or compromised identity and clear its transfers."""
        with closing(connect(path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            cert = db.execute(
                "SELECT id FROM certs WHERE name=? AND state='active'", (name,)
            ).fetchone()
            if not cert:
                raise click.ClickException("No active identity with that name.")
            invalidate(db, cert["id"], "revoked")
        click.echo("Identity revoked.")

    @app.cli.command("fingerprint")
    def print_fingerprint():
        """Display the trust anchor for out-of-band comparison."""
        click.echo(fingerprint)

    @app.cli.command("purge")
    def purge():
        """Remove expired temporary records even on an idle installation."""
        with closing(connect(path)) as db, db:
            count = purge_expired(db)
        click.echo(
            f"Removed {count} expired transfers and cleared expired temporary records."
        )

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
