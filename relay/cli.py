"""Operator commands. Run them with python -m flask --app relay COMMAND."""

import secrets
import sqlite3
from contextlib import closing

import click

from . import pki, x509
from .api import CODE_ALPHABET, add_certificate, fingerprints, invalidate
from .limits import MIB, stored


def register(app, connect, purge_expired):
    path = app.config["DATABASE"]
    root = app.config["ROOT"]

    def database():
        return closing(connect(path))

    @app.cli.command("revoke")
    @click.argument("name")
    @click.option(
        "--reason",
        type=click.Choice(sorted(x509.REASONS)),
        default="key_compromise",
        show_default=True,
    )
    def revoke(name, reason):
        """Disable a lost or compromised identity and clear its transfers."""
        with database() as db, db:
            db.execute("BEGIN IMMEDIATE")
            cert = db.execute(
                "SELECT id FROM certs WHERE name=? AND state='active'", (name,)
            ).fetchone()
            if not cert:
                raise click.ClickException("No active identity with that name.")
            invalidate(db, cert["id"], "revoked", reason)
        click.echo("Identity revoked.")

    @app.cli.command("fingerprint")
    def print_fingerprint():
        """Display the trust anchor for out-of-band comparison."""
        click.echo(pki.digest(pki.decode(app.config["ROOT_KEY"])))

    @app.cli.command("purge")
    @click.option(
        "--compact", is_flag=True, help="Also return freed space to the disk."
    )
    def purge(compact):
        """Remove expired temporary records even on an idle installation."""
        with database() as db:
            with db:
                count = purge_expired(db)
            if compact:
                db.execute("VACUUM")
        click.echo(
            f"Removed {count} expired transfers and cleared expired temporary records."
        )

    @app.cli.command("identities")
    def identities():
        """List accounts with their state, expiry and signing key fingerprint."""
        with database() as db:
            for row in db.execute("SELECT * FROM certs ORDER BY name, rowid"):
                click.echo(
                    f"{row['name']:<24} {row['state']:<8} "
                    f"until {x509.moment(row['end']):%Y-%m-%d} {fingerprints(row)}"
                )

    @app.cli.command("enroll-token")
    @click.option("--name", help="Reserve the token for one username.")
    @click.option("--hours", type=click.IntRange(1, 720), default=24, show_default=True)
    def enroll_token(name, hours):
        """Create a single-use enrollment token. It is shown once."""
        token = "".join(secrets.choice(CODE_ALPHABET) for _ in range(20))
        with database() as db, db:
            db.execute(
                "INSERT INTO tokens VALUES(?,?,?)",
                (pki.digest(token.encode()), name, pki.now() + hours * 3600),
            )
        click.echo("-".join(token[i : i + 5] for i in range(0, 20, 5)))

    @app.cli.command("applications")
    def applications():
        """List accounts that are waiting for approval."""
        with database() as db:
            rows = db.execute(
                "SELECT * FROM applications WHERE expires>? ORDER BY created",
                (pki.now(),),
            ).fetchall()
        for row in rows:
            click.echo(f"{row['name']:<24} {fingerprints(row)}")
        if not rows:
            click.echo("No applications are waiting.")

    @app.cli.command("approve")
    @click.argument("name")
    @click.option(
        "--fingerprint",
        required=True,
        help="Signing key fingerprint read out by the applicant.",
    )
    def approve(name, fingerprint):
        """Certify an application after checking its fingerprint with the person."""
        expected = "".join(fingerprint.split()).lower()
        with database() as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT * FROM applications WHERE name=? AND expires>?",
                (name, pki.now()),
            ).fetchone()
            if not row:
                raise click.ClickException("No application with that name.")
            if fingerprints(row) != expected:
                raise click.ClickException(
                    "The fingerprint does not match this application. Nothing was approved."
                )
            try:
                add_certificate(
                    db, root, app.config["ORIGIN"], name, row["sign"], row["wrap"]
                )
            except (sqlite3.IntegrityError, pki.Rejected):
                raise click.ClickException(
                    "That name or key is already registered."
                ) from None
            db.execute("DELETE FROM applications WHERE name=?", (name,))
        click.echo(f"Approved @{name}. They can now unlock their account.")

    @app.cli.command("reject")
    @click.argument("name")
    def reject(name):
        """Discard an application."""
        with database() as db, db:
            if not db.execute(
                "DELETE FROM applications WHERE name=?", (name,)
            ).rowcount:
                raise click.ClickException("No application with that name.")
        click.echo("Application discarded.")

    @app.cli.command("usage")
    def usage():
        """Compare current use with the configured limits."""
        limits = app.config["LIMITS"]
        with database() as db:
            accounts = db.execute("SELECT count(DISTINCT name) FROM certs").fetchone()
            transfers = db.execute("SELECT count(*) FROM transfers").fetchone()
            used = stored(db)
        click.echo(f"Accounts   {accounts[0]} of {limits.accounts}")
        click.echo(f"Transfers  {transfers[0]} of {limits.transfers}")
        click.echo(f"Storage    {used / MIB:.1f} of {limits.storage // MIB} MiB")
