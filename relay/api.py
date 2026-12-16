"""The relay handles public data, pairing, opaque packages and signed receipts."""

import re
import secrets
import sqlite3

from flask import Blueprint, current_app, g, jsonify, request

from .pki import (
    Rejected,
    decode,
    digest,
    encode,
    frame,
    issue,
    now,
    public,
    require,
    sign,
    validate,
    verify,
)

api = Blueprint("api", __name__, url_prefix="/api")
MAX_FILE = 25 * 1024**2
COOKIE = "pairright_session"


def field(key, pattern):
    value = g.body.get(key)
    require(
        isinstance(value, str) and re.fullmatch(pattern, value, re.ASCII),
        f"Invalid {key}.",
    )
    return value


def one(sql, *args):
    return g.db.execute(sql, args).fetchone()


def root():
    return current_app.config["ROOT"]


def limit(action, maximum):
    bucket = digest(f"{request.remote_addr}/{action}".encode())
    count = one(
        """INSERT INTO rates VALUES(?,1,?) ON CONFLICT(bucket)
                 DO UPDATE SET count=count+1 RETURNING count""",
        bucket,
        now() + 60,
    )[0]
    # Keep failed attempts and expired-row cleanup across request rollback.
    g.db.commit()
    require(count <= maximum, "Too many attempts. Please wait a minute.", 429)
    g.db.execute("BEGIN IMMEDIATE")


def cert_by_id(serial, renewal=False):
    cert = one("SELECT * FROM certs WHERE id=?", serial)
    require(cert, "Identity unavailable.", 403)
    validate(root().public_key(), cert, renewal=renewal)
    return dict(cert)


def actor():
    token = request.cookies.get(COOKIE, "")
    row = one(
        "SELECT cert FROM sessions WHERE token=? AND expires>?",
        digest(token.encode()),
        now(),
    )
    require(row, "Session ended. Unlock your account again.", 401)
    cert = cert_by_id(row["cert"])
    require(cert["id"] == g.body.get("actor"), "Identity changed. Unlock again.", 401)
    return cert


def invalidate(db, serial, state):
    db.execute("UPDATE certs SET state=? WHERE id=?", (state, serial))
    db.execute("DELETE FROM sessions WHERE cert=?", (serial,))
    db.execute("DELETE FROM transfers WHERE sender=? OR recipient=?", (serial, serial))


def session_response(cert):
    token = secrets.token_urlsafe(32)
    g.db.execute(
        "INSERT INTO sessions VALUES(?,?,?)",
        (digest(token.encode()), cert["id"], now() + 3600),
    )
    response = jsonify(cert=cert)
    response.set_cookie(
        COOKIE,
        token,
        max_age=3600,
        secure=current_app.config["SECURE"],
        httponly=True,
        samesite="Strict",
    )
    return response


@api.post("/root")
def anchor():
    return jsonify(root=current_app.config["ROOT_KEY"])


@api.post("/challenge")
def challenge():
    limit("challenge", 40)
    name = field("name", r"[a-z][a-z0-9_]{2,23}")
    nonce = secrets.token_hex(32)
    g.db.execute(
        "INSERT INTO challenges VALUES(?,?,?)",
        (digest(nonce.encode()), name, now() + 120),
    )
    return jsonify(nonce=nonce)


@api.post("/identity")
def identity():
    limit("identity", 24)
    name = field("name", r"[a-z][a-z0-9_]{2,23}")
    action = field("action", "create|unlock|rotate|revoke")
    nonce = field("nonce", "[0-9a-f]{64}")
    consumed = g.db.execute(
        "DELETE FROM challenges WHERE digest=? AND name=? AND expires>?",
        (digest(nonce.encode()), name, now()),
    ).rowcount
    g.db.commit()
    require(consumed == 1, "Challenge used or expired. Please try again.", 403)
    g.db.execute("BEGIN IMMEDIATE")
    old = one("SELECT * FROM certs WHERE name=? ORDER BY rowid DESC LIMIT 1", name)
    signing = wrapping = ""
    if action in ("create", "rotate"):
        signing = g.body.get("sign")
        wrapping = g.body.get("wrap")
        public(wrapping, wrap=True)
        public(signing)
    message = frame(
        "account",
        current_app.config["ROOT_KEY"],
        action,
        name,
        nonce,
        signing,
        wrapping,
    )
    if action == "create":
        require(
            not old,
            "That name is already registered. Choose another or restore a backup.",
            409,
        )
    else:
        require(old, "Account unavailable.", 403)
        key = validate(root().public_key(), old, renewal=action in ("rotate", "revoke"))
        verify(key, message, g.body.get("proof"))
        if action == "unlock":
            return session_response(dict(old))
        if action == "revoke":
            invalidate(g.db, old["id"], "revoked")
            return logout()
        invalidate(g.db, old["id"], "retired")

    verify(public(signing), message, g.body.get("newProof"))
    cert = issue(root(), name, signing, wrapping)
    try:
        g.db.execute(
            """INSERT INTO certs(id,name,start,end,sign,wrap,proof)
                       VALUES(:id,:name,:start,:end,:sign,:wrap,:proof)""",
            cert,
        )
    except sqlite3.IntegrityError:
        raise Rejected("Keys or name already registered.", 409) from None
    return session_response(cert_by_id(cert["id"]))


@api.post("/logout")
def logout():
    token = request.cookies.get(COOKIE, "")
    g.db.execute("DELETE FROM sessions WHERE token=?", (digest(token.encode()),))
    response = jsonify(ok=True)
    response.delete_cookie(COOKIE)
    return response


@api.post("/status")
def status():
    actor()
    serial = field("id", "[0-9a-f]{32}")
    nonce = field("nonce", "[0-9a-f]{32}")
    cert_by_id(serial)
    return jsonify(proof=sign(root(), frame("active", serial, nonce)))


@api.post("/invite")
def invite():
    limit("pair", 30)
    me = actor()["id"]
    require(
        one("SELECT count(*) FROM transfers WHERE sender=? AND sent IS NULL", me)[0]
        < 5,
        "Finish or cancel an open invitation first.",
        409,
    )
    code = "".join(
        secrets.choice("23456789ABCDEFGHJKLMNPQRSTUVWXYZ") for _ in range(12)
    )
    tid, stamp = secrets.token_hex(16), now()
    g.db.execute(
        """INSERT INTO transfers(id,sender,code_hash,created,expires)
                 VALUES(?,?,?,?,?)""",
        (tid, me, digest(code.encode()), stamp, stamp + 600),
    )
    return jsonify(id=tid, code=code, expires=stamp + 600)


@api.post("/join")
def join():
    limit("join", 20)
    me = actor()["id"]
    code = field("code", "[A-Z2-9]{12}")
    row = one(
        """UPDATE transfers SET recipient=?, code_hash=NULL
              WHERE code_hash=? AND sender!=? AND recipient IS NULL AND expires>? RETURNING id,sender""",
        me,
        digest(code.encode()),
        me,
        now(),
    )
    require(row, "This code is invalid, already used or expired.", 404)
    return jsonify(id=row["id"], sender=cert_by_id(row["sender"]))


COLUMNS = "id,sender,recipient,created,expires,sent,digest,received,receipt,iv,wrapped,signature"


@api.post("/list")
def transfers():
    me = actor()["id"]
    rows = g.db.execute(
        f"""SELECT {COLUMNS} FROM transfers WHERE sender=? OR recipient=?
                       ORDER BY coalesce(sent,created) DESC""",
        (me, me),
    )
    entries = []
    certs = {}
    for row in rows:
        entry = dict(row)
        for serial in (row["sender"], row["recipient"]):
            if serial and serial not in certs:
                certs[serial] = dict(one("SELECT * FROM certs WHERE id=?", serial))
        entries.append(entry)
    return jsonify(entries=entries, certificates=certs)


def transfer(me):
    tid = field("id", "[0-9a-f]{32}")
    row = one(
        f"""SELECT {COLUMNS} FROM transfers WHERE id=? AND expires>?
              AND (sender=? OR recipient=?)""",
        tid,
        now(),
        me,
        me,
    )
    require(row, "Transfer unavailable or expired.", 404)
    return row


@api.post("/cancel")
def cancel():
    me = actor()["id"]
    row = transfer(me)
    require(not row["sent"], "Already sent.", 409)
    g.db.execute("DELETE FROM transfers WHERE id=?", (row["id"],))
    return jsonify(ok=True)


@api.post("/send")
def send():
    me = actor()
    row = transfer(me["id"])
    require(
        row["sender"] == me["id"]
        and row["recipient"]
        and row["recipient"] == g.body.get("recipient")
        and not row["sent"],
        "Check the paired recipient or start a new transfer.",
        409,
    )
    cert_by_id(row["recipient"])
    iv, wrapped, signature = (g.body.get(k) for k in ("iv", "wrapped", "signature"))
    decode(iv, size=12)
    decode(wrapped, size=384)
    data = decode(g.body.get("ciphertext"), maximum=MAX_FILE + 4096)
    require(len(data) >= 21, "Incomplete package.")
    checksum = digest(data)
    message = frame(
        "package", row["id"], row["sender"], row["recipient"], iv, wrapped, checksum
    )
    verify(public(me["sign"]), message, signature)
    used = (
        one("SELECT sum(length(ciphertext)) FROM transfers WHERE sender=?", me["id"])[0]
        or 0
    )
    require(
        used + len(data) <= 128 * 1024**2,
        "128 MiB quota reached. Wait for transfers to expire.",
        409,
    )
    count = one(
        "SELECT count(*) FROM transfers WHERE sender=? AND sent IS NOT NULL", me["id"]
    )[0]
    require(count < 100, "Daily transfer limit reached.", 409)
    stamp = now()
    require(row["expires"] > stamp, "Invitation expired.", 409)
    g.db.execute(
        """UPDATE transfers SET sent=?,expires=?,iv=?,wrapped=?,digest=?,signature=?,ciphertext=?
                 WHERE id=?""",
        (stamp, stamp + 86400, iv, wrapped, checksum, signature, data, row["id"]),
    )
    return jsonify(digest=checksum)


@api.post("/open")
def open_package():
    me = actor()["id"]
    row = transfer(me)
    require(
        row["recipient"] == me and row["sent"],
        "Only the paired recipient can open this package.",
        403,
    )
    cert = cert_by_id(row["sender"])
    data = dict(
        one(
            "SELECT ciphertext FROM transfers WHERE id=?",
            row["id"],
        )
    )
    data["ciphertext"] = encode(data["ciphertext"])
    return jsonify(**dict(row), **data, cert=cert)


@api.post("/receipt")
def acknowledge():
    me = actor()
    row = transfer(me["id"])
    require(row["recipient"] == me["id"] and row["sent"], "Recipient required.", 403)
    cert_by_id(row["sender"])
    receipt = g.body.get("receipt")
    message = frame(
        "verified", row["id"], row["sender"], row["recipient"], row["digest"]
    )
    verify(public(me["sign"]), message, receipt)
    if not row["received"]:
        g.db.execute(
            "UPDATE transfers SET received=?,receipt=? WHERE id=?",
            (now(), receipt, row["id"]),
        )
    return jsonify(ok=True)
