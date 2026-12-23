"""The relay handles public data, pairing, opaque packages and signed receipts."""

import hmac
import re
import secrets
import sqlite3

from flask import Blueprint, Response, current_app, g, jsonify, request

from . import x509
from .limits import CHUNK, TAG, new_account, open_transfer, reserve, stored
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
    seal_secret,
    sign,
    validate,
    verify,
)

api = Blueprint("api", __name__, url_prefix="/api")
MAX_FILE = 25 * 1024**2
MAX_FILES = 10
# Header and file names inside the encrypted content.
OVERHEAD = 4096
CODE_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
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


def limits():
    return current_app.config["LIMITS"]


def fingerprints(row):
    return digest(decode(row["sign"]))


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
        "SELECT cert,expires FROM sessions WHERE token=? AND expires>?",
        digest(token.encode()),
        now(),
    )
    require(row, "Session ended. Unlock your account again.", 401)
    g.session_hash = digest(token.encode())
    g.session_expires = row["expires"]
    cert = cert_by_id(row["cert"])
    require(cert["id"] == g.body.get("actor"), "Identity changed. Unlock again.", 401)
    return cert


def invalidate(db, serial, state, reason):
    db.execute(
        "UPDATE certs SET state=?,ended=?,reason=? WHERE id=?",
        (state, now(), reason, serial),
    )
    db.execute("DELETE FROM sessions WHERE cert=?", (serial,))
    db.execute("DELETE FROM transfers WHERE sender=? OR recipient=?", (serial, serial))


def add_certificate(db, key, origin, name, signing, wrapping):
    """Issue the relay record and its X.509 pair together."""
    cert = issue(key, name, signing, wrapping)
    cert.update(x509.issue_pair(key, cert, origin))
    db.execute(
        """INSERT INTO certs(id,name,start,end,sign,wrap,proof,x509_sign,x509_wrap)
           VALUES(:id,:name,:start,:end,:sign,:wrap,:proof,:x509_sign,:x509_wrap)""",
        cert,
    )
    return cert["id"]


def session_response(cert):
    token = secrets.token_urlsafe(32)
    # Keep the newest sessions when one identity signs in repeatedly.
    g.db.execute(
        """DELETE FROM sessions WHERE cert=? AND token NOT IN
           (SELECT token FROM sessions WHERE cert=? ORDER BY expires DESC, rowid DESC LIMIT ?)""",
        (cert["id"], cert["id"], limits().sessions - 1),
    )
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
    bounds = limits()
    return jsonify(
        root=current_app.config["ROOT_KEY"],
        authority=encode(current_app.config["AUTHORITY"]),
        enrollment=current_app.config["ENROLLMENT"],
        origin=current_app.config["ORIGIN"],
        limits={"transfer": bounds.transfer, "files": MAX_FILES, "chunk": CHUNK},
    )


@api.post("/challenge")
def challenge():
    limit("challenge", 40)
    name = field("name", r"[a-z][a-z0-9_]{2,23}")
    nonce = secrets.token_hex(32)
    wrapping, secret, wrapped = g.body.get("wrap") or None, None, None
    if wrapping is not None:
        # Enrollment also proves possession of the decryption key. Only that key can
        # recover this secret and authenticate the account message with it.
        secret = secrets.token_bytes(32)
        wrapped = seal_secret(public(wrapping, wrap=True), secret)
    g.db.execute(
        "INSERT INTO challenges(digest,name,expires,wrap,secret) VALUES(?,?,?,?,?)",
        (digest(nonce.encode()), name, now() + 120, wrapping, secret),
    )
    return jsonify(nonce=nonce, wrapped=wrapped)


def redeem(name):
    """Use one operator token. A later failure in this request rolls it back."""
    token = g.body.get("token")
    require(
        isinstance(token, str) and len(token) <= 64, "Enter your enrollment token.", 403
    )
    token = re.sub(r"[\s-]", "", token).upper()
    used = g.db.execute(
        "DELETE FROM tokens WHERE hash=? AND expires>? AND (name IS NULL OR name=?)",
        (digest(token.encode()), now(), name),
    ).rowcount
    require(used == 1, "This enrollment token is invalid, used or expired.", 403)


def apply_for(name, signing, wrapping):
    """Hold a proven key pair until the operator checks it with the person."""
    waiting = one("SELECT sign,wrap FROM applications WHERE name=?", name)
    if waiting:
        require(
            waiting["sign"] == signing and waiting["wrap"] == wrapping,
            "That name is already registered. Choose another or restore a backup.",
            409,
        )
    else:
        new_account(g.db, limits())
        require(
            one("SELECT count(*) FROM applications")[0] < limits().applications,
            "This relay has too many waiting applications. Contact the operator.",
            503,
        )
        stamp = now()
        g.db.execute(
            "INSERT INTO applications VALUES(?,?,?,?,?)",
            (name, signing, wrapping, stamp, stamp + 7 * 86400),
        )
    return jsonify(pending=True), 202


@api.post("/identity")
def identity():
    limit("identity", 24)
    name = field("name", r"[a-z][a-z0-9_]{2,23}")
    action = field("action", "create|unlock|rotate|revoke")
    nonce = field("nonce", "[0-9a-f]{64}")
    consumed = g.db.execute(
        "DELETE FROM challenges WHERE digest=? AND name=? AND expires>? RETURNING wrap,secret",
        (digest(nonce.encode()), name, now()),
    ).fetchall()
    g.db.commit()
    require(len(consumed) == 1, "Challenge used or expired. Please try again.", 403)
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
        if not old and action == "unlock":
            waiting = one("SELECT sign FROM applications WHERE name=?", name)
            require(waiting, "Account unavailable.", 403)
            # Only the applicant learns that the application is still waiting.
            verify(public(waiting["sign"]), message, g.body.get("proof"))
            return jsonify(pending=True), 202
        require(old, "Account unavailable.", 403)
        key = validate(root().public_key(), old, renewal=action in ("rotate", "revoke"))
        verify(key, message, g.body.get("proof"))
        if action == "unlock":
            return session_response(dict(old))
        if action == "revoke":
            invalidate(g.db, old["id"], "revoked", "cessation_of_operation")
            return logout()
        invalidate(g.db, old["id"], "retired", "superseded")

    verify(public(signing), message, g.body.get("newProof"))
    require(
        consumed[0]["secret"] and consumed[0]["wrap"] == wrapping,
        "Request a new challenge for this encryption key.",
        403,
    )
    require(
        hmac.compare_digest(
            hmac.digest(consumed[0]["secret"], message, "sha256"),
            decode(g.body.get("wrapProof"), size=32),
        ),
        "The encryption key proof does not match.",
        403,
    )
    try:
        if action == "create":
            mode = current_app.config["ENROLLMENT"]
            require(
                mode != "closed",
                "This relay is not accepting new accounts. Contact the operator.",
                403,
            )
            if mode == "approval":
                return apply_for(name, signing, wrapping)
            new_account(g.db, limits())
            if mode == "token":
                redeem(name)
        serial = add_certificate(
            g.db, root(), current_app.config["ORIGIN"], name, signing, wrapping
        )
    except sqlite3.IntegrityError:
        raise Rejected("Keys or name already registered.", 409) from None
    return session_response(cert_by_id(serial))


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


@api.post("/key-history")
def key_history():
    owner = actor()
    rows = g.db.execute(
        "SELECT id, start, end, state FROM certs WHERE name=? ORDER BY rowid DESC",
        (owner["name"],),
    )
    return jsonify(keys=[dict(row) for row in rows])


def check_capacity(sender):
    count = one(
        """SELECT (SELECT count(*) FROM transfers WHERE sender=? AND sent IS NULL)
                   + (SELECT count(*) FROM offers WHERE sender=?)""",
        sender,
        sender,
    )[0]
    require(count < 5, "Finish or cancel an open invitation first.", 409)
    open_transfer(g.db, limits())


def require_free_inbox(serial):
    require(
        not one("SELECT 1 FROM transfers WHERE recipient=? AND sent IS NULL", serial),
        "Finish or leave the current pairing first.",
        409,
    )


@api.post("/visibility")
def visibility():
    me = actor()
    enabled = g.body.get("enabled")
    require(type(enabled) is bool, "Choose whether to be visible.")
    if not enabled:
        g.db.execute("DELETE FROM availability WHERE cert=?", (me["id"],))
        return jsonify(until=None)
    require_free_inbox(me["id"])
    until = min(now() + 300, me["end"], g.session_expires)
    g.db.execute(
        """INSERT INTO availability(cert,session,expires) VALUES(?,?,?)
           ON CONFLICT(cert) DO UPDATE SET session=excluded.session,expires=excluded.expires""",
        (me["id"], g.session_hash, until),
    )
    return jsonify(until=until)


@api.post("/request")
def request_pairing():
    """Only a request exists until the intended recipient explicitly accepts."""
    limit("pair", 30)
    sender = actor()
    me = sender["id"]
    target = field("recipient", "[0-9a-f]{32}")
    check_capacity(me)
    stamp = now()
    visible = one(
        "SELECT expires FROM availability WHERE cert=? AND expires>?", target, stamp
    )
    require(me != target and visible, "Recipient is no longer available.", 404)
    cert_by_id(target)
    require(
        one("SELECT count(*) FROM offers WHERE recipient=?", target)[0] < 5,
        "This recipient has too many pending requests.",
        409,
    )
    require(
        not one("SELECT 1 FROM offers WHERE sender=? AND recipient=?", me, target),
        "You already have a pending request for this person.",
        409,
    )
    expires = min(stamp + 120, visible["expires"], sender["end"], g.session_expires)
    tid = secrets.token_hex(16)
    g.db.execute(
        """INSERT INTO offers(id,sender,session,recipient,created,expires)
                  VALUES(?,?,?,?,?,?)""",
        (tid, me, g.session_hash, target, stamp, expires),
    )
    return jsonify(id=tid, expires=expires)


@api.post("/accept")
def accept():
    me = actor()["id"]
    tid = field("id", "[0-9a-f]{32}")
    offer = one(
        "SELECT * FROM offers WHERE id=? AND recipient=? AND expires>?", tid, me, now()
    )
    require(offer, "Request unavailable or expired.", 404)
    require_free_inbox(me)
    sender = cert_by_id(offer["sender"])
    stamp = now()
    g.db.execute(
        """INSERT INTO transfers(id,sender,recipient,created,expires)
                    VALUES(?,?,?,?,?)""",
        (tid, sender["id"], me, stamp, stamp + 600),
    )
    # One accepted request ends discovery, including all other pending offers.
    g.db.execute("DELETE FROM availability WHERE cert=?", (me,))
    return jsonify(id=tid, sender=sender)


@api.post("/invite")
def invite():
    limit("pair", 30)
    me = actor()["id"]
    check_capacity(me)
    code = "".join(secrets.choice(CODE_ALPHABET) for _ in range(12))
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
    require_free_inbox(me)
    row = one(
        """UPDATE transfers SET recipient=?, code_hash=NULL
              WHERE code_hash=? AND sender!=? AND recipient IS NULL AND expires>? RETURNING id,sender""",
        me,
        digest(code.encode()),
        me,
        now(),
    )
    require(row, "This code is invalid, already used or expired.", 404)
    g.db.execute("DELETE FROM availability WHERE cert=?", (me,))
    return jsonify(id=row["id"], sender=cert_by_id(row["sender"]))


COLUMNS = (
    "id,sender,recipient,created,expires,sent,digest,received,receipt,iv,wrapped,"
    "signature,plain"
)


@api.post("/list")
def transfers():
    me = actor()["id"]
    rows = g.db.execute(
        f"""SELECT {COLUMNS},bytes AS byte_size FROM transfers WHERE sender=? OR recipient=?
                       ORDER BY coalesce(sent,created) DESC, rowid DESC""",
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
    requests = g.db.execute(
        """SELECT id,sender,recipient,created,expires FROM offers
            WHERE (sender=? OR recipient=?) AND expires>? ORDER BY created DESC""",
        (me, me, now()),
    )
    offers = [dict(row) for row in requests]
    for offer in offers:
        other = offer["sender"] if offer["recipient"] == me else offer["recipient"]
        if other not in certs:
            certs[other] = dict(one("SELECT * FROM certs WHERE id=?", other))
    # Publish only opted-in account names and certificate IDs.
    others = g.db.execute(
        """SELECT c.id,c.name FROM availability a JOIN certs c ON a.cert=c.id
           WHERE a.cert!=? AND a.expires>? AND c.state='active' AND c.end>?
           ORDER BY c.name LIMIT 100""",
        (me, now(), now()),
    )
    visible = one(
        "SELECT expires FROM availability WHERE cert=? AND expires>?", me, now()
    )
    return jsonify(
        entries=entries,
        certificates=certs,
        offers=offers,
        available=[dict(row) for row in others],
        visible_until=visible[0] if visible else None,
    )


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
    tid = field("id", "[0-9a-f]{32}")
    if g.db.execute(
        "DELETE FROM offers WHERE id=? AND (sender=? OR recipient=?)", (tid, me, me)
    ).rowcount:
        return jsonify(ok=True)
    row = transfer(me)
    require(not row["sent"], "Already sent.", 409)
    g.db.execute("DELETE FROM transfers WHERE id=?", (row["id"],))
    return jsonify(ok=True)


def outgoing(me):
    """The paired transfer this sender may still complete."""
    row = transfer(me["id"])
    require(
        row["sender"] == me["id"]
        and row["recipient"]
        and row["recipient"] == g.body.get("recipient", row["recipient"])
        and not row["sent"],
        "Check the paired recipient or start a new transfer.",
        409,
    )
    cert_by_id(row["recipient"])
    return row


def check_daily(me):
    count = one(
        "SELECT count(*) FROM transfers WHERE sender=? AND sent IS NOT NULL", me["id"]
    )[0]
    require(count < 100, "Daily transfer limit reached.", 409)


def complete(me, row, checksum, size, ciphertext=None):
    """Verify the sender's signature over the package and publish it once."""
    iv, wrapped, signature = (g.body.get(k) for k in ("iv", "wrapped", "signature"))
    decode(iv, size=12)
    decode(wrapped, size=384)
    message = frame(
        "package", row["id"], row["sender"], row["recipient"], iv, wrapped, checksum
    )
    verify(public(me["sign"]), message, signature)
    stamp = now()
    require(row["expires"] > stamp, "Invitation expired.", 409)
    g.db.execute(
        """UPDATE transfers SET sent=?,expires=?,iv=?,wrapped=?,digest=?,signature=?,
                  ciphertext=?,bytes=? WHERE id=?""",
        (
            stamp,
            stamp + 86400,
            iv,
            wrapped,
            checksum,
            signature,
            ciphertext,
            size,
            row["id"],
        ),
    )
    return jsonify(digest=checksum)


@api.post("/send")
def send():
    me = actor()
    row = outgoing(me)
    require(g.body.get("recipient"), "Choose a recipient.", 409)
    data = decode(g.body.get("ciphertext"), maximum=MAX_FILE + 4096)
    require(len(data) >= 21, "Incomplete package.")
    require(row["plain"] is None, "Finish or restart the upload in progress.", 409)
    check_daily(me)
    reserve(g.db, limits(), current_app.config["FOLDER"], me["id"], len(data))
    return complete(me, row, digest(data), len(data), data)


def part_count(plain):
    return (plain + CHUNK - 1) // CHUNK


@api.post("/begin")
def begin():
    """Reserve space for a larger transfer before any part is uploaded."""
    limit("begin", 30)
    me = actor()
    row = outgoing(me)
    plain = g.body.get("size")
    require(type(plain) is int and plain > 5, "Invalid size.")
    require(
        plain <= limits().transfer + OVERHEAD,
        "This transfer is larger than the relay allows.",
        413,
    )
    check_daily(me)
    # A restarted upload releases its earlier reservation first.
    g.db.execute("DELETE FROM parts WHERE transfer=?", (row["id"],))
    g.db.execute("UPDATE transfers SET bytes=0 WHERE id=?", (row["id"],))
    size = plain + TAG * part_count(plain)
    reserve(g.db, limits(), current_app.config["FOLDER"], me["id"], size)
    expires = min(now() + 3600, me["end"])
    g.db.execute(
        "UPDATE transfers SET plain=?,bytes=?,expires=? WHERE id=?",
        (plain, size, expires, row["id"]),
    )
    return jsonify(chunk=CHUNK, parts=part_count(plain), expires=expires)


@api.post("/part")
def part_upload():
    """Store one encrypted part. Repeating a part replaces it until the finish."""
    row = outgoing(actor())
    require(row["plain"], "Begin this upload first.", 409)
    position, parts = g.body["position"], part_count(row["plain"])
    require(position is not None and position < parts, "Invalid part.")
    plain = min(CHUNK, row["plain"] - position * CHUNK)
    require(len(g.part) == plain + TAG, "Unexpected part size.")
    checksum = digest(g.part)
    g.db.execute(
        "INSERT OR REPLACE INTO parts VALUES(?,?,?,?)",
        (row["id"], position, checksum, g.part),
    )
    return jsonify(digest=checksum)


def part_digests(row):
    rows = g.db.execute(
        "SELECT digest FROM parts WHERE transfer=? ORDER BY position", (row["id"],)
    )
    return [entry["digest"] for entry in rows]


@api.post("/finish")
def finish():
    """The signed digest covers the size and the ordered digest of every stored part."""
    me = actor()
    row = outgoing(me)
    require(row["plain"], "Begin this upload first.", 409)
    digests = part_digests(row)
    require(
        len(digests) == part_count(row["plain"]),
        "Some parts are missing. Send them again.",
        409,
    )
    checksum = digest(frame("parts", CHUNK, row["plain"], digests))
    return complete(me, row, checksum, row["plain"] + TAG * len(digests))


def incoming(me):
    row = transfer(me)
    require(
        row["recipient"] == me and row["sent"],
        "Only the paired recipient can open this package.",
        403,
    )
    return row


@api.post("/open")
def open_package():
    row = incoming(actor()["id"])
    cert = cert_by_id(row["sender"])
    if row["plain"] is not None:
        manifest = {
            "chunk": CHUNK,
            "size": row["plain"],
            "digests": part_digests(row),
        }
        return jsonify(**dict(row), parts=manifest, cert=cert)
    data = one("SELECT ciphertext FROM transfers WHERE id=?", row["id"])
    return jsonify(**dict(row), ciphertext=encode(data["ciphertext"]), cert=cert)


@api.post("/fetch")
def part_download():
    row = incoming(actor()["id"])
    position = g.body.get("position")
    require(type(position) is int and position >= 0, "Invalid part.")
    part = one(
        "SELECT data FROM parts WHERE transfer=? AND position=?", row["id"], position
    )
    require(part, "Part unavailable.", 404)
    return Response(part["data"], mimetype="application/octet-stream")


@api.post("/usage")
def usage():
    """Your own use, with the limits that apply to everyone."""
    me = actor()["id"]
    bounds = limits()
    return jsonify(
        used=stored(g.db, me),
        account=bounds.account,
        transfer=bounds.transfer,
        full=stored(g.db) >= bounds.storage * 0.9,
    )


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
