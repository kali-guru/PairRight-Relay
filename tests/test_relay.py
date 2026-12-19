"""Protocol and storage checks with test-only identities and disposable data."""

import json
import sys
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
from secrets import token_bytes

import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from relay import connect, create_app, pki, receipt
from relay.pki import digest, encode, frame, sign, spki


@pytest.fixture
def app(tmp_path, monkeypatch):
    monkeypatch.delenv("PAIRRIGHT_CA_PASSWORD", raising=False)
    monkeypatch.delenv("PAIRRIGHT_HTTPS", raising=False)
    server = create_app(tmp_path)
    server.testing = True
    return server


@lru_cache
def wrapping(name):
    return spki(
        rsa.generate_private_key(public_exponent=65537, key_size=3072).public_key()
    )


def signing():
    return ec.generate_private_key(ec.SECP256R1())


class Client:
    def __init__(self, app, name):
        self.http = app.test_client()
        self.name = name
        self.key = signing()
        self.root = app.config["ROOT_KEY"]
        self.id = None
        self.cert = self.post("identity", **self.identity("create", self.key))["cert"]
        self.id = self.cert["id"]

    def identity(self, action, new_key=None, wrap=None):
        nonce = self.post("challenge", name=self.name)["nonce"]
        a = spki(new_key.public_key()) if new_key else ""
        b = (wrap or wrapping(self.name)) if new_key else ""
        body = frame("account", self.root, action, self.name, nonce, a, b)
        return {
            "name": self.name,
            "action": action,
            "nonce": nonce,
            "sign": a,
            "wrap": b,
            "proof": sign(self.key, body),
            "newProof": sign(new_key, body) if new_key else "",
        }

    def post(self, path, status=200, **fields):
        r = self.http.post(
            "/api/" + path,
            json={"actor": self.id, **fields},
            headers={"X-PairRight": "1"},
        )
        assert r.status_code == status, r.get_json()
        return r.get_json()

    def pair(self, receiver):
        invite = self.post("invite")
        assert receiver.post("join", code=invite["code"])["sender"] == self.cert
        return invite["id"]

    def packet(self, tid, receiver):
        # Relay performs no client decryption. Browser tests use real ciphertext.
        iv, wrapped, data = (
            encode(token_bytes(12)),
            encode(token_bytes(384)),
            token_bytes(60),
        )
        msg = frame("package", tid, self.id, receiver.id, iv, wrapped, digest(data))
        return {
            "id": tid,
            "recipient": receiver.id,
            "iv": iv,
            "wrapped": wrapped,
            "ciphertext": encode(data),
            "signature": sign(self.key, msg),
        }


@pytest.fixture
def users(app):
    return Client(app, "alice"), Client(app, "bob"), Client(app, "eve")


def test_certificate_authority(app, users):
    alice, _, _ = users
    root = app.config["ROOT"].public_key()
    assert pki.validate(root, alice.cert) == alice.key.public_key()
    with pytest.raises(pki.Rejected, match="Signature"):
        pki.validate(signing().public_key(), alice.cert)
    with pytest.raises(pki.Rejected, match="Signature"):
        pki.validate(root, {**alice.cert, "name": "eve"})


def test_lock_unlock_and_consume(users):
    alice, _, _ = users
    payload = alice.identity("unlock")
    alice.post("logout")
    alice.post("list", 401)
    assert alice.post("identity", **payload)["cert"] == alice.cert
    alice.post("identity", 403, **payload)


def test_expired_challenge(users, monkeypatch):
    alice, _, _ = users
    payload = alice.identity("unlock")
    stamp = pki.now()
    monkeypatch.setattr("relay.api.now", lambda: stamp + 121)
    alice.post("identity", 403, **payload)


def test_incorrect_identity_proof_is_consumed(users):
    alice, _, eve = users
    original = alice.identity("unlock")
    wrong = {
        **original,
        "proof": sign(
            eve.key,
            frame("account", alice.root, "unlock", "alice", original["nonce"], "", ""),
        ),
    }
    eve.post("identity", 403, **wrong)
    alice.post("identity", 403, **original)


def test_taken_name(users):
    alice, _, _ = users
    alice.post("identity", 409, **alice.identity("create", signing()))


def test_one_claim_only(users):
    alice, bob, eve = users
    code = alice.post("invite")["code"]
    alice.post("join", 404, code=code)

    def claim(user):
        return user.http.post(
            "/api/join",
            headers={"X-PairRight": "1"},
            json={"actor": user.id, "code": code},
        ).status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(claim, [bob, eve])) == [200, 404]


def test_no_data_before_approval(users):
    alice, bob, eve = users
    tid = alice.pair(eve)
    assert eve.post("list")["entries"][0]["sent"] is None
    eve.post("open", 403, id=tid)
    alice.post("send", 409, **alice.packet(tid, bob))
    alice.post("cancel", id=tid)
    assert eve.post("list")["entries"] == []


@pytest.mark.parametrize(
    "field,size", [("signature", 64), ("iv", 12), ("wrapped", 384), ("ciphertext", 80)]
)
def test_modified_package(users, field, size):
    alice, bob, _ = users
    tid = alice.pair(bob)
    body = alice.packet(tid, bob)
    body[field] = encode(token_bytes(size))
    alice.post("send", 403, **body)
    bob.post("open", 403, id=tid)


@pytest.mark.parametrize(
    "field,value",
    [
        ("iv", "!"),
        ("signature", "YQ=="),
        ("wrapped", None),
        ("ciphertext", []),
        ("iv", {}),
        ("id", "123xyz"),
    ],
)
def test_malformed_data(users, field, value):
    alice, bob, _ = users
    tid = alice.pair(bob)
    body = alice.packet(tid, bob)
    body[field] = value
    alice.post("send", 400, **body)


def test_receipt_and_ownership(users):
    alice, bob, eve = users
    tid = alice.pair(bob)
    body = alice.packet(tid, bob)
    checksum = alice.post("send", **body)["digest"]
    alice.post("send", 409, **body)
    assert bob.post("open", id=tid)["ciphertext"] == body["ciphertext"]
    alice.post("open", 403, id=tid)
    eve.post("open", 404, id=tid)
    eve.post("cancel", 404, id=tid)
    assert not eve.post("list")["entries"]
    proof = frame("verified", tid, alice.id, bob.id, checksum)
    bob.post("receipt", 403, id=tid, receipt=sign(eve.key, proof))
    receipt = sign(bob.key, proof)
    bob.post("receipt", id=tid, receipt=receipt)
    bob.post("receipt", id=tid, receipt=sign(bob.key, proof))
    assert alice.post("list")["entries"][0]["receipt"] == receipt


def test_expiry_and_purge(app, users, monkeypatch):
    alice, bob, _ = users
    tid = alice.pair(bob)
    alice.post("send", **alice.packet(tid, bob))
    alice.post("invite")
    stamp = pki.now()
    monkeypatch.setattr(pki, "now", lambda: stamp + 601)
    assert len(bob.post("list")["entries"]) == 1
    assert len(alice.post("list")["entries"]) == 1
    monkeypatch.setattr(pki, "now", lambda: stamp + 86401)
    assert "Removed 1" in app.test_cli_runner().invoke(args=["purge"]).output


def test_rotation_and_retirement(app, users):
    alice, bob, _ = users
    original = alice.id
    alice.pair(bob)
    replacement = signing()
    new = alice.post(
        "identity", **alice.identity("rotate", replacement, wrapping("after"))
    )["cert"]
    assert new["id"] != original
    assert (
        new["sign"] == spki(replacement.public_key())
        and new["wrap"] != alice.cert["wrap"]
    )
    alice.post("identity", 403, **alice.identity("unlock"))
    bob.post("status", 403, nonce="a" * 32, id=original)
    assert not bob.post("list")["entries"]
    with connect(app.config["DATABASE"]) as db:
        assert (
            db.execute("SELECT state FROM certs WHERE id=?", (original,)).fetchone()[0]
            == "retired"
        )


def test_failed_rotation_keeps_original(users):
    alice, bob, _ = users
    alice.pair(bob)
    payload = alice.identity("rotate", signing(), wrapping("after"))
    payload["newProof"] = encode(token_bytes(64))
    alice.post("identity", 403, **payload)
    assert alice.post("list")["entries"]
    assert alice.post("identity", **alice.identity("unlock"))["cert"] == alice.cert


@pytest.mark.parametrize("method", ["cli", "self"])
def test_revocation(app, users, method):
    alice, bob, _ = users
    tid = alice.pair(bob)
    body = alice.packet(tid, bob)
    if method == "self":
        bob.post("identity", **bob.identity("revoke"))
    else:
        assert app.test_cli_runner().invoke(args=["revoke", "bob"]).exit_code == 0
    alice.post("status", 403, id=bob.id, nonce="a" * 32)
    alice.post("send", 404, **body)
    bob.post("list", 401)
    bob.post("identity", 403, **bob.identity("unlock"))
    bob.post("identity", 403, **bob.identity("rotate", signing(), wrapping("after")))


def test_expired_certificate_only_renewable_in_grace(users, monkeypatch):
    alice, bob, _ = users
    stamp = max(alice.cert["end"], bob.cert["end"]) + 1
    monkeypatch.setattr(pki, "now", lambda: stamp)
    monkeypatch.setattr("relay.api.now", lambda: stamp)
    alice.post("identity", 403, **alice.identity("unlock"))
    alice.post("identity", **alice.identity("rotate", signing(), wrapping("after")))
    monkeypatch.setattr(pki, "now", lambda: stamp + 31 * 86400)
    bob.post("identity", 403, **bob.identity("rotate", signing(), wrapping("after2")))


def test_request_policy_and_limits(app):
    client = app.test_client()
    assert client.post("/api/root", json={}).status_code == 403
    h = {"X-PairRight": "1"}
    assert (
        client.post(
            "/api/root", headers={**h, "Sec-Fetch-Site": "cross-site"}, json={}
        ).status_code
        == 403
    )
    assert (
        client.post("/api/join", headers=h, json={"code": "x" * 17000}).status_code
        == 413
    )
    for _ in range(20):
        assert client.post("/api/join", headers=h, json={}).status_code == 401
    assert client.post("/api/join", headers=h, json={}).status_code == 429


def test_persistent_root(app, tmp_path):
    assert b"ENCRYPTED PRIVATE KEY" in (tmp_path / "authority.pem").read_bytes()
    assert create_app(tmp_path).config["ROOT_KEY"] == app.config["ROOT_KEY"]
    (tmp_path / "authority.pem").unlink()
    with pytest.raises(RuntimeError, match="missing"):
        create_app(tmp_path)


def test_https_requires_external_secret_and_secure_cookie(tmp_path, monkeypatch):
    monkeypatch.setenv("PAIRRIGHT_HTTPS", "1")
    monkeypatch.delenv("PAIRRIGHT_CA_PASSWORD", raising=False)
    with pytest.raises(RuntimeError, match="PAIRRIGHT_CA_PASSWORD"):
        create_app(tmp_path)
    monkeypatch.setenv("PAIRRIGHT_CA_PASSWORD", "secure-configuration-fixture-only-123")
    server = create_app(tmp_path)
    user = Client(server, "alice")
    cookie = user.http.get_cookie("pairright_session")
    assert cookie.secure and cookie.http_only and cookie.same_site == "Strict"
    assert user.http.get("/").headers["Strict-Transport-Security"] == "max-age=31536000"
    assert not (tmp_path / "local-unlock.key").exists()


def test_discovery_opt_in_and_consent(users):
    alice, bob, eve = users
    assert not alice.post("list")["available"]
    alice.post("request", 404, recipient=bob.id)
    bob.post("visibility", 400, enabled="yes")
    until = bob.post("visibility", enabled=True)["until"]
    assert 0 < until - pki.now() <= 300
    assert bob.post("list")["available"] == []
    bob.post("request", 404, recipient=bob.id)
    assert alice.post("list")["available"] == [{"name": "bob", "id": bob.id}]
    tid = alice.post("request", recipient=bob.id)["id"]
    alice.post("request", 409, recipient=bob.id)
    assert not bob.post("list")["entries"]
    assert not eve.post("list")["offers"]
    assert not eve.post("list")["certificates"]
    packet = alice.packet(tid, bob)
    alice.post("send", 404, **packet)
    eve.post("cancel", 404, id=tid)
    alice.post("accept", 404, id=tid)
    eve.post("accept", 404, id=tid)
    another = eve.post("request", recipient=bob.id)["id"]
    assert bob.post("accept", id=tid) == {"id": tid, "sender": alice.cert}
    bob.post("accept", 404, id=tid)
    bob.post("accept", 404, id=another)
    assert not eve.post("list")["offers"]
    assert not alice.post("list")["available"]
    bob.post("visibility", 409, enabled=True)
    alice.post("send", 409, **alice.packet(tid, eve))
    alice.post("send", **packet)
    state = bob.post("list")
    assert state["entries"][0]["byte_size"] == 60
    assert state["visible_until"] is None
    assert "ciphertext" not in state["entries"][0]
    assert bob.post("open", id=tid)["ciphertext"] == packet["ciphertext"]


@pytest.mark.parametrize(
    "action",
    ["decline", "withdraw", "hide", "logout", "sender_logout", "join", "revoke"],
)
def test_unanswered_request_cleanup(users, action):
    alice, bob, eve = users
    bob.post("visibility", enabled=True)
    tid = alice.post("request", recipient=bob.id)["id"]
    if action == "decline":
        bob.post("cancel", id=tid)
    elif action == "withdraw":
        alice.post("cancel", id=tid)
    elif action == "hide":
        bob.post("visibility", enabled=False)
    elif action == "join":
        eve.pair(bob)
        code = alice.post("invite")["code"]
        bob.post("join", 409, code=code)
    elif action == "revoke":
        bob.post("identity", **bob.identity("revoke"))
    else:
        (bob if action == "logout" else alice).post("logout")
    if action != "sender_logout":
        assert not alice.post("list")["offers"]
    if action not in ("logout", "revoke"):
        bob.post("accept", 404, id=tid)
    assert bool(eve.post("list")["available"]) == (
        action in ("decline", "withdraw", "sender_logout")
    )


def test_visibility_and_offer_timeouts(users, monkeypatch):
    alice, bob, _ = users
    stamp = pki.now()
    for name in ("relay.api.now", "relay.pki.now"):
        monkeypatch.setattr(name, lambda: stamp)
    assert bob.post("visibility", enabled=True)["until"] == stamp + 300
    offer = alice.post("request", recipient=bob.id)
    assert offer["expires"] == stamp + 120
    stamp += 120
    assert not bob.post("list")["offers"]
    bob.post("accept", 404, id=offer["id"])
    stamp += 160
    assert alice.post("request", recipient=bob.id)["expires"] == stamp + 20
    stamp += 20
    assert not alice.post("list")["available"]
    assert not bob.post("list")["offers"]
    alice.post("request", 404, recipient=bob.id)


def test_only_own_key_history(users):
    alice, bob, _ = users
    original = alice.id
    bob.post("visibility", enabled=True)
    alice.post("request", recipient=bob.id)
    alice.id = alice.post(
        "identity", **alice.identity("rotate", signing(), wrapping("after"))
    )["cert"]["id"]
    assert not bob.post("list")["offers"]
    keys = alice.post("key-history", name="bob")["keys"]
    assert [(k["id"], k["state"]) for k in keys] == [
        (alice.id, "active"),
        (original, "retired"),
    ]
    assert set(keys[0]) == {"id", "start", "end", "state"}
    assert [k["id"] for k in bob.post("key-history")["keys"]] == [bob.id]
    alice.post("logout")
    alice.post("key-history", 401)


def test_discovery_migration_preserves_pending_invite(app, users):
    alice, bob, _ = users
    invite = alice.post("invite")
    with connect(app.config["DATABASE"]) as db:
        db.executescript("DROP TABLE offers; DROP TABLE availability;")
    replacement = create_app(app.config["DATABASE"].parent)
    assert replacement.config["ROOT_KEY"] == alice.root
    assert bob.post("join", code=invite["code"])["sender"] == alice.cert
    assert not alice.post("list")["available"]


@pytest.mark.parametrize(
    "url,status",
    [("/", 200), ("/health", 200), ("/static/app.js", 200), ("/missing", 404)],
)
def test_browser_policy_on_pages_assets_and_errors(app, url, status):
    response = app.test_client().get(url)
    assert response.status_code == status
    headers = response.headers
    assert "Strict-Transport-Security" not in headers
    assert headers["Cache-Control"] == "no-store"
    assert headers["X-Frame-Options"] == "DENY"
    assert headers["Cross-Origin-Resource-Policy"] == "same-origin"
    assert headers["Referrer-Policy"] == "no-referrer"
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
    for feature in ("geolocation", "microphone", "camera"):
        assert feature + "=()" in headers["Permissions-Policy"]


def test_manual_cleanup_during_idle_period(app, users, monkeypatch):
    alice, bob, _ = users
    alice.post("challenge", name="alice")
    bob.post("visibility", enabled=True)
    alice.post("request", recipient=bob.id)
    stamp = pki.now()
    monkeypatch.setattr(pki, "now", lambda: stamp + 3601)
    result = app.test_cli_runner().invoke(args=["purge"])
    assert result.exit_code == 0
    with connect(app.config["DATABASE"]) as db:
        for table in ("sessions", "challenges", "offers", "availability", "rates"):
            assert db.execute(f"SELECT count(*) FROM {table}").fetchone()[0] == 0
        assert db.execute("SELECT count(*) FROM certs").fetchone()[0] == 3


def test_offline_receipt_cli(users, tmp_path, monkeypatch, capsys):
    alice, bob, _ = users
    tid = alice.pair(bob)
    packet = alice.packet(tid, bob)
    checksum = alice.post("send", **packet)["digest"]
    ack = sign(bob.key, frame("verified", tid, alice.id, bob.id, checksum))
    bob.post("receipt", id=tid, receipt=ack)
    entry = alice.post("list")["entries"][0]
    transfer = {
        key: entry[key]
        for key in (
            "id",
            "sender",
            "recipient",
            "iv",
            "wrapped",
            "digest",
            "signature",
            "receipt",
        )
    }
    export = {"version": 1, "root": alice.root, "transfer": transfer}
    for role, client in [("sender", alice), ("recipient", bob)]:
        export[role] = {k: v for k, v in client.cert.items() if k != "state"}
    path = tmp_path / "receipt.json"
    path.write_text(json.dumps(export))
    root = digest(pki.decode(alice.root))
    monkeypatch.setattr(sys, "argv", ["receipt", str(path), "--root", root])
    receipt.main()
    output = capsys.readouterr().out
    assert "@alice to @bob" in output and checksum in output
    assert "Offline evidence only" in output
    path.write_text('{"version":1,"version":1}')
    with pytest.raises(SystemExit) as exc:
        receipt.main()
    assert exc.value.code == 1
    assert "Duplicate field" in capsys.readouterr().err


def test_authority_backup_restores_account_and_pairing(app, users, tmp_path):
    alice, bob, _ = users
    invitation = alice.post("invite")
    backup = tmp_path / "restore"
    backup.mkdir(mode=0o700)
    for filename in ("authority.pem", "local-unlock.key"):
        (backup / filename).write_bytes((tmp_path / filename).read_bytes())
    with (
        connect(app.config["DATABASE"]) as source,
        connect(backup / "relay.sqlite3") as target,
    ):
        source.backup(target)
    restored = create_app(backup)
    assert restored.config["ROOT_KEY"] == alice.root
    bob.http = restored.test_client()
    assert bob.post("identity", **bob.identity("unlock"))["cert"] == bob.cert
    assert bob.post("join", code=invitation["code"])["sender"] == alice.cert
