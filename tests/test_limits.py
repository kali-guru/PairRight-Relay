"""Uploads in parts and the bounds that protect a shared relay."""

from collections import namedtuple
from io import BytesIO
from secrets import token_bytes

import pytest

from relay import connect, create_app, pki
from relay.limits import CHUNK, MIB, Limits
from relay.pki import digest, encode, frame, sign

from .conftest import Client

SIZE = CHUNK + 1000


@pytest.fixture
def configure(tmp_path, monkeypatch):
    monkeypatch.delenv("PAIRRIGHT_CA_PASSWORD", raising=False)

    def start(**settings):
        for name, value in settings.items():
            monkeypatch.setenv("PAIRRIGHT_" + name, str(value))
        return create_app(tmp_path)

    return start


def test_parts_round_trip(users):
    alice, bob, eve = users
    body, checksum = alice.send_parts(bob, SIZE)
    bob.post("open", 403, id=body["id"])
    assert alice.post("finish", **body)["digest"] == checksum
    alice.post("finish", 409, **body)
    package = bob.post("open", id=body["id"])
    assert "ciphertext" not in package
    assert package["parts"]["size"] == SIZE and package["parts"]["chunk"] == CHUNK
    for position, expected in enumerate(package["parts"]["digests"]):
        response = bob.http.post(
            "/api/fetch",
            json={"actor": bob.id, "id": body["id"], "position": position},
            headers={"X-PairRight": "1"},
        )
        assert digest(response.data) == expected
    bob.post("fetch", 404, id=body["id"], position=2)
    bob.post("fetch", 400, id=body["id"], position=-1)
    alice.post("fetch", 403, id=body["id"], position=0)
    eve.post("fetch", 404, id=body["id"], position=0)
    assert bob.post("list")["entries"][0]["byte_size"] == SIZE + 32
    proof = frame("verified", body["id"], alice.id, bob.id, checksum)
    bob.post("receipt", id=body["id"], receipt=sign(bob.key, proof))


def test_parts_are_checked_before_storage(users):
    alice, bob, _ = users
    tid = alice.pair(bob)
    assert alice.part(tid, 0, bytes(20)).status_code == 409
    for size in (0, 5, True, "9", CHUNK * 1000):
        alice.post("begin", 413 if size == CHUNK * 1000 else 400, id=tid, size=size)
    alice.post("begin", id=tid, recipient=bob.id, size=SIZE)
    assert alice.part(tid, 0, bytes(20)).status_code == 400
    assert alice.part(tid, 2, bytes(1016)).status_code == 400
    assert alice.part(tid, "x", bytes(1016)).status_code == 400
    assert alice.part(tid, 0, bytes(CHUNK + 17)).status_code == 413
    kind = {"Content-Type": "text/plain"}
    assert alice.part(tid, 1, bytes(1016), **kind).status_code == 415
    assert bob.part(tid, 1, bytes(1016)).status_code == 409
    alice.post("send", 409, **alice.packet(tid, bob))


def test_changed_missing_or_resized_parts_fail(users):
    alice, bob, _ = users
    body, _ = alice.send_parts(bob, SIZE)
    tid = body["id"]
    assert alice.part(tid, 1, token_bytes(1016)).status_code == 200
    alice.post("finish", 403, **body)
    # Starting again clears the earlier parts and reservation.
    alice.post("begin", id=tid, recipient=bob.id, size=SIZE)
    alice.post("finish", 409, **body)
    again, checksum = alice.send_parts(bob, SIZE, tid)
    changed = {**again, "wrapped": encode(token_bytes(384))}
    alice.post("finish", 403, **changed)
    assert alice.post("finish", **again)["digest"] == checksum


def test_abandoned_upload_is_removed(app, users, monkeypatch):
    alice, bob, _ = users
    _body, _ = alice.send_parts(bob, SIZE)
    stamp = pki.now()
    monkeypatch.setattr(pki, "now", lambda: stamp + 3601)
    app.test_cli_runner().invoke(args=["purge", "--compact"])
    with connect(app.config["DATABASE"]) as db:
        for table in ("parts", "transfers"):
            assert db.execute(f"SELECT count(*) FROM {table}").fetchone()[0] == 0


def test_storage_is_bounded_across_accounts(configure):
    app = configure(MAX_STORAGE_MB=9, ACCOUNT_STORAGE_MB=6, MAX_TRANSFER_MB=5)
    alice, bob, eve = (Client(app, name) for name in ("alice", "bob", "eve"))
    first = alice.pair(bob)
    alice.post("begin", id=first, size=5 * MIB)
    second = alice.pair(eve)
    # The account quota applies first, then the bound shared by everyone.
    assert "quota" in alice.post("begin", 409, id=second, size=2 * MIB)["error"]
    alice.post("cancel", id=second)
    third = bob.pair(eve)
    assert "out of storage" in bob.post("begin", 507, id=third, size=5 * MIB)["error"]
    alice.post("cancel", id=first)
    bob.post("begin", id=third, size=5 * MIB)
    use = bob.post("usage")
    assert use["used"] == 5 * MIB + 32 and use["account"] == 6 * MIB
    assert not use["full"]


def test_free_disk_space_is_kept(users, monkeypatch):
    alice, bob, _ = users
    disk = namedtuple("disk", "total used free")(10**10, 0, 200 * MIB)
    monkeypatch.setattr("relay.limits.shutil.disk_usage", lambda folder: disk)
    tid = alice.pair(bob)
    alice.post("send", 507, **alice.packet(tid, bob))


def test_account_and_transfer_limits(configure):
    app = configure(MAX_ACCOUNTS=2, MAX_TRANSFERS=2)
    alice, bob = Client(app, "alice"), Client(app, "bob")
    refused = Client(app, "eve").response
    assert refused.status_code == 403 and "account limit" in refused.get_json()["error"]
    alice.post("invite")
    alice.post("invite")
    bob.post("invite", 503)
    output = app.test_cli_runner().invoke(args=["usage"]).output
    assert "2 of 2" in output


def test_concurrent_uploads_are_bounded(configure):
    app = configure(MAX_UPLOADS=1)
    alice, bob = Client(app, "alice"), Client(app, "bob")
    tid = alice.pair(bob)
    alice.post("begin", id=tid, size=SIZE)
    codes = []

    class Slow(BytesIO):
        """A second upload arrives while the first body is still being read."""

        def intrude(self):
            if not codes:
                codes.append(None)
                codes[0] = alice.part(tid, 1, bytes(1016)).status_code

        def read(self, *args):
            self.intrude()
            return super().read(*args)

        def readinto(self, buffer):
            self.intrude()
            return super().readinto(buffer)

    app.test_client().post(
        "/api/part",
        environ_overrides={"wsgi.input": Slow(bytes(100)), "CONTENT_LENGTH": "100"},
        headers={"X-PairRight": "1", "Content-Type": "application/octet-stream"},
    )
    assert codes == [503]
    assert alice.part(tid, 1, bytes(1016)).status_code == 200


def test_old_sessions_are_dropped(app, users):
    alice, _, _ = users
    first = alice.http
    for _ in range(10):
        alice.http = app.test_client()
        alice.post("identity", **alice.identity("unlock"))
    alice.post("list")
    alice.http = first
    alice.post("list", 401)


def test_invalid_limits_stop_startup(configure, monkeypatch):
    with pytest.raises(RuntimeError, match="whole number"):
        configure(MAX_ACCOUNTS="many")
    monkeypatch.delenv("PAIRRIGHT_MAX_ACCOUNTS")
    with pytest.raises(RuntimeError, match="no higher"):
        configure(MAX_TRANSFER_MB=600)
    monkeypatch.delenv("PAIRRIGHT_MAX_TRANSFER_MB")
    assert Limits.from_environment().transfer == 256 * MIB


def test_proxy_address_only_when_enabled(configure, monkeypatch):
    def attempts(app):
        client = app.test_client()
        return [
            client.post(
                "/api/join",
                json={},
                headers={"X-PairRight": "1", "X-Forwarded-For": f"203.0.113.{n}"},
            ).status_code
            for n in range(21)
        ]

    assert attempts(configure())[-1] == 429
    assert attempts(configure(PROXY=1))[-1] == 401
