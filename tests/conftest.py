"""Test-only identities that follow the same steps as the browser."""

import hmac
from functools import lru_cache
from secrets import token_bytes

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

from relay import create_app, pki
from relay.limits import CHUNK
from relay.pki import digest, encode, frame, sign, spki


@pytest.fixture
def app(tmp_path, monkeypatch):
    monkeypatch.delenv("PAIRRIGHT_CA_PASSWORD", raising=False)
    monkeypatch.delenv("PAIRRIGHT_HTTPS", raising=False)
    server = create_app(tmp_path)
    server.testing = True
    return server


@lru_cache
def private_wrapping(name):
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


def wrapping(name):
    return spki(private_wrapping(name).public_key())


def recover(name, sealed):
    """What the browser does with its RSA private key during enrollment."""
    scheme = padding.OAEP(
        mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None
    )
    return private_wrapping(name).decrypt(pki.decode(sealed), scheme)


def signing():
    return ec.generate_private_key(ec.SECP256R1())


class Client:
    def __init__(self, app, name, **enrollment):
        self.http = app.test_client()
        self.name = name
        self.key = signing()
        self.root = app.config["ROOT_KEY"]
        self.id = None
        body = {**self.identity("create", self.key), **enrollment}
        self.response = self.http.post(
            "/api/identity", json=body, headers={"X-PairRight": "1"}
        )
        if self.response.status_code == 200:
            self.cert = self.response.get_json()["cert"]
            self.id = self.cert["id"]

    def identity(self, action, new_key=None, seed=None):
        seed = seed or self.name
        b = wrapping(seed) if new_key else ""
        challenge = self.post("challenge", name=self.name, wrap=b)
        nonce = challenge["nonce"]
        a = spki(new_key.public_key()) if new_key else ""
        body = frame("account", self.root, action, self.name, nonce, a, b)
        possession = ""
        if new_key:
            secret = recover(seed, challenge["wrapped"])
            possession = encode(hmac.digest(secret, body, "sha256"))
        return {
            "wrapProof": possession,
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

    def send_parts(self, receiver, plain, tid=None, **changes):
        """Upload opaque parts exactly as the browser does, without encrypting."""
        tid = tid or self.pair(receiver)
        info = self.post("begin", id=tid, recipient=receiver.id, size=plain)
        digests = []
        for position in range(info["parts"]):
            size = min(CHUNK, plain - position * CHUNK) + 16
            data = token_bytes(size)
            assert self.part(tid, position, data).status_code == 200
            digests.append(digest(data))
        iv, wrapped = encode(token_bytes(12)), encode(token_bytes(384))
        checksum = digest(frame("parts", CHUNK, plain, digests))
        msg = frame("package", tid, self.id, receiver.id, iv, wrapped, checksum)
        body = {
            "id": tid,
            "recipient": receiver.id,
            "iv": iv,
            "wrapped": wrapped,
            "signature": sign(self.key, msg),
            **changes,
        }
        return body, checksum

    def part(self, tid, position, data, **headers):
        return self.http.post(
            "/api/part",
            data=data,
            headers={
                "X-PairRight": "1",
                "X-PairRight-Actor": self.id,
                "X-PairRight-Transfer": tid,
                "X-PairRight-Part": str(position),
                "Content-Type": "application/octet-stream",
                **headers,
            },
        )


@pytest.fixture
def users(app):
    return Client(app, "alice"), Client(app, "bob"), Client(app, "eve")
