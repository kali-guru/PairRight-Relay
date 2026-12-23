"""PairRight v1 certificates. All signed fields are ordered ASCII strings or integers."""

import base64
import binascii
import hashlib
import json
import secrets
import time

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils


class Rejected(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def require(test, message, status=400):
    if not test:
        raise Rejected(message, status)


def now():
    return int(time.time())


def encode(raw):
    return base64.b64encode(raw).decode("ascii")


def decode(value, *, size=None, maximum=1024):
    require(
        isinstance(value, str) and 0 < len(value) <= 4 * ((maximum + 2) // 3),
        "Invalid encoding or size.",
    )
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error):
        raise Rejected("Expected base64 data.") from None
    require(
        len(raw) <= maximum
        and (size is None or len(raw) == size)
        and encode(raw) == value,
        "Invalid binary field.",
    )
    return raw


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def frame(purpose, *values):
    return json.dumps(["pairright/1", purpose, *values], separators=(",", ":")).encode(
        "ascii"
    )


def spki(key):
    return encode(
        key.public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)
    )


def public(value, wrap=False):
    try:
        key = ser.load_der_public_key(decode(value))
    except (ValueError, UnsupportedAlgorithm):
        raise Rejected("Invalid public key.") from None
    if wrap:
        require(
            isinstance(key, rsa.RSAPublicKey)
            and key.key_size == 3072
            and key.public_numbers().e == 65537,
            "Expected an RSA-3072 encryption key.",
        )
    else:
        require(
            isinstance(key, ec.EllipticCurvePublicKey)
            and isinstance(key.curve, ec.SECP256R1),
            "Expected a P-256 signing key.",
        )
    require(spki(key) == value, "Noncanonical public key.")
    return key


def sign(key, message):
    der = key.sign(message, ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(der)
    return encode(r.to_bytes(32, "big") + s.to_bytes(32, "big"))


def verify(key, message, signature):
    raw = decode(signature, size=64)
    der = utils.encode_dss_signature(
        int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")
    )
    try:
        key.verify(der, message, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise Rejected("Signature verification failed.", 403) from None


def seal_secret(key, secret):
    """Encrypt an enrollment secret that only the matching private key can recover."""
    return encode(
        key.encrypt(
            secret,
            padding.OAEP(
                mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None
            ),
        )
    )


def certificate_frame(cert):
    return frame(
        "identity", *(cert[k] for k in ("id", "name", "start", "end", "sign", "wrap"))
    )


def issue(root, name, signing, wrapping):
    public(signing)
    public(wrapping, wrap=True)
    start = now()
    cert = {
        "id": secrets.token_hex(16),
        "name": name,
        "start": start,
        "end": start + 90 * 86400,
        "sign": signing,
        "wrap": wrapping,
    }
    cert["proof"] = sign(root, certificate_frame(cert))
    return cert


def validate(root_public, cert, *, renewal=False):
    verify(root_public, certificate_frame(cert), cert["proof"])
    require(cert["state"] == "active", "This certificate is no longer active.", 403)
    require(
        cert["start"] <= now() < cert["end"] + (30 * 86400 if renewal else 0),
        "Certificate expired or not yet valid.",
        403,
    )
    return public(cert["sign"])


def load_root(folder, password, initialized):
    path = folder / "authority.pem"
    if not path.exists():
        if initialized:
            raise RuntimeError("Root key missing. Restore the original data directory.")
        key = ec.generate_private_key(ec.SECP256R1())
        with path.open("xb") as out:
            out.write(
                key.private_bytes(
                    ser.Encoding.PEM,
                    ser.PrivateFormat.PKCS8,
                    ser.BestAvailableEncryption(password),
                )
            )
    key = ser.load_pem_private_key(path.read_bytes(), password)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(
        key.curve, ec.SECP256R1
    ):
        raise TypeError("Expected a P-256 authority.")
    return key
