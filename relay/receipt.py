"""Offline mathematical verification of exported PairRight receipts."""

import argparse
import json
import re
from pathlib import Path

from .pki import (
    Rejected,
    certificate_frame,
    decode,
    digest,
    frame,
    public,
    require,
    verify,
)


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "Duplicate field.")
    return result


def verify_export(raw, trusted_root):
    require(len(raw) <= 16384, "Oversized receipt.")
    proof = json.loads(raw, object_pairs_hook=unique)
    require(
        type(proof) is dict
        and set(proof) == {"version", "root", "sender", "recipient", "transfer"}
        and type(proof["version"]) is int
        and proof["version"] == 1,
        "Unknown receipt format.",
    )
    require(
        digest(decode(proof["root"])) == trusted_root.lower(),
        "Unknown relay authority.",
    )
    root = public(proof["root"])
    t = proof["transfer"]
    require(
        type(t) is dict
        and set(t)
        == {
            "id",
            "sender",
            "recipient",
            "iv",
            "wrapped",
            "digest",
            "signature",
            "receipt",
        },
        "Unexpected transfer fields.",
    )
    for k in ("id", "sender", "recipient", "digest"):
        require(
            isinstance(t[k], str)
            and re.fullmatch("[0-9a-f]{64}" if k == "digest" else "[0-9a-f]{32}", t[k]),
            "Invalid identifier.",
        )
    decode(t["iv"], size=12)
    decode(t["wrapped"], size=384)
    keys = {}
    for role in ["sender", "recipient"]:
        cert = proof[role]
        require(
            type(cert) is dict
            and set(cert) == {"name", "id", "sign", "wrap", "proof", "start", "end"}
            and cert["id"] == t[role],
            "Certificate mismatch.",
        )
        require(
            type(cert["name"]) is str
            and re.fullmatch("[a-z][a-z0-9_]{2,23}", cert["name"])
            and type(cert["start"]) is int
            and type(cert["end"]) is int
            and cert["start"] < cert["end"],
            "Invalid certificate.",
        )
        verify(root, certificate_frame(cert), cert["proof"])
        keys[role] = public(cert["sign"])
    require(t["sender"] != t["recipient"], "Invalid participants.")
    ids = (t["id"], t["sender"], t["recipient"])
    verify(
        keys["sender"],
        frame("package", *ids, t["iv"], t["wrapped"], t["digest"]),
        t["signature"],
    )
    verify(keys["recipient"], frame("verified", *ids, t["digest"]), t["receipt"])
    return proof["sender"]["name"], proof["recipient"]["name"], t["digest"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipt", type=Path)
    parser.add_argument(
        "--root", required=True, help="Independently trusted root SHA-256 (hex)"
    )
    args = parser.parse_args()
    try:
        with args.receipt.open("rb") as source:
            sender, recipient, checksum = verify_export(
                source.read(16385), args.root.replace(" ", "")
            )
    except (Rejected, OSError, ValueError, RecursionError) as error:
        parser.exit(1, f"Receipt rejected. {error}\n")
    print(
        f"Signatures match for @{sender} to @{recipient}.\nCiphertext SHA-256 {checksum}"
    )
    print(
        "Offline evidence only. No live status, trusted signing time, or proof of human reading."
    )


if __name__ == "__main__":
    main()
