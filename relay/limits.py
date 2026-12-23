"""Global bounds on storage, accounts and concurrent uploads for one installation."""

import os
import shutil
from dataclasses import dataclass

from .pki import require

MIB = 1024**2
CHUNK = 4 * MIB
TAG = 16


def setting(name, default, minimum=1):
    raw = os.environ.get("PAIRRIGHT_" + name, "")
    if raw == "":
        return default
    if not raw.isascii() or not raw.isdigit() or not minimum <= int(raw) <= 10**7:
        raise RuntimeError(
            f"PAIRRIGHT_{name} must be a whole number of at least {minimum}."
        )
    return int(raw)


@dataclass(frozen=True)
class Limits:
    storage: int
    account: int
    transfer: int
    free: int
    accounts: int
    transfers: int
    uploads: int
    sessions: int = 10
    applications: int = 200

    @classmethod
    def from_environment(cls):
        limits = cls(
            storage=setting("MAX_STORAGE_MB", 2048) * MIB,
            account=setting("ACCOUNT_STORAGE_MB", 512) * MIB,
            transfer=setting("MAX_TRANSFER_MB", 256) * MIB,
            free=setting("MIN_FREE_MB", 256, 0) * MIB,
            accounts=setting("MAX_ACCOUNTS", 500),
            transfers=setting("MAX_TRANSFERS", 2000),
            uploads=setting("MAX_UPLOADS", 3),
        )
        if limits.transfer > 1024 * MIB:
            raise RuntimeError("PAIRRIGHT_MAX_TRANSFER_MB can be at most 1024.")
        if not limits.transfer <= limits.account <= limits.storage:
            raise RuntimeError(
                "Set PAIRRIGHT_MAX_TRANSFER_MB no higher than PAIRRIGHT_ACCOUNT_STORAGE_MB, "
                "and that no higher than PAIRRIGHT_MAX_STORAGE_MB."
            )
        return limits


def stored(db, sender=None):
    """Bytes held or reserved, for the whole relay or for one sending identity."""
    if sender is None:
        return db.execute("SELECT coalesce(sum(bytes),0) FROM transfers").fetchone()[0]
    return db.execute(
        "SELECT coalesce(sum(bytes),0) FROM transfers WHERE sender=?", (sender,)
    ).fetchone()[0]


def reserve(db, limits, folder, sender, size):
    """Check every bound before accepting or reserving encrypted bytes."""
    require(
        stored(db, sender) + size <= limits.account,
        "Your storage quota is full. Wait for transfers to expire.",
        409,
    )
    require(
        stored(db) + size <= limits.storage
        and shutil.disk_usage(folder).free - size >= limits.free,
        "This relay is out of storage. Try again after older transfers expire.",
        507,
    )


def open_transfer(db, limits):
    """Bound rows as well as bytes, so small invitations cannot fill the database."""
    require(
        db.execute(
            "SELECT (SELECT count(*) FROM transfers) + (SELECT count(*) FROM offers)"
        ).fetchone()[0]
        < limits.transfers,
        "This relay is handling too many transfers. Try again later.",
        503,
    )


def new_account(db, limits):
    require(
        db.execute("SELECT count(DISTINCT name) FROM certs").fetchone()[0]
        + db.execute("SELECT count(*) FROM applications").fetchone()[0]
        < limits.accounts,
        "This relay has reached its account limit. Contact the operator.",
        403,
    )
