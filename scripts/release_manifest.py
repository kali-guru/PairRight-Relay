"""List every release artifact with its SHA-256 and size in one file to sign.

The release job signs this file with a short-lived Sigstore certificate that names the
repository and workflow. No long-lived signing key exists that could leak.
"""

import argparse
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NAME = "release-manifest.json"


def sha256(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def create(folder, image, commit):
    if not re.fullmatch(r"ghcr\.io/[a-z0-9./-]+@sha256:[0-9a-f]{64}", image):
        raise SystemExit("Pass the image as ghcr.io/NAME@sha256:DIGEST.")
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise SystemExit("Pass the full commit ID.")
    artifacts = sorted([*folder.glob("*.tar.gz"), *folder.glob("*.tar")])
    if not artifacts:
        raise SystemExit("No release archives were found.")
    manifest = {
        "name": "pairright-relay",
        "version": (ROOT / "VERSION").read_text().strip(),
        "commit": commit,
        "image": image,
        "client": sha256(ROOT / "relay/static/client-manifest.json"),
        "artifacts": [
            {"name": p.name, "sha256": sha256(p), "size": p.stat().st_size}
            for p in artifacts
        ],
    }
    path = folder / NAME
    path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="ascii")
    return path


def verify(folder):
    """Compare downloaded files with the manifest. Return the checked file names."""
    manifest = json.loads((folder / NAME).read_text("utf-8"))
    checked = []
    for item in manifest["artifacts"]:
        name = item["name"]
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name):
            raise SystemExit(f"Unexpected file name {name!r}.")
        path = folder / name
        if not path.exists():
            continue
        if path.stat().st_size != item["size"] or sha256(path) != item["sha256"]:
            raise SystemExit(f"{name} does not match the manifest. Do not use it.")
        checked.append(name)
    if not checked:
        raise SystemExit("None of the listed files are in this folder.")
    return manifest, checked


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    make = commands.add_parser("create", help="Used by the release job")
    make.add_argument("folder", type=Path)
    make.add_argument("--image", required=True)
    make.add_argument("--commit", required=True)
    check = commands.add_parser("verify", help="Check files after the signature")
    check.add_argument("folder", type=Path)
    args = parser.parse_args()
    if args.command == "create":
        print(create(args.folder, args.image, args.commit))
        return
    manifest, checked = verify(args.folder)
    print(f"Version {manifest['version']} from commit {manifest['commit']}")
    print("\n".join(f"OK {name}" for name in checked))
    print(f"Client digest {manifest['client']}")


if __name__ == "__main__":
    main()
