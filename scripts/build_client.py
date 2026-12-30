"""List and hash every file the browser runs, so other people can check them.

The build only fills in digests. Readable source is served as it is. Run it after any
change under relay/static or relay/templates, or with --check in continuous integration.
"""

import argparse
import base64
import hashlib
import json
import re
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "relay/static"
PAGE = ROOT / "relay/templates/index.html"
WORKER = STATIC / "sw.js"
MANIFEST = STATIC / "client-manifest.json"
# Loaded on demand by the scanner, so the page does not preload it.
LAZY = {"/static/vendor/qr-decode.js"}
FIRST = "/static/app.js"
SEPARATE = {
    WORKER: "/sw.js",
    MANIFEST: "/client-manifest.json",
    STATIC / "manifest.webmanifest": "/manifest.webmanifest",
}


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def assets():
    """Map each public path to its file, in a stable order."""
    files = {
        SEPARATE.get(path, "/static/" + path.relative_to(STATIC).as_posix()): path
        for path in STATIC.rglob("*")
        if path.is_file() and path.suffix != ".txt"
    }
    return dict(sorted(files.items()))


def replace_block(text, start, end, body):
    pattern = re.compile(
        f"({re.escape(start)}\n).*?([ \t]*{re.escape(end)})", re.DOTALL
    )
    result, count = pattern.subn(lambda m: m[1] + body + m[2], text)
    if count != 1:
        raise SystemExit(f"Expected one {start} block.")
    return result


def page(contents):
    """Pin every script. The import map covers modules that other modules load."""

    def digest(path):
        value = hashlib.sha384(contents[path]).digest()
        return "sha384-" + base64.b64encode(value).decode()

    modules = {
        path: digest(path)
        for path in contents
        if path.endswith(".js") and path not in ("/sw.js", "/static/theme.js")
    }
    pins = json.dumps({"integrity": modules}, separators=(",", ":"))
    lines = [
        f'<link rel="stylesheet" href="/static/app.css" integrity="{digest("/static/app.css")}" />',
        f'<script src="/static/theme.js" integrity="{digest("/static/theme.js")}"></script>',
        f'<script type="importmap">{pins}</script>',
        *(
            f'<link rel="modulepreload" href="{path}" />'
            for path in modules
            if path not in (FIRST, *LAZY)
        ),
        f'<script type="module" src="{FIRST}" integrity="{modules[FIRST]}"></script>',
    ]
    return replace_block(
        PAGE.read_text("utf-8"),
        "<!-- integrity:start -->",
        "<!-- integrity:end -->",
        "".join(f"    {line}\n" for line in lines),
    )


def build():
    """Return the generated files. Each step depends on the digests before it."""
    version = (ROOT / "VERSION").read_text().strip()
    files = assets()
    contents = {
        path: file.read_bytes()
        for path, file in files.items()
        if file not in (WORKER, MANIFEST)
    }
    contents["/"] = page(dict(sorted(contents.items()))).encode()
    digests = {path: sha256(data) for path, data in sorted(contents.items())}
    listing = json.dumps(digests, indent=2)
    label = version + "-" + sha256(listing.encode())[:12]
    contents["/sw.js"] = replace_block(
        WORKER.read_text("utf-8"),
        "/* assets:start */",
        "/* assets:end */",
        f'const VERSION = "{label}";\nconst ASSETS = {listing};\n',
    ).encode()
    digests["/sw.js"] = sha256(contents["/sw.js"])
    manifest = {
        "name": "pairright-client",
        "version": version,
        "algorithm": "sha256",
        "files": dict(sorted(digests.items())),
    }
    return {
        PAGE: contents["/"],
        WORKER: contents["/sw.js"],
        MANIFEST: (json.dumps(manifest, indent=2) + "\n").encode(),
    }


def archive(target):
    """A reproducible bundle with the client, its manifest and both checking tools."""
    version = (ROOT / "VERSION").read_text().strip()
    folder = f"pairright-client-v{version}"
    members = {
        "static/" + p.relative_to(STATIC).as_posix(): p
        for p in STATIC.rglob("*")
        if p.is_file()
    }
    members["index.html"] = PAGE
    members["LICENSE"] = ROOT / "LICENSE"
    for name in ("verify_client.py", "local_client.py"):
        members[name] = ROOT / "scripts" / name
    target.mkdir(parents=True, exist_ok=True)
    # Left uncompressed because gzip output differs between Python builds.
    output = target / f"{folder}.tar"
    with tarfile.open(output, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name, path in sorted(members.items()):
            info = tarfile.TarInfo(f"{folder}/{name}")
            info.size = path.stat().st_size
            info.mode = 0o644
            with path.open("rb") as source:
                tar.addfile(info, source)
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Fail if files are stale.")
    parser.add_argument(
        "--archive", type=Path, help="Also write the client bundle here."
    )
    args = parser.parse_args()
    generated = build()
    if args.check:
        stale = [
            p.name
            for p, data in generated.items()
            if not p.exists() or p.read_bytes() != data
        ]
        if stale:
            raise SystemExit(
                f"Outdated: {', '.join(stale)}. Run python scripts/build_client.py"
            )
    else:
        for path, data in generated.items():
            path.write_bytes(data)
    if args.archive:
        print(archive(args.archive))
    print(f"Client digest {sha256(generated[MANIFEST])}")


if __name__ == "__main__":
    main()
