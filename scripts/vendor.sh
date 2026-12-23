#!/bin/sh
# Copy the pinned fonts and QR library into the app. The relay never loads third-party
# code or fonts at run time. Use --check to confirm that the committed copies match.
set -eu
cd "$(dirname "$0")/.."
[ -d node_modules ] || { echo "Run npm ci --ignore-scripts first." >&2; exit 1; }
target=relay/static/vendor
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fonts=node_modules/@fontsource-variable
cp "$fonts/anek-latin/files/anek-latin-latin-standard-normal.woff2" "$work/anek-latin.woff2"
cp "$fonts/anek-devanagari/files/anek-devanagari-devanagari-wght-normal.woff2" "$work/anek-devanagari.woff2"
cp "$fonts/jetbrains-mono/files/jetbrains-mono-latin-wght-normal.woff2" "$work/jetbrains-mono.woff2"
cp "$fonts/anek-latin/LICENSE" "$work/anek-LICENSE.txt"
cp "$fonts/jetbrains-mono/LICENSE" "$work/jetbrains-mono-LICENSE.txt"
cp node_modules/qr/index.js "$work/qr.js"
sed "s#'./index.js'#'./qr.js'#" node_modules/qr/decode.js > "$work/qr-decode.js"
cp node_modules/qr/LICENSE-MIT "$work/qr-LICENSE.txt"
if [ "${1:-}" = --check ]; then
    diff -r "$work" "$target"
    echo "Vendored files match package-lock.json."
else
    mkdir -p "$target"
    cp "$work"/* "$target/"
    echo "Updated $target. Run python scripts/build_client.py next."
fi
