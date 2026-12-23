#!/bin/bash
# Package the two exact architecture manifests from the tested GHCR index.
set -euo pipefail
cd "$(dirname "$0")/.."
image=ghcr.io/kali-guru/pairright-relay
digest=${1:?Pass the published image digest}
tag="v$(cat VERSION)"
[[ $digest =~ ^sha256:[a-f0-9]{64}$ && $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir dist
docker buildx imagetools inspect "$image@$digest" --raw > "$work/index.json"
for arch in amd64 arm64; do
    platform="linux/$arch"
    manifest=$(jq -er --arg arch "$arch" '
        .manifests[] | select(.platform.os == "linux" and .platform.architecture == $arch)
        | .digest' "$work/index.json")
    [[ $manifest =~ ^sha256:[a-f0-9]{64}$ ]]
    ref="$image@$manifest"
    docker pull --platform "$platform" "$ref"
    test "$(docker image inspect -f '{{.Os}}/{{.Architecture}}' "$ref")" = "$platform"
    docker run --rm --platform "$platform" --cap-drop ALL --security-opt no-new-privileges:true \
        "$ref" python -c 'from relay import create_app; assert create_app().test_client().get("/health").status_code == 200'
    name="pairright-relay-$tag-linux-$arch"
    dir="$work/$name"
    mkdir "$dir"
    # Only committed source is included. Local data, .env and the runner's Docker
    # settings never enter the release archives.
    git archive HEAD | tar -xf - -C "$dir"
    printf '%s\n' "$platform" > "$dir/PLATFORM"
    docker tag "$ref" "pairright-relay:$tag"
    docker image save -o "$dir/image.tar" "pairright-relay:$tag"
    tar -C "$work" -czf "dist/$name.tar.gz" "$name"
    docker image rm "pairright-relay:$tag" >/dev/null
done
python3 scripts/build_client.py --check --archive dist
python3 scripts/release_manifest.py create dist --image "$image@$digest" --commit "$(git rev-parse HEAD)"
cd dist
sha256sum *.tar.gz *.tar release-manifest.json > SHA256SUMS
sha256sum -c SHA256SUMS
