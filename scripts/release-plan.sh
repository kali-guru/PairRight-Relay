#!/bin/bash
# A new VERSION creates one release. Subsequent builds only move the rolling tags.
set -euo pipefail
version=$(cat VERSION)
if [[ ! $version =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
    echo "VERSION must be a numeric major.minor.patch version." >&2
    exit 1
fi
tag="v$version"
repo="repos/$GITHUB_REPOSITORY"
head=$(gh api "$repo/commits/main" --jq .sha)
if [ "$head" != "$GITHUB_SHA" ]; then
    echo "A newer main commit exists. Skipping publication."
    exit 0
fi
# Do not mistake an API failure for an absent tag.
refs=$(gh api "$repo/git/matching-refs/tags/$tag" --jq '.[].ref')
echo "publish=true" >> "$GITHUB_OUTPUT"
if ! grep -Fxq "refs/tags/$tag" <<<"$refs"; then
    test -s "releases/$tag.md"
    echo "release=$tag" >> "$GITHUB_OUTPUT"
    echo "version_image=ghcr.io/${GITHUB_REPOSITORY,,}:$tag" >> "$GITHUB_OUTPUT"
fi
