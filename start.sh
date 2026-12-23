#!/bin/sh
# Start the local demo with either Docker Compose or Docker Engine alone.
set -eu
cd "$(dirname "$0")"
name=pairright-local
case "$#:${1:-}" in
    0:) mode=build; image=pairright-relay:local ;;
    1:--bundle)
        mode=bundle
        [ -f image.tar ] && [ -f PLATFORM ] || {
            echo "Extract a Linux release bundle first. For source use sh start.sh" >&2
            exit 1
        }
        image="pairright-relay:v$(cat VERSION)"
        ;;
    2:--image)
        mode=registry
        image=$2
        case "$image" in
            ghcr.io/kali-guru/pairright-relay:?*|ghcr.io/kali-guru/pairright-relay@sha256:?*) ;;
            *) echo "Expected a PairRight Relay image tag or digest from GHCR." >&2; exit 2 ;;
        esac
        ;;
    *) echo "Usage: sh start.sh [--bundle | --image GHCR_IMAGE]" >&2; exit 2 ;;
esac
docker info >/dev/null
if [ "$mode" = bundle ]; then
    platform=$(docker version --format '{{.Server.Os}}/{{.Server.Arch}}')
    if [ "$platform" != "$(cat PLATFORM)" ]; then
        echo "This bundle is for $(cat PLATFORM). Download the build for $platform." >&2
        exit 1
    fi
    docker image load -i image.tar
    docker image inspect "$image" >/dev/null
elif [ "$mode" = registry ]; then
    docker pull "$image"
fi
volume=pairright_identities
url=http://127.0.0.1:8080
existing=$(docker container ls -aq --filter "name=^/${name}$")
if [ -z "$existing" ] && [ "${PAIRRIGHT_NO_COMPOSE:-0}" != 1 ] &&
   docker compose up --help 2>/dev/null | grep -q -- '--wait '; then
    if [ "$mode" = build ]; then
        docker compose -p pairright -f compose.yaml up -d --build --wait
    else
        PAIRRIGHT_IMAGE="$image" docker compose -p pairright -f compose.yaml -f compose.registry.yaml \
            up -d --no-build --pull never --wait
    fi
    echo "Open $url"
    exit 0
fi

# Avoid running a second server against a Compose-managed database.
other=$(docker container ls -aq --filter "volume=$volume" --filter "name=^/pairright[-_]relay[-_]")
if [ -n "$other" ]; then
    echo "An existing Compose relay uses $volume. Use Docker Compose to start it." >&2
    exit 1
fi
if [ -n "$existing" ]; then
    label=$(docker container inspect -f '{{index .Config.Labels "io.pairright.local"}}' "$existing")
    mount=$(docker container inspect -f '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Name}}{{end}}{{end}}' "$existing")
    if [ "$label" != "1" ] || [ "$mount" != "$volume" ]; then
        echo "The container name $name is already in use. Left it unchanged." >&2
        exit 1
    fi
fi

if [ "$mode" = build ]; then
    docker build -t "$image" .
fi
if [ -n "$existing" ]; then
    if [ "$(docker container inspect -f '{{.Image}}' "$existing")" = "$(docker image inspect -f '{{.Id}}' "$image")" ]; then
        docker start "$existing" >/dev/null
    else
        # Keep the named data volume when replacing our own outdated container.
        docker stop "$existing" >/dev/null
        docker rm "$existing" >/dev/null
        existing=
    fi
fi
if [ -z "$existing" ]; then
    docker run -d --name "$name" --label io.pairright.local=1 \
        --restart unless-stopped --security-opt no-new-privileges:true --cap-drop ALL \
        --read-only --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m,mode=1777 \
        --memory 768m --pids-limit 128 --log-opt max-size=10m --log-opt max-file=3 \
        -p 127.0.0.1:8080:8080 -v "$volume:/data" "$image"
fi
attempt=0
while [ "$attempt" -lt 45 ]; do
    state=$(docker container inspect -f '{{.State.Status}}/{{.State.Health.Status}}' "$name")
    case "$state" in
        running/healthy) echo "Open $url"; exit 0 ;;
        running/starting) sleep 1 ;;
        *) break ;;
    esac
    attempt=$((attempt+1))
done
echo "Relay did not become healthy. Check docker logs --tail 30 $name" >&2
exit 1
