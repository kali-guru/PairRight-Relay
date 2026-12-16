#!/bin/sh
# Start the local demo with either Docker Compose or Docker Engine alone.
set -eu
cd "$(dirname "$0")"
docker info >/dev/null
name=pairright-local
image=pairright-relay:local
volume=pairright_identities
url=http://127.0.0.1:8080
existing=$(docker container ls -aq --filter "name=^/${name}$")
if [ -z "$existing" ] && [ "${PAIRRIGHT_NO_COMPOSE:-0}" != 1 ] &&
   docker compose up --help 2>/dev/null | grep -q -- '--wait '; then
    docker compose -p pairright -f compose.yaml up -d --build --wait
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

docker build -t "$image" .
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
