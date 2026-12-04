#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

if ! docker info >/dev/null 2>&1; then
    nohup dockerd </dev/null >/var/log/dockerd-sprint2.log 2>&1 &
    for ((attempt=0; attempt<15; attempt++)); do
        if docker info >/dev/null 2>&1; then break; fi
        sleep 1
    done
    docker info >/dev/null
fi

mkdir -p target/docker
if [[ ! -s target/docker/jwt.env ]]; then
    (umask 077; printf 'JWT_SECRET_KEY=%s\n' "$(head -c 32 /dev/urandom | base64)" > target/docker/jwt.env)
fi

compose=(docker compose --env-file target/docker/jwt.env -p eece435l-assets-sprint2)
inventory=http://127.0.0.1:5102/Fatima-Bazzoun-Zeina/assets

await_service() {
    local status
    for ((attempt=0; attempt<20; attempt++)); do
        status=$(curl --silent --max-time 2 --output /dev/null --write-out '%{http_code}' "$inventory" || true)
        if [[ $status == 401 ]]; then
            printf 'GET /assets without a token: HTTP %s\n' "$status"
            return 0
        fi
        sleep 1
    done
    "${compose[@]}" logs --tail 8 assets
    return 1
}

case "${1:?Specify build, run, or restart}" in
    build)
        echo 'docker compose build assets'
        "${compose[@]}" --progress plain build assets 2>&1 | tee target/docker/build.txt | tail -n 17
        docker image ls eece435l-assets:sprint2
        ;;
    run)
        echo 'docker compose up -d assets'
        "${compose[@]}" up -d --no-build assets
        await_service
        "${compose[@]}" ps assets
        "${compose[@]}" port assets 8000
        "${compose[@]}" logs --tail 4 assets
        docker network ls --filter name=eece435l-assets-sprint2
        docker volume ls --filter name=eece435l-assets-sprint2
        ;;
    restart)
        await_service
        fixture="asset-proof-$(date +%s)-${RANDOM}"
        "${compose[@]}" exec -T assets python - create "$fixture" < docker_check.py
        echo 'docker compose stop assets'
        "${compose[@]}" stop assets
        "${compose[@]}" ps -a assets
        echo 'docker compose start assets'
        "${compose[@]}" start assets
        await_service
        "${compose[@]}" ps assets
        "${compose[@]}" exec -T assets python - verify "$fixture" < docker_check.py
        ;;
    *) echo 'Specify build, run, or restart.' >&2; exit 2 ;;
esac
