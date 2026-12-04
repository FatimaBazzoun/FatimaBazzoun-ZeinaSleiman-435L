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

compose=(docker compose --env-file target/docker/jwt.env -p eece435l-threats-sprint2)

await_service() {
    for ((attempt=0; attempt<20; attempt++)); do
        local status
        status=$(curl --silent --max-time 2 --output /dev/null --write-out '%{http_code}' http://127.0.0.1:5104/Fatima-Bazzoun-Zeina/threats || true)
        if [[ $status == 401 ]]; then
            printf 'GET /threats without a token: HTTP %s\n' "$status"
            return 0
        fi
        sleep 1
    done
    "${compose[@]}" logs --tail 8 threats
    return 1
}

case "${1:?Specify build, run, or restart}" in
    build)
        echo 'docker compose build threats'
        "${compose[@]}" --progress plain build threats 2>&1 | tee target/docker/build.txt | tail -n 17
        docker image ls eece435l-threats:sprint2
        ;;
    run)
        echo 'docker compose up -d threats'
        "${compose[@]}" up -d --no-build threats
        await_service
        "${compose[@]}" ps threats
        "${compose[@]}" port threats 8000
        "${compose[@]}" logs --tail 4 threats
        docker network ls --filter name=eece435l-threats-sprint2
        docker volume ls --filter name=eece435l-threats-sprint2
        ;;
    restart)
        await_service
        fixture="threat-proof-$(date +%s)-${RANDOM}"
        "${compose[@]}" exec -T threats python - create "$fixture" < docker_check.py
        echo 'docker compose stop threats'
        "${compose[@]}" stop threats
        "${compose[@]}" ps -a threats
        echo 'docker compose start threats'
        "${compose[@]}" start threats
        await_service
        "${compose[@]}" ps threats
        "${compose[@]}" exec -T threats python - verify "$fixture" < docker_check.py
        ;;
    *) echo 'Specify build, run, or restart.' >&2; exit 2 ;;
esac
