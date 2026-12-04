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

compose=(docker compose --env-file target/docker/jwt.env -p eece435l-audit-sprint2)

await_service() {
    for ((attempt=0; attempt<20; attempt++)); do
        if result=$(curl --fail --silent --max-time 2 http://127.0.0.1:5105/ready); then
            printf 'GET /ready: HTTP 200 %s\n' "$result"
            return 0
        fi
        sleep 1
    done
    "${compose[@]}" logs --tail 8 audit
    return 1
}

case "${1:?Specify build, run, or restart}" in
    build)
        echo 'docker compose build audit'
        "${compose[@]}" --progress plain build audit 2>&1 | tee target/docker/build.txt | tail -n 17
        docker image ls eece435l-audit:sprint2
        ;;
    run)
        echo 'docker compose up -d --wait audit'
        "${compose[@]}" up -d --wait --wait-timeout 30 --no-build audit
        await_service
        "${compose[@]}" ps audit
        "${compose[@]}" port audit 8000
        "${compose[@]}" logs --tail 4 audit
        docker network ls --filter name=eece435l-audit-sprint2
        docker volume ls --filter name=eece435l-audit-sprint2
        ;;
    restart)
        await_service
        fixture="audit-proof-$(date +%s)-${RANDOM}"
        "${compose[@]}" exec -T audit python - create "$fixture" < docker_check.py
        echo 'docker compose stop audit'
        "${compose[@]}" stop audit
        "${compose[@]}" ps -a audit
        echo 'docker compose start audit'
        "${compose[@]}" start audit
        await_service
        "${compose[@]}" ps audit
        "${compose[@]}" exec -T audit python - verify "$fixture" < docker_check.py
        ;;
    *) echo 'Specify build, run, or restart.' >&2; exit 2 ;;
esac
