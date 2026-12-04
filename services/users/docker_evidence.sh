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

compose=(docker compose --env-file target/docker/jwt.env -p eece435l-users-sprint2)
base=http://127.0.0.1:5101/Fatima-Bazzoun-Zeina

await_service() {
    for ((attempt=0; attempt<20; attempt++)); do
        result=$(curl --silent --max-time 2 -o /dev/null -w '%{http_code}' "$base/users" || true)
        if [[ $result == 401 ]]; then return; fi
        sleep 1
    done
    "${compose[@]}" logs --tail 15 users
    echo 'Container did not respond as expected.' >&2
    return 1
}

case "${1:?Specify build, run, or restart}" in
    build)
        echo 'docker compose build users'
        "${compose[@]}" --progress plain build users 2>&1 | tee target/docker/build.txt | tail -n 17
        echo 'docker image ls eece435l-users:sprint2'
        docker image ls eece435l-users:sprint2
        ;;
    run)
        echo 'docker compose up -d users'
        "${compose[@]}" up -d --no-build users
        await_service
        "${compose[@]}" ps users
        "${compose[@]}" port users 8000
        "${compose[@]}" logs --tail 4 users
        docker network ls --filter name=eece435l-users-sprint2
        docker volume ls --filter name=eece435l-users-sprint2
        ;;
    restart)
        await_service
        demo_user="docker-proof-$(date +%s)-${RANDOM}"
        password=$(head -c 24 /dev/urandom | base64)
        register=$(printf '{"full_name":"Docker Demo User","username":"%s","email":"%s@example.test","password":"%s","department":"Demo","role":"Regular Employee/User"}' "$demo_user" "$demo_user" "$password")
        login=$(printf '{"username":"%s","password":"%s"}' "$demo_user" "$password")
        response=$(curl --fail --silent --show-error -o /dev/null -w '%{http_code}' \
            -H 'Content-Type: application/json' -d "$register" "$base/users/register")
        test "$response" = 201
        echo "Created a disposable user in the container: HTTP $response"
        echo 'docker compose stop users'
        "${compose[@]}" stop users
        "${compose[@]}" ps -a users
        echo 'docker compose start users'
        "${compose[@]}" start users
        await_service
        "${compose[@]}" ps users
        response=$(curl --fail --silent --show-error -o /dev/null -w '%{http_code}' \
            -H 'Content-Type: application/json' -d "$login" "$base/users/login")
        test "$response" = 200
        echo "Same disposable account still works after restart: HTTP $response"
        ;;
    *) echo 'Specify build, run, or restart.' >&2; exit 2 ;;
esac
