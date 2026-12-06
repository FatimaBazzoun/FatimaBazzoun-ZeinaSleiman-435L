#!/usr/bin/env bash
# Docker evidence run for Services 1-3 (Zeina Sleiman).
# Usage (from zeina_services/, needs .env with SIRMS_SECRET_KEY):  bash sprint2/docker_evidence.sh
# Every command is printed before its output. Results go to evidence/docker/.
set -u
OUT=evidence/docker
mkdir -p "$OUT"
run() { echo; echo "\$ $*"; "$@" 2>&1; echo "[exit code: $?]"; }
show() { echo; echo "\$ $1"; bash -c "$1" 2>&1; echo "[exit code: $?]"; }
wait_ready() { for _ in $(seq 1 40); do curl -fs "http://127.0.0.1:$1/ready" >/dev/null && return 0; sleep 1; done; return 1; }

{
  echo "== 1. Build one image per service =="
  for s in users assets incidents; do
    run docker build -t sirms-zeina-$s:sprint2 -f sprint2/$s/Dockerfile .
  done
  run docker images --filter "reference=sirms-zeina-*"
  echo; echo "== No secret is stored in the image: environment and layers =="
  show "docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' sirms-zeina-users:sprint2"
  show "docker history --no-trunc --format '{{.CreatedBy}}' sirms-zeina-users:sprint2 | grep -ci secret_key || true"
} > "$OUT/01_build_images.txt"

{
  echo "== 2. Start the three containers with Docker Compose =="
  run docker compose config --services
  run docker compose up -d
  wait_ready 5203
  run docker compose ps
  show "docker ps --filter name=sirms-zeina --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}'"
  echo; echo "== First run only: load the demonstration data into the volume =="
  run docker compose exec -T users python database/seed.py
} > "$OUT/02_compose_up_status_ports.txt"

{
  echo "== 3. Network: three containers on one bridge network, reached by service name =="
  show "docker network inspect sirms-zeina_sirms-net --format '{{.Name}} driver={{.Driver}} subnet={{(index .IPAM.Config 0).Subnet}}{{println}}{{range .Containers}}{{.Name}} {{.IPv4Address}}{{println}}{{end}}'"
  show "docker compose exec -T incidents python -c \"import urllib.request; print(urllib.request.urlopen('http://users:5001/health').read().decode())\""
  show "docker compose exec -T incidents python -c \"import urllib.request; print(urllib.request.urlopen('http://assets:5002/ready').read().decode())\""
  echo; echo "== Host ports 5201-5203 map to container ports 5001-5003 =="
  for p in 5201 5202 5203; do show "curl -s -w '\n[HTTP %{http_code}]' http://127.0.0.1:$p/ready"; done
  echo; echo "== One token from the users container is accepted by the other two containers =="
  export TOKEN=$(curl -s -X POST http://127.0.0.1:5201/users/login -H 'Content-Type: application/json' \
          -d '{"username":"admin","password":"Passw0rd!"}' | python3 -c "import json,sys; print(json.load(sys.stdin)['token'])")
  echo "\$ TOKEN=\$(curl -s -X POST http://127.0.0.1:5201/users/login ... )   # token length: ${#TOKEN}"
  show "curl -s -w '\n[HTTP %{http_code}]' -H 'Authorization: Bearer '\$TOKEN 'http://127.0.0.1:5202/assets/search?criticality_level=Critical' | cut -c1-400"
  show "curl -s -w '\n[HTTP %{http_code}]' -H 'Authorization: Bearer '\$TOKEN http://127.0.0.1:5203/incidents/analytics | cut -c1-600"
  show "curl -s -w '\n[HTTP %{http_code}]' -H 'Authorization: Bearer '\$TOKEN http://127.0.0.1:5202/users"
} > "$OUT/03_network_and_ports.txt"

{
  echo "== 4. Container logs =="
  for s in users assets incidents; do run docker compose logs --no-color --tail 12 $s; done
} > "$OUT/04_logs.txt"

{
  echo "== 5. Stop and restart a container; readiness of the dependent service =="
  run docker compose stop users
  run docker compose ps -a
  show "curl -s -w '\n[HTTP %{http_code}]' http://127.0.0.1:5203/ready"
  show "curl -s -w '\n[HTTP %{http_code}]' http://127.0.0.1:5203/health"
  show "curl -s -m 3 -w '\n[HTTP %{http_code}]' http://127.0.0.1:5201/health"
  run docker compose start users
  wait_ready 5203
  show "curl -s -w '\n[HTTP %{http_code}]' http://127.0.0.1:5203/ready"
  run docker compose restart assets
  wait_ready 5202
  run docker compose ps
} > "$OUT/05_stop_restart.txt"

{
  echo "== 6. Persistent storage: data stays in the named volume after the containers are removed =="
  export TOKEN=$(curl -s -X POST http://127.0.0.1:5201/users/login -H 'Content-Type: application/json' \
          -d '{"username":"admin","password":"Passw0rd!"}' | python3 -c "import json,sys; print(json.load(sys.stdin)['token'])")
  show "curl -s -w '\n[HTTP %{http_code}]' -X POST http://127.0.0.1:5202/assets -H 'Authorization: Bearer '\$TOKEN -H 'Content-Type: application/json' -d '{\"asset_name\":\"Persistence Check Server\",\"asset_type\":\"Server\",\"ip_address\":\"10.9.9.9\",\"department\":\"IT\",\"owner\":\"admin\",\"criticality_level\":\"Low\"}'"
  run docker compose down
  run docker ps -a --filter name=sirms-zeina
  run docker volume ls --filter name=sirms-zeina
  run docker compose up -d
  wait_ready 5203
  show "curl -s -w '\n[HTTP %{http_code}]' -H 'Authorization: Bearer '\$TOKEN 'http://127.0.0.1:5202/assets/search?asset_name=Persistence'"
} > "$OUT/06_persistence.txt"

{
  echo "== 7. Failure cases: the signing key is required and is not in the image =="
  show "env -u SIRMS_SECRET_KEY docker compose --env-file /dev/null config --quiet"
  show "docker run --rm sirms-zeina-users:sprint2"
  show "docker run --rm -e SIRMS_SECRET_KEY=tooshort sirms-zeina-users:sprint2"
  show "docker compose exec -T users python -c \"import config; print(config.safe_summary(config.load_config()))\""
} > "$OUT/07_failure_cases.txt"

tail -n 12 "$OUT"/0*.txt
