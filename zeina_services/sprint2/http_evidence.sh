#!/usr/bin/env bash
# Live HTTP evidence for Services 1-3 (Zeina Sleiman): status codes and the three enhancements.
# Needs the Compose stack running with seeded data and SIRMS_FAULT_INJECTION=1 in .env.
# Usage (from zeina_services/):  bash sprint2/http_evidence.sh
set -u
OUT=evidence/http
mkdir -p "$OUT"
U=http://127.0.0.1:5201; A=http://127.0.0.1:5202; I=http://127.0.0.1:5203
JSON='Content-Type: application/json'
req() {   # req "<label>" curl-args...   prints the request and the real response
  local label=$1; shift
  echo; echo "### $label"; echo "\$ curl $(printf '%q ' "$@" | sed -E 's/eyJ[A-Za-z0-9_.-]+/<token>/g')"
  curl -s -w '\n[HTTP %{http_code}]\n' "$@" 2>&1
}
token() { curl -s --retry 5 --retry-all-errors --retry-delay 1 -X POST $U/users/login -H "$JSON" -d "{\"username\":\"$1\",\"password\":\"Passw0rd!\"}" | python3 -c "import json,sys; print(json.load(sys.stdin)['token'])"; }
wait_ready() { for _ in $(seq 1 40); do curl -fs "$1/ready" >/dev/null && return 0; sleep 1; done; return 1; }

wait_ready $I
ADMIN="Authorization: Bearer $(token admin)"
USER="Authorization: Bearer $(token user1)"
ANALYST="Authorization: Bearer $(token analyst1)"

{
  echo "Service 1 - Users and Identity Management - HTTP status codes (Zeina Sleiman)"
  req "200 OK - valid login" -X POST $U/users/login -H "$JSON" -d '{"username":"auditor1","password":"Passw0rd!"}' | sed -E 's/"token":"[^"]+"/"token":"<token>"/'
  req "400 Bad Request - login without password" -X POST $U/users/login -H "$JSON" -d '{"username":"admin"}'
  req "400 Bad Request - weak password and invalid email on register" -X POST $U/users/register -H "$JSON" -d '{"full_name":"T","username":"tester","email":"not-an-email","password":"weak","department":"IT","role":"Regular User"}'
  req "400 Bad Request - malformed JSON" -X POST $U/users/register -H "$JSON" -d '{"full_name": '
  req "401 Unauthorized - no token" $U/users
  req "401 Unauthorized - wrong password" -X POST $U/users/login -H "$JSON" -d '{"username":"admin","password":"Wrong1234"}'
  req "401 Unauthorized - token that was changed" $U/users -H "Authorization: Bearer abc.def.ghi"
  req "403 Forbidden - Regular User lists all users" $U/users -H "$USER"
  req "403 Forbidden - suspended account logs in" -X POST $U/users/login -H "$JSON" -d '{"username":"suspended1","password":"Passw0rd!"}'
  req "404 Not Found - user does not exist" $U/users/nobody -H "$ADMIN"
  req "500 Internal Server Error - unexpected failure (fault injection)" $U/users -H "$ADMIN" -H "X-Simulate-Fault: internal"
  echo; echo "### Server log for the 500 above: the detail stays on the server"
  docker compose logs --no-color --tail 40 users 2>&1 | grep -B2 -A14 "Unhandled error" | tail -18
  req "503 Service Unavailable - database not available (fault injection)" -i $U/users -H "$ADMIN" -H "X-Simulate-Fault: unavailable"
} > "$OUT/status_codes_users.txt"

{
  echo "Service 2 - Asset Management - HTTP status codes (Zeina Sleiman)"
  req "200 OK - get asset 1" $A/assets/1 -H "$ADMIN"
  req "400 Bad Request - invalid IP address" -X POST $A/assets -H "$ADMIN" -H "$JSON" -d '{"asset_name":"X","asset_type":"Server","ip_address":"999.1.1.1","department":"IT","owner":"admin","criticality_level":"Low"}'
  req "400 Bad Request - missing required fields" -X POST $A/assets -H "$ADMIN" -H "$JSON" -d '{"asset_name":"X"}'
  req "400 Bad Request - unknown search parameter" "$A/assets/search?colour=red" -H "$ADMIN"
  req "401 Unauthorized - no token" $A/assets
  req "403 Forbidden - Security Analyst creates an asset" -X POST $A/assets -H "$ANALYST" -H "$JSON" -d '{"asset_name":"X","asset_type":"Server","ip_address":"10.1.1.1","department":"IT","owner":"admin","criticality_level":"Low"}'
  req "404 Not Found - asset does not exist" $A/assets/9999 -H "$ADMIN"
  req "404 Not Found - owner does not exist" -X PUT $A/assets/2 -H "$ADMIN" -H "$JSON" -d '{"owner":"ghost"}'
  req "500 Internal Server Error - unexpected failure (fault injection)" $A/assets -H "$ADMIN" -H "X-Simulate-Fault: internal"
  req "503 Service Unavailable - database not available (fault injection)" -i $A/assets -H "$ADMIN" -H "X-Simulate-Fault: unavailable"
  docker compose stop users >/dev/null 2>&1
  req "503 Service Unavailable - /ready while the users container is stopped" $A/ready
  docker compose start users >/dev/null 2>&1; wait_ready $A
  req "200 OK - /ready after the users container is started again" $A/ready
} > "$OUT/status_codes_assets.txt"

{
  echo "Service 3 - Incident Management - HTTP status codes (Zeina Sleiman)"
  req "201 Created - report an incident" -X POST $I/incidents -H "$USER" -H "$JSON" -d '{"title":"Lost badge","description":"Access badge lost in the parking.","category":"Other","severity":"Low","affected_asset":5}'
  req "400 Bad Request - invalid severity" -X POST $I/incidents -H "$USER" -H "$JSON" -d '{"title":"T","description":"D","category":"Other","severity":"Urgent","affected_asset":1}'
  req "400 Bad Request - lifecycle step skipped (Open -> Closed)" -X PUT $I/incidents/1/status -H "$ADMIN" -H "$JSON" -d '{"status":"Closed"}'
  req "401 Unauthorized - no token" $I/incidents
  req "403 Forbidden - Regular User lists all incidents" $I/incidents -H "$USER"
  req "403 Forbidden - analyst updates an incident that is not assigned to them" -X PUT $I/incidents/1/status -H "$ANALYST" -H "$JSON" -d '{"status":"Under Investigation"}'
  req "404 Not Found - incident does not exist" $I/incidents/9999 -H "$ADMIN"
  req "404 Not Found - affected asset does not exist" -X POST $I/incidents -H "$USER" -H "$JSON" -d '{"title":"T","description":"D","category":"Other","severity":"Low","affected_asset":9999}'
  req "500 Internal Server Error - unexpected failure (fault injection)" $I/incidents -H "$ADMIN" -H "X-Simulate-Fault: internal"
  req "503 Service Unavailable - database not available (fault injection)" -i $I/incidents -H "$ADMIN" -H "X-Simulate-Fault: unavailable"
} > "$OUT/status_codes_incidents.txt"

{
  echo "Enhancement - Security Data Analytics - Service 3 (Zeina Sleiman)"
  curl -s -o /dev/null -X PUT $I/incidents/3/assign -H "$ADMIN" -H "$JSON" -d '{"analyst_id":2}'
  for s in "Under Investigation" "Mitigated" "Resolved"; do curl -s -o /dev/null -X PUT $I/incidents/3/status -H "$ANALYST" -H "$JSON" -d "{\"status\":\"$s\"}"; done
  curl -s -o /dev/null -X POST $I/incidents -H "$USER" -H "$JSON" -d '{"title":"Second login anomaly on Finance DB","description":"Login outside office hours.","category":"Unauthorized Access","severity":"Critical","affected_asset":1}'
  echo "(Setup: incident 3 assigned and moved to Resolved; one more Critical incident reported on asset 1.)"
  req "200 OK - analytics for all incidents (Auditor, Analyst and Admin are permitted)" $I/incidents/analytics -H "$ANALYST" | python3 -c "import sys,json
for line in sys.stdin:
    try: print(json.dumps(json.loads(line), indent=2))
    except ValueError: print(line, end='')"
  req "200 OK - last 7 days, top 2 assets" "$I/incidents/analytics?days=7&top=2" -H "$ADMIN" | cut -c1-700
  req "400 Bad Request - days out of range" "$I/incidents/analytics?days=0" -H "$ADMIN"
  req "400 Bad Request - unknown parameter" "$I/incidents/analytics?group=team" -H "$ADMIN"
  req "401 Unauthorized - no token" $I/incidents/analytics
  req "403 Forbidden - Regular User is not permitted" $I/incidents/analytics -H "$USER"
} > "$OUT/enhancement_analytics.txt"

{
  echo "Enhancement - Health and Readiness Checks - Services 1, 2, 3 (Zeina Sleiman)"
  for base in $U $A $I; do req "healthy: liveness" $base/health; req "healthy: readiness" $base/ready; done
  docker compose stop users assets 2>&1
  req "unhealthy: incidents readiness with users and assets stopped" -i $I/ready
  req "incidents liveness is still 200 (the process is up)" $I/health
  docker compose start users assets 2>&1; wait_ready $I
  req "recovered: incidents readiness" $I/ready
  echo; echo "### Docker uses the same /health route for its container health status"
  docker ps --filter name=sirms-zeina --format 'table {{.Names}}\t{{.Status}}'
} > "$OUT/enhancement_health_readiness.txt"

{
  echo "Enhancement - Secure Configuration Management - Services 1, 2, 3 (Zeina Sleiman)"
  echo; echo "### 1. No key or password assignment in the source files"
  echo "\$ grep -rnE \"(SECRET_KEY|PASSWORD|TOKEN)[A-Z_]*\s*=\s*['\\\"][^'\\\"]{8,}\" app config.py run.py sprint2/*/Dockerfile docker-compose.yml"
  grep -rnE "(SECRET_KEY|PASSWORD|TOKEN)[A-Z_]*\s*=\s*['\"][^'\"]{8,}" app config.py run.py sprint2/*/Dockerfile docker-compose.yml || echo "(no match)"
  echo; echo "### 2. The .env file is ignored by Git; only .env.example is committed"
  echo "\$ git check-ignore -v .env"; git check-ignore -v .env
  echo "\$ sed -E 's/(KEY[A-Z_]*=).+/\1<hidden>/' .env"; sed -E 's/(KEY[A-Z_]*=).+/\1<hidden>/' .env
  echo; echo "### 3. Safe configuration report printed by the running service (no secret value)"
  echo "\$ docker compose exec -T users python -c \"import config; print(config.safe_summary(config.load_config()))\""
  docker compose exec -T users python -c "import config; print(config.safe_summary(config.load_config()))"
  echo; echo "### 4. Unsafe configuration is refused at start-up"
  for args in "" "-e SIRMS_SECRET_KEY=tooshort" "-e SIRMS_SECRET_KEY=0123456789012345678901234567890123456789 -e SIRMS_ENV=staging"; do
    echo "\$ docker run --rm $args sirms-zeina-users:sprint2"; docker run --rm $args sirms-zeina-users:sprint2 2>&1; echo "[exit code: $?]"; done
  echo; echo "### 5. Credential replacement procedure (signing key rotation)"
  OLD="Authorization: Bearer $(token admin)"
  req "before rotation: token signed with the old key" -o /dev/null $A/assets -H "$OLD"
  echo; echo "\$ bash sprint2/rotate_key.sh start"; bash sprint2/rotate_key.sh start; wait_ready $I
  req "grace period: the OLD token is still accepted" -o /dev/null $A/assets -H "$OLD"
  NEW="Authorization: Bearer $(token admin)"
  req "a NEW token (signed with the new key) is accepted" -o /dev/null $A/assets -H "$NEW"
  echo; echo "\$ bash sprint2/rotate_key.sh finish"; bash sprint2/rotate_key.sh finish; wait_ready $I
  req "after rotation: the OLD token is rejected" $A/assets -H "$OLD"
  req "after rotation: the NEW token is accepted" -o /dev/null $A/assets -H "$NEW"
} > "$OUT/enhancement_secure_configuration.txt"

tail -n 5 "$OUT"/*.txt | cut -c1-300
