# Sprint II - Services 6, 7 and 9 (Zeina Sleiman)

Sprint II engineering work for:

- Service 6 - Security Reports
- Service 7 - Vulnerability Management
- Service 9 - Security Playbooks and Response Automation

The Sprint I routes of these services are in `app.py` and `security_reports.py` at the repository
root. Those files are **not edited**. This folder is a separate layer that loads the Sprint I
application and adds the build, tests, containers, profiling, error handling and enhancements.

## Layout

| Path | Purpose |
|---|---|
| `settings.py` | Secure configuration: checks the environment before the application starts |
| `service.py` | One service for each process, JSON 404/405/500/503, the three optimizations |
| `analytics.py` | `GET /Fatima-Bazzoun-Zeina/reports/analytics` (Security Data Analytics) |
| `indexing.py` | Indexes of the vulnerability table (Database Indexing) |
| `serve.py`, `seed.py` | Start one service with waitress; demo data |
| `route_coverage.py` | Coverage of the route functions of one service |
| `reports/`, `vulnerabilities/`, `playbooks/` | `build.py` (PyBuilder), `Makefile`, `Dockerfile` for each service |
| `tests/` | pytest suites (220 tests) |
| `profiling/` | cProfile, line_profiler, memory_profiler workloads and the index evidence script |
| `docker-compose.yml`, `.env.example` | Four containers, one network, one volume |

## Build and test (one service)

```
cd zeina_services/s2/reports          # or vulnerabilities, playbooks
make install                          # one time
make build
make test
make coverage
make package
make clean
```

All tests: `cd zeina_services/s2 && python -m pytest -q`

## Containers

```
cd zeina_services/s2
cp .env.example .env                  # then set JWT_SECRET_KEY (32 characters or more)
docker compose up -d --build
docker compose exec sources python -m zeina_services.s2.seed     # first run only
```

| Container | Host port | Routes |
|---|---|---|
| `sources` | 5210 | All Sprint I routes: login and the source APIs of the reports |
| `reports` | 5206 | `/Fatima-Bazzoun-Zeina/reports/...` |
| `vulnerabilities` | 5207 | `/Fatima-Bazzoun-Zeina/vulnerabilities...` |
| `playbooks` | 5209 | `/Fatima-Bazzoun-Zeina/playbooks...`, `/Fatima-Bazzoun-Zeina/actions/...` |

Log in at `POST http://localhost:5210/Fatima-Bazzoun-Zeina/users/login` (accounts `admin1`,
`analyst1`, `auditor1`, `employee1`; the password is `S2_SEED_PASSWORD`). The token is accepted by
the other three containers.

## Profiling (from the repository root)

```
python -m zeina_services.s2.profiling.run_profile reports before
python -m zeina_services.s2.profiling.run_profile reports after
python -m zeina_services.s2.profiling.compare reports
python -m zeina_services.s2.profiling.vulnerability_indexes
```

The reports are written to `zeina_services/evidence/s2/`.

## Settings

| Variable | Meaning |
|---|---|
| `S2_ENV` | `development` or `production` (production refuses a short or weak key) |
| `S2_SERVICE` | `sources`, `reports`, `vulnerabilities` or `playbooks` |
| `JWT_SECRET_KEY` | Signing key; the same value for the four containers; never in the image |
| `SQLALCHEMY_DATABASE_URI` | Database address |
| `REPORT_SOURCE_BASE_URL` | Reports only: base URL of the source APIs |
| `S2_FAULT_INJECTION` | `1` lets the header `X-Simulate-Fault: internal` or `unavailable` show the 500 and 503 handlers |
| `S2_REPORT_PARALLEL`, `S2_VULNERABILITY_INDEXES`, `S2_PLAYBOOK_EAGER` | `0` turns one optimization off (used for the before measurements) |
