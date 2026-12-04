# Users and Identity Management

This Sprint II service exposes the existing Users and Roles routes in a separate Waitress process. It shares the Sprint I Flask models and audit logic in `app.py`. Docker creates a dedicated local SQLite volume for this service demonstration.

## Build and test

From this directory, run `make install`, `make build`, `make test`, and `make package`. GNU Make is available on the coursework laptop as `mingw32-make`. Set `PYTHON` to the repository virtual environment's Python executable if it isn't activated. `make clean` removes the generated `target/` directory. The packaged ZIP contains the launchable Python source and runtime requirements. Install those requirements, set `JWT_SECRET_KEY`, then run `python -m services.users.serve` from the extracted root.

The test suite exercises registration, validation, account and role changes, permissions, migrations, and the Sprint II handling of failures and rate limits. The tests use in-memory or temporary SQLite data. For the coverage report, run `python services/users/check_coverage.py` from the repository root. It reports the Users and Roles route bodies separately because the `app.py` file also contains other services.

## Docker

In Linux or WSL, set `JWT_SECRET_KEY` in your environment, then run `docker compose up --build -d` from this directory. Alternatively, for the local WSL demonstration, run `bash docker_evidence.sh build`, then `bash docker_evidence.sh run` and `bash docker_evidence.sh restart`. The script generates a signing key in the ignored `target/docker` directory. The service binds to `127.0.0.1:5101` on the host and port `8000` in the container. Its persistent SQLite volume is mounted at `/data`. The restart check creates a disposable account and logs in with it after stopping and starting the container.

## Profiling

From the repository root, run `python services/users/compare_profiles.py` to run the same authenticated `GET /users` workload on Sprint I commit `1878019` and on the current implementation. Each run uses 1,500 synthetic users and 15 requests, repeated five times. The script saves cProfile, line profiler, memory profiler, and allocation summaries under `target/profile/`. These results measure a single Windows process with an in-memory database and Flask's test client. Network and container overhead are outside the measurements.

The baseline exposed three opportunities in the Users list: avoid loading password hashes for the returned records, avoid building a SQLAlchemy ORM entity for every row, and avoid making a separate list of all ORM results before serializing. The revised query reads only the public columns and feeds the resulting rows to the existing serializer. The response fields and ID order stay the same.

## HTTP responses and login rate limiting

The Users service returns JSON for missing routes and unexpected failures. The generic `500` response hides internal details. Required audit storage errors still return `503` and roll back the mutation. Existing validation, authentication, permission, and missing-user responses remain `400`, `401`, `403`, and `404` as applicable.

`POST /Fatima-Bazzoun-Zeina/users/login` allows `USERS_LOGIN_LIMIT` attempts per client address in `USERS_LOGIN_WINDOW_SECONDS`. The defaults are 10 attempts per 60 seconds. The next request receives `429` with a `Retry-After` header in seconds. The counter includes successful and rejected login requests, keeps a bounded number of addresses, and resets on process restart. Each service process has its own counters. Client-provided forwarding headers do not determine the rate-limit key.

Run `python -m services.users.demo` from the repository root to start the four loopback Postman scenarios. The demo uses fresh in-memory databases, a dedicated internal-error scenario, and a dedicated audit-unavailable scenario. Its rate-limit server uses two requests per 60 seconds. Press Ctrl+C to stop the demo. The repository's `postman/collections/sprint2-users` collection checks each result. `python services/users/export_postman.py` creates a local file for Postman Desktop import.
