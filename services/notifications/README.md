# Notification and Alert Management

The dedicated Sprint II process exposes the six notification routes. Recipient lists and searches select the response columns directly and use the existing serializer. The authorization checks, recipient restrictions, and timestamp/ID ordering continue to apply.

Run `python -m services.notifications.serve` with `JWT_SECRET_KEY` and `SQLALCHEMY_DATABASE_URI` set. The default port is 5108. From this directory, `make install`, `make test`, and `make package` install the tools, run the tests, and build the runtime archive.

Run `bash docker_evidence.sh build`, then `run`, then `restart` in Linux or WSL for the container demonstration. Compose maps container port 8000 to `127.0.0.1:5108` and uses a named SQLite volume. The restart check reads the same disposable notification back over HTTP.

Run `python -m services.notifications.compare_profiles` from the repository root to profile a search through 2,500 synthetic unread records. The script saves CPU, line, and memory profiles under `target/profile/`. Use `--show cpu`, `--show lines`, and `--show memory` for excerpts. Run `python -m services.notifications.check_coverage` for coverage results.

Start the disposable loopback fixtures with `python -m services.notifications.demo`, then import `postman/imports/Sprint-II-Notifications.postman_collection.json` and send the requests in order. The fixture accounts and notifications use in-memory SQLite, with separate instances for the controlled query and storage failures.
