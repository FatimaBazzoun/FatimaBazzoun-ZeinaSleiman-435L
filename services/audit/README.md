# Security Audit Logging

The dedicated Audit service retains Sprint I's six protected log endpoints. Its inventory route selects the ordered public fields directly, avoiding the creation of one ORM model per row. The JSON format and timestamp/ID sorting stay the same.

Run `python -m services.audit.serve` from the repository root with `JWT_SECRET_KEY` and `SQLALCHEMY_DATABASE_URI` set. The default local port is 5105. The service answers the public operational probes on its local bind address.

| Probe | Healthy response | How to use it |
| --- | --- | --- |
| `GET /health` | 200 with `status: alive` | Check whether the process responds without waiting for storage. |
| `GET /ready` | 200 with `audit_storage: available` | Check that audit storage supports a read and a temporary append. Failed storage checks return 503 so a proxy or operator can stop routing audit traffic to the instance. |

The readiness check runs a read and an append inside a short transaction on a separate connection. It rolls back the temporary entry, including its ID allocation, and returns a generic result. A lock or unavailable write path can make the instance temporarily unready while liveness stays healthy. Use liveness for process checks and readiness for traffic decisions. The Compose health check calls `/ready`.

From this directory, run `make install`, `make test`, and `make package`. Set `PYTHON` to the virtual environment's Python executable if needed. For the local Docker demonstration, run `bash docker_evidence.sh build`, then `run`, then `restart`. It publishes the service on `127.0.0.1:5105`, uses an isolated volume, and creates a disposable audit record to verify persistence.

From the repository root, run `python -m services.audit.compare_profiles` to compare Sprint I and Sprint II with the same 2,500 synthetic records. Use `--show cpu`, `--show lines`, or `--show memory` to read the relevant summaries. `python -m services.audit.check_coverage` measures Pytest coverage separately for the Audit route bodies and the dedicated service.

Run `python -m services.audit.demo` from the root and import `postman/imports/Sprint-II-Audit.postman_collection.json`. Send the two setup requests and then the checks in order using no active environment. The three loopback fixtures have isolated in-memory databases and cover all six error scenarios and the operational probes.
