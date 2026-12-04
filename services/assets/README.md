# Asset Management

The Sprint II Asset Management process uses the existing Asset routes and role rules. Both `GET /assets` and `GET /Fatima-Bazzoun-Zeina/assets` return the same ordered JSON array as Sprint I. Administrators and auditors share the cached array after the request's identity and role have been checked.

The response header `X-Asset-Cache` is `MISS` when the service loads the list from the database and `HIT` when it returns a stored result. A successful asset create, update, or delete clears the stored list after the database and audit history commit. The next list request fetches the current data. The cache stores up to one 4 MiB response for 30 seconds by default and can be disabled with `ASSETS_CACHE_TTL_SECONDS=0`. This cache is local to the process, so changes from other processes become visible when its entry expires. The HTTP response directs clients and proxies to keep no copy of the asset inventory.

Set `JWT_SECRET_KEY` and the database connection, then run `python -m services.assets.serve` from the repository root. The default bind address is `127.0.0.1:5102`. A service with a separate database needs the corresponding identity records for its JWTs.

From this directory, run `make install`, `make build`, `make test`, or `make package`. Set `PYTHON` to the virtual environment's Python executable if it is outside `PATH`. The generated package and bytecode are under `target/`.

In Linux or WSL, set `JWT_SECRET_KEY` and run `docker compose up --build -d` from this directory. Compose publishes port 8000 on `127.0.0.1:5102`, saves SQLite data in the `assets-data` volume, and joins the container to a dedicated bridge network.

For the local container evidence, run `bash docker_evidence.sh build`, then `bash docker_evidence.sh run`, then `bash docker_evidence.sh restart`. The evidence script uses a disposable account and asset in the dedicated Compose volume. The restart check reads the asset back over HTTP and verifies a cache miss after the restart.

From the repository root, run `python -m services.assets.compare_profiles` for the Sprint I and Sprint II comparison. `--show cpu`, `--show lines`, and `--show memory` display excerpts from the saved profiler output. `python -m services.assets.check_coverage` runs Pytest with coverage and counts the lines in the Asset routes separately from the shared application file.

From the repository root, run `python -m services.assets.benchmark_cache` to compare a warm cache with the cache disabled. Both modes use Flask's test client, the same identity and 1,500 synthetic assets in isolated SQLite. The timings describe repeated local requests and exclude network overhead.

Run `python -m services.assets.demo` from the repository root and import `postman/imports/Sprint-II-Assets.postman_collection.json` into Postman Desktop. Send the requests in order with no active environment. The collection uses disposable loopback data and covers the six error codes plus cache misses, a hit, and invalidation after update. Restart the demo to repeat the sequence from an empty cache.
