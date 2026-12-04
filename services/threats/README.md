# Threat Intelligence

The Sprint II process exposes the six existing Threat Intelligence routes. List and search queries select public columns directly. The existing serializer preserves the response fields and ID order. The role checks and audit transactions continue to apply.

Run `python -m services.threats.serve` with `JWT_SECRET_KEY` and `SQLALCHEMY_DATABASE_URI` set. The default port is 5104. From this directory, `make install`, `make test`, and `make package` install the tools, run the tests, and build the runtime archive.

For Docker evidence, run `bash docker_evidence.sh build`, then `run`, then `restart`. Compose maps container port 8000 to `127.0.0.1:5104` and uses a named volume. The restart check verifies that a synthetic indicator remains available through the API.

From the repository root, run `python -m services.threats.compare_profiles` for the authenticated before-and-after comparison. It saves CPU, line, and memory profiles in `target/profile/`. Use `--show cpu`, `--show lines`, or `--show memory` to display excerpts. Run `python -m services.threats.check_coverage` for route and service coverage.

Start the disposable loopback fixtures with `python -m services.threats.demo` and import `postman/imports/Sprint-II-Threats.postman_collection.json` into Postman Desktop. Send both setup requests and then the six status-code cases. The example domains are fixtures and the service stores them as text.
