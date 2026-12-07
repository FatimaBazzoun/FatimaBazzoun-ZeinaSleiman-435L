"""
Start one Sprint II service process (S2_SERVICE = sources, reports, vulnerabilities or playbooks).
Author: Zeina Sleiman

Run from the repository root:  python -m zeina_services.s2.serve
"""
import logging
import os
import sys

from zeina_services.s2.settings import ConfigError, load_settings, safe_summary


def main():
    try:
        settings = load_settings()
    except ConfigError as error:
        print(f"configuration error: {error}", file=sys.stderr, flush=True)
        print("The service did not start. See zeina_services/s2/.env.example.", file=sys.stderr, flush=True)
        return 2
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    logging.getLogger("s2").info(safe_summary(settings))

    # The Sprint I module reads the environment when it is imported, so import it after the checks.
    os.environ.setdefault("PYTHON_DOTENV_DISABLED", "1")
    import app as sprint1
    from waitress import serve
    from zeina_services.s2.service import configure, prepare_database

    configure(sprint1, settings)
    prepare_database(sprint1, settings)
    sprint1.app.logger.setLevel(logging.INFO)
    serve(sprint1.app, host=settings["HOST"], port=settings["PORT"], threads=8, ident="sirms")
    return 0


if __name__ == "__main__":
    sys.exit(main())
