"""Run the Asset Management routes in a dedicated Flask/Waitress process."""

import logging
import os

from flask import jsonify, request
from waitress import serve

from services.assets.cache import AssetListCache


ASSET_ENDPOINTS = {
    "create_asset", "get_assets", "get_asset", "update_asset", "delete_asset",
    "search_assets", "get_asset_history",
}


def configure_assets_service(application, cache, *, endpoints=ASSET_ENDPOINTS):
    application.extensions["asset_list_cache"] = cache

    @application.before_request
    def check_asset_route():
        if request.endpoint is not None and request.endpoint not in endpoints:
            return jsonify(error="Resource not found"), 404

    @application.errorhandler(404)
    def missing_route(_error):
        return jsonify(error="Resource not found"), 404

    @application.errorhandler(500)
    def internal_error(_error):
        return jsonify(error="Internal server error"), 500


def main():
    from app import app, db

    logging.basicConfig(level=logging.INFO)
    configure_assets_service(app, AssetListCache(float(os.getenv("ASSETS_CACHE_TTL_SECONDS", "30"))))
    with app.app_context():
        db.create_all()
    serve(app, host=os.getenv("ASSETS_HOST", "127.0.0.1"), port=int(os.getenv("ASSETS_PORT", "5102")))


if __name__ == "__main__":
    main()
