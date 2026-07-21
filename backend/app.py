from __future__ import annotations

import logging
import os

from dotenv import load_dotenv
from pathlib import Path

from flask import Flask, jsonify, send_from_directory
from flask_cors import CORS

from database import init_db
from routes.ai import ai_bp
from routes.auth import auth_bp
from routes.history import history_bp
from routes.report import report_bp
from routes.scanner import scanner_bp
from routes.settings import settings_bp


def create_app() -> Flask:
    load_dotenv()
    logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
    app = Flask(__name__, static_folder="static", static_url_path="")
    app.config["MAX_CONTENT_LENGTH"] = int(os.getenv("MAX_UPLOAD_MB", "50")) * 1024 * 1024
    CORS(app, resources={r"/*": {"origins": os.getenv("CORS_ORIGINS", "*")}})
    init_db()
    for blueprint in (auth_bp, scanner_bp, ai_bp, history_bp, report_bp, settings_bp):
        app.register_blueprint(blueprint)

    @app.get("/health")
    def health():
        return jsonify({"status": "ok", "service": "SentinelAI"})

    @app.get("/")
    @app.get("/<path:path>")
    def serve_frontend(path: str = ""):
        static_dir = Path(app.static_folder or "")
        if static_dir.exists() and path and (static_dir / path).exists():
            return send_from_directory(static_dir, path)
        if static_dir.exists() and (static_dir / "index.html").exists():
            return send_from_directory(static_dir, "index.html")
        return jsonify({"service": "SentinelAI API", "frontend": "Run npm run dev in frontend for local UI."})

    @app.errorhandler(Exception)
    def handle_error(error: Exception):
        app.logger.exception("Unhandled error")
        return jsonify({"error": str(error)}), 500

    return app


app = create_app()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "5000")))
