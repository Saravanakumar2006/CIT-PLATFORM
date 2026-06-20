"""
Flask application factory for the CTI Platform backend.

Initializes extensions, registers blueprints, configures logging,
and exposes health-check and Swagger documentation endpoints.
"""

import time
from typing import Any

from flask import Flask, jsonify, request
from flask_cors import CORS

from config import get_config
from models.threat_model import threat_repository
from routes.threat_routes import threat_bp
from utils.logger import get_logger, setup_logger


def create_app(config_override: dict[str, Any] | None = None) -> Flask:
    """
    Application factory that builds and configures the Flask app instance.

    Args:
        config_override: Optional dict of config values for testing.

    Returns:
        Fully configured Flask application ready to serve requests.
    """
    app = Flask(__name__)
    config_class = get_config()
    app.config.from_object(config_class)

    if config_override:
        app.config.update(config_override)

    # Initialize structured logging before any request is handled
    setup_logger(level=app.config.get("LOG_LEVEL", "INFO"))
    logger = get_logger("cti_platform")

    # Enable Cross-Origin Resource Sharing for frontend clients
    CORS(app, resources={r"/api/*": {"origins": app.config.get("CORS_ORIGINS", "*")}})

    # Seed sample threat data unless running in test mode
    if not app.config.get("TESTING"):
        threat_repository.seed_sample_data()
        logger.info("Sample threat data loaded into repository")

    # Register API blueprints
    app.register_blueprint(threat_bp)
    logger.info("Threat routes blueprint registered at /api/threats")

    @app.before_request
    def log_request() -> None:
        """Log every incoming API request with method, path, and client IP."""
        if request.path.startswith("/api"):
            logger.info(
                "Incoming request | method=%s | path=%s | ip=%s",
                request.method,
                request.path,
                request.remote_addr,
            )

    @app.after_request
    def log_response(response):
        """Log the HTTP status code and elapsed time for each API response."""
        if request.path.startswith("/api"):
            logger.info(
                "Response sent | method=%s | path=%s | status=%s",
                request.method,
                request.path,
                response.status_code,
            )
        return response

    @app.errorhandler(404)
    def not_found(error):
        """Return a JSON 404 for unmatched routes."""
        logger.error("Route not found | path=%s", request.path)
        return jsonify({"success": False, "message": "Resource not found"}), 404

    @app.errorhandler(405)
    def method_not_allowed(error):
        """Return a JSON 405 when an unsupported HTTP method is used."""
        logger.error(
            "Method not allowed | method=%s | path=%s",
            request.method,
            request.path,
        )
        return jsonify({"success": False, "message": "Method not allowed"}), 405

    @app.errorhandler(500)
    def internal_error(error):
        """Return a JSON 500 for unhandled server exceptions."""
        logger.error("Internal server error | path=%s | error=%s", request.path, error)
        return jsonify({"success": False, "message": "Internal server error"}), 500

    @app.route("/health", methods=["GET"])
    def health_check():
        """
        Health check endpoint for load balancers and monitoring.

        Returns:
            JSON payload confirming the service is operational.
        """
        return jsonify(
            {
                "success": True,
                "message": "CTI Platform backend is running",
                "service": "blockchain-cti-platform",
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            }
        ), 200

    @app.route("/api/docs", methods=["GET"])
    def api_docs():
        """
        Serve Swagger/OpenAPI specification for API documentation tools.

        Returns:
            OpenAPI 3.0 specification as JSON.
        """
        import json
        from pathlib import Path

        spec_path = Path(__file__).parent / "swagger" / "openapi.json"
        if spec_path.exists():
            with open(spec_path, encoding="utf-8") as f:
                return jsonify(json.load(f))
        return jsonify({"success": False, "message": "API documentation not found"}), 404

    logger.info("Flask application initialized | env=%s", app.config.get("ENV", "development"))
    return app


# Module-level app instance for `flask run` and WSGI servers
app = create_app()


if __name__ == "__main__":
    config = get_config()
    app.run(
        host=config.HOST,
        port=config.PORT,
        debug=config.DEBUG,
    )
