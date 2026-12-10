"""Flask application factory for the Task Manager VAPT lab."""

from __future__ import annotations

import os
from typing import Any

from flask import Flask

from .db import close_db, default_db_path, init_db
from .routes import bp
from .security import SlidingWindowRateLimiter, apply_security_headers


def create_app(test_config: dict[str, Any] | None = None) -> Flask:
    """Create and configure the Flask application.

    Set VAPT_MODE=vulnerable to reproduce the pre-remediation findings, or
    VAPT_MODE=remediated (default) to run with all security fixes enabled.
    """
    app = Flask(__name__)
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("SECRET_KEY", "dev-lab-secret-change-me"),
        DATABASE=default_db_path(),
        VAPT_MODE=os.environ.get("VAPT_MODE", "remediated"),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
    )

    if test_config is not None:
        app.config.update(test_config)

    app.extensions["rate_limiter"] = SlidingWindowRateLimiter(max_attempts=5, window_seconds=60)
    app.teardown_appcontext(close_db)
    app.after_request(apply_security_headers)
    app.register_blueprint(bp)

    with app.app_context():
        init_db()

    return app
