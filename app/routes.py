"""Web UI and REST API routes for the Task Manager VAPT target application."""

from __future__ import annotations

from functools import wraps
from typing import Any, Callable

from flask import (
    Blueprint,
    current_app,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

from .db import get_db, row_to_dict, rows_to_dicts

bp = Blueprint("main", __name__)


def login_required(view: Callable[..., Any]) -> Callable[..., Any]:
    """Require an authenticated session for web or API endpoints."""

    @wraps(view)
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        if "user_id" not in session:
            if request.path.startswith("/api/"):
                return jsonify({"error": "Authentication required"}), 401
            return redirect(url_for("main.login"))
        return view(*args, **kwargs)

    return wrapped


def _is_vulnerable() -> bool:
    return current_app.config.get("VAPT_MODE", "remediated") == "vulnerable"


def _payload() -> dict[str, Any]:
    if request.is_json:
        return request.get_json(silent=True) or {}
    return request.form.to_dict()


@bp.route("/health", methods=["GET"])
def health() -> Any:
    """Health check endpoint."""
    return jsonify(
        {
            "status": "ok",
            "mode": current_app.config.get("VAPT_MODE", "remediated"),
        }
    )


@bp.route("/", methods=["GET"])
@login_required
def index() -> Any:
    """Render the task dashboard for the logged-in user."""
    db = get_db()
    rows = db.execute(
        "SELECT id, user_id, title, description, status, created_at "
        "FROM tasks WHERE user_id = ? ORDER BY id DESC",
        (session["user_id"],),
    ).fetchall()
    return render_template(
        "index.html",
        tasks=rows_to_dicts(rows),
        username=session.get("username", "user"),
        vulnerable_mode=_is_vulnerable(),
    )


@bp.route("/register", methods=["GET", "POST"])
def register() -> Any:
    """Register a new user account."""
    if request.method == "GET":
        return render_template("register.html")

    data = _payload()
    username = (data.get("username") or "").strip()
    email = (data.get("email") or "").strip()
    password = data.get("password") or ""

    if not username or not email or not password:
        if request.is_json:
            return jsonify({"error": "username, email, and password are required"}), 400
        return render_template("register.html", error="All fields are required."), 400

    db = get_db()
    existing = db.execute(
        "SELECT id FROM users WHERE username = ? OR email = ?",
        (username, email),
    ).fetchone()
    if existing:
        if request.is_json:
            return jsonify({"error": "Username or email already exists"}), 409
        return render_template("register.html", error="Username or email already exists."), 409

    pw_hash = generate_password_hash(password)
    cursor = db.execute(
        "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
        (username, email, pw_hash),
    )
    db.commit()

    if request.is_json:
        return jsonify({"id": cursor.lastrowid, "username": username, "email": email}), 201
    return redirect(url_for("main.login"))


@bp.route("/login", methods=["GET", "POST"])
def login() -> Any:
    """Authenticate a user and establish a session."""
    if request.method == "GET":
        return render_template("login.html")

    data = _payload()
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""

    limiter = current_app.extensions["rate_limiter"]
    client_ip = request.remote_addr or "127.0.0.1"
    rate_key = f"{client_ip}:{username}"

    # VAPT-04: Missing Rate Limiting on Login Endpoint (fixed in remediated mode)
    if not _is_vulnerable():
        limited, retry_after = limiter.is_limited(rate_key)
        if limited:
            resp = jsonify(
                {
                    "error": "Too many failed login attempts. Try again later.",
                    "retry_after": retry_after,
                }
            )
            resp.status_code = 429
            resp.headers["Retry-After"] = str(retry_after)
            return resp

    db = get_db()
    user = db.execute(
        "SELECT id, username, email, password_hash FROM users WHERE username = ?",
        (username,),
    ).fetchone()

    if user is None or not check_password_hash(user["password_hash"], password):
        if not _is_vulnerable():
            limiter.record_failure(rate_key)
        if request.is_json:
            return jsonify({"error": "Invalid credentials"}), 401
        return render_template("login.html", error="Invalid credentials."), 401

    if not _is_vulnerable():
        limiter.reset(rate_key)

    session.clear()
    session["user_id"] = user["id"]
    session["username"] = user["username"]

    if request.is_json:
        return jsonify({"message": "Login successful", "user_id": user["id"], "username": user["username"]}), 200
    return redirect(url_for("main.index"))


@bp.route("/logout", methods=["POST", "GET"])
def logout() -> Any:
    """Clear the current user session."""
    session.clear()
    if request.is_json:
        return jsonify({"message": "Logged out"}), 200
    return redirect(url_for("main.login"))


@bp.route("/api/tasks", methods=["GET", "POST"])
@login_required
def tasks_collection() -> Any:
    """List/search tasks or create a new task."""
    db = get_db()
    user_id = session["user_id"]

    if request.method == "GET":
        q = request.args.get("q", "")
        if _is_vulnerable():
            # VAPT-01: SQL Injection in search/filter parameter (intentional lab flaw)
            raw_sql = (
                "SELECT id, user_id, title, description, status, created_at "
                f"FROM tasks WHERE user_id = {user_id} AND title LIKE '%{q}%' ORDER BY id DESC"
            )
            rows = db.execute(raw_sql).fetchall()
        else:
            # Remediated: Parameterized query
            rows = db.execute(
                "SELECT id, user_id, title, description, status, created_at "
                "FROM tasks WHERE user_id = ? AND title LIKE ? ORDER BY id DESC",
                (user_id, f"%{q}%"),
            ).fetchall()
        return jsonify({"tasks": rows_to_dicts(rows)}), 200

    data = _payload()
    title = (data.get("title") or "").strip()
    description = (data.get("description") or "").strip()
    status = (data.get("status") or "pending").strip()

    if not title:
        return jsonify({"error": "Task title is required"}), 400

    cursor = db.execute(
        "INSERT INTO tasks (user_id, title, description, status) VALUES (?, ?, ?, ?)",
        (user_id, title, description, status),
    )
    db.commit()
    created = db.execute(
        "SELECT id, user_id, title, description, status, created_at FROM tasks WHERE id = ?",
        (cursor.lastrowid,),
    ).fetchone()
    return jsonify({"task": row_to_dict(created)}), 201


@bp.route("/api/tasks/<int:task_id>", methods=["GET", "PUT", "DELETE"])
@login_required
def task_item(task_id: int) -> Any:
    """Retrieve, update, or delete a specific task."""
    db = get_db()
    user_id = session["user_id"]

    if _is_vulnerable():
        # VAPT-02: Broken Object Level Authorization (IDOR) - no user_id ownership check
        task = db.execute(
            "SELECT id, user_id, title, description, status, created_at FROM tasks WHERE id = ?",
            (task_id,),
        ).fetchone()
    else:
        # Remediated: Enforce ownership check in query
        task = db.execute(
            "SELECT id, user_id, title, description, status, created_at "
            "FROM tasks WHERE id = ? AND user_id = ?",
            (task_id, user_id),
        ).fetchone()

    if task is None:
        return jsonify({"error": "Task not found"}), 404

    if request.method == "GET":
        return jsonify({"task": row_to_dict(task)}), 200

    if request.method == "PUT":
        data = _payload()
        title = (data.get("title") or task["title"]).strip()
        description = (data.get("description") if "description" in data else task["description"]) or ""
        status = (data.get("status") or task["status"]).strip()

        if _is_vulnerable():
            db.execute(
                "UPDATE tasks SET title = ?, description = ?, status = ? WHERE id = ?",
                (title, description, status, task_id),
            )
        else:
            db.execute(
                "UPDATE tasks SET title = ?, description = ?, status = ? WHERE id = ? AND user_id = ?",
                (title, description, status, task_id, user_id),
            )
        db.commit()
        updated = db.execute(
            "SELECT id, user_id, title, description, status, created_at FROM tasks WHERE id = ?",
            (task_id,),
        ).fetchone()
        return jsonify({"task": row_to_dict(updated)}), 200

    # DELETE
    if _is_vulnerable():
        db.execute("DELETE FROM tasks WHERE id = ?", (task_id,))
    else:
        db.execute("DELETE FROM tasks WHERE id = ? AND user_id = ?", (task_id, user_id))
    db.commit()
    return jsonify({"message": "Task deleted", "id": task_id}), 200
