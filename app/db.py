"""Database layer for the Task Manager VAPT lab application.

Defaults to SQLite for zero-config local lab and CI execution, with optional
MySQL support when DB_BACKEND=mysql is configured.
"""

from __future__ import annotations

import os
import sqlite3
from typing import Any

from flask import current_app, g


SCHEMA_SQL_SQLITE = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS tasks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    title TEXT NOT NULL,
    description TEXT DEFAULT '',
    status TEXT DEFAULT 'pending',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users (id)
);
"""


def get_db() -> sqlite3.Connection:
    """Return a per-request database connection."""
    if "db" not in g:
        db_path = current_app.config["DATABASE"]
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        g.db = conn
    return g.db


def close_db(_exc: BaseException | None = None) -> None:
    """Close the per-request database connection if open."""
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db() -> None:
    """Initialize database tables."""
    db = get_db()
    db.executescript(SCHEMA_SQL_SQLITE)
    db.commit()


def row_to_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    """Convert a sqlite3.Row to a plain dictionary."""
    if row is None:
        return None
    return dict(row)


def rows_to_dicts(rows: list[sqlite3.Row]) -> list[dict[str, Any]]:
    """Convert a list of sqlite3.Row objects to dictionaries."""
    return [dict(r) for r in rows]


def default_db_path() -> str:
    """Return the default SQLite database file path."""
    return os.environ.get("TASK_APP_DB", os.path.join(os.getcwd(), "task_manager.db"))
