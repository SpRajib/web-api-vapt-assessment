"""PyTest VAPT verification suite for all five findings (VAPT-01 to VAPT-05).

Tests both modes:
1. `vulnerable` mode: proves each vulnerability is exploitable in the lab build.
2. `remediated` mode: proves each vulnerability is blocked and normal CRUD works.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from app import create_app


def _make_client(tmp_path: Path, mode: str) -> Any:
    db_file = tmp_path / f"test_{mode}.db"
    app = create_app(
        {
            "TESTING": True,
            "DATABASE": str(db_file),
            "VAPT_MODE": mode,
            "SECRET_KEY": "test-secret",
        }
    )
    return app.test_client()


def _register_and_login(client: Any, username: str, password: str = "Str0ngPass!") -> None:
    reg = client.post(
        "/register",
        json={"username": username, "email": f"{username}@example.com", "password": password},
    )
    assert reg.status_code == 201
    login = client.post("/login", json={"username": username, "password": password})
    assert login.status_code == 200


# ---------------------------------------------------------------------------
# VAPT-01: SQL Injection (CWE-89) in /api/tasks?q=
# ---------------------------------------------------------------------------


def test_vapt01_sqli_exploitable_in_vulnerable_mode(tmp_path: Path) -> None:
    client = _make_client(tmp_path, "vulnerable")

    _register_and_login(client, "victim")
    client.post("/api/tasks", json={"title": "Victim Secret Task", "description": "private"})
    client.post("/logout", json={})

    _register_and_login(client, "attacker")
    client.post("/api/tasks", json={"title": "Attacker Normal Task"})

    # Payload breaks out of user_id & LIKE filter to dump all tasks
    resp = client.get("/api/tasks?q=' OR '1'='1' -- ")
    assert resp.status_code == 200
    titles = [t["title"] for t in resp.get_json()["tasks"]]
    assert "Victim Secret Task" in titles


def test_vapt01_sqli_blocked_in_remediated_mode(tmp_path: Path) -> None:
    client = _make_client(tmp_path, "remediated")

    _register_and_login(client, "victim")
    client.post("/api/tasks", json={"title": "Victim Secret Task", "description": "private"})
    client.post("/logout", json={})

    _register_and_login(client, "attacker")
    client.post("/api/tasks", json={"title": "Attacker Normal Task"})

    resp = client.get("/api/tasks?q=' OR '1'='1' -- ")
    assert resp.status_code == 200
    titles = [t["title"] for t in resp.get_json()["tasks"]]
    assert "Victim Secret Task" not in titles
    assert titles == []


# ---------------------------------------------------------------------------
# VAPT-02: Broken Object Level Authorization / IDOR (CWE-639)
# ---------------------------------------------------------------------------


def test_vapt02_idor_exploitable_in_vulnerable_mode(tmp_path: Path) -> None:
    client = _make_client(tmp_path, "vulnerable")

    _register_and_login(client, "alice")
    created = client.post("/api/tasks", json={"title": "Alice Confidential"}).get_json()["task"]
    alice_task_id = created["id"]
    client.post("/logout", json={})

    _register_and_login(client, "bob")
    # Bob can read and delete Alice's task by guessing ID
    read_resp = client.get(f"/api/tasks/{alice_task_id}")
    assert read_resp.status_code == 200
    assert read_resp.get_json()["task"]["title"] == "Alice Confidential"

    del_resp = client.delete(f"/api/tasks/{alice_task_id}")
    assert del_resp.status_code == 200


def test_vapt02_idor_blocked_in_remediated_mode(tmp_path: Path) -> None:
    client = _make_client(tmp_path, "remediated")

    _register_and_login(client, "alice")
    created = client.post("/api/tasks", json={"title": "Alice Confidential"}).get_json()["task"]
    alice_task_id = created["id"]
    client.post("/logout", json={})

    _register_and_login(client, "bob")
    assert client.get(f"/api/tasks/{alice_task_id}").status_code == 404
    assert client.put(f"/api/tasks/{alice_task_id}", json={"title": "Tampered"}).status_code == 404
    assert client.delete(f"/api/tasks/{alice_task_id}").status_code == 404


# ---------------------------------------------------------------------------
# VAPT-03: Stored XSS (CWE-79) in Task Title
# ---------------------------------------------------------------------------


def test_vapt03_stored_xss_exploitable_in_vulnerable_mode(tmp_path: Path) -> None:
    client = _make_client(tmp_path, "vulnerable")
    _register_and_login(client, "xssuser")

    payload = "<script>alert('xss')</script>"
    client.post("/api/tasks", json={"title": payload})
    html = client.get("/").get_data(as_text=True)
    assert payload in html


def test_vapt03_stored_xss_escaped_in_remediated_mode(tmp_path: Path) -> None:
    client = _make_client(tmp_path, "remediated")
    _register_and_login(client, "xssuser")

    payload = "<script>alert('xss')</script>"
    client.post("/api/tasks", json={"title": payload})
    html = client.get("/").get_data(as_text=True)
    assert payload not in html
    assert "&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;" in html


# ---------------------------------------------------------------------------
# VAPT-04: Missing Rate Limiting on Login Endpoint (CWE-307)
# ---------------------------------------------------------------------------


def test_vapt04_no_rate_limit_in_vulnerable_mode(tmp_path: Path) -> None:
    client = _make_client(tmp_path, "vulnerable")
    client.post("/register", json={"username": "target", "email": "t@example.com", "password": "right"})

    statuses = [
        client.post("/login", json={"username": "target", "password": f"wrong{i}"}).status_code
        for i in range(8)
    ]
    assert all(code == 401 for code in statuses)


def test_vapt04_rate_limit_enforced_in_remediated_mode(tmp_path: Path) -> None:
    client = _make_client(tmp_path, "remediated")
    client.post("/register", json={"username": "target", "email": "t@example.com", "password": "right"})

    for i in range(5):
        resp = client.post("/login", json={"username": "target", "password": f"wrong{i}"})
        assert resp.status_code == 401

    blocked = client.post("/login", json={"username": "target", "password": "wrong_final"})
    assert blocked.status_code == 429
    assert "Retry-After" in blocked.headers


# ---------------------------------------------------------------------------
# VAPT-05: Missing HTTP Security Headers (CWE-693)
# ---------------------------------------------------------------------------


def test_vapt05_headers_missing_in_vulnerable_mode(tmp_path: Path) -> None:
    client = _make_client(tmp_path, "vulnerable")
    resp = client.get("/health")
    assert "Content-Security-Policy" not in resp.headers
    assert "X-Frame-Options" not in resp.headers
    assert "X-Content-Type-Options" not in resp.headers


def test_vapt05_headers_present_in_remediated_mode(tmp_path: Path) -> None:
    client = _make_client(tmp_path, "remediated")
    resp = client.get("/health")
    assert "Content-Security-Policy" in resp.headers
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"


# ---------------------------------------------------------------------------
# Functional Baseline: Normal CRUD works in remediated mode
# ---------------------------------------------------------------------------


def test_normal_task_crud_remediated_mode(tmp_path: Path) -> None:
    client = _make_client(tmp_path, "remediated")
    _register_and_login(client, "devuser")

    create_resp = client.post(
        "/api/tasks",
        json={"title": "Review OWASP Checklist", "description": "Verify A01-A10", "status": "in_progress"},
    )
    assert create_resp.status_code == 201
    task_id = create_resp.get_json()["task"]["id"]

    search_resp = client.get("/api/tasks?q=OWASP")
    assert search_resp.status_code == 200
    assert len(search_resp.get_json()["tasks"]) == 1

    update_resp = client.put(f"/api/tasks/{task_id}", json={"status": "done"})
    assert update_resp.status_code == 200
    assert update_resp.get_json()["task"]["status"] == "done"

    del_resp = client.delete(f"/api/tasks/{task_id}")
    assert del_resp.status_code == 200
    assert client.get(f"/api/tasks/{task_id}").status_code == 404
