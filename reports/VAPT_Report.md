# Vulnerability Assessment & Penetration Testing (VAPT) Report

**Target:** Task Manager Web Application & REST API (Flask + MySQL/SQLite Lab)  
**Assessor:** SP Rajib Lochan Sahoo  
**Standards:** OWASP Top 10 (2021), MITRE CWE, NIST SP 800-115  
**Status:** All 5 Findings Remediated & Verified via Automated PyTest Suite

---

## 1. Executive Summary

A comprehensive manual and automated VAPT engagement was conducted against the Task Manager Web Application and REST API (`http://127.0.0.1:5000`). Five security vulnerabilities were identified across injection, access control, authentication hardening, and HTTP response configuration:

- **2 High** (SQL Injection, Broken Object Level Authorization / IDOR)
- **2 Medium** (Stored Cross-Site Scripting, Missing Rate Limiting on Login)
- **1 Low** (Missing HTTP Security Headers)

All findings have been remediated in the application codebase (`VAPT_MODE=remediated`) and verified using `tests/test_vapt_findings.py`.

---

## 2. Detailed Findings

### VAPT-01: SQL Injection (SQLi) in Task Search Endpoint
- **Severity:** High (CVSS v3.1: 8.6)
- **OWASP Top 10:** A03:2021 – Injection
- **MITRE CWE:** CWE-89
- **Affected Endpoint:** `GET /api/tasks?q=<query>`
- **Root Cause:** User input `q` was interpolated directly into the SQL `LIKE` clause via Python f-string formatting.
- **Proof of Concept (PoC):**
  ```http
  GET /api/tasks?q=' OR '1'='1' --  HTTP/1.1
  Host: 127.0.0.1:5000
  ```
  The injected condition bypassed the `user_id` filter and returned tasks belonging to other users.
- **Remediation:** Replaced string interpolation with parameterized queries (`?` placeholders in SQLite / `%s` in MySQL).
- **Verification:** Confirmed via `test_vapt01_sqli_blocked_in_remediated_mode`.

---

### VAPT-02: Broken Object Level Authorization (IDOR) on Task Endpoints
- **Severity:** High (CVSS v3.1: 8.1)
- **OWASP Top 10:** A01:2021 – Broken Access Control
- **MITRE CWE:** CWE-639
- **Affected Endpoints:** `GET /api/tasks/<id>`, `PUT /api/tasks/<id>`, `DELETE /api/tasks/<id>`
- **Root Cause:** Queries filtered only by `id` without validating that `tasks.user_id` matched the authenticated `session["user_id"]`.
- **Proof of Concept (PoC):**
  Authenticated as User B and sent `GET /api/tasks/1` and `DELETE /api/tasks/1`, successfully reading and deleting User A's task.
- **Remediation:** Enforced ownership checks (`WHERE id = ? AND user_id = ?`) on all single-item read, update, and delete operations.
- **Verification:** Confirmed via `test_vapt02_idor_blocked_in_remediated_mode`.

---

### VAPT-03: Stored Cross-Site Scripting (XSS) in Task Title
- **Severity:** Medium (CVSS v3.1: 6.1)
- **OWASP Top 10:** A03:2021 – Injection
- **MITRE CWE:** CWE-79
- **Affected Component:** Dashboard template (`app/templates/index.html`)
- **Root Cause:** Task titles were rendered using Jinja2's `| safe` filter, disabling contextual HTML auto-escaping.
- **Proof of Concept (PoC):**
  Created a task with `title = "<script>alert('xss')</script>"` via `POST /api/tasks`, then loaded `/` where the script executed in the browser DOM.
- **Remediation:** Removed `| safe` so Jinja2 auto-escapes all user-supplied values, paired with a strict `Content-Security-Policy` header (`script-src 'self'`).
- **Verification:** Confirmed via `test_vapt03_stored_xss_escaped_in_remediated_mode`.

---

### VAPT-04: Missing Rate Limiting on Login Endpoint
- **Severity:** Medium (CVSS v3.1: 5.3)
- **OWASP Top 10:** A07:2021 – Identification and Authentication Failures
- **MITRE CWE:** CWE-307
- **Affected Endpoint:** `POST /login`
- **Root Cause:** No throttling or lockout mechanism existed for repeated failed authentication attempts.
- **Proof of Concept (PoC):**
  Submitted 8+ consecutive invalid login attempts via Burp Intruder / Python script; all returned `401 Unauthorized` without throttling.
- **Remediation:** Implemented `SlidingWindowRateLimiter` (5 failed attempts per 60 seconds per IP + username), returning `429 Too Many Requests` with `Retry-After`.
- **Verification:** Confirmed via `test_vapt04_rate_limit_enforced_in_remediated_mode`.

---

### VAPT-05: Missing HTTP Security Headers
- **Severity:** Low (CVSS v3.1: 3.1)
- **OWASP Top 10:** A05:2021 – Security Misconfiguration
- **MITRE CWE:** CWE-693
- **Affected Component:** All HTTP responses
- **Root Cause:** Application did not attach defensive browser security headers.
- **Remediation:** Added `after_request` hook (`apply_security_headers`) setting `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, and `Permissions-Policy`.
- **Verification:** Confirmed via `test_vapt05_headers_present_in_remediated_mode`.
