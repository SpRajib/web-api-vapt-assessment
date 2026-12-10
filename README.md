# Web Application & API Vulnerability Assessment (VAPT)

A manual and automated Vulnerability Assessment and Penetration Testing (VAPT) engagement performed on a full-stack **Python (Flask) & MySQL Task Manager Web Application and REST API**. The assessment follows **OWASP Top 10**, **MITRE CWE**, and **NIST SP 800-115** methodologies.

---

## Scope & Target Architecture

- **Target Application:** Task Manager Web App & REST API (Local Lab Environment)
- **Tech Stack:** Python, Flask, MySQL, HTML/CSS, REST APIs
- **In-Scope Components:**
  - User Registration & Authentication (`/register`, `/login`, `/logout`)
  - Task CRUD Endpoints (`/api/tasks`, `/api/tasks/<id>`)
  - Session / Token Handling & Input Validation
  - Local Network & Service Exposure (`localhost` / Lab Host)

> **Disclaimer:** This assessment was conducted strictly on a self-hosted lab application for educational and portfolio purposes.

---

## Methodology & Standards

1. **Information Gathering & Reconnaissance:** Port and service enumeration using `Nmap` on Kali Linux.
2. **Automated Scanning:** Baseline web & API vulnerability scanning using `OWASP ZAP`.
3. **Manual Penetration Testing:** Request/response interception, parameter tampering, and fuzzing using `Burp Suite` and `Postman`.
4. **Vulnerability Classification:** Mapped findings to **OWASP Top 10 (2021)** and **MITRE CWE**.
5. **Reporting & Remediation:** Documented Proof-of-Concept (PoC) steps and secure coding fixes.

---

## Tools Used

| Category | Tools |
| :--- | :--- |
| **Proxy & Web Pentesting** | Burp Suite Community Edition, OWASP ZAP |
| **API Testing & Fuzzing** | Postman, Burp Intruder |
| **Network Reconnaissance** | Nmap, Kali Linux |
| **Target & Scripting** | Python, Flask, MySQL, PyTest |

---

## Summary of Findings

| ID | Vulnerability | Severity | OWASP Top 10 | MITRE CWE | Status |
| :--- | :--- | :---: | :--- | :--- | :--- |
| **VAPT-01** | SQL Injection (SQLi) in Search/Filter Parameter | **High** | A03:2021 – Injection | CWE-89 | Remediated |
| **VAPT-02** | Broken Object Level Authorization (IDOR) on Task Endpoint | **High** | A01:2021 – Broken Access Control | CWE-639 | Remediated |
| **VAPT-03** | Stored Cross-Site Scripting (XSS) in Task Title | **Medium** | A03:2021 – Injection | CWE-79 | Remediated |
| **VAPT-04** | Missing Rate Limiting on Login Endpoint | **Medium** | A07:2021 – Identification & Auth Failures | CWE-307 | Remediated |
| **VAPT-05** | Missing HTTP Security Headers (`CSP`, `X-Frame-Options`) | **Low** | A05:2021 – Security Misconfiguration | CWE-693 | Remediated |

---

## Sample Finding Details

### VAPT-01: SQL Injection (SQLi) in Task Search
- **Severity:** High | **CWE:** CWE-89 | **OWASP:** A03:2021
- **Description:** User-supplied input in the task search query was concatenated directly into a raw SQL statement, allowing arbitrary SQL execution.
- **PoC:** Intercepted `GET /api/tasks?q=test` in Burp Suite and injected `' OR '1'='1` to bypass filtering and retrieve unauthorized records.
- **Remediation:** Replaced string concatenation with parameterized queries:
  ```python
  cursor.execute("SELECT * FROM tasks WHERE user_id = %s AND title LIKE %s", (user_id, f"%{query}%"))
  ```

### VAPT-02: Broken Object Level Authorization (IDOR)
- **Severity:** High | **CWE:** CWE-639 | **OWASP:** A01:2021
- **Description:** `GET /api/tasks/<id>` and `DELETE /api/tasks/<id>` did not verify whether the authenticated user owned the requested task ID.
- **PoC:** Authenticated as User A and modified `<id>` in Burp Repeater/Postman to access and delete User B's task.
- **Remediation:** Enforced ownership checks in the backend query (`WHERE id = %s AND user_id = %s`) before returning or modifying records.

---

## Repository Structure

```text
web-api-vapt-assessment/
├── README.md                     # Engagement overview & findings summary
├── requirements.txt              # Python dependencies
├── run.py                        # Flask application entry point
├── app/
│   ├── __init__.py               # App factory (supports vulnerable & remediated modes)
│   ├── db.py                     # Database schema & connection helpers
│   ├── routes.py                 # Auth & Task CRUD endpoints
│   ├── security.py               # Rate limiter & HTTP security headers
│   └── templates/                # Web UI templates
├── tests/
│   └── test_vapt_findings.py     # PyTest suite verifying VAPT-01..05 & remediations
├── poc/
│   ├── vapt_exploit_suite.py     # Automated PoC runner against a live lab target
│   └── postman_collection.json   # Postman collection for manual API testing
├── reports/
│   └── VAPT_Report.md            # Detailed vulnerability report with PoC & remediation
├── scans/
│   ├── nmap_scan.txt             # Nmap service enumeration output
│   └── zap_baseline.html         # OWASP ZAP scan summary
└── screenshots/                  # Burp Suite / ZAP PoC evidence
```

---

## Quick Start & Verification

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Run automated VAPT & remediation verification tests
pytest -v

# Start the lab app (defaults to VAPT_MODE=remediated; set VAPT_MODE=vulnerable to reproduce findings)
python run.py

# Run the standalone PoC suite against a running instance
python poc/vapt_exploit_suite.py --base-url http://127.0.0.1:5000
```

---

## Author

**SP Rajib Lochan Sahoo**  
[LinkedIn](https://www.linkedin.com/in/sp-rajiblochan-sahoo/) | [GitHub](https://github.com/SpRajib) | [Portfolio](https://sprajib.vercel.app/)