# WebGuard - Basic Website Security Checker

WebGuard is a Flask web application that performs **passive, non-destructive security checks** on a website and presents the results as a security dashboard with a weighted score, explanations, recommendations, and downloadable PDF/CSV reports.

It was built as a college-level cybersecurity mini-project. The code is intentionally modular and readable, uses only a small number of dependencies, and runs locally on Ubuntu Linux.

> **Authorization reminder**
>
> Only scan websites that you own or have explicit permission to assess. WebGuard performs passive checks only. It is not an exploitation tool, a vulnerability scanner, or a replacement for a professional security audit.

---

## 1. Project Introduction

Many small websites are deployed without basic security configuration such as HTTPS redirects, a valid TLS certificate, security headers, safe cookie attributes, and minimal server information disclosure.

WebGuard checks those basics by making real HTTP and TLS connections. It does not fabricate results. Every score comes from the responses returned by the submitted website at the time of the scan. Results are stored in a local SQLite database so the user can review or delete previous scans.

The project demonstrates:

- Flask routing and server-side rendering
- Safe outbound HTTP requests and SSRF protection
- TLS certificate inspection with Python's `ssl` module
- HTTP header and cookie analysis
- Weighted security scoring
- SQLite persistence with parameterized queries
- PDF and CSV report generation
- Offline unit testing with pytest and mocks

---

## 2. Project Objectives

1. Accept a website URL and validate it safely.
2. Block private, loopback, link-local, metadata, and otherwise non-public destinations.
3. Prevent redirect-based SSRF and DNS rebinding.
4. Perform URL/SSRF validation and five independent passive scanner checks.
5. Combine the results into a transparent 100-point score.
6. Show passed, failed, warning, and not-assessed findings with recommendations.
7. Save scan history in SQLite.
8. Generate downloadable PDF and CSV reports.
9. Display real results with a Chart.js doughnut chart.
10. Provide offline tests that do not depend on internet access.

---

## 3. Main Features

### Scanner modules

- URL validation with SSRF protection.
- HTTPS availability and HTTP-to-HTTPS redirect detection.
- TLS certificate validation, issuer, validity dates, and days to expiry.
- Six HTTP security headers.
- Cookie attribute checks for `Secure`, `HttpOnly`, and `SameSite`.
- Information disclosure checks for server and technology headers.

### Dashboard

- Overall score out of 100.
- Letter grade (A-F) or "Incomplete".
- Assessment coverage percentage.
- Counts for total, passed, failed, warning, and not assessed.
- Chart.js doughnut chart using real counts.
- Module-level result cards.
- Detailed findings with explanations and recommendations.
- PDF and CSV download buttons.

### History and reports

- SQLite-backed scan history.
- Open a previous scan dashboard.
- Delete a scan and its findings.
- In-memory PDF generation using ReportLab.
- CSV generation using Python's `csv` module, with formula-injection protection.
- Cookie values and session tokens are never stored in reports.

### Safety

- HTTP and HTTPS only.
- Ports 80 and 443 only.
- Private and non-public IP addresses blocked.
- DNS rebinding protection by connecting to the validated IP.
- Manual redirect validation with a maximum of five redirects.
- 10-second request timeout.
- 5 MB response-size limit.
- No SQL injection attacks, XSS payloads, brute force, directory brute force, port scanning, exploit execution, or destructive testing.

---

## 4. Technology Stack

| Layer | Technology |
|---|---|
| Backend | Python 3, Flask |
| HTTP transport | Requests with a pinned urllib3 connection pool |
| TLS inspection | Python `ssl` and `socket` |
| Database | SQLite via Python `sqlite3` |
| Frontend | HTML5, CSS3, JavaScript, Bootstrap 5, Chart.js |
| PDF reports | ReportLab |
| CSV reports | Python `csv` |
| Tests | pytest and `unittest.mock` |

### Third-party dependencies

`requirements.txt` contains only:

```text
Flask>=3.1,<4
requests>=2.32,<3
ReportLab>=4.2,<5
pytest>=8.3,<10
```

`requests` is not just a formality: WebGuard uses it with a custom pinned urllib3 adapter to connect to the validated IP while preserving the original hostname for the HTTP `Host` header, TLS SNI, and certificate verification.

### CDN resources

The frontend loads two resources from jsDelivr:

- Bootstrap 5.3.3 CSS and JavaScript
- Chart.js 4.4.7

They are referenced in:

- `templates/base.html` for Bootstrap
- `templates/dashboard.html` for Chart.js

The application itself works without these CDN files, but the Bootstrap styling and the Chart.js doughnut chart will not display if the browser has no internet access. No other frontend framework is used.

### Tested environment

The project was verified with:

- Ubuntu Linux
- Python 3.14.4 inside `.venv`
- Flask 3.1.3
- Requests 2.34.2
- ReportLab 4.5.1
- pytest 9.2.0

Python 3.10 or newer is recommended because the code uses modern type hints and `Path.is_relative_to`.

---

## 5. Project Folder Structure

```text
webguard/
│
├── .venv/                         # Local virtual environment (never commit)
├── app.py                         # Flask app, routes, scan orchestration
├── config.py                      # Application and security settings
├── requirements.txt               # Third-party dependencies
├── .gitignore                     # Excludes .venv, DB, caches, .env
├── verify_deps.py                 # Checks interpreter and dependencies
├──
├── scanner/
│   ├── __init__.py
│   ├── url_validator.py           # URL validation, SSRF and DNS rebinding protection
│   ├── https_checker.py           # HTTPS and redirect checks
│   ├── ssl_checker.py             # TLS certificate inspection
│   ├── header_checker.py          # Six HTTP security headers
│   ├── cookie_checker.py          # Cookie attributes without cookie values
│   ├── disclosure_checker.py      # Technology information disclosure
│   └── security_scorer.py         # Weighted scoring, coverage, grades
│
├── database/
│   ├── __init__.py
│   └── db.py                      # SQLite schema and CRUD helpers
│
├── reports/
│   ├── __init__.py
│   ├── pdf_generator.py           # ReportLab PDF generation
│   └── csv_generator.py           # Standard-library CSV generation
│
├── templates/
│   ├── base.html
│   ├── index.html                 # Home / scanner
│   ├── dashboard.html             # Score, chart, findings, reports
│   └── history.html               # Saved scan history
│
├── static/
│   ├── css/
│   │   └── style.css
│   ├── js/
│   │   └── main.js
│   └── images/
│       └── logo.svg
│
├── tests/
│   ├── __init__.py
│   ├── test_url_validator.py
│   ├── test_https.py
│   ├── test_headers.py
│   ├── test_ssl.py
│   ├── test_cookies.py
│   └── test_scorer.py
│
├── instance/
│   ├── .gitkeep
│   └── webguard.db                # Created automatically (ignored by Git)
│
└── README.md
```

---

## 6. Virtual Environment Setup

All Python dependencies **must** be installed inside the project-local `.venv`. Do not use global `pip`, `sudo pip`, `pip install --user`, or `--break-system-packages`.

### Exact Ubuntu commands

```bash
cd webguard

python3 -m venv .venv

source .venv/bin/activate

python -m pip install --upgrade pip

python -m pip install -r requirements.txt

python verify_deps.py

pytest -v

python app.py
```

The virtual environment must be activated whenever you install dependencies or run the application:

```bash
source .venv/bin/activate
```

To leave the virtual environment:

```bash
deactivate
```

### If `python3 -m venv .venv` fails

Ubuntu may not have the venv support package installed. Install the **system package** that provides venv support (this is not a Python package installation):

```bash
sudo apt update
sudo apt install python3-venv
```

Then repeat:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Do not work around a venv problem by installing project dependencies globally.

---

## 7. Dependency Installation

With `.venv` activated:

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Always use `python -m pip` after activation. It guarantees that pip belongs to the same interpreter as `python`.

The dependencies are:

- **Flask** - web application and routes.
- **Requests** - HTTP client with a custom pinned connection adapter.
- **ReportLab** - PDF reports.
- **pytest** - offline unit tests.

The following standard-library modules are used where possible:

`ssl`, `socket`, `sqlite3`, `csv`, `datetime`, `ipaddress`, `urllib.parse`, `http.cookies`, `unittest.mock`, `logging`, `os`, `pathlib`.

---

## 8. Dependency Verification

Run:

```bash
source .venv/bin/activate
python verify_deps.py
```

Expected output includes:

```text
[OK] Running inside the project virtual environment.
[OK] pip resolves inside .venv: /home/.../webguard/.venv/bin/pip
[OK] Flask ...
[OK] requests ...
[OK] ReportLab ...
[OK] pytest ...
[OK] All required dependencies are installed inside .venv.
```

The script checks:

- Whether the current interpreter is the project's `.venv` interpreter.
- Whether `pip` resolves inside `.venv`.
- Whether all four required third-party packages are installed.
- Which packages are missing.
- The exact installation commands if the wrong interpreter is used.

You can also verify manually:

```bash
which python
which pip
python -c "import sys; print(sys.executable)"
python -m pip list
```

Both `python` and `pip` should point inside `webguard/.venv/bin/`.

`verify_deps.py` checks `sys.prefix` instead of blindly resolving the `python` symlink, because on Ubuntu `.venv/bin/python` is a symlink to the system Python. The symlink is launchable inside the venv, but resolving it with `Path.resolve()` would incorrectly show `/usr/bin/python3`.

---

## 9. Database Setup

No manual database step is required.

The first time `app.py` starts, it creates:

```text
instance/webguard.db
```

and the following tables:

```sql
CREATE TABLE scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_url TEXT NOT NULL,
    scan_date TEXT NOT NULL,
    security_score REAL,
    security_grade TEXT,
    scan_status TEXT
);

CREATE TABLE findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    module_name TEXT NOT NULL,
    check_name TEXT NOT NULL,
    status TEXT NOT NULL,
    severity TEXT,
    description TEXT,
    recommendation TEXT,
    FOREIGN KEY (scan_id) REFERENCES scans(id)
);
```

`database/db.py`:

- Creates the schema idempotently with `CREATE TABLE IF NOT EXISTS`.
- Enables SQLite foreign-key enforcement with `PRAGMA foreign_keys = ON` on every connection.
- Uses parameterized queries for every insert, select, and delete.
- Saves a scan and all of its findings in a single transaction.
- Deletes findings and the scan in a single transaction.
- Never stores cookie values, session tokens, or raw response bodies.

To reset the history during development, stop the application and remove the database:

```bash
rm instance/webguard.db
```

It is recreated on the next start. The database is excluded from Git by `.gitignore`.

---

## 10. How to Run the Application

From the project directory:

```bash
source .venv/bin/activate
python verify_deps.py
python app.py
```

Open:

```text
http://127.0.0.1:5000
```

The development server is intentionally started with debug mode disabled so Python tracebacks are not shown in the browser.

### Optional stable session secret

`config.py` generates a random development secret each time the process starts. This is fine for a demonstration. To keep the same session across restarts, set an environment variable before starting:

```bash
export WEBGUARD_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
python app.py
```

`SESSION_COOKIE_SECURE` is `False` because the beginner project runs on local HTTP. Enable it if you deploy the application behind HTTPS.

---

## 11. Explanation of Scanner Modules

### 11.1 URL validation and SSRF protection

File: `scanner/url_validator.py`

Responsibilities:

- Accept only `http://` and `https://`.
- Add `https://` when the user enters a bare domain such as `example.com`.
- Reject `file://`, `ftp://`, `javascript:`, `data:`, and other schemes.
- Reject empty, malformed, too-long, and whitespace-containing URLs.
- Reject embedded credentials such as `https://user:pass@example.com`.
- Restrict ports to 80 and 443.
- Validate DNS hostname syntax and reject `localhost`, `.local`, `.internal`, `.lan`, and similar names.
- Resolve the target with `socket.getaddrinfo()`.
- Validate every address with `ipaddress.ip_address()`.
- Reject private, loopback, link-local, reserved, multicast, unspecified, IPv6 unique-local, and cloud metadata addresses.
- Require `is_global` and reject documentation/reserved ranges.
- Reject IPv4-mapped IPv6 loopback addresses.
- Follow redirects manually with a maximum of five.
- Validate every redirect target before connecting to it.

#### DNS rebinding protection

A preliminary DNS check followed by a normal request is vulnerable to DNS rebinding: the attacker can return a public IP during validation and a private IP when the HTTP client performs its own lookup.

WebGuard does not let the HTTP client resolve the hostname a second time. It:

1. Resolves the host and validates **all** returned IPs.
2. Chooses the first validated IP.
3. Uses a custom urllib3 connection pool through Requests.
4. Overrides the low-level connection creation to open the TCP socket to that exact IP.
5. Keeps the original hostname for the HTTP `Host` header, TLS SNI, and certificate hostname verification.

This is implemented by `_PinnedHTTPConnection`, `_PinnedHTTPSConnection`, `_PinnedHTTPConnectionPool`, `_PinnedHTTPSConnectionPool`, `_PinnedPoolManager`, and `_PinnedHTTPAdapter` in `scanner/url_validator.py`.

If a connection is requested without a validated IP, the code refuses to connect. The adapter also disables environment proxies and retries, so requests cannot silently escape through `HTTP_PROXY` or a second DNS lookup.

#### Redirect handling

`requests` is called with `allow_redirects=False`. The `safe_request()` function inspects the `Location` header, joins it against the current URL, normalises it, and resolves it before the next connection. A redirect to a private IP, unsupported scheme, custom port, or invalid hostname is rejected. The sixth redirect raises an error.

#### Timeouts and response-size limits

- Socket timeout: 10 seconds.
- Maximum response body: 5 MB.
- Requests are streamed and the limit is enforced while reading.
- The scanner modules usually request headers only (`read_body=False`), so page bodies are not downloaded during a normal scan.

### 11.2 HTTPS checker

File: `scanner/https_checker.py`

- Requests the HTTPS origin and records whether any valid HTTP response was received.
- Requests the HTTP origin without following redirects.
- Walks the HTTP redirect chain manually, validating every destination.
- Reports whether HTTP redirects to HTTPS.
- Distinguishes HTTPS reachable, HTTP reachable, redirect to HTTPS, invalid redirect, timeout, and connection failure.
- Returns `https_reachable`, `https_enabled`, `http_to_https_redirect`, `http_accessible`, `details`, `status`, and findings.

The tool does not assume that HTTPS works just because the submitted URL begins with `https://`.

### 11.3 SSL/TLS certificate checker

File: `scanner/ssl_checker.py`

- Uses `ssl.create_default_context()`.
- Keeps `check_hostname = True`.
- Keeps `verify_mode = ssl.CERT_REQUIRED`.
- Connects to the validated IP on port 443.
- Passes the original hostname as `server_hostname`, preserving SNI and hostname verification.
- Reads the verified certificate with `getpeercert()`.

It reports:

- Certificate validity.
- Issuer.
- `notBefore` and `notAfter` dates.
- Days remaining before expiry.
- Hostname match.
- A safe error message when verification fails.
- `Not Assessed` when a verified handshake cannot be established.

Certificate verification is **never disabled**. For this reason, detailed certificate fields are shown only when a verified certificate is retrieved. An expired, self-signed, or hostname-mismatched certificate is reported as a failed verification rather than being inspected with an insecure context.

### 11.4 HTTP security header checker

File: `scanner/header_checker.py`

Checks:

1. `Strict-Transport-Security`
2. `Content-Security-Policy`
3. `X-Frame-Options`
4. `X-Content-Type-Options`
5. `Referrer-Policy`
6. `Permissions-Policy`

Each finding contains:

- The header name.
- Its security purpose.
- Presence/configuration result.
- A recommendation.

The checker recognises common weak configurations:

- HSTS missing, `max-age=0`, or a short max-age.
- CSP missing, empty, containing `unsafe-inline`/`unsafe-eval`, or lacking a base policy.
- Obsolete `X-Frame-Options: ALLOW-FROM`.
- Invalid `X-Content-Type-Options`.
- Weak `Referrer-Policy`.
- Empty/missing `Permissions-Policy`.

Missing headers are assigned Low/Medium severity, not automatic "critical" status. HSTS is marked `Not Assessed` if the final response is not HTTPS because browsers only honour HSTS over HTTPS.

### 11.5 Cookie security checker

File: `scanner/cookie_checker.py`

Parses each `Set-Cookie` header safely with `http.cookies.SimpleCookie`.

For every cookie it records only:

- Cookie name.
- Whether `Secure` is present.
- Whether `HttpOnly` is present.
- The `SameSite` value.

It never reads, stores, logs, displays, or exports cookie values or session tokens. Raw `Set-Cookie` headers are not saved. If parsing fails, the raw header is deliberately excluded from the error message.

If no cookies are returned, the module reports `Not Assessed` and explains that cookie analysis was not applicable to that response.

The scoring rates are aggregated across all cookies:

- Secure rate.
- HttpOnly rate.
- SameSite rate.

Adding more cookies does not increase the category's 15-point maximum.

### 11.6 Information disclosure checker

File: `scanner/disclosure_checker.py`

Inspects response headers such as:

- `Server`
- `X-Powered-By`
- `X-AspNet-Version`
- `X-AspNetMvc-Version`
- `X-Generator`
- `X-Runtime`
- `X-Version`

It identifies exposed product/version information, explains the risk, and recommends removing unnecessary headers. It does not attempt to exploit the disclosed software or access hidden pages.

### 11.7 Security scorer

File: `scanner/security_scorer.py`

Combines the module results into a score out of 100, calculates coverage, counts statuses, and assigns a grade. The complete formula is documented in the module docstring and in section 14 of this README.

---

## 12. Explanation of the Main Python Files

| File | Purpose |
|---|---|
| `app.py` | Creates the Flask application, configures CSRF, runs scanner modules, saves scans, serves dashboard/history, and streams reports. |
| `config.py` | Secret key, database path, timeouts, cookie settings, and completeness threshold. |
| `verify_deps.py` | Verifies the active `.venv` interpreter and required packages. |
| `scanner/url_validator.py` | URL normalisation, public-IP checks, redirect validation, pinned Requests/urllib3 transport, DNS rebinding protection. |
| `scanner/https_checker.py` | HTTPS availability and HTTP redirect chain. |
| `scanner/ssl_checker.py` | Verified TLS handshake and certificate metadata. |
| `scanner/header_checker.py` | Six-header configuration analysis. |
| `scanner/cookie_checker.py` | Cookie attribute parsing and redaction. |
| `scanner/disclosure_checker.py` | Server/technology header disclosure. |
| `scanner/security_scorer.py` | Weighted points, coverage, grades, counts. |
| `database/db.py` | SQLite schema, connections, CRUD, transactions. |
| `reports/pdf_generator.py` | Landscape PDF report with findings and disclaimer. |
| `reports/csv_generator.py` | One-row-per-finding CSV with formula-injection protection. |
| `templates/*.html` | Server-rendered pages. |
| `static/css/style.css` | Custom dark cybersecurity theme. |
| `static/js/main.js` | Real submit spinner, delete confirmation, Chart.js rendering. |
| `tests/*.py` | Offline mock-based unit tests. |

### Flask routes

| Method | Route | Purpose |
|---|---|---|
| GET | `/` | Homepage and scanner form |
| POST | `/scan` | Validate URL, run checks, save scan, redirect to dashboard |
| GET | `/dashboard/<int:scan_id>` | Score, chart, module cards, findings, report buttons |
| GET | `/report/<int:scan_id>/pdf` | Download PDF |
| GET | `/report/<int:scan_id>/csv` | Download CSV |
| GET | `/history` | Saved scans |
| POST | `/history/<int:scan_id>/delete` | CSRF-protected deletion |
| GET | `/history/<int:scan_id>` | Redirect to the scan dashboard |

### CSRF protection

The application uses a lightweight session-based CSRF token:

- Generated with `secrets.token_urlsafe(32)`.
- Stored in the Flask session (HttpOnly, SameSite=Lax).
- Included in every state-changing form.
- Compared with `hmac.compare_digest` on POST.
- Checked for `/scan` and `/history/<id>/delete`.

### Error handling

- Each scanner runs inside its own try/except block. One failed module becomes `Not Assessed`; the other modules continue.
- Invalid and blocked URLs are rejected before a scan starts.
- Connection, DNS, TLS, timeout, and redirect errors are converted into friendly findings.
- Database and report-generation errors are logged and shown as flash messages.
- Debug mode is off, and a generic 500 page prevents tracebacks from being shown.
- Error messages and logs never include cookie values or raw response bodies.

---

## 13. How the Complete Scanning Process Works

1. The user opens `/` and enters a URL.
2. On submit, `main.js` shows a real loading spinner and disables the button.
3. The form posts to `/scan` with a CSRF token.
4. `app.py` verifies the token.
5. `validate_public_url()` normalises the URL and resolves/validates its addresses.
6. The five scanner modules run independently:
   - HTTPS checker
   - TLS certificate checker
   - HTTP header checker
   - Cookie checker
   - Information disclosure checker
7. Each module makes its own safe request, so a failure in one does not prevent the others from running.
8. All findings are collected.
9. `security_scorer.py` calculates:
   - Weighted score.
   - Grade.
   - Coverage.
   - Status counts.
   - Whether the assessment is complete.
10. The scan and findings are saved atomically to SQLite.
11. The browser is redirected to `/dashboard/<scan_id>`.
12. The dashboard renders stored results and real chart data.
13. The user can download PDF/CSV reports or delete the scan from history.

If a website returns `401`, `403`, `429`, or `503`, a Warning finding is added explaining that automated access may be limited and that the assessment may be incomplete.

---

## 14. Security Scoring Methodology

WebGuard uses a maximum of 100 points.

| Category | Weight |
|---|---:|
| HTTPS and TLS | 30 |
| HTTP security headers | 40 |
| Cookie security | 15 |
| Information disclosure | 15 |
| **Total** | **100** |

### HTTPS and TLS: 30 points

- **HTTPS availability:** 7.5 points if the final response is still served over HTTPS. A site that accepts HTTPS but redirects the request back to HTTP earns no availability points.
- **HTTP-to-HTTPS redirect:** 7.5 points if a reachable HTTP URL redirects to HTTPS.
- **TLS certificate validity:** 15 points if the certificate is trusted, current, and matches the hostname.
- A certificate expiring within 30 days is shown as a Warning but is still valid for scoring.

### HTTP security headers: 40 points

- Six headers, so each is worth `40 / 6 = 6.666...` points.
- `Passed` = full points.
- `Warning` = half points (`3.333...`).
- `Failed` or `Not Assessed` = 0 points.

### Cookie security: 15 points

```text
cookie_points = 15 * (secure_rate + httponly_rate + samesite_rate) / 3
```

The rates are fractions between 0 and 1, calculated across all cookies. The number of cookies never raises the 15-point maximum.

If no cookies are observed, the category is `Not Assessed` and earns 0 points.

### Information disclosure: 15 points

Start at 15 and deduct points for unnecessary exposed headers. Version information costs more than a header that only exposes a product name. Deductions are capped at 15.

### Not assessed checks

- A `Not Assessed` result earns **zero** points.
- It is never counted as passed.
- It reduces assessment coverage.

### Coverage

```text
coverage = assessed findings / total findings * 100
```

Assessed means `Passed`, `Failed`, or `Warning`.

If coverage is below **70%**, the scan is marked **Incomplete**:

- The numeric score is shown as provisional.
- The dashboard and reports show "Incomplete" instead of a letter grade.
- The database still stores the numeric score and the internal letter grade, but the user interface does not present the letter as trustworthy.

### Grades

| Score | Grade | Meaning |
|---|---|---|
| 90-100 | A | Excellent |
| 80-89 | B | Good |
| 70-79 | C | Moderate |
| 60-69 | D | Needs Improvement |
| 0-59 | F | Poor |

### Finding statuses

- **Passed** - the check was performed and the configuration looks reasonable.
- **Failed** - the check was performed and a weakness was found.
- **Warning** - the check revealed a partial, weak, or context-dependent configuration.
- **Not Assessed** - the check could not be completed safely or was not applicable.

> A high score does not guarantee security. The score only reflects the basic passive checks performed at scan time.

---

## 15. Testing Instructions

The normal test suite is entirely offline. It mocks DNS, HTTP, and TLS so it does not depend on external websites.

With `.venv` activated:

```bash
pytest -v
```

Expected result on the verified environment:

```text
64 passed
```

The tests cover:

- Valid HTTPS, HTTP, and scheme-less URLs.
- Invalid schemes, malformed URLs, credentials, and restricted ports.
- Private IPv4, loopback, cloud metadata, and IPv6 unique-local rejection.
- Redirect-to-private-IP rejection.
- Redirect limit enforcement.
- DNS resolution failures.
- Multiple DNS answers containing a non-public address.
- DNS rebinding protection: pinned socket IP and preserved hostname.
- HTTPS redirect/no redirect, HTTPS downgraded back to HTTP, reachable/unreachable, and timeout cases.
- All/some/no security headers and incorrect configurations.
- Valid, expired, self-signed, hostname-mismatched, and unreachable certificates.
- Cookie attributes: all present, each missing, multiple cookies, no cookies.
- Cookie values never appearing in output.
- All-pass, all-fail, mixed, incomplete, and not-assessed scoring.
- HTTPS availability and HTTP-to-HTTPS redirect sub-scores.
- Grade assignment and coverage calculation.
- Every allowed finding status.

The app's database, PDF, CSV, and routes were also exercised manually end to end during development. A real scan of `https://example.com` produced a dashboard, a downloadable PDF, a downloadable CSV, history entries, and successful deletion.

### Optional live certificate demonstration

If you have internet access, you can manually scan:

```text
https://expired.badssl.com
https://self-signed.badssl.com
https://wrong-host.badssl.com
```

These are optional manual checks only. They are not part of the offline pytest suite, so the tests keep passing when the internet is unavailable. Some networks block badssl.com or reset its TLS connections; a `Not Assessed` result is an honest outcome in that case.

---

## 16. Example URLs for Manual Testing

| URL | What it demonstrates |
|---|---|
| `https://www.google.com` | Typical large site; valid TLS and extensive headers. Exact results change over time. |
| `http://example.com` | HTTP input; shows whether the site redirects to HTTPS and how headers differ. |
| `https://example.com` | Minimal site; often missing several headers and cookies. |
| `https://expired.badssl.com` | Expired certificate detection. May be blocked on some networks. |
| `https://self-signed.badssl.com` | Self-signed certificate rejection. |
| `https://wrong-host.badssl.com` | Hostname mismatch detection. |
| `http://neverssl.com` | HTTP-only site; demonstrates missing HTTPS and redirects. |
| `not-a-url` | Malformed/unsupported hostname rejection. |
| `http://127.0.0.1` | Loopback address rejection. |
| `http://169.254.169.254` | Cloud metadata address rejection. |
| `http://[fd00::1]` | IPv6 unique-local address rejection. |
| `http://10.0.0.1` | Private IPv4 address rejection. |
| `https://example.com:8443` | Non-allowed port rejection. |
| `ftp://example.com` | Unsupported scheme rejection. |
| `https://user:pass@example.com` | Embedded credentials rejection. |

External websites may change their configuration, block automated clients, rate-limit scans, or behave differently on your network. WebGuard reports what it actually receives and marks unavailable checks as `Not Assessed`.

---

## 17. Security Limitations

WebGuard is intentionally basic. It is **not** a professional security audit or a vulnerability scanner.

### Scope limits

- Only ports 80 and 443 are contacted.
- Only HTTP and HTTPS are supported.
- Only the submitted hostname is scanned; `www`/apex variants and subdomains are not automatically enumerated.
- Only the final response of the fetched page is analysed for headers, cookies, and disclosure. Other pages may differ.
- HTML response bodies are not analysed, so JavaScript-rendered content, meta-refresh redirects, and client-side behaviour are not evaluated.
- Cookies set by JavaScript are not visible to the server-side checker.
- Only cookie attributes are inspected; cookie values and session semantics are deliberately ignored.
- Header configuration checks are heuristics. A header's ideal configuration depends on the application.
- CSP evaluation only recognises a few common patterns; it is not a full CSP parser.
- TLS checks inspect the certificate presented by the first validated address. Certificate transparency, revocation, CAA, HSTS preload, and full chain quality are not audited.
- Redirects are followed up to five times; longer chains are reported as invalid.
- Only the first validated DNS address is attempted for each request. If that address is unreachable, WebGuard reports a connection failure instead of trying other returned addresses.
- DNS resolution uses the local system resolver and does not implement DNSSEC validation. The pinned connection protects against DNS rebinding between validation and connection, but the initial resolver is still trusted.
- A scan is a point-in-time snapshot. Server configuration and certificates can change immediately afterwards.
- Sites behind authentication, CAPTCHAs, WAFs, or bot protection may return reduced responses or block automation. WebGuard warns when it observes 401/403/429/503 responses but cannot force access.
- If response bodies are not read by the scanner, very large pages do not affect the scan. When bodies are read through the transport layer, the 5 MB limit applies.
- PDF and CSV files are generated from stored findings only. They do not include cookie values or raw HTML.
- The Flask development server is for local use, not production deployment.
- Environment HTTP/HTTPS proxy settings are deliberately ignored so requests cannot bypass the pinned-IP connection. Networks that require a proxy will see connection failures.
- The session secret is random on each start unless `WEBGUARD_SECRET_KEY` is set.
- Bootstrap and Chart.js are CDN resources; offline browsers may lose styling or chart rendering.
- The application has no user accounts, authentication, or multi-user isolation. Anyone who can reach the local app can view history.
- There is no rate limiting on `/scan`. Do not expose this development application to untrusted networks.

### What WebGuard never does

- SQL injection attacks
- Cross-site scripting payload injection
- Brute-force or password attacks
- Directory brute forcing
- Port scanning
- Command execution against the target
- Exploit execution
- Destructive testing
- Authentication bypass
- Attempts to access restricted resources
- Cookie value collection or logging

### Ethical use

Only scan websites you own or have explicit authorization to assess. A high score is not a guarantee that a site is secure.

---

## 18. Future Improvements

Possible extensions that fit the project's passive scope:

1. Parse and score Content-Security-Policy more accurately.
2. Check additional headers such as `Cross-Origin-Opener-Policy` and `Cross-Origin-Resource-Policy`.
3. Add TLS chain, revocation, and certificate-transparency checks.
4. Add HSTS preload and CAA inspection.
5. Add SPF, DMARC, and DKIM DNS checks for email security awareness.
6. Allow scanning additional pages discovered from the same origin, with explicit user selection.
7. Store module-level score breakdowns in the database for fully historical dashboards.
8. Add a settings page for scan timeout and redirect limits.
9. Add route, database, and report-generation integration tests.
10. Add a rate limiter and CSRF token rotation.
11. Add optional JSON export.
12. Add a scheduled re-scan feature with change detection.
13. Add an optional live badssl.com test marked with `@pytest.mark.live`.
14. Add user accounts and multi-user isolation for a hosted deployment.
15. Add accessibility and localization improvements.

---

## Quick Start Checklist

```bash
cd webguard
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python verify_deps.py
pytest -v
python app.py
```

Then open:

```text
http://127.0.0.1:5000
```

Enter a URL you are authorized to scan, review the dashboard, and download the PDF or CSV report.

**Disclaimer:** A high score does not guarantee security. Only scan websites you own or are authorized to test. WebGuard performs passive checks only and is not a replacement for a professional security audit.
