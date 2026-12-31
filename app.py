"""WebGuard - Basic Website Security Checker.

Run locally with:

    source .venv/bin/activate
    python app.py

The application performs only passive, non-destructive checks.
"""

from __future__ import annotations

import hmac
import io
import logging
import pathlib
import secrets
import sqlite3
from datetime import datetime, timezone
from urllib.parse import urlsplit

from flask import (
    Flask,
    flash,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)

from config import Config
from database import db
from reports.csv_generator import generate_csv
from reports.pdf_generator import generate_pdf
from scanner.cookie_checker import check_cookies
from scanner.disclosure_checker import check_disclosure
from scanner.header_checker import check_headers
from scanner.https_checker import check_https
from scanner.security_scorer import calculate_coverage, calculate_score
from scanner.ssl_checker import check_ssl
from scanner.url_validator import URLValidationError, validate_public_url

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("webguard")

app = Flask(__name__, instance_relative_config=True)
app.config.from_object(Config)

try:
    # The instance folder holds the SQLite database and is created if missing.
    pathlib.Path(app.instance_path).mkdir(parents=True, exist_ok=True)
    db.init_db(app.config["DATABASE_PATH"])
except (OSError, sqlite3.Error):
    logger.exception("Database initialisation failed")
    raise

MODULES = (
    ("https", "HTTPS Checker", check_https),
    ("ssl", "SSL/TLS Certificate", check_ssl),
    ("headers", "HTTP Security Headers", check_headers),
    ("cookies", "Cookie Security", check_cookies),
    ("disclosure", "Information Disclosure", check_disclosure),
)
MODULE_ORDER = tuple(item[1] for item in MODULES)
DISCLAIMER = (
    "A high score does not guarantee security. Only scan websites you own or "
    "are authorized to test."
)


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def csrf_token() -> str:
    """Return the session's CSRF token, creating it if needed."""
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


app.jinja_env.globals["csrf_token"] = csrf_token


def csrf_is_valid() -> bool:
    """Constant-time comparison of the submitted and session CSRF tokens.

    Compare UTF-8 bytes rather than text because ``hmac.compare_digest`` only
    accepts ASCII text. This keeps a malformed non-ASCII form value from
    raising an exception while still using a timing-safe comparison.
    """
    expected = session.get("_csrf_token", "")
    supplied = request.form.get("csrf_token", "")
    if not expected:
        return False
    return hmac.compare_digest(
        str(expected).encode("utf-8", "ignore"),
        str(supplied).encode("utf-8", "ignore"),
    )


def _safe_host(url: str) -> str:
    """Host only - query strings and paths are not written to logs."""
    try:
        return urlsplit(url).hostname or "unknown-host"
    except ValueError:
        return "unknown-host"


def _fallback_result(module_name: str) -> dict:
    finding = {
        "module_name": module_name,
        "check_name": f"{module_name} assessment",
        "status": "Not Assessed",
        "severity": "Info",
        "description": (
            "This scanner module did not complete because of an unexpected error. "
            "The remaining modules continued independently."
        ),
        "recommendation": "Re-run the scan. If the problem persists, check the terminal log.",
    }
    return {"status": "Not Assessed", "findings": [finding]}


def _run_modules(normalized_url: str) -> tuple[dict, list[dict], dict]:
    """Run every scanner independently so one failure cannot stop the scan."""
    module_results: dict[str, dict] = {}
    findings: list[dict] = []

    for key, module_name, checker in MODULES:
        try:
            result = checker(normalized_url)
            if not isinstance(result, dict) or not isinstance(result.get("findings"), list):
                raise ValueError("Scanner returned an unexpected result structure")
        except Exception as exc:  # one module must never crash the whole scan
            logger.warning(
                "Scanner module %s failed with %s", key, type(exc).__name__
            )
            result = _fallback_result(module_name)

        module_results[key] = result
        findings.extend(result.get("findings", []))

    # Explain when a site appears to limit automated access. This is a scan
    # note only; it does not change the category weights or invent results.
    observed_statuses = set()
    for result in module_results.values():
        for key in ("http_status", "http_probe_status"):
            code = result.get(key)
            if isinstance(code, int):
                observed_statuses.add(code)
    limited_codes = sorted(code for code in observed_statuses if code in {401, 403, 429, 503})
    if limited_codes:
        codes_text = ", ".join(str(code) for code in limited_codes)
        findings.append(
            {
                "module_name": "Scan Notes",
                "check_name": "Automated access response",
                "status": "Warning",
                "severity": "Low",
                "description": (
                    f"The website returned HTTP {codes_text} for one or more requests. "
                    "It may be limiting automated access, so some results may reflect a "
                    "block page or a reduced response rather than the normal website."
                ),
                "recommendation": (
                    "Verify the findings manually in a browser. If the site blocks "
                    "automated clients, treat this assessment as potentially incomplete."
                ),
            }
        )

    summary = calculate_score(module_results, findings)
    return module_results, findings, summary


def _status_counts(findings: list[dict]) -> dict:
    counts = {"Passed": 0, "Failed": 0, "Warning": 0, "Not Assessed": 0, "total": 0}
    for finding in findings:
        status = finding.get("status")
        if status in counts:
            counts[status] += 1
        else:
            counts["Not Assessed"] += 1
        counts["total"] += 1
    return counts


def _module_groups(findings: list[dict]) -> list[dict]:
    """Group findings by scanner module for the dashboard summary cards."""
    groups: list[dict] = []
    known_names = set(MODULE_ORDER)
    all_names = list(MODULE_ORDER) + sorted(
        {finding.get("module_name", "Unknown") for finding in findings} - known_names
    )
    for name in all_names:
        items = [finding for finding in findings if finding.get("module_name") == name]
        if not items:
            continue
        counts = _status_counts(items)
        if counts["Failed"]:
            status = "Failed"
        elif counts["Warning"]:
            status = "Warning"
        elif counts["Passed"]:
            status = "Passed"
        else:
            status = "Not Assessed"
        groups.append({"name": name, "status": status, "counts": counts, "findings": items})
    return groups


def _load_scan(scan_id: int) -> tuple[dict | None, list[dict]]:
    """Load a scan and findings, handling database errors without leaking details."""
    try:
        scan = db.get_scan(scan_id, app.config["DATABASE_PATH"])
        if scan is None:
            return None, []
        findings = db.get_findings(scan_id, app.config["DATABASE_PATH"])
        return scan, findings
    except sqlite3.Error:
        logger.exception("Database read failed for scan %s", scan_id)
        return None, []


def _display_grade(scan: dict) -> str:
    if (scan.get("scan_status") or "").lower() != "complete":
        return "Incomplete"
    return scan.get("security_grade") or "N/A"


# ---------------------------------------------------------------------------
# Template filters
# ---------------------------------------------------------------------------


@app.template_filter("status_class")
def status_class(status: str | None) -> str:
    return {
        "Passed": "pass",
        "Failed": "fail",
        "Warning": "warn",
        "Not Assessed": "na",
    }.get(status or "", "na")


@app.template_filter("score_class")
def score_class(score: float | None) -> str:
    if score is None:
        return "na"
    if score >= 80:
        return "pass"
    if score >= 60:
        return "warn"
    return "fail"


@app.template_filter("severity_class")
def severity_class(severity: str | None) -> str:
    return {
        "Critical": "fail",
        "High": "fail",
        "Medium": "warn",
        "Low": "na",
        "Info": "na",
    }.get(severity or "", "na")


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@app.route("/")
def index():
    """Homepage and URL scanner form."""
    return render_template("index.html", disclaimer=DISCLAIMER)


@app.route("/scan", methods=["POST"])
def scan():
    """Validate the submitted URL, run all checks, save, and redirect."""
    if not csrf_is_valid():
        flash("Your security token expired. Please try the scan again.", "danger")
        return redirect(url_for("index"))

    raw_url = (request.form.get("url") or "").strip()
    try:
        normalized_url = validate_public_url(raw_url)
    except URLValidationError as exc:
        flash(str(exc), "danger")
        return redirect(url_for("index"))
    except Exception:
        logger.exception("Unexpected URL validation failure")
        flash("The URL could not be validated. Please try another URL.", "danger")
        return redirect(url_for("index"))

    logger.info("Starting passive scan for host %s", _safe_host(normalized_url))
    module_results, findings, summary = _run_modules(normalized_url)

    scan_date = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    scan_status = summary["assessment_status"]
    try:
        scan_id = db.save_scan_with_findings(
            target_url=normalized_url,
            scan_date=scan_date,
            security_score=summary["score"],
            security_grade=summary["grade"],
            scan_status=scan_status,
            findings=findings,
            db_path=app.config["DATABASE_PATH"],
        )
    except sqlite3.Error:
        logger.exception("Saving scan failed")
        flash(
            "The scan finished, but its results could not be saved to the database. "
            "Please try again.",
            "danger",
        )
        return redirect(url_for("index"))

    logger.info("Completed scan %s with score %s", scan_id, summary["score"])
    if scan_status == "Complete":
        flash(
            f"Scan complete: {summary['score']}/100 (grade {summary['grade']}).",
            "success",
        )
    else:
        flash(
            "The scan completed with low assessment coverage. Results are marked "
            "Incomplete rather than presenting a misleading grade.",
            "warning",
        )
    return redirect(url_for("dashboard", scan_id=scan_id))


@app.route("/dashboard/<int:scan_id>")
def dashboard(scan_id: int):
    """Display the saved score, chart data, modules, and detailed findings."""
    scan, findings = _load_scan(scan_id)
    if scan is None:
        flash("That scan could not be found.", "warning")
        return redirect(url_for("history"))

    counts = _status_counts(findings)
    coverage = calculate_coverage(findings)
    grade_display = _display_grade(scan)
    chart_data = {
        "Passed": counts["Passed"],
        "Failed": counts["Failed"],
        "Warning": counts["Warning"],
        "Not Assessed": counts["Not Assessed"],
    }
    return render_template(
        "dashboard.html",
        scan=scan,
        findings=findings,
        counts=counts,
        coverage=coverage,
        grade_display=grade_display,
        chart_data=chart_data,
        module_groups=_module_groups(findings),
        disclaimer=DISCLAIMER,
        is_complete=(scan.get("scan_status") == "Complete"),
    )


@app.route("/history")
def history():
    """Display previous scans stored in SQLite."""
    try:
        scans = db.get_scan_history(app.config["DATABASE_PATH"])
    except sqlite3.Error:
        logger.exception("Loading scan history failed")
        scans = []
        flash("Scan history could not be loaded from the database.", "danger")
    for item in scans:
        item["display_grade"] = _display_grade(item)
    return render_template("history.html", scans=scans, disclaimer=DISCLAIMER)


@app.route("/history/<int:scan_id>")
def history_scan(scan_id: int):
    """Redirect a historical scan link to its dashboard."""
    scan, _findings = _load_scan(scan_id)
    if scan is None:
        flash("That scan could not be found.", "warning")
        return redirect(url_for("history"))
    return redirect(url_for("dashboard", scan_id=scan_id))


@app.route("/history/<int:scan_id>/delete", methods=["POST"])
def delete_history(scan_id: int):
    """Delete one scan and all of its findings after CSRF validation."""
    if not csrf_is_valid():
        flash("Your security token expired. The scan was not deleted.", "danger")
        return redirect(url_for("history"))

    try:
        deleted = db.delete_scan(scan_id, app.config["DATABASE_PATH"])
    except sqlite3.Error:
        logger.exception("Deleting scan %s failed", scan_id)
        flash("The scan could not be deleted because of a database error.", "danger")
        return redirect(url_for("history"))

    if deleted:
        flash(f"Scan #{scan_id} was deleted.", "success")
    else:
        flash("That scan could not be found.", "warning")
    return redirect(url_for("history"))


@app.route("/report/<int:scan_id>/pdf")
def download_pdf(scan_id: int):
    """Generate and download a PDF report for a saved scan."""
    scan, findings = _load_scan(scan_id)
    if scan is None:
        flash("That scan could not be found.", "warning")
        return redirect(url_for("history"))
    try:
        pdf_bytes = generate_pdf(scan, findings)
    except Exception:
        logger.exception("PDF generation failed for scan %s", scan_id)
        flash("The PDF report could not be generated. Please try again.", "danger")
        return redirect(url_for("dashboard", scan_id=scan_id))
    return send_file(
        io.BytesIO(pdf_bytes),
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"webguard_scan_{scan_id}.pdf",
        max_age=0,
    )


@app.route("/report/<int:scan_id>/csv")
def download_csv(scan_id: int):
    """Generate and download a CSV report for a saved scan."""
    scan, findings = _load_scan(scan_id)
    if scan is None:
        flash("That scan could not be found.", "warning")
        return redirect(url_for("history"))
    try:
        csv_text = generate_csv(findings)
    except Exception:
        logger.exception("CSV generation failed for scan %s", scan_id)
        flash("The CSV report could not be generated. Please try again.", "danger")
        return redirect(url_for("dashboard", scan_id=scan_id))

    # UTF-8 with BOM helps spreadsheet applications detect the encoding.
    csv_bytes = ("\ufeff" + csv_text).encode("utf-8")
    return send_file(
        io.BytesIO(csv_bytes),
        mimetype="text/csv; charset=utf-8",
        as_attachment=True,
        download_name=f"webguard_scan_{scan_id}.csv",
        max_age=0,
    )


# ---------------------------------------------------------------------------
# Security headers for WebGuard itself and safe error pages
# ---------------------------------------------------------------------------


@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
        "script-src 'self' https://cdn.jsdelivr.net; "
        "img-src 'self' data:; "
        "font-src 'self'; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    )
    return response


@app.errorhandler(404)
def not_found(_error):
    flash("That page does not exist.", "warning")
    return redirect(url_for("index"))


@app.errorhandler(500)
def internal_error(_error):
    logger.exception("Unhandled application error")
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<title>WebGuard - Error</title></head>"
        "<body style='background:#0f172a;color:#e2e8f0;font-family:sans-serif;"
        "padding:3rem;'><h1>Something went wrong</h1>"
        "<p>The request could not be completed. No internal details were exposed.</p>"
        "<p><a style='color:#60a5fa;' href='/'>Return to WebGuard</a></p></body></html>",
        500,
    )


if __name__ == "__main__":
    # Local development server only. Debug mode is intentionally disabled so
    # Python tracebacks are never shown to browser users.
    app.run(host="127.0.0.1", port=5000, debug=False)
