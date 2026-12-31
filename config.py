"""Application configuration for WebGuard.

A random secret key is generated at startup when WEBGUARD_SECRET_KEY is not set.
Set the environment variable if you want sessions to survive application
restarts (for example, during a demonstration):

    export WEBGUARD_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
"""

from __future__ import annotations

import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


class Config:
    SECRET_KEY = os.environ.get("WEBGUARD_SECRET_KEY") or secrets.token_hex(32)

    DATABASE_PATH = os.environ.get(
        "WEBGUARD_DATABASE_PATH", str(BASE_DIR / "instance" / "webguard.db")
    )

    # Scan transport limits. Scanner modules use the same defaults.
    REQUEST_TIMEOUT = 10
    MAX_RESPONSE_BYTES = 5 * 1024 * 1024
    MAX_REDIRECTS = 5

    # A scan below this coverage is displayed as Incomplete, not as a grade.
    COMPLETENESS_THRESHOLD = 70.0

    # Session/CSRF cookie hardening. Secure is disabled only because the
    # beginner project runs on http://127.0.0.1. Enable it behind HTTPS.
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = False

    # Small forms only; this also limits accidental oversized POST bodies.
    MAX_CONTENT_LENGTH = 32 * 1024
