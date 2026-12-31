"""Passive website security scanners used by WebGuard.

Each module performs real, non-destructive checks and returns structured
results. No exploitation or intrusive testing is implemented.
"""

__all__ = [
    "url_validator",
    "https_checker",
    "ssl_checker",
    "header_checker",
    "cookie_checker",
    "disclosure_checker",
    "security_scorer",
]
