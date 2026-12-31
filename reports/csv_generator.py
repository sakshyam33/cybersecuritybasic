"""CSV report generation using Python's standard-library csv module."""

from __future__ import annotations

import csv
import io

CSV_COLUMNS = (
    "module_name",
    "check_name",
    "status",
    "severity",
    "description",
    "recommendation",
)


def _csv_safe(value: object) -> str:
    """Clean a value and defuse spreadsheet formula injection."""
    text = "" if value is None else str(value)
    text = text.replace("\x00", "")
    # Spreadsheet applications may ignore leading whitespace when deciding
    # whether a cell is a formula, so inspect the stripped value.
    if text.lstrip(" \t\r\n")[:1] in {"=", "+", "-", "@"}:
        text = "'" + text
    return text


def generate_csv(findings: list[dict]) -> str:
    """Return a CSV document with one row per finding.

    Only the six documented columns are exported. Cookie values, session
    tokens, and raw response content are never present in findings.
    """
    output = io.StringIO(newline="")
    writer = csv.DictWriter(
        output,
        fieldnames=list(CSV_COLUMNS),
        extrasaction="ignore",
        lineterminator="\n",
    )
    writer.writeheader()
    for finding in findings:
        writer.writerow({column: _csv_safe(finding.get(column)) for column in CSV_COLUMNS})
    return output.getvalue()
