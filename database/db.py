"""SQLite persistence for WebGuard scans and findings."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Iterable

DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "instance" / "webguard.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_url TEXT NOT NULL,
    scan_date TEXT NOT NULL,
    security_score REAL,
    security_grade TEXT,
    scan_status TEXT
);

CREATE TABLE IF NOT EXISTS findings (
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
"""


def _path(db_path: str | Path | None) -> Path:
    return Path(db_path) if db_path is not None else DEFAULT_DB_PATH


def get_connection(db_path: str | Path | None = None) -> sqlite3.Connection:
    """Open a connection with row access by name and foreign keys enabled."""
    path = _path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(str(path), timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def init_db(db_path: str | Path | None = None) -> None:
    """Create the database and both tables if they do not already exist."""
    with closing(get_connection(db_path)) as connection:
        connection.executescript(SCHEMA)
        connection.commit()


def create_scan(
    target_url: str,
    scan_date: str,
    security_score: float | None,
    security_grade: str | None,
    scan_status: str,
    db_path: str | Path | None = None,
) -> int:
    """Insert one scan row and return its generated ID."""
    with closing(get_connection(db_path)) as connection:
        cursor = connection.execute(
            """
            INSERT INTO scans
                (target_url, scan_date, security_score, security_grade, scan_status)
            VALUES (?, ?, ?, ?, ?)
            """,
            (target_url, scan_date, security_score, security_grade, scan_status),
        )
        connection.commit()
        return int(cursor.lastrowid)


def save_findings(
    scan_id: int,
    findings: Iterable[dict],
    db_path: str | Path | None = None,
) -> int:
    """Save findings for a scan in a single transaction."""
    rows = [
        (
            scan_id,
            finding.get("module_name", "Unknown"),
            finding.get("check_name", "Unknown"),
            finding.get("status", "Not Assessed"),
            finding.get("severity"),
            finding.get("description"),
            finding.get("recommendation"),
        )
        for finding in findings
    ]
    with closing(get_connection(db_path)) as connection:
        connection.executemany(
            """
            INSERT INTO findings
                (scan_id, module_name, check_name, status, severity, description, recommendation)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )
        connection.commit()
    return len(rows)


def save_scan_with_findings(
    target_url: str,
    scan_date: str,
    security_score: float,
    security_grade: str,
    scan_status: str,
    findings: Iterable[dict],
    db_path: str | Path | None = None,
) -> int:
    """Atomically insert a scan and all of its findings."""
    finding_rows = list(findings)
    rows = [
        (
            finding.get("module_name", "Unknown"),
            finding.get("check_name", "Unknown"),
            finding.get("status", "Not Assessed"),
            finding.get("severity"),
            finding.get("description"),
            finding.get("recommendation"),
        )
        for finding in finding_rows
    ]
    with closing(get_connection(db_path)) as connection:
        try:
            cursor = connection.execute(
                """
                INSERT INTO scans
                    (target_url, scan_date, security_score, security_grade, scan_status)
                VALUES (?, ?, ?, ?, ?)
                """,
                (target_url, scan_date, security_score, security_grade, scan_status),
            )
            scan_id = int(cursor.lastrowid)
            connection.executemany(
                """
                INSERT INTO findings
                    (scan_id, module_name, check_name, status, severity, description, recommendation)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                [(scan_id, *row) for row in rows],
            )
            connection.commit()
            return scan_id
        except sqlite3.Error:
            connection.rollback()
            raise


def get_scan(scan_id: int, db_path: str | Path | None = None) -> dict | None:
    """Return one scan as a dictionary, or None if it does not exist."""
    with closing(get_connection(db_path)) as connection:
        row = connection.execute(
            "SELECT * FROM scans WHERE id = ?", (int(scan_id),)
        ).fetchone()
    return dict(row) if row else None


def get_findings(scan_id: int, db_path: str | Path | None = None) -> list[dict]:
    """Return all findings for a scan, oldest first."""
    with closing(get_connection(db_path)) as connection:
        rows = connection.execute(
            "SELECT * FROM findings WHERE scan_id = ? ORDER BY id ASC",
            (int(scan_id),),
        ).fetchall()
    return [dict(row) for row in rows]


def get_scan_history(db_path: str | Path | None = None) -> list[dict]:
    """Return recent scans, newest first."""
    with closing(get_connection(db_path)) as connection:
        rows = connection.execute(
            "SELECT * FROM scans ORDER BY scan_date DESC, id DESC"
        ).fetchall()
    return [dict(row) for row in rows]


def delete_scan(scan_id: int, db_path: str | Path | None = None) -> bool:
    """Delete a scan and its findings in one transaction."""
    with closing(get_connection(db_path)) as connection:
        try:
            connection.execute(
                "DELETE FROM findings WHERE scan_id = ?", (int(scan_id),)
            )
            cursor = connection.execute(
                "DELETE FROM scans WHERE id = ?", (int(scan_id),)
            )
            connection.commit()
            return cursor.rowcount > 0
        except sqlite3.Error:
            connection.rollback()
            raise
