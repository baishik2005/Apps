"""SQLite persistence layer for ScamShield (standard library only).

The database file (scans.db) is created automatically next to this module.
Set the SCAMSHIELD_DB environment variable to use a different file.
"""

import json
import os
import sqlite3
from contextlib import closing
from datetime import datetime, timezone

DEFAULT_DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scans.db")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at  TEXT    NOT NULL,
    mode        TEXT    NOT NULL,
    input_text  TEXT    NOT NULL,
    risk_score  INTEGER NOT NULL,
    risk_level  TEXT    NOT NULL,
    category    TEXT    NOT NULL,
    result_json TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans (created_at);
"""


def _db_path():
    return os.environ.get("SCAMSHIELD_DB", DEFAULT_DB_PATH)


def _connect():
    conn = sqlite3.connect(_db_path(), timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Create the scans table if it does not exist yet."""
    with closing(_connect()) as conn:
        with conn:
            conn.executescript(_SCHEMA)


def save_scan(input_text, mode, risk_score, risk_level, category, result=None):
    """Store one scan and return a dict with its new id and timestamp."""
    created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    payload = json.dumps(result if result is not None else {}, ensure_ascii=False)
    with closing(_connect()) as conn:
        with conn:
            cursor = conn.execute(
                "INSERT INTO scans (created_at, mode, input_text, risk_score, risk_level, category, result_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (created_at, mode, input_text, int(risk_score), risk_level, category, payload),
            )
            scan_id = cursor.lastrowid
    return {"id": scan_id, "created_at": created_at}


def _row_to_dict(row):
    try:
        result = json.loads(row["result_json"])
    except (TypeError, ValueError):
        result = {}
    return {
        "id": row["id"],
        "created_at": row["created_at"],
        "mode": row["mode"],
        "input_text": row["input_text"],
        "risk_score": row["risk_score"],
        "risk_level": row["risk_level"],
        "category": row["category"],
        "result": result,
    }


def get_all_scans(limit=200):
    """Return stored scans, newest first."""
    limit = max(1, min(int(limit), 1000))
    with closing(_connect()) as conn:
        rows = conn.execute(
            "SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [_row_to_dict(row) for row in rows]


def get_scan(scan_id):
    """Return one stored scan or None."""
    with closing(_connect()) as conn:
        row = conn.execute("SELECT * FROM scans WHERE id = ?", (int(scan_id),)).fetchone()
    return _row_to_dict(row) if row else None


def get_stats():
    """Aggregate statistics over all stored scans."""
    stats = {
        "total_scans": 0,
        "average_risk": 0.0,
        "by_risk_level": {"Low": 0, "Medium": 0, "High": 0},
        "by_category": {},
        "by_mode": {},
        "last_scan_at": None,
    }
    with closing(_connect()) as conn:
        row = conn.execute(
            "SELECT COUNT(*) AS total, AVG(risk_score) AS avg_risk, MAX(created_at) AS last_at FROM scans"
        ).fetchone()
        stats["total_scans"] = int(row["total"] or 0)
        stats["average_risk"] = round(float(row["avg_risk"] or 0.0), 1)
        stats["last_scan_at"] = row["last_at"]

        for r in conn.execute("SELECT risk_level, COUNT(*) AS n FROM scans GROUP BY risk_level"):
            stats["by_risk_level"][r["risk_level"]] = int(r["n"])
        for r in conn.execute("SELECT category, COUNT(*) AS n FROM scans GROUP BY category ORDER BY n DESC"):
            stats["by_category"][r["category"]] = int(r["n"])
        for r in conn.execute("SELECT mode, COUNT(*) AS n FROM scans GROUP BY mode"):
            stats["by_mode"][r["mode"]] = int(r["n"])
    return stats


def clear_scans():
    """Delete every stored scan and return how many rows were removed."""
    with closing(_connect()) as conn:
        with conn:
            cursor = conn.execute("DELETE FROM scans")
            deleted = cursor.rowcount
    return int(deleted if deleted is not None and deleted >= 0 else 0)


# Auto-initialise the database as soon as the module is imported.
init_db()
