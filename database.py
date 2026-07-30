"""
SQLite helper for CyberShield AI.
Handles creating the database and saving/reading scan history.
"""

import sqlite3
import os
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(__file__), "cybershield.db")


def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Create the history table if it doesn't already exist. Safe to call every startup."""
    conn = get_connection()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            date TEXT NOT NULL,
            source TEXT NOT NULL,
            system_name TEXT NOT NULL,
            prediction TEXT NOT NULL,
            status TEXT NOT NULL,
            confidence REAL NOT NULL
        )
    """)
    conn.commit()
    conn.close()


def save_scan_results(systems, source_label):
    """
    Save one row per monitored system from a completed scan.
    systems: list of dicts with keys name, attack, status, confidence
    source_label: e.g. "Demo Network" or the uploaded filename
    """
    conn = get_connection()
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    conn.executemany(
        """INSERT INTO scan_history (date, source, system_name, prediction, status, confidence)
           VALUES (?, ?, ?, ?, ?, ?)""",
        [
            (timestamp, source_label, s["name"], s["attack"], s["status"], s["confidence"])
            for s in systems
        ]
    )
    conn.commit()
    conn.close()


def get_history(limit=100):
    conn = get_connection()
    rows = conn.execute(
        "SELECT * FROM scan_history ORDER BY id DESC LIMIT ?",
        (limit,)
    ).fetchall()
    conn.close()
    return [dict(row) for row in rows]


def get_alerts(limit=100):
    """Only rows where a threat was detected, most recent first."""
    conn = get_connection()
    rows = conn.execute(
        "SELECT * FROM scan_history WHERE status = 'Threat' ORDER BY id DESC LIMIT ?",
        (limit,)
    ).fetchall()
    conn.close()
    return [dict(row) for row in rows]


def get_analytics():
    """Aggregate stats for the Analytics/Insights page."""
    conn = get_connection()

    total = conn.execute("SELECT COUNT(*) c FROM scan_history").fetchone()["c"]
    threats = conn.execute("SELECT COUNT(*) c FROM scan_history WHERE status='Threat'").fetchone()["c"]
    safe = total - threats

    by_category = conn.execute(
        "SELECT prediction, COUNT(*) c FROM scan_history GROUP BY prediction ORDER BY c DESC"
    ).fetchall()

    # trend: safe vs threat counts grouped by calendar day
    by_day = conn.execute(
        """SELECT substr(date, 1, 10) as day,
                  SUM(CASE WHEN status='Threat' THEN 1 ELSE 0 END) as threats,
                  SUM(CASE WHEN status='Safe' THEN 1 ELSE 0 END) as safe
           FROM scan_history
           GROUP BY day
           ORDER BY day ASC"""
    ).fetchall()

    avg_confidence = conn.execute("SELECT AVG(confidence) a FROM scan_history").fetchone()["a"] or 0

    conn.close()

    return {
        "total": total,
        "threats": threats,
        "safe": safe,
        "avg_confidence": round(avg_confidence, 2),
        "by_category": [dict(r) for r in by_category],
        "by_day": [dict(r) for r in by_day],
    }
