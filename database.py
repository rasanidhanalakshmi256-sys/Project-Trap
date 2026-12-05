from contextlib import closing
import json
import os
import sqlite3
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

load_dotenv()

DB_PATH = Path(os.getenv("SCAM_DB_PATH", Path(__file__).with_name("scans.db")))


def _connect() -> sqlite3.Connection:
    connection = sqlite3.connect(DB_PATH, timeout=10)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with closing(_connect()) as connection, connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_type TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                indicators_json TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
            )
            """
        )


def save_scan(result: dict[str, Any]) -> int:
    with closing(_connect()) as connection, connection:
        cursor = connection.execute(
            """
            INSERT INTO scans (scan_type, risk_score, risk_level, indicators_json)
            VALUES (?, ?, ?, ?)
            """,
            (
                result["scan_type"],
                result["risk_score"],
                result["risk_level"],
                json.dumps(result["indicators"]),
            ),
        )
        return int(cursor.lastrowid)


def get_history(limit: int = 50) -> list[dict[str, Any]]:
    with closing(_connect()) as connection, connection:
        rows = connection.execute(
            """
            SELECT id, scan_type, risk_score, risk_level, indicators_json, created_at
            FROM scans ORDER BY id DESC LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [
        {
            "id": row["id"],
            "scan_type": row["scan_type"],
            "risk_score": row["risk_score"],
            "risk_level": row["risk_level"],
            "indicators": json.loads(row["indicators_json"]),
            "created_at": row["created_at"],
        }
        for row in rows
    ]
