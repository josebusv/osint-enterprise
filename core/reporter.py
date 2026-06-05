"""
Persistence layer — stores audit results in SQLite.

Schema (v2):
  audits(id, timestamp, identity_name, score, level,
         email_score, username_score, secrets_score,
         email_count, username_count, secrets_count, data)

The additional columns allow per-identity and category charts
in the dashboard without re-parsing the JSON blob.
"""
from __future__ import annotations

import json
import sqlite3
import datetime
from pathlib import Path

from core.auditor import AuditData
from core.scorer import ScoreBreakdown


DB_PATH = Path("storage/results.db")


class Reporter:

    @staticmethod
    def init_db() -> None:
        DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(DB_PATH)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS audits (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp       TEXT    NOT NULL,
                identity_name   TEXT    NOT NULL DEFAULT 'unknown',
                score           INTEGER NOT NULL,
                level           TEXT    NOT NULL,
                email_score     INTEGER NOT NULL DEFAULT 0,
                username_score  INTEGER NOT NULL DEFAULT 0,
                secrets_score   INTEGER NOT NULL DEFAULT 0,
                email_count     INTEGER NOT NULL DEFAULT 0,
                username_count  INTEGER NOT NULL DEFAULT 0,
                secrets_count   INTEGER NOT NULL DEFAULT 0,
                data            TEXT    NOT NULL
            )
        """)
        # Migrate older DBs that lack the new columns
        existing = {
            row[1]
            for row in conn.execute("PRAGMA table_info(audits)").fetchall()
        }
        migrations = [
            ("identity_name",  "TEXT    NOT NULL DEFAULT 'unknown'"),
            ("email_score",    "INTEGER NOT NULL DEFAULT 0"),
            ("username_score", "INTEGER NOT NULL DEFAULT 0"),
            ("secrets_score",  "INTEGER NOT NULL DEFAULT 0"),
            ("email_count",    "INTEGER NOT NULL DEFAULT 0"),
            ("username_count", "INTEGER NOT NULL DEFAULT 0"),
            ("secrets_count",  "INTEGER NOT NULL DEFAULT 0"),
        ]
        for col_name, col_def in migrations:
            if col_name not in existing:
                conn.execute(f"ALTER TABLE audits ADD COLUMN {col_name} {col_def}")
        conn.commit()
        conn.close()

    @staticmethod
    def save(
        identity_name: str,
        score: ScoreBreakdown,
        data: AuditData,
    ) -> None:
        conn = sqlite3.connect(DB_PATH)
        conn.execute(
            """
            INSERT INTO audits(
                timestamp, identity_name,
                score, level,
                email_score, username_score, secrets_score,
                email_count, username_count, secrets_count,
                data
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                datetime.datetime.now().isoformat(timespec="seconds"),
                identity_name,
                score.total,
                score.level,
                score.email_score,
                score.username_score,
                score.secrets_score,
                data.email.count,
                data.username.count,
                data.secrets.count,
                json.dumps(data.to_dict()),
            ),
        )
        conn.commit()
        conn.close()
