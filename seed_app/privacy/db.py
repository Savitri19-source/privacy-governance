"""SQLite connection and initialization helpers for governance.db."""

from datetime import datetime, timezone
import sqlite3

from . import config


def get_connection(db_path: str | None = None) -> sqlite3.Connection:
    """Open a SQLite connection to governance.db with foreign keys enabled."""
    path = db_path or config.get_governance_db_path()
    conn = sqlite3.connect(path, timeout=30.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def get_setting(conn: sqlite3.Connection, key: str, default: str | None = None) -> str | None:
    row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    return row["value"] if row is not None else default


def set_setting(conn: sqlite3.Connection, key: str, value: str, updated_at: str) -> None:
    conn.execute(
        """
        INSERT INTO settings (key, value, updated_at)
        VALUES (?, ?, ?)
        ON CONFLICT(key) DO UPDATE SET
            value = excluded.value,
            updated_at = excluded.updated_at
        """,
        (key, value, updated_at),
    )


def init_db(db_path: str | None = None) -> None:
    """Create governance.db from schema.sql and seed default settings if missing."""
    with open(config.SCHEMA_PATH, "r", encoding="utf-8") as fh:
        schema_sql = fh.read()

    conn = get_connection(db_path)
    try:
        conn.executescript(schema_sql)
        conn.execute("PRAGMA foreign_keys=ON")
        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            "INSERT OR IGNORE INTO settings (key, value, updated_at) VALUES (?, ?, ?)",
            ("access_mode", "monitor", now_iso),
        )
        conn.execute(
            "INSERT OR IGNORE INTO settings (key, value, updated_at) VALUES (?, ?, ?)",
            ("clock_offset_seconds", "0", now_iso),
        )
        conn.execute(
            "INSERT OR IGNORE INTO settings (key, value, updated_at) VALUES (?, ?, ?)",
            ("consent_policy_version", "2026-12-v1", now_iso),
        )
        set_setting(conn, "schema_version", "3", now_iso)
        conn.commit()
    except Exception:
        if conn.in_transaction:
            conn.rollback()
        raise
    finally:
        conn.close()
