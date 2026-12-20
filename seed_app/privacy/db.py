"""SQLite connection and initialization helpers for governance.db."""

from datetime import datetime, timezone
import sqlite3

from . import config


def get_connection(db_path: str | None = None) -> sqlite3.Connection:
    """Open a SQLite connection to governance.db with foreign keys enabled."""
    path = db_path or config.get_governance_db_path()
    conn = sqlite3.connect(path, timeout=30.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=5000")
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


def _migrate_db(conn: sqlite3.Connection) -> None:
    """Apply idempotent schema migrations for existing governance.db files."""
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(accounts)").fetchall()}
    if "disabled" not in cols:
        conn.execute("ALTER TABLE accounts ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0")

    ce_row = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='consent_events'"
    ).fetchone()
    if ce_row is not None and "'erasure'" not in ce_row["sql"]:
        conn.execute("PRAGMA foreign_keys=OFF")
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            """
            CREATE TABLE consent_events_new (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id TEXT NOT NULL,
                purpose_id TEXT NOT NULL REFERENCES consent_purposes(purpose_id),
                action TEXT NOT NULL CHECK(action IN ('grant', 'withdraw')),
                ts TEXT NOT NULL,
                actor TEXT NOT NULL,
                actor_role TEXT NOT NULL,
                channel TEXT NOT NULL CHECK(channel IN ('customer_ui', 'api', 'dpo_on_behalf', 'seed_demo', 'erasure')),
                policy_version TEXT NOT NULL,
                purpose_text_hash TEXT NOT NULL,
                audit_seq INTEGER NOT NULL REFERENCES audit_log(seq)
            )
            """
        )
        conn.execute("INSERT INTO consent_events_new SELECT * FROM consent_events")
        conn.execute("DROP VIEW IF EXISTS consent_current")
        conn.execute("DROP TABLE consent_events")
        conn.execute("ALTER TABLE consent_events_new RENAME TO consent_events")
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_consent_events_user_purpose ON consent_events(user_id, purpose_id)"
        )
        conn.execute(
            """
            CREATE TRIGGER IF NOT EXISTS trg_consent_no_update
            BEFORE UPDATE ON consent_events
            BEGIN
                SELECT RAISE(ABORT, 'consent_events is append-only');
            END
            """
        )
        conn.execute(
            """
            CREATE TRIGGER IF NOT EXISTS trg_consent_no_delete
            BEFORE DELETE ON consent_events
            BEGIN
                SELECT RAISE(ABORT, 'consent_events is append-only');
            END
            """
        )
        conn.execute(
            """
            CREATE VIEW IF NOT EXISTS consent_current AS
            SELECT
                ce.user_id,
                ce.purpose_id,
                CASE WHEN ce.action = 'grant' THEN 'granted' ELSE 'withdrawn' END AS status,
                ce.ts AS since,
                ce.id AS last_event_id,
                ce.audit_seq,
                ce.policy_version,
                ce.purpose_text_hash
            FROM consent_events ce
            INNER JOIN (
                SELECT user_id, purpose_id, MAX(id) AS max_id
                FROM consent_events
                GROUP BY user_id, purpose_id
            ) latest ON ce.id = latest.max_id
            """
        )
        conn.commit()
        conn.execute("PRAGMA foreign_keys=ON")


def init_db(db_path: str | None = None) -> None:
    """Create governance.db from schema.sql and seed default settings if missing."""
    with open(config.SCHEMA_PATH, "r", encoding="utf-8") as fh:
        schema_sql = fh.read()

    conn = get_connection(db_path)
    try:
        conn.executescript(schema_sql)
        _migrate_db(conn)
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
        conn.execute(
            "INSERT OR IGNORE INTO settings (key, value, updated_at) VALUES (?, ?, ?)",
            ("retention_master_switch", "on", now_iso),
        )
        set_setting(conn, "schema_version", "6", now_iso)
        pol_cnt = conn.execute(
            "SELECT COUNT(*) AS c FROM retention_policies WHERE name = 'inactive_customer'"
        ).fetchone()["c"]
        if pol_cnt == 0:
            conn.execute(
                """
                INSERT INTO retention_policies
                    (name, version, inactivity_days, notice_days, action_mode, scope,
                     max_per_tick, enabled, created_by, created_at, audit_seq)
                VALUES ('inactive_customer', 1, 180, 7, 'anonymise', '{"type":"users","user_ids":["user_402"]}',
                        5, 1, 'system:init', ?, NULL)
                """,
                (now_iso,),
            )
        conn.commit()
    except Exception:
        if conn.in_transaction:
            conn.rollback()
        raise
    finally:
        conn.close()
