"""Simulated retention notifications outbox (never sends real email or SMS)."""

import json

from . import db


def _build_advance_notice(
    mode: str,
    execute_at: str,
    last_activity_at: str,
    to_masked: str,
) -> tuple[str, str]:
    exec_date = execute_at[:10]
    inactive_date = last_activity_at[:10]
    action_desc = (
        "anonymise your personal attributes (keeping non-personal order facts)"
        if mode == "anonymise"
        else "erase your personal records (keeping non-personal order facts)"
    )
    subject = f"SIMULATED Notice: Scheduled data {mode} on {exec_date}"
    body = (
        "Hello,\n\n"
        "This is a SIMULATED notice for a demonstration (nothing has been sent to your real email or phone).\n"
        f"Masked contact: {to_masked}.\n\n"
        f"Because your account has been inactive since {inactive_date}, we plan to {action_desc} "
        f"on {exec_date}.\n"
        "What is retained: non-personal order facts (items, amounts, status) and tamper-evident audit evidence.\n"
        "To keep your account active, visit the /consent page and click 'Keep my account'.\n"
        "To erase your data immediately, visit /erasure.\n"
    )
    return subject, body


def _build_cancelled_notice(reason: str, to_masked: str) -> tuple[str, str]:
    subject = "SIMULATED Notice: Scheduled data retention cancelled"
    body = (
        "Hello,\n\n"
        "This is a SIMULATED notice for a demonstration (nothing has been sent to your real email or phone).\n"
        f"Masked contact: {to_masked}.\n\n"
        f"Your scheduled data retention action has been cancelled ({reason}). "
        "Your account remains active. You can manage your preferences on /consent or request erasure on /erasure.\n"
    )
    return subject, body


def _build_executed_notice(mode: str, executed_at: str, to_masked: str) -> tuple[str, str]:
    exec_date = executed_at[:10]
    subject = f"SIMULATED Notice: Scheduled data {mode} completed on {exec_date}"
    body = (
        "Hello,\n\n"
        "This is a SIMULATED notice for a demonstration (nothing has been sent to your real email or phone).\n"
        f"Masked contact: {to_masked}.\n\n"
        f"Your scheduled data {mode} completed on {exec_date}. "
        "Non-personal order facts and tamper-evident audit evidence are retained.\n"
    )
    return subject, body


def enqueue_in_tx(
    conn,
    user_id: str,
    schedule_id: int | None,
    kind: str,
    contact_masked: dict,
    created_at: str,
    audit_seq: int,
    mode: str = "anonymise",
    execute_at: str = "",
    last_activity_at: str = "",
    reason: str = "",
) -> list[int]:
    """Insert simulated email and SMS outbox rows within an open transaction."""
    ids: list[int] = []
    channels = [
        ("email", contact_masked.get("email") or "***"),
        ("sms", contact_masked.get("phone") or "**"),
    ]
    for channel, to_masked in channels:
        if kind == "retention_advance_notice":
            subject, body = _build_advance_notice(mode, execute_at, last_activity_at, to_masked)
        elif kind == "retention_cancelled":
            subject, body = _build_cancelled_notice(reason, to_masked)
        elif kind == "retention_executed":
            subject, body = _build_executed_notice(mode, created_at, to_masked)
        else:
            raise ValueError(f"Unknown notification kind: {kind}")

        cur = conn.execute(
            """
            INSERT INTO notifications_outbox
                (user_id, schedule_id, kind, channel, to_masked, subject, body,
                 status, simulated, created_at, audit_seq)
            VALUES (?, ?, ?, ?, ?, ?, ?, 'simulated_not_sent', 1, ?, ?)
            """,
            (user_id, schedule_id, kind, channel, to_masked, subject, body, created_at, audit_seq),
        )
        ids.append(cur.lastrowid)
    return ids


def list_outbox(user_id: str | None = None, limit: int = 100) -> list[dict]:
    limit = max(1, min(limit, 200))
    conn = db.get_connection()
    try:
        if user_id:
            rows = conn.execute(
                "SELECT * FROM notifications_outbox WHERE user_id = ? ORDER BY id DESC LIMIT ?",
                (user_id, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM notifications_outbox ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
    finally:
        conn.close()

    out = []
    for r in rows:
        d = dict(r)
        d["simulated"] = bool(d["simulated"])
        out.append(d)
    return out
