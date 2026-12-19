"""Demo clock with configurable UTC offset for deterministic time simulation."""

from datetime import datetime, timedelta, timezone

from . import db


def real_now() -> datetime:
    """Return the actual current UTC datetime."""
    return datetime.now(timezone.utc)


def get_offset_seconds() -> int:
    conn = db.get_connection()
    try:
        raw = db.get_setting(conn, "clock_offset_seconds", "0")
        return int(raw or "0")
    finally:
        conn.close()


def now() -> datetime:
    """Return effective UTC datetime (real UTC + clock_offset_seconds)."""
    return real_now() + timedelta(seconds=get_offset_seconds())


def now_iso() -> str:
    """Return effective UTC timestamp formatted as ISO-8601."""
    return now().strftime("%Y-%m-%dT%H:%M:%SZ")


def real_now_iso() -> str:
    """Return real UTC timestamp formatted as ISO-8601."""
    return real_now().strftime("%Y-%m-%dT%H:%M:%SZ")


def get_status() -> dict:
    offset = get_offset_seconds()
    real_dt = real_now()
    eff_dt = real_dt + timedelta(seconds=offset)
    return {
        "real_now": real_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "effective_now": eff_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "offset_seconds": offset,
        "simulated": offset != 0,
    }


def advance_days(days: int, actor: str, actor_role: str) -> dict:
    """Advance the demo clock by 0..3650 days and record an audit event."""
    if isinstance(days, bool) or not isinstance(days, int) or days < 0 or days > 3650:
        raise ValueError("advance_days must be an integer between 0 and 3650")

    from . import audit

    conn = db.get_connection()
    try:
        conn.execute("BEGIN IMMEDIATE")
        current_offset = int(db.get_setting(conn, "clock_offset_seconds", "0") or "0")
        new_offset = current_offset + (days * 86400)
        eff_iso = (real_now() + timedelta(seconds=new_offset)).strftime("%Y-%m-%dT%H:%M:%SZ")
        db.set_setting(conn, "clock_offset_seconds", str(new_offset), eff_iso)
        conn.commit()
    except Exception:
        if conn.in_transaction:
            conn.rollback()
        raise
    finally:
        conn.close()

    audit.append(
        actor=actor,
        actor_role=actor_role,
        event_type="clock_advanced",
        subject_user_id=None,
        payload={"advance_days": days, "new_offset_seconds": new_offset},
        simulated=True,
    )
    return get_status()


def reset(actor: str, actor_role: str) -> dict:
    """Reset the demo clock offset back to 0 and record an audit event."""
    from . import audit

    conn = db.get_connection()
    try:
        conn.execute("BEGIN IMMEDIATE")
        db.set_setting(conn, "clock_offset_seconds", "0", real_now_iso())
        conn.commit()
    except Exception:
        if conn.in_transaction:
            conn.rollback()
        raise
    finally:
        conn.close()

    audit.append(
        actor=actor,
        actor_role=actor_role,
        event_type="clock_reset",
        subject_user_id=None,
        payload={"offset_seconds": 0},
        simulated=False,
    )
    return get_status()
