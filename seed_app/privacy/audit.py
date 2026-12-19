"""Hash-chained, HMAC-authenticated append-only audit log and verifier."""

import hashlib
import hmac
import json
import os
import secrets
import threading

from . import clock, config, db

_AUDIT_LOCK = threading.RLock()
_KEY_LOCK = threading.Lock()


def get_lock() -> threading.RLock:
    """Return the process-wide audit serialization lock."""
    return _AUDIT_LOCK


def _get_hmac_key() -> bytes:
    env_key = os.environ.get("PG_AUDIT_KEY")
    if env_key:
        return hashlib.sha256(env_key.encode("utf-8")).digest()

    key_path = config.get_audit_key_path()
    with _KEY_LOCK:
        if os.path.exists(key_path):
            with open(key_path, "rb") as fh:
                data = fh.read()
            if data:
                return data
        key = secrets.token_bytes(32)
        os.makedirs(os.path.dirname(key_path), exist_ok=True)
        with open(key_path, "wb") as fh:
            fh.write(key)
        try:
            os.chmod(key_path, 0o600)
        except OSError:
            pass
        return key


def _canonical_json(obj: object) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _compute_entry_hash(
    key: bytes,
    prev_hash: str,
    seq: int,
    ts: str,
    actor: str,
    actor_role: str,
    event_type: str,
    subject_user_id: str | None,
    payload_json: str,
    simulated: int,
) -> str:
    body = _canonical_json(
        {
            "seq": seq,
            "ts": ts,
            "actor": actor,
            "actor_role": actor_role,
            "event_type": event_type,
            "subject_user_id": subject_user_id,
            "payload": payload_json,
            "simulated": simulated,
        }
    )
    msg = (prev_hash + "|" + body).encode("utf-8")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def append(
    actor: str,
    actor_role: str,
    event_type: str,
    subject_user_id: str | None,
    payload: dict,
    simulated: bool = False,
    conn=None,
) -> int:
    """Append a tamper-evident entry to audit_log and return its sequence number."""
    key = _get_hmac_key()
    payload_json = _canonical_json(payload if isinstance(payload, dict) else {"value": payload})
    ts = clock.now_iso()
    sim_int = 1 if simulated else 0

    with _AUDIT_LOCK:
        owns_conn = conn is None
        if owns_conn:
            conn = db.get_connection()
        try:
            if owns_conn:
                conn.execute("BEGIN IMMEDIATE")
            last_row = conn.execute(
                "SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            seq_row = conn.execute(
                "SELECT seq FROM sqlite_sequence WHERE name = 'audit_log'"
            ).fetchone()
            max_seq = max(
                last_row["seq"] if last_row is not None else 0,
                seq_row["seq"] if seq_row is not None else 0,
            )
            next_seq = max_seq + 1
            prev_hash = last_row["entry_hash"] if last_row is not None else config.GENESIS_HASH
            entry_hash = _compute_entry_hash(
                key=key,
                prev_hash=prev_hash,
                seq=next_seq,
                ts=ts,
                actor=actor,
                actor_role=actor_role,
                event_type=event_type,
                subject_user_id=subject_user_id,
                payload_json=payload_json,
                simulated=sim_int,
            )
            conn.execute(
                """
                INSERT INTO audit_log
                    (seq, ts, actor, actor_role, event_type, subject_user_id, payload, simulated, prev_hash, entry_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    next_seq,
                    ts,
                    actor,
                    actor_role,
                    event_type,
                    subject_user_id,
                    payload_json,
                    sim_int,
                    prev_hash,
                    entry_hash,
                ),
            )
            if owns_conn:
                conn.commit()
            return next_seq
        except Exception:
            if owns_conn and conn.in_transaction:
                conn.rollback()
            raise
        finally:
            if owns_conn:
                conn.close()


def verify() -> dict:
    """Recompute and verify the entire audit hash chain and sequence continuity."""
    key = _get_hmac_key()
    conn = db.get_connection()
    try:
        rows = conn.execute(
            """
            SELECT seq, ts, actor, actor_role, event_type, subject_user_id, payload, simulated, prev_hash, entry_hash
            FROM audit_log
            ORDER BY seq ASC
            """
        ).fetchall()
    finally:
        conn.close()

    total = len(rows)
    if total == 0:
        return {
            "valid": True,
            "entries": 0,
            "head_hash": config.GENESIS_HASH,
            "first_broken_seq": None,
            "reason": "ok",
        }

    head_hash = rows[-1]["entry_hash"]
    expected_seq = 1
    expected_prev = config.GENESIS_HASH

    for row in rows:
        seq = row["seq"]
        if seq != expected_seq:
            return {
                "valid": False,
                "entries": total,
                "head_hash": head_hash,
                "first_broken_seq": expected_seq,
                "reason": f"sequence gap detected at seq {expected_seq}",
            }
        if row["prev_hash"] != expected_prev:
            return {
                "valid": False,
                "entries": total,
                "head_hash": head_hash,
                "first_broken_seq": seq,
                "reason": "prev_hash mismatch",
            }
        expected_hash = _compute_entry_hash(
            key=key,
            prev_hash=row["prev_hash"],
            seq=seq,
            ts=row["ts"],
            actor=row["actor"],
            actor_role=row["actor_role"],
            event_type=row["event_type"],
            subject_user_id=row["subject_user_id"],
            payload_json=row["payload"],
            simulated=row["simulated"],
        )
        if not hmac.compare_digest(row["entry_hash"], expected_hash):
            return {
                "valid": False,
                "entries": total,
                "head_hash": head_hash,
                "first_broken_seq": seq,
                "reason": "entry_hash mismatch",
            }
        expected_prev = row["entry_hash"]
        expected_seq += 1

    return {
        "valid": True,
        "entries": total,
        "head_hash": expected_prev,
        "first_broken_seq": None,
        "reason": "ok",
    }


def query(
    limit: int = 50,
    offset: int = 0,
    event_type: str | None = None,
    subject_user_id: str | None = None,
) -> list[dict]:
    """Query audit_log entries with optional filters and capped limit."""
    limit = max(1, min(limit, config.AUDIT_LIMIT_MAX))
    offset = max(0, offset)

    clauses = []
    params: list[object] = []
    if event_type:
        clauses.append("event_type = ?")
        params.append(event_type)
    if subject_user_id:
        clauses.append("subject_user_id = ?")
        params.append(subject_user_id)

    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    params.extend([limit, offset])

    conn = db.get_connection()
    try:
        rows = conn.execute(
            f"""
            SELECT seq, ts, actor, actor_role, event_type, subject_user_id, payload, simulated, prev_hash, entry_hash
            FROM audit_log
            {where_sql}
            ORDER BY seq DESC
            LIMIT ? OFFSET ?
            """,
            tuple(params),
        ).fetchall()
    finally:
        conn.close()

    result = []
    for row in rows:
        item = dict(row)
        try:
            item["payload"] = json.loads(item["payload"])
        except (ValueError, TypeError):
            pass
        item["simulated"] = bool(item["simulated"])
        result.append(item)
    return result
