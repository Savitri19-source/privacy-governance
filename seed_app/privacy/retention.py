"""Retention policy management, inactivity evaluation, holds, keep actions, and scheduler tick."""

from datetime import datetime, timedelta, timezone
import json
import os
import sqlite3
import threading
import time

from . import audit, clock, config, consent, db, erasure, identity, notifications

_TICK_LOCK = threading.Lock()
_RATE_LOCK = threading.Lock()
_POLICY_RATE: dict[str, list[float]] = {}
_RUN_RATE: dict[str, list[float]] = {}
_KEEP_RATE: dict[str, list[float]] = {}

POLICY_RATE_MAX = 10
RUN_RATE_MAX = 6
KEEP_RATE_MAX = 5
RATE_WINDOW = 60

ACTIVE_STATUSES = ("notified", "held", "executing", "retry", "needs_attention")


class TickInProgressError(Exception):
    pass


def _check_rate(bucket: dict[str, list[float]], actor: str, limit: int) -> bool:
    now_mono = time.monotonic()
    cutoff = now_mono - RATE_WINDOW
    with _RATE_LOCK:
        recent = [t for t in bucket.get(actor, []) if t > cutoff]
        if len(recent) >= limit:
            bucket[actor] = recent
            return False
        recent.append(now_mono)
        bucket[actor] = recent
        return True


def clear_rate_limits() -> None:
    with _RATE_LOCK:
        _POLICY_RATE.clear()
        _RUN_RATE.clear()
        _KEEP_RATE.clear()


def _parse_dt(ts: str) -> datetime:
    if ts.endswith("Z"):
        ts = ts[:-1] + "+00:00"
    dt = datetime.fromisoformat(ts)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _fmt_dt(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _is_simulated() -> bool:
    return clock.get_offset_seconds() != 0


def _open_shop_ro() -> sqlite3.Connection:
    from pathlib import Path

    abs_shop = os.path.realpath(config.get_shop_db_path())
    uri = Path(abs_shop).as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=15.0)
    conn.row_factory = sqlite3.Row
    return conn


def get_current_policy(conn=None) -> dict | None:
    owns = conn is None
    if owns:
        conn = db.get_connection()
    try:
        row = conn.execute(
            "SELECT * FROM retention_policies WHERE name = 'inactive_customer' ORDER BY version DESC LIMIT 1"
        ).fetchone()
        if row is None:
            return None
        d = dict(row)
        d["scope"] = json.loads(d["scope"])
        d["enabled"] = bool(d["enabled"])
        return d
    finally:
        if owns:
            conn.close()


def get_policy_with_history() -> dict:
    conn = db.get_connection()
    try:
        rows = conn.execute(
            "SELECT * FROM retention_policies WHERE name = 'inactive_customer' ORDER BY version DESC"
        ).fetchall()
        history = []
        for r in rows:
            d = dict(r)
            d["scope"] = json.loads(d["scope"])
            d["enabled"] = bool(d["enabled"])
            history.append(d)
        return {
            "current": history[0] if history else None,
            "history": history,
            "master_switch": db.get_setting(conn, "retention_master_switch", "on"),
        }
    finally:
        conn.close()


def _compute_all_users_activity(shop_conn: sqlite3.Connection, gov_conn: sqlite3.Connection) -> dict[str, dict]:
    """Compute last_activity_at for all users in one SQLite query per DB."""
    shop_rows = shop_conn.execute(
        """
        SELECT u.id, u.email, u.phone, u.created_at,
               MAX(
                   u.created_at,
                   COALESCE((SELECT MAX(o.created_at) FROM orders o WHERE o.user_id = u.id), ''),
                   COALESCE((SELECT MAX(t.created_at) FROM tickets t WHERE t.user_id = u.id), '')
               ) AS shop_last,
               (SELECT COUNT(*) FROM orders o WHERE o.user_id = u.id AND o.status = 'shipped') AS shipped_count
        FROM users u
        ORDER BY u.id ASC
        """
    ).fetchall()

    keep_rows = gov_conn.execute(
        "SELECT user_id, MAX(ts) AS keep_ts FROM retention_keep_events GROUP BY user_id"
    ).fetchall()
    keep_map = {r["user_id"]: r["keep_ts"] for r in keep_rows}

    out: dict[str, dict] = {}
    for r in shop_rows:
        uid = r["id"]
        shop_last = r["shop_last"]
        keep_ts = keep_map.get(uid)
        shop_dt = _parse_dt(shop_last)
        if keep_ts:
            keep_dt = _parse_dt(keep_ts)
            if keep_dt >= shop_dt:
                last_dt = keep_dt
                source = "keep"
            else:
                last_dt = shop_dt
                source = "shop"
        else:
            last_dt = shop_dt
            source = "shop"

        out[uid] = {
            "user_id": uid,
            "email_masked": identity.mask_email(r["email"]),
            "phone_masked": identity.mask_phone(r["phone"]),
            "last_activity_at": _fmt_dt(last_dt),
            "last_activity_dt": last_dt,
            "activity_source": source,
            "keep_ts": keep_ts,
            "shipped_count": r["shipped_count"],
        }
    return out


def _user_in_scope(user_id: str, scope: dict) -> bool:
    stype = scope.get("type")
    if stype == "all":
        return True
    if stype == "users":
        return user_id in scope.get("user_ids", [])
    return False


def update_policy(body: dict, actor: str, actor_role: str) -> tuple[int, dict]:
    if not _check_rate(_POLICY_RATE, actor, POLICY_RATE_MAX):
        return 429, {"error": "rate_limited", "message": "Too many policy updates. Please wait."}

    inactivity_days = body.get("inactivity_days")
    notice_days = body.get("notice_days")
    action_mode = body.get("action_mode")
    scope = body.get("scope")
    max_per_tick = body.get("max_per_tick")
    enabled = body.get("enabled")
    ack_impact = body.get("ack_impact")

    if isinstance(inactivity_days, bool) or not isinstance(inactivity_days, int) or not (1 <= inactivity_days <= 3650):
        return 400, {"error": "invalid_inactivity_days", "message": "inactivity_days must be 1..3650."}
    if isinstance(notice_days, bool) or not isinstance(notice_days, int) or not (1 <= notice_days <= 90):
        return 400, {"error": "invalid_notice_days", "message": "notice_days must be 1..90."}
    if action_mode not in ("erase", "anonymise"):
        return 400, {"error": "invalid_action_mode", "message": "action_mode must be 'erase' or 'anonymise'."}
    if isinstance(max_per_tick, bool) or not isinstance(max_per_tick, int) or not (1 <= max_per_tick <= 50):
        return 400, {"error": "invalid_max_per_tick", "message": "max_per_tick must be 1..50."}
    if not isinstance(enabled, bool):
        return 400, {"error": "invalid_enabled", "message": "enabled must be a boolean."}
    if isinstance(ack_impact, bool) or not isinstance(ack_impact, int) or ack_impact < 0:
        return 400, {"error": "invalid_ack_impact", "message": "ack_impact must be a non-negative integer."}

    if not isinstance(scope, dict) or scope.get("type") not in ("all", "users"):
        return 400, {"error": "invalid_scope", "message": "scope.type must be 'all' or 'users'."}
    if scope["type"] == "all":
        if set(scope.keys()) != {"type"}:
            return 400, {"error": "invalid_scope", "message": "Unexpected keys in scope."}
    else:
        if set(scope.keys()) != {"type", "user_ids"}:
            return 400, {"error": "invalid_scope", "message": "scope.user_ids is required."}
        uids = scope.get("user_ids")
        if not isinstance(uids, list) or len(uids) == 0 or len(uids) > 50:
            return 400, {"error": "invalid_scope", "message": "scope.user_ids must have 1..50 entries."}
        for uid in uids:
            if not isinstance(uid, str) or not config.USER_ID_PATTERN.match(uid) or not consent.user_exists(uid):
                return 400, {"error": "invalid_scope", "message": "All user_ids in scope must exist."}

    now_dt = clock.now()
    now_iso = _fmt_dt(now_dt)

    shop_conn = _open_shop_ro()
    gov_conn = db.get_connection()
    try:
        activity_map = _compute_all_users_activity(shop_conn, gov_conn)
        sup_set = {r["user_id"] for r in gov_conn.execute("SELECT user_id FROM suppression_list").fetchall()}
    finally:
        shop_conn.close()
        gov_conn.close()

    impact = 0
    if enabled:
        window_cutoff = now_dt + timedelta(days=notice_days)
        for uid, info in activity_map.items():
            if uid in sup_set or not _user_in_scope(uid, scope):
                continue
            exp_dt = info["last_activity_dt"] + timedelta(days=inactivity_days)
            if exp_dt <= window_cutoff:
                impact += 1

    if ack_impact != impact:
        return 409, {
            "error": "impact_ack_required",
            "impact": impact,
            "message": f"Policy change affects {impact} user(s) immediately; resend with ack_impact={impact}.",
        }

    scope_json = json.dumps(scope, sort_keys=True, separators=(",", ":"))
    with audit.get_lock():
        conn = db.get_connection()
        try:
            conn.execute("PRAGMA defer_foreign_keys=ON")
            conn.execute("BEGIN IMMEDIATE")
            cur = get_current_policy(conn)
            next_ver = (cur["version"] + 1) if cur else 1

            au_seq = conn.execute("SELECT seq FROM sqlite_sequence WHERE name = 'audit_log'").fetchone()
            au_max = conn.execute("SELECT MAX(seq) AS m FROM audit_log").fetchone()
            pred_au = max(au_seq["seq"] if au_seq else 0, au_max["m"] if au_max and au_max["m"] else 0) + 1

            conn.execute(
                """
                INSERT INTO retention_policies
                    (name, version, inactivity_days, notice_days, action_mode, scope,
                     max_per_tick, enabled, created_by, created_at, audit_seq)
                VALUES ('inactive_customer', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (next_ver, inactivity_days, notice_days, action_mode, scope_json, max_per_tick, 1 if enabled else 0, actor, now_iso, pred_au),
            )
            audit.append(
                actor=actor,
                actor_role=actor_role,
                event_type="retention_policy_changed",
                subject_user_id=None,
                payload={
                    "version": next_ver,
                    "inactivity_days": inactivity_days,
                    "notice_days": notice_days,
                    "action_mode": action_mode,
                    "scope": scope,
                    "max_per_tick": max_per_tick,
                    "enabled": enabled,
                    "impact": impact,
                },
                simulated=_is_simulated(),
                conn=conn,
            )
            conn.commit()
        except Exception:
            if conn.in_transaction:
                conn.rollback()
            raise
        finally:
            conn.close()

    return 200, get_policy_with_history()


def preview_user(user_id: str) -> tuple[int, dict]:
    if not config.USER_ID_PATTERN.match(user_id):
        return 400, {"error": "invalid_user_id", "message": "Invalid user_id."}

    shop_conn = _open_shop_ro()
    gov_conn = db.get_connection()
    try:
        activity_map = _compute_all_users_activity(shop_conn, gov_conn)
        if user_id not in activity_map:
            return 404, {"error": "user_not_found", "message": "User not found."}
        pol = get_current_policy(gov_conn)
        sup = gov_conn.execute("SELECT 1 FROM suppression_list WHERE user_id = ?", (user_id,)).fetchone() is not None
        hold_row = gov_conn.execute("SELECT action FROM retention_hold_current WHERE user_id = ?", (user_id,)).fetchone()
        held = hold_row is not None and hold_row["action"] == "place"
    finally:
        shop_conn.close()
        gov_conn.close()

    info = activity_map[user_id]
    now_dt = clock.now()
    inactivity_days = pol["inactivity_days"] if pol else 180
    notice_days = pol["notice_days"] if pol else 7
    in_scope = bool(pol and _user_in_scope(user_id, pol["scope"]))

    last_dt = info["last_activity_dt"]
    expires_dt = last_dt + timedelta(days=inactivity_days)
    notice_window_dt = expires_dt - timedelta(days=notice_days)
    would_exec_dt = max(expires_dt, now_dt + timedelta(days=notice_days)) if now_dt >= notice_window_dt else expires_dt

    days_until_expiry = (expires_dt - now_dt).total_seconds() / 86400.0
    if now_dt >= notice_window_dt:
        advance_days_needed = None
    else:
        import math
        advance_days_needed = int(math.ceil((notice_window_dt - now_dt).total_seconds() / 86400.0))

    warnings = []
    if info["shipped_count"] > 0:
        warnings.append(f"{info['shipped_count']} orders still marked shipped")

    return 200, {
        "user_id": user_id,
        "last_activity_at": info["last_activity_at"],
        "expires_at": _fmt_dt(expires_dt),
        "in_scope": in_scope,
        "suppressed": sup,
        "held": held,
        "would_enter_notice_window_at": _fmt_dt(notice_window_dt),
        "would_execute_at": _fmt_dt(would_exec_dt),
        "days_until_expiry": round(days_until_expiry, 2),
        "advance_days_needed": advance_days_needed,
        "warnings": warnings,
        "semantics": (
            "last_activity_at is MAX(users.created_at, latest order, latest ticket, latest keep event). "
            "Scheduled erasure only executes when clock >= MAX(expires_at, notice_sent_at + notice_days)."
        ),
    }


def _insert_ret_event(
    conn,
    schedule_id: int | None,
    user_id: str,
    event_type: str,
    detail: dict,
    ts: str,
    audit_seq: int,
) -> None:
    conn.execute(
        """
        INSERT INTO retention_events
            (schedule_id, user_id, event_type, detail, ts, simulated, audit_seq)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (schedule_id, user_id, event_type, json.dumps(detail, sort_keys=True, separators=(",", ":")), ts, 1 if _is_simulated() else 0, audit_seq),
    )


def tick(now: datetime | None = None, dry_run: bool = False, actor: str = "system:retention", from_api: bool = False) -> dict:
    """Run one retention scheduler tick (or dry-run evaluation)."""
    if from_api and not _check_rate(_RUN_RATE, actor, RUN_RATE_MAX):
        raise PermissionError("rate_limited")

    if not _TICK_LOCK.acquire(blocking=False):
        raise TickInProgressError("tick_in_progress")

    try:
        now_dt = now or clock.now()
        now_iso = _fmt_dt(now_dt)
        sim_flag = _is_simulated()

        shop_conn = _open_shop_ro()
        gov_conn = db.get_connection()
        try:
            pol = get_current_policy(gov_conn)
            master = db.get_setting(gov_conn, "retention_master_switch", "on")
            if pol is None or not pol["enabled"] or master != "on":
                return {
                    "skipped": "policy_disabled",
                    "effective_now": now_iso,
                    "simulated": sim_flag,
                    "dry_run": dry_run,
                }

            activity_map = _compute_all_users_activity(shop_conn, gov_conn)
            sup_set = {r["user_id"] for r in gov_conn.execute("SELECT user_id FROM suppression_list").fetchall()}
            hold_rows = gov_conn.execute("SELECT user_id, action FROM retention_hold_current").fetchall()
            held_set = {r["user_id"] for r in hold_rows if r["action"] == "place"}
            active_scheds = [
                dict(r)
                for r in gov_conn.execute(
                    f"SELECT * FROM retention_schedules WHERE status IN ({','.join('?' * len(ACTIVE_STATUSES))}) ORDER BY execute_at ASC",
                    ACTIVE_STATUSES,
                ).fetchall()
            ]
        finally:
            shop_conn.close()
            gov_conn.close()

        summary = {
            "effective_now": now_iso,
            "simulated": sim_flag,
            "dry_run": dry_run,
            "recovered_stuck": [],
            "created": [],
            "notified": [],
            "cancelled": [],
            "held": [],
            "hold_released": [],
            "executed": [],
            "retried": [],
            "needs_attention": [],
            "skipped_by_cap": 0,
        }

        # Step 1: Recover stuck 'executing' schedules (> 10 minutes)
        for sc in list(active_scheds):
            if sc["status"] == "executing" and (_parse_dt(sc["updated_at"]) + timedelta(minutes=10)) <= now_dt:
                summary["recovered_stuck"].append(sc["id"])
                if not dry_run:
                    with audit.get_lock():
                        conn = db.get_connection()
                        try:
                            conn.execute("BEGIN IMMEDIATE")
                            au = audit.append(
                                actor=actor,
                                actor_role="system",
                                event_type="retention_failed",
                                subject_user_id=sc["user_id"],
                                payload={"schedule_id": sc["id"], "reason": "recovered_stuck"},
                                simulated=sim_flag,
                                conn=conn,
                            )
                            conn.execute(
                                "UPDATE retention_schedules SET status = 'retry', updated_at = ? WHERE id = ?",
                                (now_iso, sc["id"]),
                            )
                            _insert_ret_event(conn, sc["id"], sc["user_id"], "recovered_stuck", {"reason": "stale_executing"}, now_iso, au)
                            conn.commit()
                        except Exception:
                            if conn.in_transaction:
                                conn.rollback()
                            raise
                        finally:
                            conn.close()
                    sc["status"] = "retry"

        # Step 2: Re-validate active schedules
        active_uids = set()
        for sc in list(active_scheds):
            uid = sc["user_id"]
            sid = sc["id"]
            info = activity_map.get(uid)
            if uid in sup_set:
                summary["cancelled"].append({"schedule_id": sid, "user_id": uid, "reason": "already_erased"})
                if not dry_run:
                    _cancel_schedule(sc, "already_erased", actor, now_iso, sim_flag, enqueue_notice=False)
                sc["status"] = "cancelled"
                continue

            if info and _parse_dt(info["last_activity_at"]) > _parse_dt(sc["last_activity_at"]):
                reason = "customer_kept" if info["activity_source"] == "keep" else "activity_resumed"
                summary["cancelled"].append({"schedule_id": sid, "user_id": uid, "reason": reason})
                if not dry_run:
                    _cancel_schedule(sc, reason, actor, now_iso, sim_flag, enqueue_notice=True)
                sc["status"] = "cancelled"
                continue

            active_uids.add(uid)
            if uid in held_set:
                if sc["status"] != "held":
                    summary["held"].append({"schedule_id": sid, "user_id": uid})
                    if not dry_run:
                        with audit.get_lock():
                            conn = db.get_connection()
                            try:
                                conn.execute("BEGIN IMMEDIATE")
                                au = audit.append(
                                    actor=actor,
                                    actor_role="system",
                                    event_type="retention_held",
                                    subject_user_id=uid,
                                    payload={"schedule_id": sid},
                                    simulated=sim_flag,
                                    conn=conn,
                                )
                                conn.execute(
                                    "UPDATE retention_schedules SET status = 'held', updated_at = ? WHERE id = ?",
                                    (now_iso, sid),
                                )
                                _insert_ret_event(conn, sid, uid, "held", {}, now_iso, au)
                                conn.commit()
                            except Exception:
                                if conn.in_transaction:
                                    conn.rollback()
                                raise
                            finally:
                                conn.close()
                        sc["status"] = "held"
            elif sc["status"] == "held":
                summary["hold_released"].append({"schedule_id": sid, "user_id": uid})
                if not dry_run:
                    min_exec = _parse_dt(sc["notice_sent_at"]) + timedelta(days=sc["notice_days"])
                    cur_exec = _parse_dt(sc["execute_at"])
                    new_exec = _fmt_dt(max(cur_exec, min_exec))
                    with audit.get_lock():
                        conn = db.get_connection()
                        try:
                            conn.execute("BEGIN IMMEDIATE")
                            au = audit.append(
                                actor=actor,
                                actor_role="system",
                                event_type="retention_hold_released",
                                subject_user_id=uid,
                                payload={"schedule_id": sid},
                                simulated=sim_flag,
                                conn=conn,
                            )
                            conn.execute(
                                "UPDATE retention_schedules SET status = 'notified', execute_at = ?, updated_at = ? WHERE id = ?",
                                (new_exec, now_iso, sid),
                            )
                            _insert_ret_event(conn, sid, uid, "hold_released", {"execute_at": new_exec}, now_iso, au)
                            conn.commit()
                        except Exception:
                            if conn.in_transaction:
                                conn.rollback()
                            raise
                        finally:
                            conn.close()
                    sc["status"] = "notified"
                    sc["execute_at"] = new_exec

        # Step 3: Discover new candidates
        window_cutoff = now_dt + timedelta(days=pol["notice_days"])
        candidates = []
        for uid, info in activity_map.items():
            if uid in sup_set or uid in active_uids or uid in held_set:
                continue
            if not _user_in_scope(uid, pol["scope"]):
                continue
            exp_dt = info["last_activity_dt"] + timedelta(days=pol["inactivity_days"])
            if exp_dt <= window_cutoff:
                candidates.append((uid, info, exp_dt))

        for uid, info, exp_dt in candidates[:200]:
            exec_dt = max(exp_dt, now_dt + timedelta(days=pol["notice_days"]))
            exec_iso = _fmt_dt(exec_dt)
            exp_iso = _fmt_dt(exp_dt)
            contact_masked = {"email": info["email_masked"], "phone": info["phone_masked"]}
            warnings = [f"{info['shipped_count']} orders still marked shipped"] if info["shipped_count"] > 0 else []

            if dry_run:
                summary["created"].append({"user_id": uid, "execute_at": exec_iso})
                summary["notified"].append({"user_id": uid, "execute_at": exec_iso})
                continue

            with audit.get_lock():
                conn = db.get_connection()
                try:
                    conn.execute("PRAGMA defer_foreign_keys=ON")
                    conn.execute("BEGIN IMMEDIATE")
                    au_create = audit.append(
                        actor=actor,
                        actor_role="system",
                        event_type="retention_schedule_created",
                        subject_user_id=uid,
                        payload={"policy_id": pol["id"], "mode": pol["action_mode"], "execute_at": exec_iso},
                        simulated=sim_flag,
                        conn=conn,
                    )
                    cur = conn.execute(
                        """
                        INSERT INTO retention_schedules
                            (user_id, policy_id, mode, notice_days, last_activity_at, expires_at,
                             notice_sent_at, execute_at, status, attempts, contact_masked, created_at, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'notified', 0, ?, ?, ?)
                        """,
                        (
                            uid,
                            pol["id"],
                            pol["action_mode"],
                            pol["notice_days"],
                            info["last_activity_at"],
                            exp_iso,
                            now_iso,
                            exec_iso,
                            json.dumps(contact_masked, sort_keys=True, separators=(",", ":")),
                            now_iso,
                            now_iso,
                        ),
                    )
                    sid = cur.lastrowid
                    _insert_ret_event(
                        conn,
                        sid,
                        uid,
                        "schedule_created",
                        {"policy_id": pol["id"], "warnings": warnings},
                        now_iso,
                        au_create,
                    )
                    au_notice = audit.append(
                        actor=actor,
                        actor_role="system",
                        event_type="retention_notice_sent",
                        subject_user_id=uid,
                        payload={"schedule_id": sid, "execute_at": exec_iso, "simulated_notice": True},
                        simulated=sim_flag,
                        conn=conn,
                    )
                    notifications.enqueue_in_tx(
                        conn=conn,
                        user_id=uid,
                        schedule_id=sid,
                        kind="retention_advance_notice",
                        contact_masked=contact_masked,
                        created_at=now_iso,
                        audit_seq=au_notice,
                        mode=pol["action_mode"],
                        execute_at=exec_iso,
                        last_activity_at=info["last_activity_at"],
                    )
                    _insert_ret_event(
                        conn,
                        sid,
                        uid,
                        "notice_sent",
                        {"channels": ["email", "sms"], "execute_at": exec_iso},
                        now_iso,
                        au_notice,
                    )
                    conn.commit()
                except Exception:
                    if conn.in_transaction:
                        conn.rollback()
                    raise
                finally:
                    conn.close()

            summary["created"].append({"schedule_id": sid, "user_id": uid, "execute_at": exec_iso})
            summary["notified"].append({"schedule_id": sid, "user_id": uid, "execute_at": exec_iso})

        # Step 4: Execute due schedules
        due_scheds = [
            sc
            for sc in active_scheds
            if sc["status"] in ("notified", "retry")
            and sc["user_id"] not in held_set
            and sc["user_id"] not in sup_set
            and _parse_dt(sc["execute_at"]) <= now_dt
            and (sc["next_attempt_at"] is None or _parse_dt(sc["next_attempt_at"]) <= now_dt)
        ]
        due_scheds.sort(key=lambda s: s["execute_at"])

        if len(due_scheds) > pol["max_per_tick"]:
            summary["skipped_by_cap"] = len(due_scheds) - pol["max_per_tick"]

        for sc in due_scheds[: pol["max_per_tick"]]:
            sid = sc["id"]
            uid = sc["user_id"]
            if dry_run:
                summary["executed"].append({"schedule_id": sid, "user_id": uid, "mode": sc["mode"]})
                continue

            # Mark executing
            with audit.get_lock():
                conn = db.get_connection()
                try:
                    conn.execute("BEGIN IMMEDIATE")
                    au_start = audit.append(
                        actor="system:retention",
                        actor_role="system",
                        event_type="retention_execution_started",
                        subject_user_id=uid,
                        payload={"schedule_id": sid},
                        simulated=sim_flag,
                        conn=conn,
                    )
                    conn.execute(
                        "UPDATE retention_schedules SET status = 'executing', updated_at = ? WHERE id = ?",
                        (now_iso, sid),
                    )
                    _insert_ret_event(conn, sid, uid, "execution_started", {}, now_iso, au_start)
                    conn.commit()
                except Exception:
                    if conn.in_transaction:
                        conn.rollback()
                    raise
                finally:
                    conn.close()

            auth_token = erasure.RetentionAuthorisation(schedule_id=sid)
            plan_id = sc.get("plan_id")
            exec_code = 500
            exec_res: dict = {}

            try:
                if plan_id is None:
                    p_code, p_res = erasure.plan(
                        user_id=uid,
                        mode=sc["mode"],
                        actor="system:retention",
                        actor_role="system",
                        trigger="retention",
                    )
                    if p_code != 200:
                        raise RuntimeError(f"plan_failed:{p_res.get('error')}")
                    plan_id = p_res["plan_id"]

                exec_code, exec_res = erasure.execute(
                    plan_id=plan_id,
                    actor="system:retention",
                    actor_role="system",
                    caller_user_id=None,
                    authorisation=auth_token,
                )
                if exec_code == 409 and exec_res.get("error") in ("plan_stale", "plan_expired"):
                    p_code, p_res = erasure.plan(
                        user_id=uid,
                        mode=sc["mode"],
                        actor="system:retention",
                        actor_role="system",
                        trigger="retention",
                    )
                    if p_code == 200:
                        plan_id = p_res["plan_id"]
                        exec_code, exec_res = erasure.execute(
                            plan_id=plan_id,
                            actor="system:retention",
                            actor_role="system",
                            caller_user_id=None,
                            authorisation=auth_token,
                        )
            except Exception as exc:
                exec_code = 500
                exec_res = {"error": str(exc)}

            if exec_code == 200 and exec_res.get("status") in ("completed", "completed_with_exceptions"):
                contact_masked = json.loads(sc["contact_masked"])
                with audit.get_lock():
                    conn = db.get_connection()
                    try:
                        conn.execute("BEGIN IMMEDIATE")
                        au_done = audit.append(
                            actor="system:retention",
                            actor_role="system",
                            event_type="retention_executed",
                            subject_user_id=uid,
                            payload={
                                "schedule_id": sid,
                                "plan_id": plan_id,
                                "run_id": exec_res["id"],
                                "certificate_id": exec_res["certificate_id"],
                            },
                            simulated=sim_flag,
                            conn=conn,
                        )
                        conn.execute(
                            """
                            UPDATE retention_schedules
                            SET status = 'executed', plan_id = ?, run_id = ?, certificate_id = ?, updated_at = ?
                            WHERE id = ?
                            """,
                            (plan_id, exec_res["id"], exec_res["certificate_id"], now_iso, sid),
                        )
                        _insert_ret_event(
                            conn,
                            sid,
                            uid,
                            "executed",
                            {"plan_id": plan_id, "run_id": exec_res["id"], "certificate_id": exec_res["certificate_id"]},
                            now_iso,
                            au_done,
                        )
                        notifications.enqueue_in_tx(
                            conn=conn,
                            user_id=uid,
                            schedule_id=sid,
                            kind="retention_executed",
                            contact_masked=contact_masked,
                            created_at=now_iso,
                            audit_seq=au_done,
                            mode=sc["mode"],
                        )
                        conn.commit()
                    except Exception:
                        if conn.in_transaction:
                            conn.rollback()
                        raise
                    finally:
                        conn.close()
                summary["executed"].append(
                    {"schedule_id": sid, "user_id": uid, "run_id": exec_res["id"], "certificate_id": exec_res["certificate_id"]}
                )
            else:
                new_attempts = sc["attempts"] + 1
                if new_attempts >= 3:
                    new_status = "needs_attention"
                    next_att_iso = None
                    au_type = "retention_needs_attention"
                    summary["needs_attention"].append({"schedule_id": sid, "user_id": uid, "attempts": new_attempts})
                else:
                    new_status = "retry"
                    next_att_iso = _fmt_dt(now_dt + timedelta(minutes=(2 ** new_attempts)))
                    au_type = "retention_failed"
                    summary["retried"].append({"schedule_id": sid, "user_id": uid, "attempts": new_attempts, "next_attempt_at": next_att_iso})

                run_id = exec_res.get("run_id") or exec_res.get("id")
                with audit.get_lock():
                    conn = db.get_connection()
                    try:
                        conn.execute("BEGIN IMMEDIATE")
                        au_fail = audit.append(
                            actor="system:retention",
                            actor_role="system",
                            event_type=au_type,
                            subject_user_id=uid,
                            payload={"schedule_id": sid, "attempts": new_attempts, "error": exec_res.get("error", "failed")},
                            simulated=sim_flag,
                            conn=conn,
                        )
                        conn.execute(
                            """
                            UPDATE retention_schedules
                            SET status = ?, attempts = ?, next_attempt_at = ?, plan_id = ?, run_id = ?, updated_at = ?
                            WHERE id = ?
                            """,
                            (new_status, new_attempts, next_att_iso, plan_id, run_id, now_iso, sid),
                        )
                        _insert_ret_event(
                            conn,
                            sid,
                            uid,
                            "needs_attention" if new_status == "needs_attention" else "retry_scheduled",
                            {"attempts": new_attempts, "next_attempt_at": next_att_iso},
                            now_iso,
                            au_fail,
                        )
                        conn.commit()
                    except Exception:
                        if conn.in_transaction:
                            conn.rollback()
                        raise
                    finally:
                        conn.close()

        return summary
    finally:
        _TICK_LOCK.release()


def _cancel_schedule(sc: dict, reason: str, actor: str, now_iso: str, sim_flag: bool, enqueue_notice: bool) -> None:
    sid = sc["id"]
    uid = sc["user_id"]
    contact_masked = json.loads(sc["contact_masked"])
    with audit.get_lock():
        conn = db.get_connection()
        try:
            conn.execute("BEGIN IMMEDIATE")
            au = audit.append(
                actor=actor,
                actor_role="system",
                event_type="retention_cancelled",
                subject_user_id=uid,
                payload={"schedule_id": sid, "reason": reason},
                simulated=sim_flag,
                conn=conn,
            )
            conn.execute(
                "UPDATE retention_schedules SET status = 'cancelled', updated_at = ? WHERE id = ?",
                (now_iso, sid),
            )
            _insert_ret_event(conn, sid, uid, "cancelled", {"reason": reason}, now_iso, au)
            if enqueue_notice:
                notifications.enqueue_in_tx(
                    conn=conn,
                    user_id=uid,
                    schedule_id=sid,
                    kind="retention_cancelled",
                    contact_masked=contact_masked,
                    created_at=now_iso,
                    audit_seq=au,
                    reason=reason,
                )
            conn.commit()
        except Exception:
            if conn.in_transaction:
                conn.rollback()
            raise
        finally:
            conn.close()


def place_or_release_hold(user_id: str, action: str, reason: str, actor: str, actor_role: str) -> tuple[int, dict]:
    if not config.USER_ID_PATTERN.match(user_id):
        return 400, {"error": "invalid_user_id", "message": "Invalid user_id."}
    if not consent.user_exists(user_id):
        return 404, {"error": "user_not_found", "message": "User not found."}
    if not isinstance(reason, str) or not (5 <= len(reason.strip()) <= 200):
        return 400, {"error": "invalid_reason", "message": "reason must be 5..200 characters."}

    now_iso = clock.now_iso()
    sim_flag = _is_simulated()
    ev_type = "retention_held" if action == "place" else "retention_hold_released"

    with audit.get_lock():
        conn = db.get_connection()
        try:
            conn.execute("BEGIN IMMEDIATE")
            au = audit.append(
                actor=actor,
                actor_role=actor_role,
                event_type=ev_type,
                subject_user_id=user_id,
                payload={"action": action},
                simulated=sim_flag,
                conn=conn,
            )
            conn.execute(
                """
                INSERT INTO retention_hold_events (user_id, action, reason, actor, actor_role, ts, audit_seq)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (user_id, action, reason.strip(), actor, actor_role, now_iso, au),
            )
            active = conn.execute(
                f"SELECT * FROM retention_schedules WHERE user_id = ? AND status IN ({','.join('?' * len(ACTIVE_STATUSES))})",
                (user_id, *ACTIVE_STATUSES),
            ).fetchone()
            if active is not None:
                if action == "place" and active["status"] != "held":
                    conn.execute(
                        "UPDATE retention_schedules SET status = 'held', updated_at = ? WHERE id = ?",
                        (now_iso, active["id"]),
                    )
                    _insert_ret_event(conn, active["id"], user_id, "held", {}, now_iso, au)
                elif action == "release" and active["status"] == "held":
                    conn.execute(
                        "UPDATE retention_schedules SET status = 'notified', updated_at = ? WHERE id = ?",
                        (now_iso, active["id"]),
                    )
                    _insert_ret_event(conn, active["id"], user_id, "hold_released", {}, now_iso, au)
            conn.commit()
        except Exception:
            if conn.in_transaction:
                conn.rollback()
            raise
        finally:
            conn.close()

    return 200, {"user_id": user_id, "action": action, "ts": now_iso}


def list_holds() -> list[dict]:
    conn = db.get_connection()
    try:
        rows = conn.execute("SELECT * FROM retention_hold_current ORDER BY id DESC" if False else "SELECT * FROM retention_hold_current ORDER BY last_event_id DESC").fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def keep_account(user_id: str, actor: str, actor_role: str) -> tuple[int, dict]:
    if not _check_rate(_KEEP_RATE, actor, KEEP_RATE_MAX):
        return 429, {"error": "rate_limited", "message": "Too many keep requests. Please wait."}
    if not config.USER_ID_PATTERN.match(user_id):
        return 400, {"error": "invalid_user_id", "message": "Invalid user_id."}
    if not consent.user_exists(user_id):
        return 404, {"error": "user_not_found", "message": "User not found."}

    now_iso = clock.now_iso()
    today_prefix = now_iso[:10]
    sim_flag = _is_simulated()

    with audit.get_lock():
        conn = db.get_connection()
        try:
            existing_today = conn.execute(
                "SELECT id, ts FROM retention_keep_events WHERE user_id = ? AND substr(ts, 1, 10) = ? ORDER BY id DESC LIMIT 1",
                (user_id, today_prefix),
            ).fetchone()
            if existing_today is not None:
                return 200, {"user_id": user_id, "changed": False, "ts": existing_today["ts"]}

            conn.execute("BEGIN IMMEDIATE")
            au = audit.append(
                actor=actor,
                actor_role=actor_role,
                event_type="retention_kept",
                subject_user_id=user_id,
                payload={"ts": now_iso},
                simulated=sim_flag,
                conn=conn,
            )
            conn.execute(
                "INSERT INTO retention_keep_events (user_id, ts, actor, audit_seq) VALUES (?, ?, ?, ?)",
                (user_id, now_iso, actor, au),
            )
            active = conn.execute(
                f"SELECT * FROM retention_schedules WHERE user_id = ? AND status IN ({','.join('?' * len(ACTIVE_STATUSES))})",
                (user_id, *ACTIVE_STATUSES),
            ).fetchone()
            if active is not None:
                conn.execute(
                    "UPDATE retention_schedules SET status = 'cancelled', updated_at = ? WHERE id = ?",
                    (now_iso, active["id"]),
                )
                _insert_ret_event(conn, active["id"], user_id, "cancelled", {"reason": "customer_kept"}, now_iso, au)
                notifications.enqueue_in_tx(
                    conn=conn,
                    user_id=user_id,
                    schedule_id=active["id"],
                    kind="retention_cancelled",
                    contact_masked=json.loads(active["contact_masked"]),
                    created_at=now_iso,
                    audit_seq=au,
                    reason="customer_kept",
                )
            conn.commit()
        except Exception:
            if conn.in_transaction:
                conn.rollback()
            raise
        finally:
            conn.close()

    return 200, {"user_id": user_id, "changed": True, "ts": now_iso}


def retry_schedule(schedule_id: int, actor: str, actor_role: str) -> tuple[int, dict]:
    now_iso = clock.now_iso()
    sim_flag = _is_simulated()
    with audit.get_lock():
        conn = db.get_connection()
        try:
            sc = conn.execute("SELECT * FROM retention_schedules WHERE id = ?", (schedule_id,)).fetchone()
            if sc is None:
                return 404, {"error": "schedule_not_found", "message": "Schedule not found."}
            if sc["status"] != "needs_attention":
                return 409, {"error": "invalid_status", "message": "Only 'needs_attention' schedules can be retried."}
            conn.execute("BEGIN IMMEDIATE")
            au = audit.append(
                actor=actor,
                actor_role=actor_role,
                event_type="retention_retry_requested",
                subject_user_id=sc["user_id"],
                payload={"schedule_id": schedule_id},
                simulated=sim_flag,
                conn=conn,
            )
            conn.execute(
                "UPDATE retention_schedules SET status = 'retry', attempts = 0, next_attempt_at = NULL, updated_at = ? WHERE id = ?",
                (now_iso, schedule_id),
            )
            _insert_ret_event(conn, schedule_id, sc["user_id"], "retried_by_dpo", {}, now_iso, au)
            conn.commit()
        except Exception:
            if conn.in_transaction:
                conn.rollback()
            raise
        finally:
            conn.close()
    return 200, get_schedule_detail(schedule_id)


def list_schedules(status: str | None = None, user_id: str | None = None, limit: int = 100) -> list[dict]:
    limit = max(1, min(limit, 200))
    clauses = []
    params: list[object] = []
    if status:
        clauses.append("status = ?")
        params.append(status)
    if user_id:
        clauses.append("user_id = ?")
        params.append(user_id)
    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    params.append(limit)

    conn = db.get_connection()
    try:
        rows = conn.execute(
            f"SELECT * FROM retention_schedules {where_sql} ORDER BY id DESC LIMIT ?",
            tuple(params),
        ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["contact_masked"] = json.loads(d["contact_masked"])
            out.append(d)
        return out
    finally:
        conn.close()


def get_schedule_detail(schedule_id: int) -> dict | None:
    conn = db.get_connection()
    try:
        sc = conn.execute("SELECT * FROM retention_schedules WHERE id = ?", (schedule_id,)).fetchone()
        if sc is None:
            return None
        ev_rows = conn.execute(
            "SELECT * FROM retention_events WHERE schedule_id = ? ORDER BY id ASC",
            (schedule_id,),
        ).fetchall()
    finally:
        conn.close()

    d = dict(sc)
    d["contact_masked"] = json.loads(d["contact_masked"])
    events = []
    for e in ev_rows:
        ed = dict(e)
        ed["detail"] = json.loads(ed["detail"])
        ed["simulated"] = bool(ed["simulated"])
        events.append(ed)
    d["events"] = events
    return d


def get_me(user_id: str) -> tuple[int, dict]:
    code, prev = preview_user(user_id)
    if code != 200:
        return code, prev

    conn = db.get_connection()
    try:
        pol = get_current_policy(conn)
        active = conn.execute(
            f"SELECT * FROM retention_schedules WHERE user_id = ? AND status IN ({','.join('?' * len(ACTIVE_STATUSES))})",
            (user_id, *ACTIVE_STATUSES),
        ).fetchone()
    finally:
        conn.close()

    notices = notifications.list_outbox(user_id=user_id, limit=20)
    return 200, {
        "user_id": user_id,
        "policy_summary": {
            "inactivity_days": pol["inactivity_days"] if pol else 180,
            "notice_days": pol["notice_days"] if pol else 7,
            "action_mode": pol["action_mode"] if pol else "anonymise",
        },
        "last_activity_at": prev["last_activity_at"][:10],
        "expires_at": prev["expires_at"][:10],
        "schedule_status": active["status"] if active else None,
        "execute_at": active["execute_at"][:10] if active else None,
        "held": prev["held"],
        "hold_message": "Your account is currently paused from automatic deletion." if prev["held"] else None,
        "notices": notices,
    }


def get_summary(scheduler_status: dict) -> dict:
    conn = db.get_connection()
    try:
        pol = get_current_policy(conn)
        counts_rows = conn.execute(
            "SELECT status, COUNT(*) AS c FROM retention_schedules GROUP BY status"
        ).fetchall()
        counts = {r["status"]: r["c"] for r in counts_rows}
        next_due = [
            dict(r)
            for r in conn.execute(
                "SELECT id, user_id, status, execute_at, mode FROM retention_schedules WHERE status IN ('notified', 'retry') ORDER BY execute_at ASC LIMIT 10"
            ).fetchall()
        ]
        notices_queued = conn.execute("SELECT COUNT(*) AS c FROM notifications_outbox").fetchone()["c"]
    finally:
        conn.close()

    return {
        "counts_by_status": counts,
        "next_due": next_due,
        "notices_queued": notices_queued,
        "executed": counts.get("executed", 0),
        "needs_attention": counts.get("needs_attention", 0),
        "scheduler": scheduler_status,
        "clock": clock.get_status(),
        "policy": pol,
    }
