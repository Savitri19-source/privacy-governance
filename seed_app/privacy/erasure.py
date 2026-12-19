"""On-demand erasure/anonymisation planner, atomic executor, and certificate issuer."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os
import re
import sqlite3
import tempfile
import threading
import time

from . import audit, auth, clock, config, consent, db, discovery, guidance, identity, policy, verify

_FILE_LOCK = threading.Lock()
_RATE_LOCK = threading.Lock()
_PLAN_RATE: dict[str, list[float]] = {}
PLAN_RATE_MAX = 5
PLAN_RATE_WINDOW = 60
PLAN_TTL_MINUTES = 15


class _InjectedFault(Exception):
    pass


@dataclass(frozen=True)
class RetentionAuthorisation:
    """Internal-only authorisation token for scheduled retention executions."""
    schedule_id: int


def _validate_retention_authorisation(auth_obj: RetentionAuthorisation, user_id: str) -> tuple[bool, str]:
    if not isinstance(auth_obj, RetentionAuthorisation):
        return False, "invalid_authorisation"
    conn = db.get_connection()
    try:
        sched = conn.execute(
            "SELECT * FROM retention_schedules WHERE id = ?",
            (auth_obj.schedule_id,),
        ).fetchone()
        if sched is None:
            return False, "schedule_not_found"
        if sched["user_id"] != user_id:
            return False, "schedule_user_mismatch"
        if sched["status"] != "executing":
            return False, "schedule_not_executing"
        if not sched["notice_sent_at"]:
            return False, "notice_not_recorded"
        if clock.now() < _parse_iso(sched["execute_at"]):
            return False, "notice_period_not_elapsed"
        hold = conn.execute(
            "SELECT action FROM retention_hold_current WHERE user_id = ?",
            (user_id,),
        ).fetchone()
        if hold is not None and hold["action"] == "place":
            return False, "schedule_held"
        return True, "ok"
    finally:
        conn.close()


def _check_rate_limit(actor: str) -> bool:
    now_mono = time.monotonic()
    cutoff = now_mono - PLAN_RATE_WINDOW
    with _RATE_LOCK:
        recent = [t for t in _PLAN_RATE.get(actor, []) if t > cutoff]
        if len(recent) >= PLAN_RATE_MAX:
            _PLAN_RATE[actor] = recent
            return False
        recent.append(now_mono)
        _PLAN_RATE[actor] = recent
        return True


def clear_rate_limits() -> None:
    with _RATE_LOCK:
        _PLAN_RATE.clear()


def _parse_iso(ts: str) -> datetime:
    if ts.endswith("Z"):
        ts = ts[:-1] + "+00:00"
    dt = datetime.fromisoformat(ts)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _canon_json(obj: object) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _check_fault(tag: str) -> None:
    if os.environ.get("PG_TEST_MODE") == "1" and os.environ.get("PG_TEST_FAULT") == tag:
        raise _InjectedFault(tag)


def _audit_rejected(plan_id: int | None, actor: str, actor_role: str, user_id: str | None, reason: str) -> None:
    audit.append(
        actor=actor,
        actor_role=actor_role,
        event_type="erasure_rejected",
        subject_user_id=user_id,
        payload={"plan_id": plan_id, "reason": reason},
        simulated=(clock.get_offset_seconds() != 0),
    )


def _get_table_counts() -> dict[str, int]:
    conn = verify._open_shop_readonly()
    try:
        return {
            tbl: conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0]
            for tbl in ("users", "orders", "tickets", "marketing_list")
        }
    finally:
        conn.close()


def _compute_before_after_counts(current_counts: dict[str, int], items: list[dict]) -> dict[str, dict[str, int]]:
    deleted_by_tbl: dict[str, int] = {}
    for it in items:
        if it["layer"] == "sqlite" and it["category"] == "deleted":
            deleted_by_tbl[it["location"]] = deleted_by_tbl.get(it["location"], 0) + 1
    out = {}
    for tbl, before_cnt in current_counts.items():
        del_cnt = deleted_by_tbl.get(tbl, 0)
        out[tbl] = {"before": before_cnt, "after": max(0, before_cnt - del_cnt)}
    return out


def plan(
    user_id: str,
    mode: str,
    actor: str,
    actor_role: str,
    trigger: str = "on_demand",
) -> tuple[int, dict]:
    """Create a dry-run erasure/anonymisation plan without modifying any data."""
    if not config.USER_ID_PATTERN.match(user_id):
        return 400, {"error": "invalid_user_id", "message": "Invalid user_id."}
    if mode not in ("erase", "anonymise"):
        return 400, {"error": "invalid_mode", "message": "Mode must be 'erase' or 'anonymise'."}
    if trigger not in ("on_demand", "retention"):
        return 400, {"error": "invalid_trigger", "message": "Invalid trigger."}

    if not _check_rate_limit(actor):
        return 429, {"error": "rate_limited", "message": "Too many erasure plan requests. Please wait."}

    conn = db.get_connection()
    try:
        sup = conn.execute("SELECT 1 FROM suppression_list WHERE user_id = ?", (user_id,)).fetchone()
        if sup is not None:
            return 409, {"error": "already_erased", "message": "User data has already been erased."}
        acct = conn.execute(
            "SELECT id, username, disabled FROM accounts WHERE user_id = ? AND role = 'customer'",
            (user_id,),
        ).fetchone()
    finally:
        conn.close()

    disc_code, disc_res = discovery.run_discovery(user_id, actor, actor_role, bypass_rate_limit=True)
    if disc_code != 200:
        return disc_code, disc_res

    discovery_run_id = disc_res["run"]["id"]
    items: list[dict] = []
    for f in disc_res["findings"]:
        decision = policy.classify_finding(f, mode, user_id)
        items.append(
            {
                "layer": f["layer"],
                "location": f["location"],
                "locator": f["locator"],
                "category": decision["category"],
                "fields": decision["fields"],
                "reason": decision["reason"],
                "purpose": f.get("purposes", []),
                "content_fingerprint": f["content_fingerprint"],
                "masked_sample": f["masked_sample"],
            }
        )

    if acct is not None:
        items.append(
            {
                "layer": "governance",
                "location": "accounts",
                "locator": {"table": "accounts", "pk": {"id": acct["id"]}},
                "category": "inaccessible",
                "fields": ["pw_salt", "pw_hash", "disabled", "sessions"],
                "reason": policy.GOVERNANCE_ACCOUNT_REASON,
                "purpose": ["account_management"],
                "content_fingerprint": "",
                "masked_sample": f"username={acct['username']}",
            }
        )

    items.append(
        {
            "layer": "governance",
            "location": "governance.db",
            "locator": {
                "tables": [
                    "consent_events",
                    "audit_log",
                    "discovery_runs",
                    "discovery_findings",
                    "erasure_plans",
                    "erasure_runs",
                    "erasure_certificates",
                ]
            },
            "category": "retained",
            "fields": ["user_id", "masked_sample"],
            "reason": policy.GOVERNANCE_RETAINED_REASON,
            "purpose": ["service_operations"],
            "content_fingerprint": "",
            "masked_sample": f"user_id={user_id}",
        }
    )

    summary = {"deleted": 0, "anonymised": 0, "retained": 0, "inaccessible": 0, "review": 0}
    for it in items:
        summary[it["category"]] = summary.get(it["category"], 0) + 1

    plan_hash = hashlib.sha256(_canon_json(items).encode("utf-8")).hexdigest()
    now_dt = clock.now()
    created_at = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    expires_at = (now_dt + timedelta(minutes=PLAN_TTL_MINUTES)).strftime("%Y-%m-%dT%H:%M:%SZ")

    with audit.get_lock():
        conn = db.get_connection()
        try:
            conn.execute("PRAGMA defer_foreign_keys=ON")
            conn.execute("BEGIN IMMEDIATE")

            p_seq_row = conn.execute("SELECT seq FROM sqlite_sequence WHERE name = 'erasure_plans'").fetchone()
            p_max_row = conn.execute("SELECT MAX(id) AS m FROM erasure_plans").fetchone()
            next_plan_id = (
                max(
                    p_seq_row["seq"] if p_seq_row is not None else 0,
                    p_max_row["m"] if p_max_row is not None and p_max_row["m"] is not None else 0,
                )
                + 1
            )

            au_seq_row = conn.execute("SELECT seq FROM sqlite_sequence WHERE name = 'audit_log'").fetchone()
            au_max_row = conn.execute("SELECT MAX(seq) AS m FROM audit_log").fetchone()
            predicted_audit_seq = (
                max(
                    au_seq_row["seq"] if au_seq_row is not None else 0,
                    au_max_row["m"] if au_max_row is not None and au_max_row["m"] is not None else 0,
                )
                + 1
            )

            conn.execute(
                """
                INSERT INTO erasure_plans
                    (id, user_id, mode, trigger, requested_by, requested_role,
                     created_at, expires_at, discovery_run_id, plan_hash, summary, audit_seq)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    next_plan_id,
                    user_id,
                    mode,
                    trigger,
                    actor,
                    actor_role,
                    created_at,
                    expires_at,
                    discovery_run_id,
                    plan_hash,
                    _canon_json(summary),
                    predicted_audit_seq,
                ),
            )

            for it in items:
                conn.execute(
                    """
                    INSERT INTO erasure_plan_items
                        (plan_id, layer, location, locator, category, fields,
                         reason, purpose, content_fingerprint, masked_sample)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        next_plan_id,
                        it["layer"],
                        it["location"],
                        _canon_json(it["locator"]),
                        it["category"],
                        _canon_json(it["fields"]),
                        it["reason"],
                        _canon_json(it["purpose"]),
                        it["content_fingerprint"],
                        it["masked_sample"],
                    ),
                )

            audit_seq = audit.append(
                actor=actor,
                actor_role=actor_role,
                event_type="erasure_plan_created",
                subject_user_id=user_id,
                payload={
                    "plan_id": next_plan_id,
                    "mode": mode,
                    "trigger": trigger,
                    "discovery_run_id": discovery_run_id,
                    "summary": summary,
                    "plan_hash": plan_hash,
                },
                simulated=(clock.get_offset_seconds() != 0),
                conn=conn,
            )
            conn.commit()
        except Exception:
            if conn.in_transaction:
                conn.rollback()
            raise
        finally:
            conn.close()

    current_counts = _get_table_counts()
    before_after = _compute_before_after_counts(current_counts, items)
    review_items = [it for it in items if it["category"] == "review"]

    return 200, {
        "plan_id": next_plan_id,
        "user_id": user_id,
        "mode": mode,
        "trigger": trigger,
        "requested_by": actor,
        "requested_role": actor_role,
        "created_at": created_at,
        "expires_at": expires_at,
        "discovery_run_id": discovery_run_id,
        "plan_hash": plan_hash,
        "summary": summary,
        "items": items,
        "review_items": review_items,
        "before_after_counts": before_after,
        "audit_seq": audit_seq,
        "limitations": guidance.LIMITATIONS,
    }


def get_plan(plan_id: int) -> dict | None:
    """Fetch a stored erasure plan and its items."""
    conn = db.get_connection()
    try:
        p = conn.execute("SELECT * FROM erasure_plans WHERE id = ?", (plan_id,)).fetchone()
        if p is None:
            return None
        rows = conn.execute(
            "SELECT * FROM erasure_plan_items WHERE plan_id = ? ORDER BY id ASC", (plan_id,)
        ).fetchall()
    finally:
        conn.close()

    items = []
    for r in rows:
        items.append(
            {
                "id": r["id"],
                "layer": r["layer"],
                "location": r["location"],
                "locator": json.loads(r["locator"]),
                "category": r["category"],
                "fields": json.loads(r["fields"]),
                "reason": r["reason"],
                "purpose": json.loads(r["purpose"]),
                "content_fingerprint": r["content_fingerprint"],
                "masked_sample": r["masked_sample"],
            }
        )
    review_items = [it for it in items if it["category"] == "review"]
    current_counts = _get_table_counts()
    return {
        "plan_id": p["id"],
        "user_id": p["user_id"],
        "mode": p["mode"],
        "trigger": p["trigger"],
        "requested_by": p["requested_by"],
        "requested_role": p["requested_role"],
        "created_at": p["created_at"],
        "expires_at": p["expires_at"],
        "discovery_run_id": p["discovery_run_id"],
        "plan_hash": p["plan_hash"],
        "summary": json.loads(p["summary"]),
        "items": items,
        "review_items": review_items,
        "before_after_counts": _compute_before_after_counts(current_counts, items),
        "audit_seq": p["audit_seq"],
        "limitations": guidance.LIMITATIONS,
    }


def _replace_substrings(text: str, profile: identity.IdentityProfile, replace_name_addr: bool = False) -> str:
    out = text
    if profile.phone10:
        for raw, norm, span in sorted(identity.extract_phones(out), key=lambda x: x[2][0], reverse=True):
            if norm == profile.phone10:
                out = out[: span[0]] + "[ERASED]" + out[span[1] :]
    if profile.email:
        out = re.sub(re.escape(profile.email), "[ERASED]", out, flags=re.IGNORECASE)
    if replace_name_addr:
        if profile.address:
            out = re.sub(re.escape(profile.address), "[ERASED]", out, flags=re.IGNORECASE)
        if profile.name:
            out = re.sub(re.escape(profile.name), "[ERASED]", out, flags=re.IGNORECASE)
    return out


def _transform_app_log_line(line: str, profile: identity.IdentityProfile) -> str:
    user_match = re.search(r"\buser=(user_\d{3,6})\b", line)
    is_subject_line = user_match is None or user_match.group(1) == profile.user_id
    out = _replace_substrings(line, profile, replace_name_addr=is_subject_line)
    if is_subject_line and "ticket_opened" in out:
        out = re.sub(r'msg="[^"]*"', 'msg="[ERASED]"', out)
    return out


def _transform_json_value(obj: object, profile: identity.IdentityProfile) -> object:
    if isinstance(obj, dict):
        return {k: _transform_json_value(v, profile) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_transform_json_value(v, profile) for v in obj]
    if isinstance(obj, str):
        return _replace_substrings(obj, profile, replace_name_addr=False)
    return obj


def _record_belongs_to_subject(rec: object, subject_user_id: str) -> bool:
    if not isinstance(rec, dict):
        return False
    for key in ("user_id", "user", "id"):
        if key in rec:
            return rec[key] == subject_user_id
    return False


def _apply_file_step(
    rel_path: str,
    file_items: list[dict],
    profile: identity.IdentityProfile,
) -> int:
    seed_dir = os.path.realpath(config.get_seed_app_dir())
    real_path = os.path.realpath(os.path.join(seed_dir, rel_path))
    roots = [os.path.realpath(r) for r in config.get_discovery_roots()]
    if not any(os.path.commonpath([root, real_path]) == root for root in roots):
        raise ValueError(f"path outside discovery roots: {rel_path}")

    for attempt in range(2):
        st_before = os.stat(real_path)
        affected = 0

        if rel_path.endswith(".json"):
            with open(real_path, "r", encoding="utf-8") as jf:
                data = json.load(jf)

            if isinstance(data, dict):
                for item in file_items:
                    loc = item["locator"]
                    k = loc.get("key")
                    if k in data and item["category"] == "deleted":
                        del data[k]
                        affected += 1
                    elif k in data and item["category"] == "anonymised":
                        data[k] = _transform_json_value(data[k], profile)
                        affected += 1
            elif isinstance(data, list):
                for item in file_items:
                    loc = item["locator"]
                    idx = loc.get("index")
                    if not isinstance(idx, int) or idx < 0 or idx >= len(data):
                        continue
                    rec = data[idx]
                    if isinstance(rec, dict):
                        if any(k in rec for k in ("user_id", "user", "id")) and not _record_belongs_to_subject(
                            rec, profile.user_id
                        ):
                            data[idx] = _transform_json_value(rec, profile)
                        else:
                            fields = item["fields"]
                            for f in fields:
                                if f in rec:
                                    rec[f] = "Erased user" if (f == "name" and "backups/" in rel_path) else None
                        affected += 1
                    else:
                        data[idx] = _transform_json_value(rec, profile)
                        affected += 1

            out_text = json.dumps(data, indent=1)
            json.loads(out_text)  # verify valid JSON before write
        else:
            with open(real_path, "r", encoding="utf-8", errors="replace") as tf:
                lines = tf.read().splitlines()
            orig_count = len(lines)
            target_lines = {
                it["locator"].get("line")
                for it in file_items
                if isinstance(it["locator"].get("line"), int)
            }
            for ln in target_lines:
                if 1 <= ln <= len(lines):
                    lines[ln - 1] = _transform_app_log_line(lines[ln - 1], profile)
                    affected += 1
            if len(lines) != orig_count:
                raise ValueError("log line count changed")
            out_text = ("\n".join(lines) + "\n") if lines else ""

        dir_name = os.path.dirname(real_path)
        fd, tmp_path = tempfile.mkstemp(prefix=".pg_tmp_", dir=dir_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="") as tfh:
                tfh.write(out_text)
                tfh.flush()
                os.fsync(tfh.fileno())
            if rel_path.endswith(".json"):
                with open(tmp_path, "r", encoding="utf-8") as chk:
                    json.load(chk)
            else:
                with open(tmp_path, "r", encoding="utf-8") as chk:
                    if len(chk.read().splitlines()) != orig_count:
                        raise ValueError("verified log line count mismatch")

            st_check = os.stat(real_path)
            if (st_check.st_size, st_check.st_mtime_ns) != (st_before.st_size, st_before.st_mtime_ns):
                os.remove(tmp_path)
                if attempt == 0:
                    continue
                raise RuntimeError("file modified concurrently during erasure step")

            os.replace(tmp_path, real_path)
            return affected
        except Exception:
            if os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
            raise

    return 0


def _mark_run_partial(run_id: int, actor: str, actor_role: str, user_id: str, reason: str) -> None:
    now_iso = clock.now_iso()
    conn = db.get_connection()
    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            "UPDATE erasure_runs SET status = 'partial', finished_at = ? WHERE id = ? AND status = 'running'",
            (now_iso, run_id),
        )
        conn.commit()
    except Exception:
        if conn.in_transaction:
            conn.rollback()
    finally:
        conn.close()
    audit.append(
        actor=actor,
        actor_role=actor_role,
        event_type="erasure_partial",
        subject_user_id=user_id,
        payload={"run_id": run_id, "reason": reason},
        simulated=(clock.get_offset_seconds() != 0),
    )


def execute(
    plan_id: int,
    actor: str,
    actor_role: str,
    caller_user_id: str | None,
    confirm: str = "",
    password: str = "",
    authorisation: RetentionAuthorisation | None = None,
) -> tuple[int, dict]:
    """Execute or resume an erasure plan atomically (files first, SQLite last)."""
    plan_obj = get_plan(plan_id)
    if plan_obj is None:
        _audit_rejected(plan_id, actor, actor_role, None, "plan_not_found")
        return 404, {"error": "plan_not_found", "message": "Erasure plan not found."}

    user_id = plan_obj["user_id"]
    if authorisation is not None:
        if actor != "system:retention" or actor_role != "system" or plan_obj["trigger"] != "retention":
            _audit_rejected(plan_id, actor, actor_role, user_id, "invalid_retention_actor")
            return 403, {"error": "forbidden", "message": "Forbidden."}
        ok, auth_reason = _validate_retention_authorisation(authorisation, user_id)
        if not ok:
            _audit_rejected(plan_id, actor, actor_role, user_id, auth_reason)
            return 403, {"error": auth_reason, "message": "Retention authorisation rejected."}
    else:
        if actor_role == "customer":
            if caller_user_id != user_id:
                _audit_rejected(plan_id, actor, actor_role, user_id, "forbidden")
                return 403, {"error": "forbidden", "message": "Forbidden."}
        elif actor_role not in ("dpo", "admin"):
            _audit_rejected(plan_id, actor, actor_role, user_id, "forbidden")
            return 403, {"error": "forbidden", "message": "Forbidden."}

        if confirm != f"ERASE {user_id}":
            _audit_rejected(plan_id, actor, actor_role, user_id, "invalid_confirmation")
            return 400, {
                "error": "invalid_confirmation",
                "message": f"Confirmation phrase must be exactly 'ERASE {user_id}'.",
            }

        if not auth.verify_password(actor, password):
            _audit_rejected(plan_id, actor, actor_role, user_id, "invalid_password")
            return 403, {"error": "invalid_password", "message": "Password re-verification failed."}

    if clock.now() > _parse_iso(plan_obj["expires_at"]):
        _audit_rejected(plan_id, actor, actor_role, user_id, "plan_expired")
        return 409, {"error": "plan_expired", "message": "Plan has expired. Please create a new plan."}

    conn = db.get_connection()
    try:
        existing_run = conn.execute("SELECT * FROM erasure_runs WHERE plan_id = ?", (plan_id,)).fetchone()
        sup = conn.execute("SELECT 1 FROM suppression_list WHERE user_id = ?", (user_id,)).fetchone()
        other_running = conn.execute(
            "SELECT id FROM erasure_runs WHERE user_id = ? AND status = 'running' AND plan_id != ?",
            (user_id, plan_id),
        ).fetchone()
    finally:
        conn.close()

    is_resume = False
    if existing_run is not None:
        if existing_run["status"] in ("completed", "completed_with_exceptions"):
            _audit_rejected(plan_id, actor, actor_role, user_id, "already_executed")
            return 409, {"error": "already_executed", "message": "This plan has already been executed."}
        if existing_run["status"] == "running":
            _audit_rejected(plan_id, actor, actor_role, user_id, "already_running")
            return 409, {"error": "already_running", "message": "An erasure run for this plan is already running."}
        if existing_run["status"] == "partial":
            is_resume = True
    else:
        if sup is not None:
            _audit_rejected(plan_id, actor, actor_role, user_id, "already_erased")
            return 409, {"error": "already_erased", "message": "User data has already been erased."}
        if other_running is not None:
            _audit_rejected(plan_id, actor, actor_role, user_id, "concurrent_run")
            return 409, {"error": "concurrent_run", "message": "Another erasure run is in progress for this user."}

    done_item_ids: set[int] = set()
    if is_resume:
        conn = db.get_connection()
        try:
            step_rows = conn.execute(
                "SELECT item_id, status FROM erasure_steps WHERE run_id = ?",
                (existing_run["id"],),
            ).fetchall()
            done_item_ids = {r["item_id"] for r in step_rows if r["status"] in ("done", "skipped")}
        finally:
            conn.close()

    # Freshness / fingerprint check for all not-yet-done items
    disc_code, disc_res = discovery.run_discovery(user_id, actor, actor_role, bypass_rate_limit=True)
    if disc_code != 200:
        return disc_code, disc_res

    current_fps: dict[tuple[str, str, str], str] = {}
    for f in disc_res["findings"]:
        key = (f["layer"], f["location"], _canon_json(f["locator"]))
        current_fps[key] = f["content_fingerprint"]

    for it in plan_obj["items"]:
        if it["id"] in done_item_ids:
            continue
        if not it["content_fingerprint"]:
            continue
        key = (it["layer"], it["location"], _canon_json(it["locator"]))
        if current_fps.get(key) != it["content_fingerprint"]:
            _audit_rejected(plan_id, actor, actor_role, user_id, "plan_stale")
            return 409, {
                "error": "plan_stale",
                "message": "Target data has changed since the plan was created. Please create a new plan.",
            }

    # Capture in-memory raw identity profile before modifying anything
    shop_ro = verify._open_shop_readonly()
    try:
        profile = identity.build_profile(user_id, shop_ro)
    finally:
        shop_ro.close()
    if profile is None:
        return 404, {"error": "user_not_found", "message": "User not found."}

    hmac_key = audit._get_hmac_key()
    digests_to_store: list[tuple[str, str]] = []
    digests_by_kind: dict[str, set[str]] = {"phone": set(), "email": set()}
    if profile.phone10:
        d = hmac.new(hmac_key, profile.phone10.encode("utf-8"), hashlib.sha256).hexdigest()
        digests_to_store.append(("phone", d))
        digests_by_kind["phone"].add(d)
    if profile.email:
        d = hmac.new(hmac_key, profile.email.encode("utf-8"), hashlib.sha256).hexdigest()
        digests_to_store.append(("email", d))
        digests_by_kind["email"].add(d)

    now_iso = clock.now_iso()
    if not is_resume:
        before_collateral = verify.compute_collateral_baseline(plan_obj["items"])
        current_counts = _get_table_counts()
        ba = _compute_before_after_counts(current_counts, plan_obj["items"])
        expected_counts = {tbl: vals["after"] for tbl, vals in ba.items()}
        collateral_init = _canon_json({"before": before_collateral, "expected_counts": expected_counts})

        with audit.get_lock():
            conn = db.get_connection()
            try:
                conn.execute("BEGIN IMMEDIATE")
                r_seq = conn.execute("SELECT seq FROM sqlite_sequence WHERE name = 'erasure_runs'").fetchone()
                r_max = conn.execute("SELECT MAX(id) AS m FROM erasure_runs").fetchone()
                run_id = max(r_seq["seq"] if r_seq else 0, r_max["m"] if r_max and r_max["m"] else 0) + 1
                conn.execute(
                    """
                    INSERT INTO erasure_runs
                        (id, plan_id, user_id, started_at, status, executed_by, executed_role, collateral_check)
                    VALUES (?, ?, ?, ?, 'running', ?, ?, ?)
                    """,
                    (run_id, plan_id, user_id, now_iso, actor, actor_role, collateral_init),
                )
                for kind, dig in digests_to_store:
                    conn.execute(
                        "INSERT INTO identifier_digests (run_id, kind, digest) VALUES (?, ?, ?)",
                        (run_id, kind, dig),
                    )
                audit.append(
                    actor=actor,
                    actor_role=actor_role,
                    event_type="erasure_started",
                    subject_user_id=user_id,
                    payload={"run_id": run_id, "plan_id": plan_id, "mode": plan_obj["mode"]},
                    simulated=(clock.get_offset_seconds() != 0),
                    conn=conn,
                )
                conn.commit()
            except Exception:
                if conn.in_transaction:
                    conn.rollback()
                raise
            finally:
                conn.close()
    else:
        run_id = existing_run["id"]
        saved_col = json.loads(existing_run["collateral_check"])
        before_collateral = saved_col["before"]
        expected_counts = saved_col["expected_counts"]
        conn = db.get_connection()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("UPDATE erasure_runs SET status = 'running' WHERE id = ?", (run_id,))
            audit.append(
                actor=actor,
                actor_role=actor_role,
                event_type="erasure_started",
                subject_user_id=user_id,
                payload={"run_id": run_id, "plan_id": plan_id, "resumed": True},
                simulated=(clock.get_offset_seconds() != 0),
                conn=conn,
            )
            conn.commit()
        except Exception:
            if conn.in_transaction:
                conn.rollback()
            raise
        finally:
            conn.close()

    # Step (c): Files first
    file_groups: dict[str, list[dict]] = {}
    skipped_items: list[dict] = []
    for it in plan_obj["items"]:
        if it["id"] in done_item_ids:
            continue
        if it["category"] in ("retained", "review"):
            skipped_items.append(it)
        elif it["layer"] == "file":
            file_groups.setdefault(it["location"], []).append(it)

    # Record skipped items (retained / review)
    if skipped_items:
        conn = db.get_connection()
        try:
            conn.execute("BEGIN IMMEDIATE")
            for it in skipped_items:
                detail = "retained by policy" if it["category"] == "retained" else "needs human review"
                conn.execute(
                    """
                    INSERT INTO erasure_steps (run_id, item_id, status, detail, records_affected, ts)
                    VALUES (?, ?, 'skipped', ?, 0, ?)
                    """,
                    (run_id, it["id"], detail, clock.now_iso()),
                )
            conn.commit()
        except Exception:
            if conn.in_transaction:
                conn.rollback()
            raise
        finally:
            conn.close()

    file_step_num = 0
    try:
        with _FILE_LOCK:
            for rel_path in sorted(file_groups.keys()):
                f_items = file_groups[rel_path]
                file_step_num += 1
                affected = _apply_file_step(rel_path, f_items, profile)
                conn = db.get_connection()
                try:
                    conn.execute("BEGIN IMMEDIATE")
                    for it in f_items:
                        conn.execute(
                            """
                            INSERT INTO erasure_steps (run_id, item_id, status, detail, records_affected, ts)
                            VALUES (?, ?, 'done', ?, ?, ?)
                            """,
                            (run_id, it["id"], f"updated {rel_path}", affected, clock.now_iso()),
                        )
                    conn.commit()
                except Exception:
                    if conn.in_transaction:
                        conn.rollback()
                    raise
                finally:
                    conn.close()
                _check_fault(f"after_file_step:{file_step_num}")
    except _InjectedFault as fault:
        _mark_run_partial(run_id, actor, actor_role, user_id, str(fault))
        return 500, {"error": "erasure_interrupted", "run_id": run_id, "status": "partial"}
    except Exception as exc:
        _mark_run_partial(run_id, actor, actor_role, user_id, f"file_step_error:{type(exc).__name__}")
        return 500, {"error": "erasure_failed", "run_id": run_id, "status": "partial"}

    # Step (d) & (e): SQLite + governance in ONE atomic transaction
    sql_items = [
        it
        for it in plan_obj["items"]
        if it["id"] not in done_item_ids and it["layer"] == "sqlite" and it["category"] in ("deleted", "anonymised")
    ]
    gov_acct_items = [
        it
        for it in plan_obj["items"]
        if it["id"] not in done_item_ids and it["layer"] == "governance" and it["category"] == "inaccessible"
    ]

    shop_path = os.path.realpath(config.get_shop_db_path())
    gov_path = os.path.realpath(config.get_governance_db_path())
    mode = plan_obj["mode"]

    try:
        with audit.get_lock():
            conn = sqlite3.connect(shop_path, timeout=30.0, isolation_level=None)
            conn.row_factory = sqlite3.Row
            try:
                conn.execute("PRAGMA foreign_keys=ON")
                conn.execute("ATTACH DATABASE ? AS gov", (gov_path,))
                conn.execute("PRAGMA defer_foreign_keys=ON")
                conn.execute("BEGIN IMMEDIATE")

                ts_now = clock.now_iso()
                for it in sql_items:
                    tbl = it["location"]
                    pk = it["locator"].get("pk", {})
                    if "rowid" in pk:
                        where_sql = "rowid = ?"
                        where_params = (pk["rowid"],)
                    else:
                        where_sql = " AND ".join(f"{k} = ?" for k in pk)
                        where_params = tuple(pk.values())

                    if it["category"] == "deleted":
                        cur = conn.execute(f"DELETE FROM {tbl} WHERE {where_sql}", where_params)
                        rec_aff = cur.rowcount
                    elif tbl == "users":
                        cur = conn.execute(
                            f"""
                            UPDATE users
                            SET name = 'Erased user', email = NULL, phone = NULL,
                                dob = NULL, city = NULL, pincode = NULL, address = NULL
                            WHERE {where_sql}
                            """,
                            where_params,
                        )
                        rec_aff = cur.rowcount
                    elif tbl == "tickets" and it["reason"].startswith("Support ticket message"):
                        cur = conn.execute(
                            f"UPDATE tickets SET message = '[redacted]' WHERE {where_sql}",
                            where_params,
                        )
                        rec_aff = cur.rowcount
                    elif it["reason"] == policy.FOREIGN_RECORD_REASON:
                        row = conn.execute(f"SELECT * FROM {tbl} WHERE {where_sql}", where_params).fetchone()
                        rec_aff = 0
                        if row is not None:
                            updates = {}
                            for f_col in it["fields"]:
                                val = row[f_col]
                                if isinstance(val, str) and val:
                                    new_val = _replace_substrings(val, profile, replace_name_addr=False)
                                    if new_val != val:
                                        updates[f_col] = new_val
                            if updates:
                                set_sql = ", ".join(f"{k} = ?" for k in updates)
                                cur = conn.execute(
                                    f"UPDATE {tbl} SET {set_sql} WHERE {where_sql}",
                                    tuple(updates.values()) + where_params,
                                )
                                rec_aff = cur.rowcount
                    else:
                        set_sql = ", ".join(f"{f} = NULL" for f in it["fields"])
                        cur = conn.execute(
                            f"UPDATE {tbl} SET {set_sql} WHERE {where_sql}",
                            where_params,
                        )
                        rec_aff = cur.rowcount

                    conn.execute(
                        """
                        INSERT INTO gov.erasure_steps (run_id, item_id, status, detail, records_affected, ts)
                        VALUES (?, ?, 'done', ?, ?, ?)
                        """,
                        (run_id, it["id"], f"sqlite {tbl} {it['category']}", rec_aff, ts_now),
                    )

                # Withdraw all currently granted consent-based purposes
                granted_rows = conn.execute(
                    """
                    SELECT cc.purpose_id, cp.label, cp.description
                    FROM gov.consent_current cc
                    JOIN gov.consent_purposes cp ON cp.purpose_id = cc.purpose_id
                    WHERE cc.user_id = ? AND cc.status = 'granted' AND cp.consent_based = 1
                    """,
                    (user_id,),
                ).fetchall()
                policy_version = (
                    conn.execute("SELECT value FROM gov.settings WHERE key = 'consent_policy_version'").fetchone()[0]
                )
                for gr in granted_rows:
                    pid = gr["purpose_id"]
                    f_rows = conn.execute(
                        "SELECT layer, location, field, necessity FROM gov.field_registry WHERE purpose_id = ?",
                        (pid,),
                    ).fetchall()
                    p_hash = consent._purpose_text_hash(gr["label"], gr["description"], [dict(r) for r in f_rows])

                    ev_seq = conn.execute("SELECT seq FROM gov.sqlite_sequence WHERE name = 'consent_events'").fetchone()
                    ev_max = conn.execute("SELECT MAX(id) AS m FROM gov.consent_events").fetchone()
                    next_ev_id = max(ev_seq["seq"] if ev_seq else 0, ev_max["m"] if ev_max and ev_max["m"] else 0) + 1

                    au_seq = conn.execute("SELECT seq FROM gov.sqlite_sequence WHERE name = 'audit_log'").fetchone()
                    au_max = conn.execute("SELECT MAX(seq) AS m FROM gov.audit_log").fetchone()
                    pred_au_seq = max(au_seq["seq"] if au_seq else 0, au_max["m"] if au_max and au_max["m"] else 0) + 1

                    conn.execute(
                        """
                        INSERT INTO gov.consent_events
                            (id, user_id, purpose_id, action, ts, actor, actor_role, channel,
                             policy_version, purpose_text_hash, audit_seq)
                        VALUES (?, ?, ?, 'withdraw', ?, ?, ?, 'erasure', ?, ?, ?)
                        """,
                        (next_ev_id, user_id, pid, ts_now, actor, actor_role, policy_version, p_hash, pred_au_seq),
                    )
                    audit.append(
                        actor=actor,
                        actor_role=actor_role,
                        event_type="consent_withdrawn",
                        subject_user_id=user_id,
                        payload={
                            "purpose_id": pid,
                            "event_id": next_ev_id,
                            "policy_version": policy_version,
                            "purpose_text_hash": p_hash,
                            "channel": "erasure",
                            "run_id": run_id,
                        },
                        simulated=(clock.get_offset_seconds() != 0),
                        conn=conn,
                    )

                # Disable customer account and delete sessions
                acct_rows = conn.execute(
                    "SELECT id FROM gov.accounts WHERE user_id = ? AND role = 'customer'",
                    (user_id,),
                ).fetchall()
                for ar in acct_rows:
                    conn.execute("DELETE FROM gov.sessions WHERE account_id = ?", (ar["id"],))
                    conn.execute(
                        "UPDATE gov.accounts SET disabled = 1, pw_salt = ?, pw_hash = ? WHERE id = ?",
                        (os.urandom(config.SALT_BYTES), os.urandom(32), ar["id"]),
                    )
                for git in gov_acct_items:
                    conn.execute(
                        """
                        INSERT INTO gov.erasure_steps (run_id, item_id, status, detail, records_affected, ts)
                        VALUES (?, ?, 'done', 'account disabled and sessions deleted', ?, ?)
                        """,
                        (run_id, git["id"], len(acct_rows), ts_now),
                    )

                conn.execute(
                    "INSERT OR IGNORE INTO gov.suppression_list (user_id, erased_at, run_id) VALUES (?, ?, ?)",
                    (user_id, ts_now, run_id),
                )

                audit.append(
                    actor=actor,
                    actor_role=actor_role,
                    event_type="erasure_sql_committed",
                    subject_user_id=user_id,
                    payload={"run_id": run_id, "plan_id": plan_id, "sqlite_items": len(sql_items)},
                    simulated=(clock.get_offset_seconds() != 0),
                    conn=conn,
                )

                _check_fault("before_sql_commit")
                conn.commit()
            except Exception:
                if conn.in_transaction:
                    conn.rollback()
                raise
            finally:
                conn.close()
    except _InjectedFault as fault:
        _mark_run_partial(run_id, actor, actor_role, user_id, str(fault))
        return 500, {"error": "erasure_interrupted", "run_id": run_id, "status": "partial"}
    except Exception as exc:
        _mark_run_partial(run_id, actor, actor_role, user_id, f"sql_step_error:{type(exc).__name__}")
        return 500, {"error": "erasure_failed", "run_id": run_id, "status": "partial"}

    # Step (f): Verification
    ver_res = verify.run_verification(
        plan_items=plan_obj["items"],
        profile=profile,
        digests_by_kind=digests_by_kind,
        before_collateral=before_collateral,
        expected_counts=expected_counts,
        mode=mode,
    )

    has_review = len(plan_obj["review_items"]) > 0
    if not ver_res["passed"]:
        final_status = "partial"
    elif has_review:
        final_status = "completed_with_exceptions"
    else:
        final_status = "completed"

    finished_at = clock.now_iso()
    collateral_json = _canon_json(
        {
            "before": before_collateral,
            "after": ver_res["collateral"]["after"],
            "expected_counts": expected_counts,
            "passed": ver_res["collateral"]["passed"],
            "mismatches": ver_res["collateral"]["mismatches"],
        }
    )
    integrity_json = _canon_json(ver_res["integrity"])
    ver_summary_json = _canon_json(
        {
            "passed": ver_res["passed"],
            "integrity": ver_res["integrity"],
            "collateral": {
                "passed": ver_res["collateral"]["passed"],
                "mismatches": ver_res["collateral"]["mismatches"],
            },
            "residue": ver_res["residue"],
            "structural": ver_res["structural"],
        }
    )

    certificate_id = None
    with audit.get_lock():
        conn = db.get_connection()
        try:
            conn.execute("PRAGMA defer_foreign_keys=ON")
            conn.execute("BEGIN IMMEDIATE")

            if final_status in ("completed", "completed_with_exceptions"):
                c_seq = conn.execute("SELECT seq FROM sqlite_sequence WHERE name = 'erasure_certificates'").fetchone()
                c_max = conn.execute("SELECT MAX(id) AS m FROM erasure_certificates").fetchone()
                certificate_id = max(c_seq["seq"] if c_seq else 0, c_max["m"] if c_max and c_max["m"] else 0) + 1

                au_seq = conn.execute("SELECT seq FROM sqlite_sequence WHERE name = 'audit_log'").fetchone()
                au_max = conn.execute("SELECT MAX(seq) AS m FROM audit_log").fetchone()
                pred_au_seq = max(au_seq["seq"] if au_seq else 0, au_max["m"] if au_max and au_max["m"] else 0) + 1

                run_row = conn.execute("SELECT started_at FROM erasure_runs WHERE id = ?", (run_id,)).fetchone()
                started_at = run_row["started_at"]

                # Aggregate per-category tables for certificate
                cat_tables: dict[str, list[dict]] = {
                    "deleted": [],
                    "anonymised": [],
                    "retained": [],
                    "inaccessible": [],
                    "review": [],
                }
                grouped: dict[tuple[str, str, str, str], dict] = {}
                for it in plan_obj["items"]:
                    gk = (it["category"], it["layer"], it["location"], it["reason"])
                    if gk not in grouped:
                        grouped[gk] = {
                            "layer": it["layer"],
                            "location": it["location"],
                            "action": it["category"],
                            "records": 0,
                            "fields": it["fields"],
                            "reason": it["reason"],
                        }
                    grouped[gk]["records"] += 1
                for (cat, _, _, _), entry in sorted(grouped.items()):
                    cat_tables[cat].append(entry)

                audit_seq = audit.append(
                    actor=actor,
                    actor_role=actor_role,
                    event_type="erasure_certificate_issued",
                    subject_user_id=user_id,
                    payload={"certificate_id": certificate_id, "run_id": run_id, "status": final_status},
                    simulated=(clock.get_offset_seconds() != 0),
                    conn=conn,
                )
                au_row = conn.execute(
                    "SELECT entry_hash FROM audit_log WHERE seq = ?", (audit_seq,)
                ).fetchone()

                cert_body = {
                    "certificate_id": certificate_id,
                    "user_id": user_id,
                    "run_id": run_id,
                    "plan_id": plan_id,
                    "mode": mode,
                    "trigger": plan_obj["trigger"],
                    "requested_by": plan_obj["requested_by"],
                    "executed_by": actor,
                    "started_at": started_at,
                    "finished_at": finished_at,
                    "simulated_clock": clock.get_offset_seconds() != 0,
                    "categories": cat_tables,
                    "retained": cat_tables["retained"],
                    "inaccessible": cat_tables["inaccessible"],
                    "review_items": [
                        {
                            "layer": it["layer"],
                            "location": it["location"],
                            "locator": it["locator"],
                            "reason": it["reason"],
                            "note": "not erased: needs human review",
                        }
                        for it in plan_obj["review_items"]
                    ],
                    "verification": {
                        "passed": ver_res["passed"],
                        "integrity": ver_res["integrity"],
                        "collateral": ver_res["collateral"],
                        "residue": ver_res["residue"],
                        "structural": ver_res["structural"],
                    },
                    "audit_seq": audit_seq,
                    "audit_entry_hash": au_row["entry_hash"],
                    "audit_head_hash": au_row["entry_hash"],
                    "disclaimer": guidance.DISCLAIMER,
                    "limitations": guidance.LIMITATIONS,
                }
                body_json = _canon_json(cert_body)
                body_hash = hashlib.sha256(body_json.encode("utf-8")).hexdigest()
                signature = hmac.new(hmac_key, body_hash.encode("utf-8"), hashlib.sha256).hexdigest()

                conn.execute(
                    """
                    INSERT INTO erasure_certificates
                        (id, run_id, user_id, issued_at, body, body_hash, signature, audit_seq)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (certificate_id, run_id, user_id, finished_at, body_json, body_hash, signature, audit_seq),
                )

            conn.execute(
                """
                UPDATE erasure_runs
                SET status = ?, finished_at = ?, collateral_check = ?,
                    integrity_check = ?, verification = ?, certificate_id = ?
                WHERE id = ?
                """,
                (
                    final_status,
                    finished_at,
                    collateral_json,
                    integrity_json,
                    ver_summary_json,
                    certificate_id,
                    run_id,
                ),
            )
            conn.commit()
        except Exception:
            if conn.in_transaction:
                conn.rollback()
            raise
        finally:
            conn.close()

    return 200, get_run_detail(run_id)


def get_run_detail(run_id: int) -> dict | None:
    conn = db.get_connection()
    try:
        r = conn.execute("SELECT * FROM erasure_runs WHERE id = ?", (run_id,)).fetchone()
        if r is None:
            return None
        steps = conn.execute(
            "SELECT * FROM erasure_steps WHERE run_id = ? ORDER BY id ASC", (run_id,)
        ).fetchall()
    finally:
        conn.close()

    out = dict(r)
    for col in ("collateral_check", "integrity_check", "verification"):
        if out.get(col):
            try:
                out[col] = json.loads(out[col])
            except (ValueError, TypeError):
                pass
    out["steps"] = [dict(s) for s in steps]
    return out


def list_runs(user_id: str | None = None, limit: int = 50) -> list[dict]:
    limit = max(1, min(limit, 200))
    conn = db.get_connection()
    try:
        if user_id:
            rows = conn.execute(
                "SELECT * FROM erasure_runs WHERE user_id = ? ORDER BY id DESC LIMIT ?",
                (user_id, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM erasure_runs ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
    finally:
        conn.close()

    out = []
    for r in rows:
        d = dict(r)
        for col in ("collateral_check", "integrity_check", "verification"):
            if d.get(col):
                try:
                    d[col] = json.loads(d[col])
                except (ValueError, TypeError):
                    pass
        out.append(d)
    return out


def get_certificate(cert_id: int) -> dict | None:
    conn = db.get_connection()
    try:
        c = conn.execute("SELECT * FROM erasure_certificates WHERE id = ?", (cert_id,)).fetchone()
        if c is None:
            return None
    finally:
        conn.close()

    return {
        "id": c["id"],
        "run_id": c["run_id"],
        "user_id": c["user_id"],
        "issued_at": c["issued_at"],
        "body": json.loads(c["body"]),
        "body_hash": c["body_hash"],
        "signature": c["signature"],
        "audit_seq": c["audit_seq"],
    }


def verify_certificate(cert_id: int) -> dict | None:
    """Recompute body_hash, HMAC signature, audit chain validity, and digest residue scan."""
    conn = db.get_connection()
    try:
        c = conn.execute("SELECT * FROM erasure_certificates WHERE id = ?", (cert_id,)).fetchone()
        if c is None:
            return None
        au_row = conn.execute(
            "SELECT entry_hash FROM audit_log WHERE seq = ?", (c["audit_seq"],)
        ).fetchone()
        dig_rows = conn.execute(
            "SELECT kind, digest FROM identifier_digests WHERE run_id = ?", (c["run_id"],)
        ).fetchall()
        plan_items = conn.execute(
            """
            SELECT pi.layer, pi.location, pi.category
            FROM erasure_plan_items pi
            JOIN erasure_runs r ON r.plan_id = pi.plan_id
            WHERE r.id = ?
            """,
            (c["run_id"],),
        ).fetchall()
    finally:
        conn.close()

    raw_body = c["body"]
    recomputed_hash = hashlib.sha256(raw_body.encode("utf-8")).hexdigest()
    body_hash_valid = hmac.compare_digest(recomputed_hash, c["body_hash"])

    hmac_key = audit._get_hmac_key()
    expected_sig = hmac.new(hmac_key, c["body_hash"].encode("utf-8"), hashlib.sha256).hexdigest()
    signature_valid = hmac.compare_digest(expected_sig, c["signature"])

    audit_ver = audit.verify()
    body_obj = json.loads(raw_body)
    audit_entry_matches = (
        au_row is not None and hmac.compare_digest(au_row["entry_hash"], body_obj.get("audit_entry_hash", ""))
    )
    audit_valid = bool(audit_ver["valid"] and audit_entry_matches)

    digests_by_kind: dict[str, set[str]] = {"phone": set(), "email": set()}
    for d in dig_rows:
        digests_by_kind[d["kind"]].add(d["digest"])

    exclude_locs = {
        (it["layer"], it["location"])
        for it in plan_items
        if it["category"] in ("retained", "review")
    }
    digest_scan = verify.scan_digests(digests_by_kind, exclude_locations=exclude_locs)

    return {
        "certificate_id": cert_id,
        "user_id": c["user_id"],
        "verified_at": clock.now_iso(),
        "valid": bool(body_hash_valid and signature_valid and audit_valid and digest_scan["passed"]),
        "checks": {
            "body_hash_valid": body_hash_valid,
            "signature_valid": signature_valid,
            "audit_chain_valid": audit_valid,
            "digest_residue_free": digest_scan["passed"],
        },
        "digest_scan": digest_scan,
    }
