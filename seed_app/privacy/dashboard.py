"""Read-only unified governance dashboard aggregation layer."""

import base64
import json
import os
from pathlib import Path
import sqlite3

from . import audit, breach, clock, config, consent, db, erasure, guidance, notifications, rationale, retention


def _open_shop_ro() -> sqlite3.Connection:
    abs_shop = os.path.realpath(config.get_shop_db_path())
    uri = Path(abs_shop).as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=15.0)
    conn.row_factory = sqlite3.Row
    return conn


def get_version() -> dict:
    """Return lightweight change markers per source using cheap indexed queries (<= 6 queries)."""
    conn = db.get_connection()
    try:
        au = conn.execute("SELECT COALESCE(MAX(seq), 0) AS m, COUNT(*) AS c FROM audit_log").fetchone()
        ce = conn.execute("SELECT COALESCE(MAX(id), 0) AS m, COUNT(*) AS c FROM consent_events").fetchone()
        er = conn.execute("SELECT COALESCE(MAX(id), 0) AS m, COUNT(*) AS c FROM erasure_runs").fetchone()
        no = conn.execute("SELECT COALESCE(MAX(id), 0) AS m, COUNT(*) AS c FROM notifications_outbox").fetchone()
        inc = conn.execute("SELECT COALESCE(MAX(id), 0) AS m, COUNT(*) AS c FROM incidents").fetchone()
        ae = conn.execute("SELECT COALESCE(MAX(id), 0) AS m, COUNT(*) AS c FROM access_events").fetchone()
        return {
            "audit": f"{au['m']}:{au['c']}",
            "consent": f"{ce['m']}:{ce['c']}",
            "erasure": f"{er['m']}:{er['c']}",
            "retention": f"{no['m']}:{no['c']}",
            "incidents": f"{inc['m']}:{inc['c']}",
            "access_events": f"{ae['m']}:{ae['c']}",
            "clock": clock.get_offset_seconds(),
        }
    finally:
        conn.close()


def get_summary() -> dict:
    """Return aggregated dashboard summary across consent, erasure, retention, and incidents."""
    shop_conn = _open_shop_ro()
    try:
        total_people = shop_conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    finally:
        shop_conn.close()

    conn = db.get_connection()
    try:
        # 1. Consent summary
        p_rows = conn.execute(
            "SELECT purpose_id, label, basis, consent_based FROM consent_purposes ORDER BY rowid"
        ).fetchall()
        cur_rows = conn.execute(
            "SELECT purpose_id, status, COUNT(*) AS c FROM consent_current GROUP BY purpose_id, status"
        ).fetchall()
        last_consent_ts = conn.execute("SELECT MAX(ts) FROM consent_events").fetchone()[0]

        by_purpose = {}
        for p in p_rows:
            by_purpose[p["purpose_id"]] = {
                "purpose_id": p["purpose_id"],
                "label": p["label"],
                "basis": p["basis"],
                "consent_based": bool(p["consent_based"]),
                "granted": 0,
                "withdrawn": 0,
                "never_set": total_people,
            }
        for r in cur_rows:
            pid = r["purpose_id"]
            if pid in by_purpose and r["status"] in ("granted", "withdrawn"):
                cnt = r["c"]
                by_purpose[pid][r["status"]] = cnt
                by_purpose[pid]["never_set"] = max(0, by_purpose[pid]["never_set"] - cnt)

        # 2. Erasure summary
        plan_cnt = conn.execute("SELECT COUNT(*) FROM erasure_plans").fetchone()[0]
        run_status_rows = conn.execute(
            "SELECT status, COUNT(*) AS c FROM erasure_runs GROUP BY status"
        ).fetchall()
        run_counts = {r["status"]: r["c"] for r in run_status_rows}
        cert_cnt = conn.execute("SELECT COUNT(*) FROM erasure_certificates").fetchone()[0]
        ver_fail_cnt = conn.execute(
            "SELECT COUNT(*) FROM erasure_runs WHERE verification LIKE '%\"passed\":false%'"
        ).fetchone()[0]
        last_runs = [
            dict(r)
            for r in conn.execute(
                """
                SELECT r.id, r.plan_id, r.user_id, r.status, r.started_at, r.finished_at,
                       r.executed_by, r.certificate_id, p.mode, p.trigger
                FROM erasure_runs r
                JOIN erasure_plans p ON p.id = r.plan_id
                ORDER BY r.id DESC LIMIT 5
                """
            ).fetchall()
        ]

        # 3. Retention summary
        ret_rows = conn.execute(
            "SELECT status, COUNT(*) AS c FROM retention_schedules GROUP BY status"
        ).fetchall()
        ret_counts = {r["status"]: r["c"] for r in ret_rows}
        next_exec = conn.execute(
            "SELECT MIN(execute_at) FROM retention_schedules WHERE status IN ('notified', 'retry')"
        ).fetchone()[0]
        notices_sent = conn.execute("SELECT COUNT(*) FROM notifications_outbox").fetchone()[0]
        inv_violations = conn.execute(
            """
            SELECT COUNT(*) FROM retention_schedules
            WHERE notice_sent_at IS NULL
               OR execute_at < expires_at
               OR datetime(execute_at) < datetime(notice_sent_at, '+' || notice_days || ' days')
            """
        ).fetchone()[0]

        # 4. Incidents summary
        sev_rows = conn.execute("SELECT severity, COUNT(*) AS c FROM incidents GROUP BY severity").fetchall()
        st_rows = conn.execute("SELECT status, COUNT(*) AS c FROM incidents GROUP BY status").fetchall()
        latest_inc = [
            {
                "id": r["id"],
                "severity": r["severity"],
                "status": r["status"],
                "actor_key": r["actor_key"],
                "exposed_people_count": r["exposed_people_count"],
                "last_seen": r["last_seen"],
                "simulated": bool(r["simulated"]),
            }
            for r in conn.execute(
                "SELECT id, severity, status, actor_key, exposed_people_count, last_seen, simulated FROM incidents ORDER BY id DESC LIMIT 5"
            ).fetchall()
        ]
        snap_row = conn.execute("SELECT line_count FROM baseline_snapshot WHERE id = 1").fetchone()
        snap_lines = snap_row["line_count"] if snap_row is not None else 0

        # Evidence intact check across incidents (up to latest 50)
        ev_fail_cnt = 0
        for ir in conn.execute("SELECT id, evidence_digest FROM incidents ORDER BY id DESC LIMIT 50").fetchall():
            ev_ids = [
                er["event_id"]
                for er in conn.execute("SELECT event_id FROM incident_events WHERE incident_id = ?", (ir["id"],)).fetchall()
            ]
            if breach._compute_evidence_digest(conn, ev_ids) != ir["evidence_digest"]:
                ev_fail_cnt += 1

        # 5. Attention items
        open_crit = conn.execute(
            "SELECT COUNT(*) FROM incidents WHERE severity = 'critical' AND status NOT IN ('closed', 'false_positive')"
        ).fetchone()[0]
        due_notices = conn.execute(
            "SELECT COUNT(*) FROM retention_schedules WHERE status IN ('notified', 'retry') AND execute_at <= ?",
            (clock.now_iso(),),
        ).fetchone()[0]
        blocked_attempts = conn.execute(
            "SELECT COUNT(*) FROM audit_log WHERE event_type = 'consent_enforcement_block'"
        ).fetchone()[0]
    finally:
        conn.close()

    audit_res = audit.verify()
    attention_items = []
    if open_crit > 0:
        attention_items.append({"id": "open_critical_incidents", "count": open_crit, "label": f"{open_crit} open critical incident(s)", "link": "/breach"})
    if due_notices > 0:
        attention_items.append({"id": "retention_due", "count": due_notices, "label": f"{due_notices} scheduled retention execution(s) due", "link": "/retention"})
    if ver_fail_cnt > 0:
        attention_items.append({"id": "erasure_verification_failures", "count": ver_fail_cnt, "label": f"{ver_fail_cnt} erasure verification failure(s)", "link": "/erasure"})
    if not audit_res["valid"]:
        attention_items.append({"id": "audit_chain_invalid", "count": 1, "label": "Audit chain verification failed", "link": "/dashboard#audit"})
    if blocked_attempts > 0:
        attention_items.append({"id": "withdrawn_consent_blocks", "count": blocked_attempts, "label": f"{blocked_attempts} marketing action(s) blocked by missing/withdrawn consent", "link": "/consent"})

    return {
        "consent": {
            "total_people": total_people,
            "last_change_at": last_consent_ts,
            "purposes": list(by_purpose.values()),
        },
        "erasure": {
            "plans_total": plan_cnt,
            "executed": run_counts.get("completed", 0) + run_counts.get("completed_with_exceptions", 0),
            "failed_or_partial": run_counts.get("partial", 0) + run_counts.get("failed", 0),
            "certificates": cert_cnt,
            "verification_failures": ver_fail_cnt,
            "last_runs": last_runs,
        },
        "retention": {
            "scheduled_active": sum(ret_counts.get(s, 0) for s in ("notified", "held", "executing", "retry", "needs_attention")),
            "notices_sent_simulated": notices_sent,
            "on_hold": ret_counts.get("held", 0),
            "executed": ret_counts.get("executed", 0),
            "next_execute_at": next_exec,
            "invariant_violations": inv_violations,
        },
        "incidents": {
            "by_severity": {r["severity"]: r["c"] for r in sev_rows},
            "by_status": {r["status"]: r["c"] for r in st_rows},
            "latest": latest_inc,
            "evidence_failures": ev_fail_cnt,
            "baseline_snapshot_lines": snap_lines,
        },
        "attention_items": attention_items,
        "provenance": {
            "consent": ["consent_purposes", "consent_events", "consent_current"],
            "erasure": ["erasure_plans", "erasure_runs", "erasure_certificates"],
            "retention": ["retention_schedules", "notifications_outbox"],
            "incidents": ["incidents", "incident_events", "baseline_snapshot"],
            "attention_items": ["incidents", "retention_schedules", "erasure_runs", "audit_log"],
        },
        "clock": clock.get_status(),
    }


def get_person_consent(user_id: str, limit: int = 50) -> tuple[int, dict]:
    if not config.USER_ID_PATTERN.match(user_id):
        return 400, {"error": "invalid_user_id", "message": "Only pseudonymous user_id (e.g. user_402) is accepted."}
    if not consent.user_exists(user_id):
        return 404, {"error": "user_not_found", "message": "User not found."}
    state = consent.get_user_consent_state(user_id)
    history = consent.get_history(user_id=user_id, limit=limit)
    return 200, {"state": state, "history": history, "source": ["consent_purposes", "consent_events", "consent_current"]}


def get_erasures(page: int = 1, page_size: int = 20) -> dict:
    page = max(1, page)
    offset = (page - 1) * page_size
    conn = db.get_connection()
    try:
        total = conn.execute("SELECT COUNT(*) FROM erasure_runs").fetchone()[0]
        rows = conn.execute(
            """
            SELECT r.id, r.plan_id, r.user_id, r.started_at, r.finished_at, r.status,
                   r.executed_by, r.certificate_id, r.verification, r.collateral_check,
                   p.mode, p.trigger, p.created_at AS plan_created_at
            FROM erasure_runs r
            JOIN erasure_plans p ON p.id = r.plan_id
            ORDER BY r.id DESC
            LIMIT ? OFFSET ?
            """,
            (page_size, offset),
        ).fetchall()
        plans_only = conn.execute(
            """
            SELECT p.id AS plan_id, p.user_id, p.mode, p.trigger, p.requested_by, p.created_at
            FROM erasure_plans p
            LEFT JOIN erasure_runs r ON r.plan_id = p.id
            WHERE r.id IS NULL
            ORDER BY p.id DESC
            LIMIT 10
            """
        ).fetchall()
    finally:
        conn.close()

    runs_out = []
    for r in rows:
        ver_ok = None
        col_ok = None
        if r["verification"]:
            try:
                ver_ok = json.loads(r["verification"]).get("passed")
            except (ValueError, TypeError):
                pass
        if r["collateral_check"]:
            try:
                col_ok = json.loads(r["collateral_check"]).get("passed")
            except (ValueError, TypeError):
                pass
        runs_out.append({
            "run_id": r["id"],
            "plan_id": r["plan_id"],
            "ts": r["finished_at"] or r["started_at"],
            "actor": r["executed_by"],
            "user_id": r["user_id"],
            "mode": r["mode"],
            "trigger": r["trigger"],
            "kind": "executed",
            "status": r["status"],
            "certificate_id": r["certificate_id"],
            "certificate_url": f"/erasure/certificate/{r['certificate_id']}" if r["certificate_id"] else None,
            "verification_passed": ver_ok,
            "collateral_passed": col_ok,
        })

    return {
        "page": page,
        "total": total,
        "runs": runs_out,
        "dry_run_plans": [dict(p) for p in plans_only],
        "source": ["erasure_plans", "erasure_runs", "erasure_certificates"],
    }


def _encode_cursor(ts: str, source: str, sid: int) -> str:
    raw = json.dumps({"ts": ts, "source": source, "id": sid}, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii")


def _decode_cursor(cursor: str) -> tuple[str, str, int]:
    try:
        raw = base64.urlsafe_b64decode(cursor.encode("ascii"))
        obj = json.loads(raw.decode("utf-8"))
        if not isinstance(obj, dict) or set(obj.keys()) != {"ts", "source", "id"}:
            raise ValueError("bad cursor")
        if not isinstance(obj["ts"], str) or not isinstance(obj["source"], str) or not isinstance(obj["id"], int):
            raise ValueError("bad cursor types")
        return obj["ts"], obj["source"], obj["id"]
    except Exception as exc:
        raise ValueError("invalid cursor") from exc


def get_timeline(
    limit: int = 50,
    before: str | None = None,
    ev_type: str | None = None,
    user_id: str | None = None,
) -> dict:
    """Unified reverse-chronological timeline merged from existing governance tables with keyset pagination."""
    limit = max(1, min(limit, 100))
    if user_id is not None and not config.USER_ID_PATTERN.match(user_id):
        raise ValueError("invalid user_id")

    cursor_tuple = _decode_cursor(before) if before else None
    fetch_n = limit + 1
    items: list[dict] = []

    conn = db.get_connection()
    try:
        def _keep(ts_val: str, src: str, sid: int) -> bool:
            if cursor_tuple is None:
                return True
            return (ts_val, src, sid) < cursor_tuple

        # 1. audit_log
        if ev_type in (None, "", "audit"):
            clauses = ["event_type != 'api_access'"]
            params: list[object] = []
            if user_id:
                clauses.append("subject_user_id = ?")
                params.append(user_id)
            if cursor_tuple:
                clauses.append("ts <= ?")
                params.append(cursor_tuple[0])
            where_sql = "WHERE " + " AND ".join(clauses)
            for r in conn.execute(
                f"SELECT seq, ts, actor, event_type, subject_user_id, simulated FROM audit_log {where_sql} ORDER BY ts DESC, seq DESC LIMIT ?",
                tuple(params) + (fetch_n * 2,),
            ).fetchall():
                if _keep(r["ts"], "audit_log", r["seq"]):
                    items.append({
                        "ts": r["ts"],
                        "type": "audit",
                        "actor": r["actor"],
                        "subject_ref": r["subject_user_id"],
                        "summary": f"Audit event '{r['event_type']}'",
                        "simulated": bool(r["simulated"]),
                        "source": "audit_log",
                        "source_id": r["seq"],
                        "audit_seq": r["seq"],
                    })

        # 2. consent_events
        if ev_type in (None, "", "consent"):
            clauses = []
            params = []
            if user_id:
                clauses.append("user_id = ?")
                params.append(user_id)
            if cursor_tuple:
                clauses.append("ts <= ?")
                params.append(cursor_tuple[0])
            where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
            for r in conn.execute(
                f"SELECT id, ts, actor, user_id, purpose_id, action, channel, audit_seq FROM consent_events {where_sql} ORDER BY ts DESC, id DESC LIMIT ?",
                tuple(params) + (fetch_n * 2,),
            ).fetchall():
                if _keep(r["ts"], "consent_events", r["id"]):
                    items.append({
                        "ts": r["ts"],
                        "type": "consent",
                        "actor": r["actor"],
                        "subject_ref": r["user_id"],
                        "summary": f"Consent {r['action']} for {r['purpose_id']} via {r['channel']}",
                        "simulated": False,
                        "source": "consent_events",
                        "source_id": r["id"],
                        "audit_seq": r["audit_seq"],
                    })

        # 3. erasure_runs
        if ev_type in (None, "", "erasure"):
            clauses = []
            params = []
            if user_id:
                clauses.append("r.user_id = ?")
                params.append(user_id)
            if cursor_tuple:
                clauses.append("COALESCE(r.finished_at, r.started_at) <= ?")
                params.append(cursor_tuple[0])
            where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
            for r in conn.execute(
                f"""
                SELECT r.id, COALESCE(r.finished_at, r.started_at) AS ts, r.executed_by,
                       r.user_id, r.status, p.mode, p.trigger
                FROM erasure_runs r
                JOIN erasure_plans p ON p.id = r.plan_id
                {where_sql}
                ORDER BY ts DESC, r.id DESC LIMIT ?
                """,
                tuple(params) + (fetch_n * 2,),
            ).fetchall():
                if _keep(r["ts"], "erasure_runs", r["id"]):
                    items.append({
                        "ts": r["ts"],
                        "type": "erasure",
                        "actor": r["executed_by"],
                        "subject_ref": r["user_id"],
                        "summary": f"Erasure ({r['mode']}, {r['trigger']}) {r['status']}",
                        "simulated": False,
                        "source": "erasure_runs",
                        "source_id": r["id"],
                        "audit_seq": None,
                    })

        # 4. retention_events + notifications_outbox
        if ev_type in (None, "", "retention"):
            clauses = []
            params = []
            if user_id:
                clauses.append("user_id = ?")
                params.append(user_id)
            if cursor_tuple:
                clauses.append("ts <= ?")
                params.append(cursor_tuple[0])
            where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
            for r in conn.execute(
                f"SELECT id, ts, user_id, event_type, simulated, audit_seq FROM retention_events {where_sql} ORDER BY ts DESC, id DESC LIMIT ?",
                tuple(params) + (fetch_n * 2,),
            ).fetchall():
                if _keep(r["ts"], "retention_events", r["id"]):
                    items.append({
                        "ts": r["ts"],
                        "type": "retention",
                        "actor": "system:retention",
                        "subject_ref": r["user_id"],
                        "summary": f"Retention event '{r['event_type']}'",
                        "simulated": bool(r["simulated"]),
                        "source": "retention_events",
                        "source_id": r["id"],
                        "audit_seq": r["audit_seq"],
                    })

        # 5. incidents + incident_notes + incident_alerts
        if ev_type in (None, "", "incident"):
            if not user_id:
                clauses = []
                params = []
                if cursor_tuple:
                    clauses.append("last_seen <= ?")
                    params.append(cursor_tuple[0])
                where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
                for r in conn.execute(
                    f"SELECT id, last_seen, actor_key, severity, status, simulated FROM incidents {where_sql} ORDER BY last_seen DESC, id DESC LIMIT ?",
                    tuple(params) + (fetch_n * 2,),
                ).fetchall():
                    if _keep(r["last_seen"], "incidents", r["id"]):
                        items.append({
                            "ts": r["last_seen"],
                            "type": "incident",
                            "actor": r["actor_key"],
                            "subject_ref": None,
                            "summary": f"Suspected incident #{r['id']} ({r['severity']}, {r['status']})",
                            "simulated": bool(r["simulated"]),
                            "source": "incidents",
                            "source_id": r["id"],
                            "audit_seq": None,
                        })
            clauses = []
            params = []
            if user_id:
                clauses.append("user_id = ?")
                params.append(user_id)
            if cursor_tuple:
                clauses.append("created_at <= ?")
                params.append(cursor_tuple[0])
            where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
            for r in conn.execute(
                f"SELECT id, created_at, user_id, incident_id, audit_seq FROM incident_alerts {where_sql} ORDER BY created_at DESC, id DESC LIMIT ?",
                tuple(params) + (fetch_n * 2,),
            ).fetchall():
                if _keep(r["created_at"], "incident_alerts", r["id"]):
                    items.append({
                        "ts": r["created_at"],
                        "type": "incident",
                        "actor": "system:breach",
                        "subject_ref": r["user_id"],
                        "summary": f"Simulated breach alert queued for incident #{r['incident_id']}",
                        "simulated": True,
                        "source": "incident_alerts",
                        "source_id": r["id"],
                        "audit_seq": r["audit_seq"],
                    })
    finally:
        conn.close()

    items.sort(key=lambda x: (x["ts"], x["source"], x["source_id"]), reverse=True)
    has_more = len(items) > limit
    page_items = items[:limit]
    next_cursor = None
    if has_more and page_items:
        last = page_items[-1]
        next_cursor = _encode_cursor(last["ts"], last["source"], last["source_id"])

    return {"items": page_items, "next_cursor": next_cursor, "has_more": has_more}


def get_audit_status() -> dict:
    res = audit.verify()
    return {
        "valid": res["valid"],
        "entries_checked": res["entries"],
        "head_hash": res["head_hash"],
        "first_break": res["first_broken_seq"],
        "checked_at": clock.now_iso(),
        "limitation": (
            "SQLite and the HMAC hash chain are not production-grade tamper protection: "
            "someone with host file access and the HMAC key could rebuild the chain. "
            "Publish the head hash externally as an anchor."
        ),
        "source": ["audit_log"],
    }


def get_limitations_grouped() -> dict:
    area_map = {
        "consent": [],
        "erasure": [],
        "breach": [],
        "audit": [],
        "general": [],
    }
    for lim in guidance.LIMITATIONS:
        lid = lim["id"]
        if "consent" in lid:
            area_map["consent"].append(lim)
        elif "backup" in lid or "surrogate" in lid or "weak_matches" in lid or "discovery" in lid or "exported" in lid or "third_party" in lid or "retention" in lid or "activity" in lid or "scheduler" in lid:
            area_map["erasure"].append(lim)
        elif "breach" in lid or "threshold" in lid:
            area_map["breach"].append(lim)
        elif "audit" in lid or "signature" in lid or "clock" in lid:
            area_map["audit"].append(lim)
        else:
            area_map["general"].append(lim)
    return {"groups": area_map, "source": ["guidance.LIMITATIONS"]}


def get_rationale() -> dict:
    return {"rationale": rationale.RATIONALE, "source": ["privacy.rationale"]}


def get_my_privacy(user_id: str) -> dict:
    """Customer self-view: own consent, retention notices/status, simulated alerts, and erasure status."""
    c_state = consent.get_user_consent_state(user_id)
    _, ret_me = retention.get_me(user_id)
    alerts = breach.get_customer_alerts(user_id)
    runs = erasure.list_runs(user_id=user_id, limit=10)
    return {
        "user_id": user_id,
        "consent": c_state,
        "retention": ret_me,
        "alerts": alerts,
        "erasure_runs": runs,
        "source": ["consent_current", "retention_schedules", "notifications_outbox", "incident_alerts", "erasure_runs"],
    }
