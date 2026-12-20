"""Deterministic breach detection, access instrumentation, incident workflow, alerts, and reports."""

from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import statistics

from . import audit, breach_config, clock, config, consent, db, guidance, identity

VALID_TRANSITIONS = {
    "detected": {"investigating", "confirmed", "false_positive"},
    "investigating": {"confirmed", "contained", "closed", "false_positive"},
    "confirmed": {"contained", "closed", "false_positive"},
    "contained": {"closed"},
    "closed": set(),
    "false_positive": set(),
}

FIELD_PLAIN_LABELS = {
    "id": "your account identifier",
    "user_id": "your account identifier",
    "name": "your name",
    "email": "your email address",
    "phone": "your phone number",
    "dob": "your date of birth",
    "city": "your city",
    "pincode": "your postal code",
    "address": "your street address",
    "ship_address": "your delivery address",
    "ship_phone": "your delivery phone number",
    "message": "your support message",
    "subject": "your support ticket subject",
    "item": "your purchased item",
    "amount": "your order amount",
    "status": "your order status",
    "created_at": "your account or order timestamp",
}

SEVERITY_ORDER = ["low", "medium", "high", "critical"]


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
    abs_shop = os.path.realpath(config.get_shop_db_path())
    uri = Path(abs_shop).as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=15.0)
    conn.row_factory = sqlite3.Row
    return conn


def _get_personal_fields_catalog() -> dict[str, set[str]]:
    catalog: dict[str, set[str]] = {}
    for layer, loc, field, _, _ in consent.FIELD_REGISTRY:
        if layer == "sqlite":
            catalog.setdefault(loc, set()).add(field)
    return catalog


def classify_returned_fields(table_name: str, fields: list[str]) -> tuple[list[str], list[str]]:
    """Return (personal_fields, non_personal_fields) using field_registry + conservative fallback."""
    catalog = _get_personal_fields_catalog()
    known_personal = catalog.get(table_name, set())
    known_non_personal = consent.NON_PERSONAL.get(("sqlite", table_name), set())
    personal = []
    non_personal = []
    for f in fields:
        if f in known_personal or (f not in known_non_personal and f in breach_config.FALLBACK_PERSONAL_FIELDS):
            personal.append(f)
        else:
            non_personal.append(f)
    return personal, non_personal


def _compute_baseline_from_file(access_log_path: str | None = None) -> tuple[dict, int, str]:
    """Compute per-actor and pooled median/MAD over 10-minute buckets from access.log."""
    path = access_log_path or os.path.join(config.get_seed_app_dir(), "logs", "access.log")
    if not os.path.exists(path):
        return {"actors": {}, "pooled": {"median": 0.0, "mad": 0.0, "samples": 0}}, 0, hashlib.sha256(b"").hexdigest()

    actor_buckets: dict[str, dict[int, int]] = {}
    line_re = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+admin=([^\s]+)\s+GET\s+\S+\s+rows=(\d+)")
    win_sec = breach_config.WINDOW_MINUTES * 60
    line_count = 0
    h = hashlib.sha256()

    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line_count += 1
                h.update(line.encode("utf-8", errors="replace"))
                m = line_re.match(line.strip())
                if not m:
                    continue
                ts_str, actor, rows_str = m.groups()
                dt = datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
                bucket = int(dt.timestamp() // win_sec)
                rows_cnt = int(rows_str)
                actor_buckets.setdefault(actor, {})
                actor_buckets[actor][bucket] = actor_buckets[actor].get(bucket, 0) + rows_cnt
    except OSError:
        return {"actors": {}, "pooled": {"median": 0.0, "mad": 0.0, "samples": 0}}, 0, hashlib.sha256(b"").hexdigest()

    def _stats(vals: list[int]) -> dict:
        if not vals:
            return {"median": 0.0, "mad": 0.0, "samples": 0}
        med = float(statistics.median(vals))
        mad = float(statistics.median([abs(v - med) for v in vals]))
        return {"median": med, "mad": mad, "samples": len(vals)}

    actors_stats = {}
    pooled_vals: list[int] = []
    for actor, bmap in actor_buckets.items():
        vals = list(bmap.values())
        pooled_vals.extend(vals)
        actors_stats[actor] = _stats(vals)

    return {"actors": actors_stats, "pooled": _stats(pooled_vals)}, line_count, h.hexdigest()


_BASELINE_CACHE: dict[tuple[str, int, int, int], dict] = {}


def ensure_baseline_snapshot(access_log_path: str | None = None) -> dict:
    """Freeze the R3 baseline into governance.db once at startup if not already snapshotted."""
    gov_path = os.path.realpath(config.get_governance_db_path())
    cache_key = None
    if access_log_path is None and os.path.exists(gov_path):
        st = os.stat(gov_path)
        cache_key = (gov_path, st.st_ino, st.st_mtime_ns, st.st_size)
        if cache_key in _BASELINE_CACHE:
            return _BASELINE_CACHE[cache_key]
    conn = db.get_connection()
    try:
        row = conn.execute("SELECT baseline_json FROM baseline_snapshot WHERE id = 1").fetchone()
        if row is not None:
            res = json.loads(row["baseline_json"])
            if access_log_path is None and os.path.exists(gov_path):
                st2 = os.stat(gov_path)
                _BASELINE_CACHE[(gov_path, st2.st_ino, st2.st_mtime_ns, st2.st_size)] = res
            return res
        baseline, line_count, sha = _compute_baseline_from_file(access_log_path)
        now_iso = clock.real_now_iso()
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            """
            INSERT OR IGNORE INTO baseline_snapshot (id, line_count, sha256, baseline_json, created_at)
            VALUES (1, ?, ?, ?, ?)
            """,
            (line_count, sha, json.dumps(baseline, sort_keys=True, separators=(",", ":")), now_iso),
        )
        conn.commit()
        if access_log_path is None and os.path.exists(gov_path):
            st2 = os.stat(gov_path)
            _BASELINE_CACHE[(gov_path, st2.st_ino, st2.st_mtime_ns, st2.st_size)] = baseline
        return baseline
    except Exception:
        if conn.in_transaction:
            conn.rollback()
        raise
    finally:
        conn.close()


def compute_baseline(access_log_path: str | None = None) -> dict:
    """Return the frozen baseline snapshot from governance.db (never re-reads live traffic)."""
    if access_log_path is not None:
        baseline, _, _ = _compute_baseline_from_file(access_log_path)
        return baseline
    return ensure_baseline_snapshot()


def get_baseline_meta() -> dict:
    """Return snapshot metadata (line_count, sha256, created_at) for the rules panel."""
    ensure_baseline_snapshot()
    conn = db.get_connection()
    try:
        row = conn.execute("SELECT line_count, sha256, created_at FROM baseline_snapshot WHERE id = 1").fetchone()
        return dict(row) if row is not None else {"line_count": 0, "sha256": "", "created_at": ""}
    finally:
        conn.close()


def _extract_subjects(
    path: str,
    query_table: str | None,
    status_code: int,
    body_obj: object,
) -> tuple[list[tuple[str, str | None, str, list[str]]], int]:
    """Extract (table_name, user_id, confidence, fields) from a 2xx JSON response."""
    if not (200 <= status_code < 300):
        return [], 0

    if path.startswith("/api/marketing/send/"):
        return [], 1 if isinstance(body_obj, dict) and body_obj else 0

    if path.startswith("/api/users/"):
        table_name = "users"
    elif path.startswith("/api/orders/"):
        table_name = "orders"
    elif path == "/api/admin/export":
        table_name = query_table or "users"
    else:
        return [], 0

    if isinstance(body_obj, dict):
        rows = [body_obj] if body_obj else []
    elif isinstance(body_obj, list):
        rows = [r for r in body_obj if isinstance(r, dict)]
    else:
        rows = []

    if not rows:
        return [], 0

    grouped: dict[tuple[str, str | None, str], set[str]] = {}
    for row in rows:
        fields = sorted(str(k) for k in row.keys())
        if table_name == "users":
            uid = row.get("id")
            conf = "confirmed"
        elif table_name in ("orders", "tickets"):
            uid = row.get("user_id")
            conf = "confirmed"
        else:
            uid = row.get("user_id") or row.get("id")
            conf = "confirmed" if uid else "possible"

        key = (table_name, str(uid) if uid is not None else None, conf)
        grouped.setdefault(key, set()).update(fields)

    out = [(t, u, c, sorted(fset)) for (t, u, c), fset in grouped.items()]
    return out, len(rows)


def _compute_evidence_digest(conn, event_ids: list[int]) -> str:
    if not event_ids:
        return hashlib.sha256(b"[]").hexdigest()
    ordered_ids = sorted(set(event_ids))
    placeholders = ",".join("?" * len(ordered_ids))
    ev_rows = conn.execute(
        f"SELECT id, actor_key, path, status, rows_returned FROM access_events WHERE id IN ({placeholders}) ORDER BY id ASC",
        tuple(ordered_ids),
    ).fetchall()
    sub_rows = conn.execute(
        f"SELECT event_id, table_name, user_id, confidence, fields_json FROM access_event_subjects WHERE event_id IN ({placeholders}) ORDER BY event_id ASC, id ASC",
        tuple(ordered_ids),
    ).fetchall()
    payload = {
        "events": [dict(r) for r in ev_rows],
        "subjects": [dict(r) for r in sub_rows],
    }
    canon = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def _check_possible_minors(user_ids: set[str], now_dt: datetime) -> bool:
    if not user_ids:
        return False
    shop_conn = _open_shop_ro()
    try:
        placeholders = ",".join("?" * len(user_ids))
        rows = shop_conn.execute(
            f"SELECT dob FROM users WHERE id IN ({placeholders}) AND dob IS NOT NULL",
            tuple(user_ids),
        ).fetchall()
        today = now_dt.date()
        for r in rows:
            try:
                born = datetime.strptime(r["dob"], "%Y-%m-%d").date()
                age = today.year - born.year - ((today.month, today.day) < (born.month, born.day))
                if age < 18:
                    return True
            except ValueError:
                continue
        return False
    finally:
        shop_conn.close()


def _compute_severity(
    rules: list[str],
    exposed_count: int,
    exposed_fields: set[str],
    has_possible_minors: bool,
    anonymous: bool,
) -> tuple[str, list[str]]:
    reasons: list[str] = []
    if rules == ["R2_attempted"]:
        return "low", ["Denied export attempt by non-privileged actor"]

    idx = 0  # low
    if "R1" in rules or "R2" in rules:
        idx = max(idx, 2)  # high
        reasons.append("Bulk or non-privileged export")
    if "R3" in rules or "R4" in rules:
        idx = max(idx, 1)  # medium
        reasons.append("Anomalous volume or sequential enumeration")
    if exposed_count >= 200:
        idx = max(idx, 2)
        reasons.append(f"Large exposure ({exposed_count} people)")
    if exposed_fields & breach_config.SENSITIVE_CONTACT_FIELDS:
        reasons.append("Sensitive contact/address/DOB fields exposed")
        if exposed_count >= 50:
            idx = max(idx, 2)
    if has_possible_minors:
        reasons.append("possible minors (heuristic)")
        idx = min(3, idx + 1)
    if anonymous and any(r in rules for r in ("R1", "R2", "R3", "R4")):
        reasons.append("Anonymous caller escalation (R5)")
        idx = min(3, idx + 1)

    return SEVERITY_ORDER[idx], reasons


def evaluate_event_dict(
    event: dict,
    window_events: list[dict],
    window_subjects: list[dict],
    baseline: dict,
    now_dt: datetime | None = None,
) -> dict | None:
    """Pure deterministic rule evaluator for unit tests and inline/scan evaluation."""
    now_dt = now_dt or _parse_dt(event["ts"])
    rules: list[str] = []
    explanations: list[dict] = []

    event_subjects = [s for s in window_subjects if s["event_id"] == event["id"] and s["confidence"] == "confirmed"]
    event_people = {s["user_id"] for s in event_subjects if s["user_id"]}

    # R1: bulk_read
    if 200 <= event["status"] < 300 and len(event_people) >= breach_config.BULK_ROWS:
        rules.append("R1")
        explanations.append({
            "rule": "R1",
            "name": "bulk_read",
            "observed": len(event_people),
            "threshold": breach_config.BULK_ROWS,
            "detail": f"Single response exposed {len(event_people)} distinct people (threshold >= {breach_config.BULK_ROWS}).",
        })

    # R2: export_by_non_privileged
    if event["path"] == "/api/admin/export" and event["actor_role"] not in ("admin", "dpo"):
        if 200 <= event["status"] < 300:
            rules.append("R2")
            explanations.append({
                "rule": "R2",
                "name": "export_by_non_privileged",
                "observed": event["actor_role"],
                "threshold": ["admin", "dpo"],
                "detail": f"Export succeeded for non-privileged role '{event['actor_role']}'.",
            })
        elif event["status"] in (401, 403):
            rules.append("R2_attempted")
            explanations.append({
                "rule": "R2_attempted",
                "name": "export_by_non_privileged_attempted",
                "observed": event["status"],
                "threshold": ["admin", "dpo"],
                "detail": f"Denied export attempt (HTTP {event['status']}) by role '{event['actor_role']}'.",
            })

    # R3: volume_anomaly (distinct people in 10-min sliding window)
    ok_event_ids = {e["id"] for e in window_events if 200 <= e["status"] < 300}
    win_people = {
        s["user_id"]
        for s in window_subjects
        if s["event_id"] in ok_event_ids and s["confidence"] == "confirmed" and s["user_id"]
    }
    x = len(win_people)
    actor = event["actor_key"]
    actor_base = baseline.get("actors", {}).get(actor)
    if actor_base and actor_base.get("samples", 0) >= 3:
        med = actor_base["median"]
        mad = actor_base["mad"]
        base_note = f"actor baseline (median={med:.2f}, MAD={mad:.2f})"
    else:
        pooled = baseline.get("pooled", {"median": 0.0, "mad": 0.0, "samples": 0})
        med = pooled["median"]
        mad = pooled["mad"]
        unk = "unknown actor; " if actor not in baseline.get("actors", {}) else "short history; "
        base_note = f"{unk}pooled staff baseline fallback (median={med:.2f}, MAD={mad:.2f})"

    denom = max(mad, breach_config.MAD_FLOOR)
    mod_z = 0.6745 * (x - med) / denom
    if mod_z >= breach_config.Z_THRESHOLD and x >= breach_config.MIN_ABSOLUTE:
        rules.append("R3")
        explanations.append({
            "rule": "R3",
            "name": "volume_anomaly",
            "observed": x,
            "modified_z": round(mod_z, 2),
            "threshold": {"z": breach_config.Z_THRESHOLD, "min_absolute": breach_config.MIN_ABSOLUTE},
            "detail": (
                f"Actor exposed {x} distinct people in {breach_config.WINDOW_MINUTES} min "
                f"(modified z={mod_z:.2f} >= {breach_config.Z_THRESHOLD}, {base_note})."
            ),
        })

    # R4: enumeration
    enum_reqs = [
        e for e in window_events
        if e["path"].startswith("/api/users/") or e["path"].startswith("/api/orders/")
    ]
    if len(enum_reqs) >= breach_config.ENUM_REQUESTS:
        rules.append("R4")
        explanations.append({
            "rule": "R4",
            "name": "enumeration",
            "observed": len(enum_reqs),
            "threshold": breach_config.ENUM_REQUESTS,
            "detail": (
                f"Actor made {len(enum_reqs)} requests to /api/users/<id> or /api/orders/<id> "
                f"within {breach_config.WINDOW_MINUTES} min (threshold >= {breach_config.ENUM_REQUESTS})."
            ),
        })

    if not rules:
        return None

    # R5: anonymous_sensitive
    if event.get("anonymous") and any(r in rules for r in ("R1", "R2", "R3", "R4")):
        rules.append("R5")
        explanations.append({
            "rule": "R5",
            "name": "anonymous_sensitive",
            "observed": True,
            "threshold": "authenticated",
            "detail": "Anonymous caller triggered a sensitive rule; severity raised by one level.",
        })

    return {"rules": rules, "explanations": explanations}


def _evaluate_and_upsert_incident(conn, event_row: dict, baseline: dict) -> int | None:
    ts_dt = _parse_dt(event_row["ts"])
    win_start = _fmt_dt(ts_dt - timedelta(minutes=breach_config.WINDOW_MINUTES))
    actor_key = event_row["actor_key"]

    win_events = [
        dict(r)
        for r in conn.execute(
            "SELECT * FROM access_events WHERE actor_key = ? AND ts >= ? AND ts <= ? ORDER BY id ASC",
            (actor_key, win_start, event_row["ts"]),
        ).fetchall()
    ]
    ev_ids = [e["id"] for e in win_events]
    if ev_ids:
        ph = ",".join("?" * len(ev_ids))
        win_subjects = [
            dict(r)
            for r in conn.execute(
                f"SELECT * FROM access_event_subjects WHERE event_id IN ({ph})",
                tuple(ev_ids),
            ).fetchall()
        ]
    else:
        win_subjects = []

    res = evaluate_event_dict(event_row, win_events, win_subjects, baseline, now_dt=ts_dt)
    if res is None:
        return None

    rules = res["rules"]
    explanations = res["explanations"]
    rule_family = "export_attempt" if rules == ["R2_attempted"] else "breach"
    win_bucket = int(ts_dt.timestamp() // (breach_config.WINDOW_MINUTES * 60))
    dedupe_key = f"{actor_key}|{rule_family}|{win_bucket}"

    existing = conn.execute(
        "SELECT * FROM incidents WHERE dedupe_key = ?",
        (dedupe_key,),
    ).fetchone()

    if rule_family == "export_attempt":
        rel_ev_ids = [e["id"] for e in win_events if e["path"] == "/api/admin/export" and e["status"] in (401, 403)]
    else:
        rel_ev_ids = ev_ids

    if existing is not None:
        inc_id = existing["id"]
        for eid in rel_ev_ids:
            conn.execute("INSERT OR IGNORE INTO incident_events (incident_id, event_id) VALUES (?, ?)", (inc_id, eid))
        all_ev_rows = conn.execute(
            "SELECT event_id FROM incident_events WHERE incident_id = ? ORDER BY event_id ASC",
            (inc_id,),
        ).fetchall()
        all_ev_ids = [r["event_id"] for r in all_ev_rows]
        merged_rules = sorted(set(json.loads(existing["rules_json"])) | set(rules))
        old_exps = {e["rule"]: e for e in json.loads(existing["explanations_json"])}
        for e in explanations:
            old_exps[e["rule"]] = e
        merged_exps = [old_exps[k] for k in sorted(old_exps.keys())]
    else:
        all_ev_ids = sorted(set(rel_ev_ids))
        merged_rules = sorted(set(rules))
        merged_exps = explanations

    if all_ev_ids:
        ph = ",".join("?" * len(all_ev_ids))
        all_subs = [
            dict(r)
            for r in conn.execute(
                f"SELECT * FROM access_event_subjects WHERE event_id IN ({ph})",
                tuple(all_ev_ids),
            ).fetchall()
        ]
    else:
        all_subs = []

    exposed_people = {s["user_id"] for s in all_subs if s["confidence"] == "confirmed" and s["user_id"]}
    possible_people = {s["user_id"] for s in all_subs if s["confidence"] == "possible" and s["user_id"]}
    exposed_fields = set()
    for s in all_subs:
        exposed_fields.update(json.loads(s["fields_json"]))

    has_minors = _check_possible_minors(exposed_people, ts_dt)
    severity, _ = _compute_severity(
        merged_rules, len(exposed_people), exposed_fields, has_minors, bool(event_row["anonymous"])
    )
    digest = _compute_evidence_digest(conn, all_ev_ids)
    sim_flag = 1 if _is_simulated() else 0

    if existing is not None:
        conn.execute(
            """
            UPDATE incidents
            SET last_seen = ?, severity = ?, rules_json = ?, explanations_json = ?,
                exposed_people_count = ?, possibly_exposed_count = ?, evidence_digest = ?
            WHERE id = ?
            """,
            (
                event_row["ts"],
                severity,
                json.dumps(merged_rules),
                json.dumps(merged_exps),
                len(exposed_people),
                len(possible_people),
                digest,
                inc_id,
            ),
        )
        return inc_id

    cur = conn.execute(
        """
        INSERT INTO incidents
            (dedupe_key, status, severity, actor_key, first_seen, last_seen,
             rules_json, explanations_json, exposed_people_count, possibly_exposed_count,
             evidence_digest, simulated)
        VALUES (?, 'detected', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            dedupe_key,
            severity,
            actor_key,
            event_row["ts"],
            event_row["ts"],
            json.dumps(merged_rules),
            json.dumps(merged_exps),
            len(exposed_people),
            len(possible_people),
            digest,
            sim_flag,
        ),
    )
    inc_id = cur.lastrowid
    for eid in all_ev_ids:
        conn.execute("INSERT OR IGNORE INTO incident_events (incident_id, event_id) VALUES (?, ?)", (inc_id, eid))

    audit.append(
        actor="system:breach",
        actor_role="system",
        event_type="breach_incident_detected",
        subject_user_id=None,
        payload={
            "incident_id": inc_id,
            "severity": severity,
            "rules": merged_rules,
            "exposed_people_count": len(exposed_people),
        },
        simulated=bool(sim_flag),
        conn=conn,
    )
    return inc_id


def record_access_event(
    caller: dict,
    method: str,
    path: str,
    query_table: str | None,
    status_code: int,
    body_obj: object,
) -> None:
    """Record one access_event, any exposed subjects, and run inline detection (fail-safe)."""
    try:
        ts_iso = clock.now_iso()
        sim_int = 1 if _is_simulated() else 0
        anon_int = 0 if caller.get("authenticated") else 1
        actor_key = caller.get("actor") or f"anonymous@{caller.get('ip', 'unknown')}"
        actor_role = caller.get("role") or "anonymous"
        ip = caller.get("ip") or "unknown"

        if 200 <= status_code < 300:
            outcome = "ok"
        elif status_code in (401, 403):
            outcome = "denied"
        elif status_code == 404:
            outcome = "not_found"
        elif status_code in (400, 415):
            outcome = "bad_request"
        else:
            outcome = "error"

        subjects, rows_returned = _extract_subjects(path, query_table, status_code, body_obj)
        baseline = compute_baseline()

        with audit.get_lock():
            conn = db.get_connection()
            try:
                conn.execute("BEGIN IMMEDIATE")
                cur = conn.execute(
                    """
                    INSERT INTO access_events
                        (ts, simulated, actor_key, actor_role, ip, method, path,
                         query_table, status, rows_returned, anonymous, outcome)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ts_iso,
                        sim_int,
                        actor_key,
                        actor_role,
                        ip,
                        method,
                        path,
                        query_table,
                        status_code,
                        rows_returned,
                        anon_int,
                        outcome,
                    ),
                )
                event_id = cur.lastrowid
                for tbl, uid, conf, fields in subjects:
                    conn.execute(
                        """
                        INSERT INTO access_event_subjects
                            (event_id, table_name, user_id, confidence, fields_json)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (event_id, tbl, uid, conf, json.dumps(fields)),
                    )
                event_row = {
                    "id": event_id,
                    "ts": ts_iso,
                    "actor_key": actor_key,
                    "actor_role": actor_role,
                    "path": path,
                    "status": status_code,
                    "anonymous": anon_int,
                }
                _evaluate_and_upsert_incident(conn, event_row, baseline)
                conn.commit()
            except Exception:
                if conn.in_transaction:
                    conn.rollback()
                raise
            finally:
                conn.close()
    except Exception as exc:
        try:
            audit.append(
                actor="system:breach",
                actor_role="system",
                event_type="instrumentation_error",
                subject_user_id=None,
                payload={"error_type": type(exc).__name__, "path": path},
                simulated=_is_simulated(),
            )
        except Exception:
            pass


def scan_all(actor: str, actor_role: str) -> dict:
    """Idempotently re-evaluate all stored access_events against detection rules."""
    baseline = compute_baseline()
    created_or_updated = set()
    with audit.get_lock():
        conn = db.get_connection()
        try:
            conn.execute("BEGIN IMMEDIATE")
            events = [dict(r) for r in conn.execute("SELECT * FROM access_events ORDER BY id ASC").fetchall()]
            for ev in events:
                inc_id = _evaluate_and_upsert_incident(conn, ev, baseline)
                if inc_id is not None:
                    created_or_updated.add(inc_id)
            audit.append(
                actor=actor,
                actor_role=actor_role,
                event_type="breach_scan_run",
                subject_user_id=None,
                payload={"events_scanned": len(events), "incidents_touched": len(created_or_updated)},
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
    return {"events_scanned": len(events), "incidents_touched": len(created_or_updated)}


def list_incidents(status: str | None = None, severity: str | None = None, page: int = 1, page_size: int = 50) -> dict:
    page = max(1, page)
    offset = (page - 1) * page_size
    clauses = []
    params: list[object] = []
    if status:
        clauses.append("status = ?")
        params.append(status)
    if severity:
        clauses.append("severity = ?")
        params.append(severity)
    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""

    conn = db.get_connection()
    try:
        total = conn.execute(f"SELECT COUNT(*) FROM incidents {where_sql}", tuple(params)).fetchone()[0]
        rows = conn.execute(
            f"SELECT * FROM incidents {where_sql} ORDER BY id DESC LIMIT ? OFFSET ?",
            tuple(params) + (page_size, offset),
        ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["rules"] = json.loads(d.pop("rules_json"))
            d["explanations"] = json.loads(d.pop("explanations_json"))
            d["simulated"] = bool(d["simulated"])
            out.append(d)
        return {"incidents": out, "total": total, "page": page}
    finally:
        conn.close()


def get_incident_detail(incident_id: int) -> dict | None:
    conn = db.get_connection()
    try:
        row = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        if row is None:
            return None
        ev_rows = conn.execute(
            """
            SELECT ae.*
            FROM access_events ae
            JOIN incident_events ie ON ie.event_id = ae.id
            WHERE ie.incident_id = ?
            ORDER BY ae.id ASC
            """,
            (incident_id,),
        ).fetchall()
        note_rows = conn.execute(
            "SELECT * FROM incident_notes WHERE incident_id = ? ORDER BY id ASC",
            (incident_id,),
        ).fetchall()
        ev_ids = [e["id"] for e in ev_rows]
        recomputed = _compute_evidence_digest(conn, ev_ids)
    finally:
        conn.close()

    d = dict(row)
    d["rules"] = json.loads(d.pop("rules_json"))
    d["explanations"] = json.loads(d.pop("explanations_json"))
    d["simulated"] = bool(d["simulated"])
    d["evidence_intact"] = (recomputed == d["evidence_digest"])
    d["events"] = [dict(e) for e in ev_rows]
    d["notes"] = [dict(n) for n in note_rows]
    return d


def get_incident_exposure(incident_id: int, page: int = 1, page_size: int = 50) -> dict | None:
    conn = db.get_connection()
    try:
        inc = conn.execute("SELECT id FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        if inc is None:
            return None
        sub_rows = conn.execute(
            """
            SELECT s.table_name, s.user_id, s.confidence, s.fields_json
            FROM access_event_subjects s
            JOIN incident_events ie ON ie.event_id = s.event_id
            WHERE ie.incident_id = ?
            """,
            (incident_id,),
        ).fetchall()
        sup_set = {r["user_id"] for r in conn.execute("SELECT user_id FROM suppression_list").fetchall()}
    finally:
        conn.close()

    confirmed_map: dict[str, set[str]] = {}
    possible_map: dict[str, set[str]] = {}
    for r in sub_rows:
        uid = r["user_id"]
        if not uid:
            continue
        fields = json.loads(r["fields_json"])
        target = confirmed_map if r["confidence"] == "confirmed" else possible_map
        target.setdefault(uid, set()).update(fields)

    all_confirmed = [
        {"user_id": uid, "fields": sorted(fset), "erased": uid in sup_set}
        for uid, fset in sorted(confirmed_map.items())
    ]
    all_possible = [
        {"user_id": uid, "fields": sorted(fset), "erased": uid in sup_set}
        for uid, fset in sorted(possible_map.items())
    ]
    start = (max(1, page) - 1) * page_size
    return {
        "incident_id": incident_id,
        "page": max(1, page),
        "total_exposed": len(all_confirmed),
        "total_possibly_exposed": len(all_possible),
        "exposed": all_confirmed[start : start + page_size],
        "possibly_exposed": all_possible[start : start + page_size],
    }


def update_incident_status(incident_id: int, new_status: str, actor: str, actor_role: str) -> tuple[int, dict]:
    conn = db.get_connection()
    try:
        row = conn.execute("SELECT status FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        if row is None:
            return 404, {"error": "incident_not_found", "message": "Incident not found."}
        cur_status = row["status"]
        if new_status not in VALID_TRANSITIONS.get(cur_status, set()):
            return 409, {
                "error": "invalid_transition",
                "message": f"Cannot transition from '{cur_status}' to '{new_status}'.",
            }
        with audit.get_lock():
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("UPDATE incidents SET status = ? WHERE id = ?", (new_status, incident_id))
            audit.append(
                actor=actor,
                actor_role=actor_role,
                event_type="breach_incident_status_changed",
                subject_user_id=None,
                payload={"incident_id": incident_id, "from": cur_status, "to": new_status},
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
    return 200, get_incident_detail(incident_id)


def add_incident_note(incident_id: int, text: str, actor: str, actor_role: str) -> tuple[int, dict]:
    if not isinstance(text, str) or not (1 <= len(text.strip()) <= 1000):
        return 400, {"error": "invalid_note", "message": "Note text must be 1..1000 characters."}
    now_iso = clock.now_iso()
    clean = text.strip()
    with audit.get_lock():
        conn = db.get_connection()
        try:
            if conn.execute("SELECT 1 FROM incidents WHERE id = ?", (incident_id,)).fetchone() is None:
                return 404, {"error": "incident_not_found", "message": "Incident not found."}
            conn.execute("BEGIN IMMEDIATE")
            cur = conn.execute(
                "INSERT INTO incident_notes (incident_id, author, ts, text) VALUES (?, ?, ?, ?)",
                (incident_id, actor, now_iso, clean),
            )
            audit.append(
                actor=actor,
                actor_role=actor_role,
                event_type="breach_incident_note_added",
                subject_user_id=None,
                payload={"incident_id": incident_id, "note_id": cur.lastrowid},
                simulated=_is_simulated(),
                conn=conn,
            )
            conn.commit()
            note_id = cur.lastrowid
        except Exception:
            if conn.in_transaction:
                conn.rollback()
            raise
        finally:
            conn.close()
    return 200, {"id": note_id, "incident_id": incident_id, "author": actor, "ts": now_iso, "text": clean}


def _plain_labels(fields: list[str]) -> list[str]:
    labels = []
    for f in fields:
        lbl = FIELD_PLAIN_LABELS.get(f, f"your {f.replace('_', ' ')}")
        if lbl not in labels:
            labels.append(lbl)
    return labels


def preview_alerts(incident_id: int) -> tuple[int, dict]:
    exp = get_incident_exposure(incident_id, page=1, page_size=10000)
    if exp is None:
        return 404, {"error": "incident_not_found", "message": "Incident not found."}

    inc = get_incident_detail(incident_id)
    uids = [e["user_id"] for e in exp["exposed"]]
    user_info: dict[str, dict] = {}
    if uids:
        shop_conn = _open_shop_ro()
        try:
            ph = ",".join("?" * len(uids))
            for r in shop_conn.execute(
                f"SELECT id, name, email, phone FROM users WHERE id IN ({ph})",
                tuple(uids),
            ).fetchall():
                user_info[r["id"]] = dict(r)
        finally:
            shop_conn.close()

    alerts = []
    for entry in exp["exposed"]:
        uid = entry["user_id"]
        u = user_info.get(uid)
        is_erased = entry["erased"] or u is None or u.get("name") == "Erased user"
        labels = _plain_labels(entry["fields"])
        cats_str = ", ".join(labels)

        if is_erased:
            greeting = "Hello,"
            to_masked = "erased subject - contact data no longer held, cannot be notified"
            erased_note = "erased subject - contact data no longer held, cannot be notified"
        else:
            first_name = (u.get("name") or "").split()[0] if u.get("name") else ""
            greeting = f"Hello {first_name}," if first_name else "Hello,"
            to_masked = identity.mask_email(u.get("email"))
            erased_note = None

        subject = f"SIMULATED Notice: Security incident #{incident_id} involving your data"
        body = (
            "SIMULATED - not actually sent.\n\n"
            f"{greeting}\n\n"
            f"What happened: We detected unusual data access on {inc['first_seen'][:10]} (incident #{incident_id}).\n"
            f"Your data involved: {cats_str}.\n"
            "What we are doing: Our team is investigating and securing access controls. "
            "Your jurisdiction may require notification within a set time - confirm with qualified advice.\n"
            "What you can do: Watch for unexpected messages, review your /consent settings, or contact our privacy desk at privacy-desk@example.invalid.\n"
        )
        alerts.append({
            "user_id": uid,
            "erased": is_erased,
            "erased_note": erased_note,
            "to_masked": to_masked,
            "categories": labels,
            "subject": subject,
            "body": body,
            "simulated": True,
            "status": "simulated_not_sent",
        })

    return 200, {"incident_id": incident_id, "count": len(alerts), "alerts": alerts}


def send_alerts(incident_id: int, actor: str, actor_role: str) -> tuple[int, dict]:
    inc = get_incident_detail(incident_id)
    if inc is None:
        return 404, {"error": "incident_not_found", "message": "Incident not found."}
    if inc["status"] not in ("confirmed", "contained", "closed"):
        return 409, {
            "error": "confirmation_required",
            "message": "Alerts can only be queued after the incident status is 'confirmed' or later.",
        }

    _, prev = preview_alerts(incident_id)
    now_iso = clock.now_iso()
    queued = 0
    with audit.get_lock():
        conn = db.get_connection()
        try:
            conn.execute("PRAGMA defer_foreign_keys=ON")
            conn.execute("BEGIN IMMEDIATE")
            au_seq = conn.execute("SELECT seq FROM sqlite_sequence WHERE name = 'audit_log'").fetchone()
            au_max = conn.execute("SELECT MAX(seq) AS m FROM audit_log").fetchone()
            pred_au = max(au_seq["seq"] if au_seq else 0, au_max["m"] if au_max and au_max["m"] else 0) + 1

            for a in prev["alerts"]:
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO incident_alerts
                        (incident_id, user_id, channel, to_masked, subject, body,
                         status, simulated, created_at, audit_seq)
                    VALUES (?, ?, 'email', ?, ?, ?, 'simulated_not_sent', 1, ?, ?)
                    """,
                    (incident_id, a["user_id"], a["to_masked"], a["subject"], a["body"], now_iso, pred_au),
                )
                if cur.rowcount > 0:
                    queued += 1

            audit.append(
                actor=actor,
                actor_role=actor_role,
                event_type="breach_alerts_sent",
                subject_user_id=None,
                payload={"incident_id": incident_id, "queued": queued, "simulated": True},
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

    return 200, {"incident_id": incident_id, "queued": queued, "simulated": True, "status": "simulated_not_sent"}


def get_customer_alerts(user_id: str) -> list[dict]:
    conn = db.get_connection()
    try:
        rows = conn.execute(
            "SELECT * FROM incident_alerts WHERE user_id = ? ORDER BY id DESC",
            (user_id,),
        ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["simulated"] = bool(d["simulated"])
            out.append(d)
        return out
    finally:
        conn.close()


def generate_report(incident_id: int) -> tuple[int, dict]:
    inc = get_incident_detail(incident_id)
    if inc is None:
        return 404, {"error": "incident_not_found", "message": "Incident not found."}
    exp = get_incident_exposure(incident_id, page=1, page_size=10000)
    all_fields = sorted({f for e in exp["exposed"] for f in e["fields"]})
    categories = _plain_labels(all_fields)
    exposed_uids = {e["user_id"] for e in exp["exposed"]}
    has_minors = _check_possible_minors(exposed_uids, _parse_dt(inc["first_seen"]))
    people_cats = ["customers"]
    if has_minors:
        people_cats.append("possible minors (heuristic)")

    breach_lims = [
        l["description"]
        for l in guidance.LIMITATIONS
        if l["id"] in (
            "third_party_copies",
            "breach_direct_filesystem_blindspot",
            "breach_misuse_unknown",
            "breach_small_sample_baseline",
        )
    ]

    report = {
        "incident_id": inc["id"],
        "status": "DRAFT - NOT FILED",
        "detected_at": inc["first_seen"],
        "timeline": [
            {"ts": ev["ts"], "method": ev["method"], "path": ev["path"], "status": ev["status"], "rows": ev["rows_returned"]}
            for ev in inc["events"]
        ],
        "nature_of_incident": "; ".join(e["detail"] for e in inc["explanations"]),
        "data_categories": categories,
        "people_affected": {
            "exact_count": exp["total_exposed"],
            "possibly_affected_count": exp["total_possibly_exposed"],
            "categories_of_people": people_cats,
        },
        "likely_consequences": {
            "note": "Assumptions to be reviewed by qualified advisers; never claim no harm.",
            "items": [
                "Potential unauthorised disclosure of contact or order details.",
                "Your jurisdiction may require notification within a set time - confirm with qualified advice.",
            ],
        },
        "measures_taken": {
            "incident_status": inc["status"],
            "notes": [n["text"] for n in inc["notes"]],
        },
        "contact_point": "privacy-desk@example.invalid (placeholder)",
        "limitations": breach_lims,
        "disclaimer": guidance.DISCLAIMER,
    }
    return 200, report


def validate_report_schema(report: dict) -> list[str]:
    """Independent validator for the regulator-style draft incident report schema."""
    required = {
        "incident_id",
        "status",
        "detected_at",
        "timeline",
        "nature_of_incident",
        "data_categories",
        "people_affected",
        "likely_consequences",
        "measures_taken",
        "contact_point",
        "limitations",
        "disclaimer",
    }
    errs = []
    missing = required - set(report.keys())
    if missing:
        errs.append(f"Missing keys: {sorted(missing)}")
    if report.get("status") != "DRAFT - NOT FILED":
        errs.append("status must be 'DRAFT - NOT FILED'")
    if not report.get("limitations"):
        errs.append("limitations must be non-empty")
    pa = report.get("people_affected", {})
    if not isinstance(pa.get("exact_count"), int) or not isinstance(pa.get("possibly_affected_count"), int):
        errs.append("people_affected counts must be integers")
    return errs
