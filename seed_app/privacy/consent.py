"""Purpose-by-purpose consent registry, append-only ledger, rules, and enforcement."""

from datetime import date, datetime
import functools
import hashlib
import sqlite3
import threading
import time

from . import audit, clock, config, db

_RATE_LOCK = threading.Lock()
_CONSENT_RATE: dict[str, list[float]] = {}
CONSENT_RATE_MAX = 10
CONSENT_RATE_WINDOW = 60

BASIS_NOTE = (
    "The 'basis' classification reflects this engine's transparency mapping, "
    "not a formal legal determination."
)

# Explicit allow-list of non-personal fields/columns for schema coverage checks.
NON_PERSONAL = {
    ("sqlite", "users"): {"id", "created_at"},
    ("sqlite", "orders"): {"id", "user_id", "item", "amount", "status", "created_at"},
    ("sqlite", "tickets"): {"id", "user_id", "subject", "created_at"},
    ("file", "data/analytics/*.json"): {"event", "ts"},
    ("file", "data/exports/orders_export_*.json"): {
        "order_id",
        "item",
        "amount",
        "status",
        "created_at",
    },
    ("file", "logs/access.log"): {"ts", "endpoint", "method", "rows"},
    ("file", "logs/app.log"): {"ts", "level", "event", "order", "ticket", "total", "ip"},
}

PURPOSES = [
    {
        "purpose_id": "account_management",
        "label": "Account Management",
        "description": "Maintain your customer profile, identity, and account preferences.",
        "basis": "contract",
        "consent_based": 0,
        "min_age": None,
    },
    {
        "purpose_id": "order_fulfilment",
        "label": "Order Fulfilment",
        "description": "Deliver purchased items and contact you about shipping or delivery.",
        "basis": "contract",
        "consent_based": 0,
        "min_age": None,
    },
    {
        "purpose_id": "customer_support",
        "label": "Customer Support",
        "description": "Respond to support tickets and resolve issues with your orders.",
        "basis": "contract",
        "consent_based": 0,
        "min_age": None,
    },
    {
        "purpose_id": "service_operations",
        "label": "Service Operations & Logging",
        "description": "Operate application logs, staff access records, and operational order exports.",
        "basis": "legitimate_interest",
        "consent_based": 0,
        "min_age": None,
    },
    {
        "purpose_id": "backup_recovery",
        "label": "Backup & Recovery",
        "description": "Preserve periodic user snapshots for disaster recovery.",
        "basis": "legitimate_interest",
        "consent_based": 0,
        "min_age": None,
    },
    {
        "purpose_id": "marketing_sms",
        "label": "Marketing SMS",
        "description": "Send promotional offers and festive discounts via SMS.",
        "basis": "consent",
        "consent_based": 1,
        "min_age": 18,
    },
    {
        "purpose_id": "marketing_email",
        "label": "Marketing Email",
        "description": "Send newsletters, new arrivals, and promotional offers by email.",
        "basis": "consent",
        "consent_based": 1,
        "min_age": 18,
    },
    {
        "purpose_id": "analytics",
        "label": "Product Analytics & Session Cache",
        "description": (
            "Measure site activity and cache active shopping carts. "
            "Note: the seed analytics field 'phone_hash_hint' actually contains a raw phone number."
        ),
        "basis": "consent",
        "consent_based": 1,
        "min_age": 18,
    },
]

FIELD_REGISTRY = [
    # account_management
    ("sqlite", "users", "name", "account_management", "required"),
    ("sqlite", "users", "email", "account_management", "required"),
    ("sqlite", "users", "dob", "account_management", "required"),
    ("sqlite", "users", "city", "account_management", "required"),
    # order_fulfilment
    ("sqlite", "users", "phone", "order_fulfilment", "required"),
    ("sqlite", "users", "address", "order_fulfilment", "required"),
    ("sqlite", "users", "pincode", "order_fulfilment", "required"),
    ("sqlite", "orders", "ship_address", "order_fulfilment", "required"),
    ("sqlite", "orders", "ship_phone", "order_fulfilment", "required"),
    # customer_support
    ("sqlite", "tickets", "message", "customer_support", "required"),
    ("sqlite", "users", "email", "customer_support", "required"),
    ("sqlite", "users", "phone", "customer_support", "required"),
    # marketing_sms
    ("sqlite", "users", "name", "marketing_sms", "optional"),
    ("sqlite", "users", "phone", "marketing_sms", "optional"),
    ("sqlite", "marketing_list", "name", "marketing_sms", "optional"),
    ("sqlite", "marketing_list", "phone", "marketing_sms", "optional"),
    ("sqlite", "marketing_list", "segment", "marketing_sms", "optional"),
    # marketing_email
    ("sqlite", "users", "name", "marketing_email", "optional"),
    ("sqlite", "users", "email", "marketing_email", "optional"),
    ("sqlite", "marketing_list", "name", "marketing_email", "optional"),
    ("sqlite", "marketing_list", "email", "marketing_email", "optional"),
    ("sqlite", "marketing_list", "segment", "marketing_email", "optional"),
    # analytics
    ("file", "data/analytics/*.json", "user", "analytics", "optional"),
    ("file", "data/analytics/*.json", "device", "analytics", "optional"),
    ("file", "data/analytics/*.json", "city", "analytics", "optional"),
    ("file", "data/analytics/*.json", "phone_hash_hint", "analytics", "optional"),
    ("file", "data/cache/session_cache.json", "name", "analytics", "optional"),
    ("file", "data/cache/session_cache.json", "email", "analytics", "optional"),
    ("file", "data/cache/session_cache.json", "cart", "analytics", "optional"),
    # service_operations
    ("file", "logs/app.log", "name", "service_operations", "required"),
    ("file", "logs/app.log", "phone", "service_operations", "required"),
    ("file", "logs/app.log", "email", "service_operations", "required"),
    ("file", "logs/app.log", "address", "service_operations", "required"),
    ("file", "logs/app.log", "ticket_message", "service_operations", "required"),
    ("file", "logs/access.log", "actor", "service_operations", "required"),
    ("file", "data/exports/orders_export_*.json", "user_id", "service_operations", "required"),
    ("file", "data/exports/orders_export_*.json", "ship_address", "service_operations", "required"),
    ("file", "data/exports/orders_export_*.json", "ship_phone", "service_operations", "required"),
    # backup_recovery
    ("file", "data/backups/users_backup_*.json", "id", "backup_recovery", "required"),
    ("file", "data/backups/users_backup_*.json", "name", "backup_recovery", "required"),
    ("file", "data/backups/users_backup_*.json", "email", "backup_recovery", "required"),
    ("file", "data/backups/users_backup_*.json", "phone", "backup_recovery", "required"),
    ("file", "data/backups/users_backup_*.json", "dob", "backup_recovery", "required"),
    ("file", "data/backups/users_backup_*.json", "city", "backup_recovery", "required"),
    ("file", "data/backups/users_backup_*.json", "pincode", "backup_recovery", "required"),
    ("file", "data/backups/users_backup_*.json", "address", "backup_recovery", "required"),
    ("file", "data/backups/users_backup_*.json", "created_at", "backup_recovery", "required"),
]

FIELD_NOTES = {
    ("file", "data/analytics/*.json", "phone_hash_hint"): (
        "Seed data stores a raw formatted phone number in 'phone_hash_hint' despite its name."
    )
}


def _get_shop_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(config.get_shop_db_path(), timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def seed_purposes_and_registry(db_path: str | None = None) -> None:
    """Idempotently seed consent_purposes and field_registry."""
    conn = db.get_connection(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        for p in PURPOSES:
            conn.execute(
                """
                INSERT INTO consent_purposes
                    (purpose_id, label, description, basis, consent_based, min_age)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(purpose_id) DO UPDATE SET
                    label = excluded.label,
                    description = excluded.description,
                    basis = excluded.basis,
                    consent_based = excluded.consent_based,
                    min_age = excluded.min_age
                """,
                (
                    p["purpose_id"],
                    p["label"],
                    p["description"],
                    p["basis"],
                    p["consent_based"],
                    p["min_age"],
                ),
            )
        for layer, location, field, purpose_id, necessity in FIELD_REGISTRY:
            conn.execute(
                """
                INSERT OR IGNORE INTO field_registry
                    (layer, location, field, purpose_id, necessity)
                VALUES (?, ?, ?, ?, ?)
                """,
                (layer, location, field, purpose_id, necessity),
            )
        conn.commit()
    except Exception:
        if conn.in_transaction:
            conn.rollback()
        raise
    finally:
        conn.close()


def _compute_age(dob_str: str, now_dt: datetime) -> int:
    born = date.fromisoformat(dob_str)
    today = now_dt.date()
    return today.year - born.year - ((today.month, today.day) < (born.month, born.day))


def _get_user_dob(user_id: str) -> str | None:
    conn = _get_shop_connection()
    try:
        row = conn.execute("SELECT dob FROM users WHERE id = ?", (user_id,)).fetchone()
        return row["dob"] if row is not None else None
    finally:
        conn.close()


def user_exists(user_id: str) -> bool:
    conn = _get_shop_connection()
    try:
        row = conn.execute("SELECT 1 FROM users WHERE id = ?", (user_id,)).fetchone()
        return row is not None
    finally:
        conn.close()


def _purpose_text_hash(label: str, description: str, fields: list[dict]) -> str:
    sorted_fields = sorted(
        f"{f['layer']}:{f['location']}:{f['field']}:{f['necessity']}" for f in fields
    )
    material = label + "\n" + description + "\n" + "\n".join(sorted_fields)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def get_purposes() -> list[dict]:
    """Return all purposes with their registered fields."""
    conn = db.get_connection()
    try:
        p_rows = conn.execute(
            "SELECT purpose_id, label, description, basis, consent_based, min_age FROM consent_purposes ORDER BY rowid"
        ).fetchall()
        f_rows = conn.execute(
            "SELECT layer, location, field, purpose_id, necessity FROM field_registry ORDER BY id"
        ).fetchall()
    finally:
        conn.close()

    by_purpose: dict[str, list[dict]] = {}
    for f in f_rows:
        entry = {
            "layer": f["layer"],
            "location": f["location"],
            "field": f["field"],
            "necessity": f["necessity"],
        }
        note = FIELD_NOTES.get((f["layer"], f["location"], f["field"]))
        if note:
            entry["note"] = note
        by_purpose.setdefault(f["purpose_id"], []).append(entry)

    out = []
    for p in p_rows:
        out.append(
            {
                "purpose_id": p["purpose_id"],
                "label": p["label"],
                "description": p["description"],
                "basis": p["basis"],
                "consent_based": bool(p["consent_based"]),
                "min_age": p["min_age"],
                "fields": by_purpose.get(p["purpose_id"], []),
            }
        )
    return out


def check(user_id: str, purpose_id: str) -> dict:
    """Evaluate whether user_id currently has valid consent for purpose_id."""
    conn = db.get_connection()
    try:
        p_row = conn.execute(
            "SELECT consent_based, min_age FROM consent_purposes WHERE purpose_id = ?",
            (purpose_id,),
        ).fetchone()
        if p_row is None:
            return {
                "allowed": False,
                "status": "unknown_purpose",
                "event_id": None,
                "audit_seq": None,
                "reason": "Unknown purpose.",
            }

        cur = conn.execute(
            """
            SELECT status, last_event_id, audit_seq
            FROM consent_current
            WHERE user_id = ? AND purpose_id = ?
            """,
            (user_id, purpose_id),
        ).fetchone()
        suppressed = conn.execute(
            "SELECT 1 FROM suppression_list WHERE user_id = ?",
            (user_id,),
        ).fetchone()
    finally:
        conn.close()

    if p_row["consent_based"] and suppressed is not None:
        return {
            "allowed": False,
            "status": "erased",
            "event_id": cur["last_event_id"] if cur is not None else None,
            "audit_seq": cur["audit_seq"] if cur is not None else None,
            "reason": "User data has been erased.",
        }

    if p_row["min_age"] is not None:
        dob = _get_user_dob(user_id)
        if dob is not None and _compute_age(dob, clock.now()) < p_row["min_age"]:
            return {
                "allowed": False,
                "status": "age_restricted",
                "event_id": cur["last_event_id"] if cur is not None else None,
                "audit_seq": cur["audit_seq"] if cur is not None else None,
                "reason": "User does not meet the minimum age for this purpose.",
            }

    if cur is None:
        return {
            "allowed": False,
            "status": "never_granted",
            "event_id": None,
            "audit_seq": None,
            "reason": "No consent grant has been recorded for this purpose.",
        }

    if cur["status"] == "withdrawn":
        return {
            "allowed": False,
            "status": "withdrawn",
            "event_id": cur["last_event_id"],
            "audit_seq": cur["audit_seq"],
            "reason": "Consent for this purpose has been withdrawn.",
        }

    return {
        "allowed": True,
        "status": "granted",
        "event_id": cur["last_event_id"],
        "audit_seq": cur["audit_seq"],
        "reason": "Active consent grant on record.",
    }


def require_consent(purpose_id: str):
    """Decorator for future action handlers requiring consent for purpose_id."""
    def decorator(fn):
        @functools.wraps(fn)
        def wrapper(user_id: str, *args, **kwargs):
            res = check(user_id, purpose_id)
            if not res["allowed"]:
                raise PermissionError(res["status"])
            return fn(user_id, *args, **kwargs)

        return wrapper

    return decorator


def _check_rate_limit(actor: str) -> bool:
    now_mono = time.monotonic()
    cutoff = now_mono - CONSENT_RATE_WINDOW
    with _RATE_LOCK:
        recent = [t for t in _CONSENT_RATE.get(actor, []) if t > cutoff]
        if len(recent) >= CONSENT_RATE_MAX:
            _CONSENT_RATE[actor] = recent
            return False
        recent.append(now_mono)
        _CONSENT_RATE[actor] = recent
        return True


def clear_rate_limits() -> None:
    with _RATE_LOCK:
        _CONSENT_RATE.clear()


def get_user_consent_state(user_id: str) -> dict:
    """Return policy_version and per-purpose status for user_id."""
    purposes = get_purposes()
    conn = db.get_connection()
    try:
        policy_version = db.get_setting(conn, "consent_policy_version", "2026-12-v1")
        rows = conn.execute(
            """
            SELECT purpose_id, status, since, last_event_id
            FROM consent_current
            WHERE user_id = ?
            """,
            (user_id,),
        ).fetchall()
    finally:
        conn.close()

    current_map = {r["purpose_id"]: dict(r) for r in rows}
    items = []
    for p in purposes:
        cur = current_map.get(p["purpose_id"])
        items.append(
            {
                "purpose_id": p["purpose_id"],
                "label": p["label"],
                "description": p["description"],
                "basis": p["basis"],
                "consent_based": p["consent_based"],
                "min_age": p["min_age"],
                "status": cur["status"] if cur else "never_granted",
                "since": cur["since"] if cur else None,
                "last_event_id": cur["last_event_id"] if cur else None,
                "fields": p["fields"],
            }
        )
    return {
        "user_id": user_id,
        "policy_version": policy_version,
        "basis_note": BASIS_NOTE,
        "purposes": items,
    }


def record_change(
    user_id: str,
    purpose_id: str,
    action: str,
    actor: str,
    actor_role: str,
    channel: str,
    extra_audit_payload: dict | None = None,
    bypass_rate_limit: bool = False,
) -> tuple[int, dict]:
    """Record a grant or withdraw event atomically with its audit_log entry."""
    if not bypass_rate_limit and not _check_rate_limit(actor):
        return 429, {"error": "rate_limited", "message": "Too many consent changes. Please wait."}

    purposes_by_id = {p["purpose_id"]: p for p in get_purposes()}
    purpose = purposes_by_id.get(purpose_id)
    if purpose is None:
        return 400, {"error": "unknown_purpose", "message": "Unknown consent purpose."}

    if not purpose["consent_based"]:
        return 409, {
            "error": "not_consent_based",
            "message": "This purpose does not rely on consent. To remove this data use an erasure request.",
        }

    dob = _get_user_dob(user_id)
    if dob is None:
        return 404, {"error": "user_not_found", "message": "User not found."}

    if action == "grant":
        conn_sup = db.get_connection()
        try:
            sup = conn_sup.execute(
                "SELECT 1 FROM suppression_list WHERE user_id = ?", (user_id,)
            ).fetchone()
        finally:
            conn_sup.close()
        if sup is not None:
            return 409, {"error": "already_erased", "message": "User data has been erased."}

    if action == "grant" and purpose["min_age"] is not None:
        if _compute_age(dob, clock.now()) < purpose["min_age"]:
            return 403, {
                "error": "age_restricted",
                "message": "User does not meet the minimum age for this purpose.",
            }

    p_hash = _purpose_text_hash(purpose["label"], purpose["description"], purpose["fields"])
    ts = clock.now_iso()
    event_type = "consent_granted" if action == "grant" else "consent_withdrawn"
    target_status = "granted" if action == "grant" else "withdrawn"

    with audit.get_lock():
        conn = db.get_connection()
        try:
            conn.execute("PRAGMA defer_foreign_keys=ON")
            conn.execute("BEGIN IMMEDIATE")

            policy_version = db.get_setting(conn, "consent_policy_version", "2026-12-v1")
            cur = conn.execute(
                """
                SELECT status, last_event_id, audit_seq
                FROM consent_current
                WHERE user_id = ? AND purpose_id = ?
                """,
                (user_id, purpose_id),
            ).fetchone()
            cur_status = cur["status"] if cur is not None else "never_granted"

            if (action == "grant" and cur_status == "granted") or (
                action == "withdraw" and cur_status in ("withdrawn", "never_granted")
            ):
                entry_hash = None
                if cur is not None:
                    hrow = conn.execute(
                        "SELECT entry_hash FROM audit_log WHERE seq = ?",
                        (cur["audit_seq"],),
                    ).fetchone()
                    entry_hash = hrow["entry_hash"] if hrow is not None else None
                conn.rollback()
                return 200, {
                    "user_id": user_id,
                    "purpose_id": purpose_id,
                    "status": cur_status,
                    "changed": False,
                    "event_id": cur["last_event_id"] if cur is not None else None,
                    "audit_seq": cur["audit_seq"] if cur is not None else None,
                    "entry_hash": entry_hash,
                }

            ev_seq_row = conn.execute(
                "SELECT seq FROM sqlite_sequence WHERE name = 'consent_events'"
            ).fetchone()
            ev_max_row = conn.execute("SELECT MAX(id) AS m FROM consent_events").fetchone()
            next_event_id = (
                max(
                    ev_seq_row["seq"] if ev_seq_row is not None else 0,
                    ev_max_row["m"] if ev_max_row is not None and ev_max_row["m"] is not None else 0,
                )
                + 1
            )

            au_seq_row = conn.execute(
                "SELECT seq FROM sqlite_sequence WHERE name = 'audit_log'"
            ).fetchone()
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
                INSERT INTO consent_events
                    (id, user_id, purpose_id, action, ts, actor, actor_role, channel, policy_version, purpose_text_hash, audit_seq)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    next_event_id,
                    user_id,
                    purpose_id,
                    action,
                    ts,
                    actor,
                    actor_role,
                    channel,
                    policy_version,
                    p_hash,
                    predicted_audit_seq,
                ),
            )

            audit_payload = {
                "purpose_id": purpose_id,
                "event_id": next_event_id,
                "policy_version": policy_version,
                "purpose_text_hash": p_hash,
                "channel": channel,
            }
            if extra_audit_payload:
                audit_payload.update(extra_audit_payload)

            audit_seq = audit.append(
                actor=actor,
                actor_role=actor_role,
                event_type=event_type,
                subject_user_id=user_id,
                payload=audit_payload,
                conn=conn,
            )

            entry_hash = conn.execute(
                "SELECT entry_hash FROM audit_log WHERE seq = ?",
                (audit_seq,),
            ).fetchone()["entry_hash"]

            conn.commit()
            return 200, {
                "user_id": user_id,
                "purpose_id": purpose_id,
                "status": target_status,
                "changed": True,
                "event_id": next_event_id,
                "audit_seq": audit_seq,
                "entry_hash": entry_hash,
            }
        except Exception:
            if conn.in_transaction:
                conn.rollback()
            raise
        finally:
            conn.close()


def get_history(user_id: str | None = None, limit: int = 50) -> list[dict]:
    """Return consent ledger events joined with their audit_log entry_hash."""
    limit = max(1, min(limit, config.AUDIT_LIMIT_MAX))
    conn = db.get_connection()
    try:
        if user_id:
            rows = conn.execute(
                """
                SELECT ce.id, ce.user_id, ce.purpose_id, ce.action, ce.ts, ce.actor,
                       ce.actor_role, ce.channel, ce.policy_version, ce.purpose_text_hash,
                       ce.audit_seq, al.entry_hash
                FROM consent_events ce
                JOIN audit_log al ON al.seq = ce.audit_seq
                WHERE ce.user_id = ?
                ORDER BY ce.id DESC
                LIMIT ?
                """,
                (user_id, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT ce.id, ce.user_id, ce.purpose_id, ce.action, ce.ts, ce.actor,
                       ce.actor_role, ce.channel, ce.policy_version, ce.purpose_text_hash,
                       ce.audit_seq, al.entry_hash
                FROM consent_events ce
                JOIN audit_log al ON al.seq = ce.audit_seq
                ORDER BY ce.id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_summary() -> dict:
    """Return per-consent-purpose counts across all users and marketing_list gap count."""
    shop_conn = _get_shop_connection()
    try:
        total_users = shop_conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]
        ml_emails = [
            r["user_id"]
            for r in shop_conn.execute(
                """
                SELECT u.id AS user_id
                FROM marketing_list ml
                JOIN users u ON ml.email = u.email
                """
            ).fetchall()
        ]
    finally:
        shop_conn.close()

    conn = db.get_connection()
    try:
        p_rows = conn.execute(
            "SELECT purpose_id FROM consent_purposes WHERE consent_based = 1 ORDER BY rowid"
        ).fetchall()
        cur_rows = conn.execute(
            "SELECT user_id, purpose_id, status FROM consent_current"
        ).fetchall()
    finally:
        conn.close()

    counts: dict[str, dict[str, int]] = {
        p["purpose_id"]: {"granted": 0, "withdrawn": 0, "never_granted": total_users}
        for p in p_rows
    }
    sms_granted_users = set()
    for r in cur_rows:
        pid = r["purpose_id"]
        if pid in counts:
            st = r["status"]
            if st in ("granted", "withdrawn"):
                counts[pid][st] += 1
                counts[pid]["never_granted"] = max(0, counts[pid]["never_granted"] - 1)
            if pid == "marketing_sms" and st == "granted":
                sms_granted_users.add(r["user_id"])

    without_consent = sum(1 for uid in ml_emails if uid not in sms_granted_users)
    return {
        "total_users": total_users,
        "purposes": counts,
        "marketing_list_without_consent": without_consent,
    }
