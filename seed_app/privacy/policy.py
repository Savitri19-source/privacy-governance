"""Declarative, table-driven erasure and anonymisation policy."""

import fnmatch
import json

# Result categories: deleted, anonymised, retained, inaccessible, review

SQLITE_POLICY = {
    "users": {
        "erase": {
            "category": "anonymised",
            "action": "anonymise_user_tombstone",
            "fields": ["name", "email", "phone", "dob", "city", "pincode", "address"],
            "reason": "Row kept so foreign keys stay valid; it holds no personal attributes after erasure.",
        },
        "anonymise": {
            "category": "anonymised",
            "action": "anonymise_user_tombstone",
            "fields": ["name", "email", "phone", "dob", "city", "pincode", "address"],
            "reason": "Row kept so foreign keys stay valid; it holds no personal attributes after erasure.",
        },
    },
    "orders": {
        "erase": {
            "category": "anonymised",
            "action": "null_fields",
            "fields": ["ship_address", "ship_phone"],
            "reason": "Non-personal sales facts retained.",
        },
        "anonymise": {
            "category": "anonymised",
            "action": "null_fields",
            "fields": ["ship_address", "ship_phone"],
            "reason": "Non-personal sales facts retained.",
        },
    },
    "tickets": {
        "erase": {
            "category": "deleted",
            "action": "delete_row",
            "fields": ["id", "user_id", "subject", "message", "created_at"],
            "reason": "Support ticket deleted on erasure; no foreign keys reference tickets.",
        },
        "anonymise": {
            "category": "anonymised",
            "action": "redact_ticket_message",
            "fields": ["message"],
            "reason": "Support ticket message redacted; non-personal ticket metadata retained.",
        },
    },
    "marketing_list": {
        "erase": {
            "category": "deleted",
            "action": "delete_row",
            "fields": ["email", "name", "phone", "segment"],
            "reason": "Marketing list entry deleted on erasure.",
        },
        "anonymise": {
            "category": "anonymised",
            "action": "null_fields",
            "fields": ["name", "phone", "email"],
            "reason": "Marketing list identifiers cleared; non-personal segment retained.",
        },
    },
}

FILE_POLICY = [
    {
        "pattern": "logs/app.log",
        "erase": {
            "category": "anonymised",
            "action": "anonymise_app_log",
            "fields": ["name", "email", "phone", "address", "ticket_message"],
            "reason": "Personal identifiers and ticket message text replaced with [ERASED]; operational log line and surrogate user=<id> retained.",
        },
        "anonymise": {
            "category": "anonymised",
            "action": "anonymise_app_log",
            "fields": ["name", "email", "phone", "address", "ticket_message"],
            "reason": "Personal identifiers and ticket message text replaced with [ERASED]; operational log line and surrogate user=<id> retained.",
        },
    },
    {
        "pattern": "logs/access.log",
        "erase": {
            "category": "retained",
            "action": "retain",
            "fields": ["actor"],
            "reason": "Security audit record: contains only a record id and staff name, no personal attributes of the person.",
        },
        "anonymise": {
            "category": "retained",
            "action": "retain",
            "fields": ["actor"],
            "reason": "Security audit record: contains only a record id and staff name, no personal attributes of the person.",
        },
    },
    {
        "pattern": "data/cache/session_cache.json",
        "erase": {
            "category": "deleted",
            "action": "delete_cache_key",
            "fields": ["name", "email", "cart"],
            "reason": "Session cache entry deleted for the user.",
        },
        "anonymise": {
            "category": "deleted",
            "action": "delete_cache_key",
            "fields": ["name", "email", "cart"],
            "reason": "Session cache entry deleted for the user.",
        },
    },
    {
        "pattern": "data/exports/orders_export_*.json",
        "erase": {
            "category": "anonymised",
            "action": "null_json_fields",
            "fields": ["ship_address", "ship_phone"],
            "reason": "Non-personal order export fields retained; shipping address and phone cleared.",
        },
        "anonymise": {
            "category": "anonymised",
            "action": "null_json_fields",
            "fields": ["ship_address", "ship_phone"],
            "reason": "Non-personal order export fields retained; shipping address and phone cleared.",
        },
    },
    {
        "pattern": "data/backups/users_backup_*.json",
        "erase": {
            "category": "anonymised",
            "action": "anonymise_backup_user",
            "fields": ["name", "email", "phone", "dob", "city", "pincode", "address"],
            "reason": "Backup user record anonymised in place and user added to suppression list for restore guard.",
        },
        "anonymise": {
            "category": "anonymised",
            "action": "anonymise_backup_user",
            "fields": ["name", "email", "phone", "dob", "city", "pincode", "address"],
            "reason": "Backup user record anonymised in place and user added to suppression list for restore guard.",
        },
    },
    {
        "pattern": "data/analytics/events_*.json",
        "erase": {
            "category": "anonymised",
            "action": "null_json_fields",
            "fields": ["phone_hash_hint", "city"],
            "reason": "Analytics event retained with city and phone_hash_hint cleared (note: phone_hash_hint holds a raw phone number).",
        },
        "anonymise": {
            "category": "anonymised",
            "action": "null_json_fields",
            "fields": ["phone_hash_hint", "city"],
            "reason": "Analytics event retained with city and phone_hash_hint cleared (note: phone_hash_hint holds a raw phone number).",
        },
    },
]

GOVERNANCE_RETAINED_REASON = (
    "Evidence of consent, access and erasure must stay tamper-evident; "
    "contains ids and masked excerpts only."
)
GOVERNANCE_ACCOUNT_REASON = (
    "Customer account disabled, active sessions deleted, and password material "
    "overwritten with random bytes so login is refused."
)
FOREIGN_RECORD_REASON = (
    "Record owned by another user containing subject identifier: only the subject's "
    "identifier substrings are redacted; rest of record preserved."
)


def _match_file_rule(location: str, mode: str) -> dict | None:
    for entry in FILE_POLICY:
        if fnmatch.fnmatch(location, entry["pattern"]):
            return entry[mode]
    return None


def is_owned_sqlite_finding(finding: dict, subject_user_id: str) -> bool:
    """Return True if a SQLite finding is owned by subject_user_id via PK/FK (or marketing_list)."""
    location = finding["location"]
    basis = finding.get("match_basis", [])
    if location == "users":
        return "pk:users.id" in basis
    if location in ("orders", "tickets"):
        return f"fk:{location}.user_id" in basis
    if location == "marketing_list":
        return True
    return False


def classify_finding(finding: dict, mode: str, subject_user_id: str) -> dict:
    """Map a discovery finding to a declarative erasure policy decision."""
    layer = finding["layer"]
    location = finding["location"]
    confidence = finding["confidence"]
    status = finding["status"]

    if confidence == "possible":
        return {
            "category": "review",
            "action": "review",
            "fields": finding.get("fields", []),
            "reason": "Weak match (name/address only): not erased automatically; needs human review.",
        }

    if status == "unregistered":
        return {
            "category": "review",
            "action": "review",
            "fields": finding.get("fields", []),
            "reason": f"Location '{location}' is {status} and not covered by automated erasure; needs human review.",
        }

    if layer == "sqlite":
        table_rules = SQLITE_POLICY.get(location)
        if table_rules is None:
            return {
                "category": "review",
                "action": "review",
                "fields": finding.get("fields", []),
                "reason": f"SQLite table '{location}' is not in erasure policy; needs human review.",
            }
        if not is_owned_sqlite_finding(finding, subject_user_id):
            return {
                "category": "anonymised",
                "action": "anonymise_substrings",
                "fields": finding.get("fields", []),
                "reason": FOREIGN_RECORD_REASON,
            }
        rule = table_rules[mode]
        return {
            "category": rule["category"],
            "action": rule["action"],
            "fields": list(rule["fields"]),
            "reason": rule["reason"],
        }

    if layer == "file":
        rule = _match_file_rule(location, mode)
        if rule is None:
            return {
                "category": "review",
                "action": "review",
                "fields": finding.get("fields", []),
                "reason": f"File '{location}' is not in erasure policy; needs human review.",
            }
        return {
            "category": rule["category"],
            "action": rule["action"],
            "fields": list(rule["fields"]),
            "reason": rule["reason"],
        }

    return {
        "category": "review",
        "action": "review",
        "fields": finding.get("fields", []),
        "reason": f"Unknown layer '{layer}'; needs human review.",
    }


def is_retained_location(layer: str, location: str, mode: str = "erase") -> bool:
    """Return True if a location is explicitly retained by policy."""
    if layer == "governance":
        return True
    if layer == "file":
        rule = _match_file_rule(location, mode)
        return rule is not None and rule["category"] == "retained"
    return False
