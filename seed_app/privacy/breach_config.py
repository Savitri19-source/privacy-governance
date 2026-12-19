"""Deterministic breach detection thresholds and rule catalogue."""

BULK_ROWS = 50
WINDOW_MINUTES = 10
Z_THRESHOLD = 3.5
MAD_FLOOR = 1.0
MIN_ABSOLUTE = 15
ENUM_REQUESTS = 30

FALLBACK_PERSONAL_FIELDS = frozenset({
    "name",
    "email",
    "phone",
    "dob",
    "city",
    "pincode",
    "address",
    "ship_address",
    "ship_phone",
    "message",
    "phone_hash_hint",
})

SENSITIVE_CONTACT_FIELDS = frozenset({
    "email",
    "phone",
    "address",
    "ship_address",
    "ship_phone",
    "dob",
    "pincode",
})

RULE_CATALOGUE = [
    {
        "id": "R1",
        "name": "bulk_read",
        "title": "Bulk Read Exposure",
        "threshold": {"bulk_rows": BULK_ROWS},
        "justification": (
            f"Fires when a single successful response exposes >= {BULK_ROWS} distinct people. "
            "Normal individual lookups return 1 person; >= 50 indicates bulk extraction."
        ),
    },
    {
        "id": "R2",
        "name": "export_by_non_privileged",
        "title": "Export by Non-Privileged Actor",
        "threshold": {"allowed_roles": ["admin", "dpo"]},
        "justification": (
            "Fires when GET /api/admin/export succeeds for any actor whose role is not admin or dpo "
            "(including anonymous callers). Denied export attempts in enforce mode are also recorded as attempted."
        ),
    },
    {
        "id": "R3",
        "name": "volume_anomaly",
        "title": "Sliding-Window Volume Anomaly (Median/MAD)",
        "threshold": {
            "window_minutes": WINDOW_MINUTES,
            "z_threshold": Z_THRESHOLD,
            "mad_floor": MAD_FLOOR,
            "min_absolute": MIN_ABSOLUTE,
        },
        "justification": (
            f"Computes modified z = 0.6745 * (x - median) / max(MAD, {MAD_FLOOR}) over a {WINDOW_MINUTES}-minute "
            f"sliding window against the seeded access.log baseline (never auto-updated from flagged traffic). "
            f"Fires when z >= {Z_THRESHOLD} AND distinct people exposed x >= {MIN_ABSOLUTE}."
        ),
    },
    {
        "id": "R4",
        "name": "enumeration",
        "title": "Sequential Record Enumeration",
        "threshold": {"enum_requests": ENUM_REQUESTS, "window_minutes": WINDOW_MINUTES},
        "justification": (
            f"Fires when an actor makes >= {ENUM_REQUESTS} requests to /api/users/<id> or /api/orders/<id> "
            f"within {WINDOW_MINUTES} minutes, including 404 responses."
        ),
    },
    {
        "id": "R5",
        "name": "anonymous_sensitive",
        "title": "Anonymous Trigger Escalation",
        "threshold": {"requires_trigger": ["R1", "R2", "R3", "R4"]},
        "justification": (
            "Raises severity by one level when an anonymous caller triggers R1, R2, R3, or R4. "
            "A single anonymous read of one person records an anonymous event without creating an incident."
        ),
    },
]
