"""Guidance disclaimer and system limitations register."""

DISCLAIMER = (
    "Guidance only. This output supports privacy governance work and is not legal advice. "
    "It does not certify or claim that any organisation is legally compliant."
)

LIMITATIONS = [
    {
        "id": "third_party_copies",
        "title": "Copies held by third parties",
        "description": (
            "The engine cannot locate, verify, or delete personal data already shared "
            "with external vendors, partners, or third-party processors."
        ),
    },
    {
        "id": "already_exported_files",
        "title": "Files already exported or delivered to others",
        "description": (
            "Exports, downloads, or reports already delivered outside the application "
            "boundary remain outside automated governance control."
        ),
    },
    {
        "id": "immutable_backups",
        "title": "Backups we cannot rewrite",
        "description": (
            "Offline, immutable, or archival backups cannot be selectively rewritten "
            "by live database hooks."
        ),
    },
    {
        "id": "screenshots_personal_devices",
        "title": "Screenshots and personal devices",
        "description": (
            "Data captured via screenshots, local copies, or personal staff devices "
            "cannot be tracked or erased by the server middleware."
        ),
    },
    {
        "id": "rotated_shipped_logs",
        "title": "Logs already rotated or shipped elsewhere",
        "description": (
            "Log files that have already been rotated, archived, or forwarded to external "
            "log collectors are beyond local log governance."
        ),
    },
    {
        "id": "heuristic_identity_resolution",
        "title": "Heuristic identity resolution",
        "description": (
            "Identity resolution across disparate files and free-text logs is heuristic "
            "and can miss unusual or non-standard formatting."
        ),
    },
    {
        "id": "simulated_advance_notices",
        "title": "Simulated advance notices",
        "description": (
            "Scheduled retention or advance notices are simulated in the governance log; "
            "no real emails or SMS messages are dispatched."
        ),
    },
    {
        "id": "synthetic_detection_thresholds",
        "title": "Synthetic detection thresholds",
        "description": (
            "Anomaly and breach detection thresholds are tuned on synthetic seed data "
            "and require calibration for production traffic."
        ),
    },
    {
        "id": "sqlite_audit_chain_limits",
        "title": "SQLite and audit chain tamper limits",
        "description": (
            "SQLite and the HMAC hash chain are not production-grade tamper protection: "
            "anyone with host file access plus the HMAC key could rebuild the chain. "
            "Publish the head hash externally as an anchor."
        ),
    },
    {
        "id": "consent_check_timing",
        "title": "Pre-action consent check timing",
        "description": (
            "Consent is checked immediately before the protected action executes; "
            "a withdrawal submitted in the same millisecond may not be observed by an "
            "already-in-flight request."
        ),
    },
    {
        "id": "discovery_rule_based_scope",
        "title": "Rule-based discovery scope",
        "description": (
            "Discovery is rule-based: it finds records containing known identifiers; "
            "it cannot find data with no identifier, misspelt or nicknamed references, "
            "data inside images or other binary formats, or data held by third parties "
            "or outside the configured scan roots."
        ),
    },
    {
        "id": "weak_matches_require_review",
        "title": "Weak matches require human review",
        "description": (
            "Name-only or address-only matches are classified as 'possible' and excluded "
            "from confirmed totals; they require human review before any action."
        ),
    },
    {
        "id": "sensitivity_keyword_heuristic",
        "title": "Sensitivity hint is a keyword heuristic",
        "description": (
            "The sensitivity hint is a keyword heuristic, not a classifier, and may "
            "miss context or flag benign text."
        ),
    },
    {
        "id": "backups_and_exports_copies",
        "title": "Backups and exported copies",
        "description": (
            "Backups and already-exported files are copies; discovery lists them, "
            "but the tool cannot recall copies already delivered elsewhere."
        ),
    },
]


def wrap(obj: dict) -> dict:
    """Attach the mandatory guidance disclaimer to governance/auth JSON responses."""
    out = dict(obj)
    out["guidance"] = DISCLAIMER
    return out
