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
        "title": "Weak matches and unregistered files require review",
        "description": (
            "Name-only or address-only matches and unregistered or undeclared files "
            "are listed for human review and are not modified automatically."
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
            "Backups are anonymised only where they are files under the scan roots; "
            "offline or off-site backups are not touched. The restore guard only helps "
            "if it is run after restores."
        ),
    },
    {
        "id": "retained_surrogate_ids",
        "title": "Retained surrogate IDs and non-personal facts",
        "description": (
            "The surrogate user id, order amounts/items/status, and access/audit/consent "
            "evidence are retained; these contain no personal attributes but could in "
            "theory be linked to the person by someone who already knows the id."
        ),
    },
    {
        "id": "discovery_masked_evidence",
        "title": "Discovery store holds masked excerpts only",
        "description": (
            "The discovery evidence store keeps masked excerpts and locators, not raw values."
        ),
    },
    {
        "id": "symmetric_certificate_signature",
        "title": "Symmetric certificate signature",
        "description": (
            "Certificate signatures use a symmetric server key: they prove integrity to "
            "the operator, not to a third party; publish the audit head hash as an anchor."
        ),
    },
    {
        "id": "technical_action_not_legal",
        "title": "Technical action only",
        "description": (
            "Erasure here is a technical action; whether it satisfies any legal duty is "
            "for the organisation's own qualified advisers."
        ),
    },
    {
        "id": "simulated_retention_notices",
        "title": "Retention notices are simulated",
        "description": (
            "Notices are SIMULATED: nothing is sent by email or SMS. A real system must send "
            "post-erasure confirmation to a contact captured before erasure and not keep it "
            "afterwards; here only masked contact strings are stored."
        ),
    },
    {
        "id": "activity_signal_scope",
        "title": "Activity derived from shop records only",
        "description": (
            "Activity is derived only from the shop's own order and ticket records "
            "(and 'keep' actions); other signals such as logins or app usage are not considered."
        ),
    },
    {
        "id": "in_process_scheduler_limits",
        "title": "In-process scheduler only",
        "description": (
            "The scheduler runs only while the app process is running (no OS-level job). "
            "Missed ticks are caught up at the next tick, but the notice period is always honoured."
        ),
    },
    {
        "id": "demo_clock_simulation_flag",
        "title": "Demo clock simulation",
        "description": (
            "The demo clock changes the scheduler's idea of time only; actions taken while it "
            "is advanced are flagged 'simulated' in the evidence, and a real deployment must never advance it."
        ),
    },
    {
        "id": "person_level_retention_only",
        "title": "Person-level retention only",
        "description": (
            "Only person-level retention is implemented; record-level retention (for example, "
            "old log lines or old analytics events for active customers) is not."
        ),
    },
    {
        "id": "retention_period_advisory",
        "title": "Retention periods require qualified advice",
        "description": (
            "Whether a retention period or notice is appropriate for any organisation is a "
            "decision for its own qualified advisers."
        ),
    },
    {
        "id": "breach_direct_filesystem_blindspot",
        "title": "Cannot detect direct file-system reads",
        "description": (
            "HTTP instrumentation cannot detect direct file-system reads of logs, backups, "
            "exports, or SQLite files outside the web server."
        ),
    },
    {
        "id": "breach_misuse_unknown",
        "title": "Cannot tell whether exposed data was misused",
        "description": (
            "Detection records what an endpoint returned; it cannot determine whether "
            "exposed data was actually viewed, exfiltrated, or misused."
        ),
    },
    {
        "id": "breach_small_sample_baseline",
        "title": "Baseline is a small synthetic sample",
        "description": (
            "The anomaly baseline is derived from the seeded access.log (300 entries) "
            "and requires calibration on real production traffic."
        ),
    },
    {
        "id": "stdlib_http_server_limits",
        "title": "Standard-library HTTP server limits",
        "description": (
            "Python's ThreadingHTTPServer does not terminate TLS natively and uses a "
            "thread-per-connection model; production deployments should place it behind "
            "a TLS-terminating reverse proxy with connection and rate limits."
        ),
    },
]


def wrap(obj: dict) -> dict:
    """Attach the mandatory guidance disclaimer to governance/auth JSON responses."""
    out = dict(obj)
    out["guidance"] = DISCLAIMER
    return out
