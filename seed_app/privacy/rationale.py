"""Curated architectural and privacy design rationale for the dashboard."""

RATIONALE = [
    {
        "area": "Architecture",
        "choice": "Sidecar privacy package + separate governance.db",
        "why": (
            "Plugs into the existing application via thin HTTP dispatch hooks without rewriting "
            "or altering shop.db tables."
        ),
        "alternative_rejected": "Rewriting app.py or embedding governance columns inside shop.db.",
    },
    {
        "area": "Audit Trail",
        "choice": "Append-only HMAC hash-chained audit_log",
        "why": (
            "Detects post-hoc tampering or gaps in governance records using SQLite triggers "
            "and sequential HMAC-SHA256 chaining."
        ),
        "alternative_rejected": "Plain text log files or mutable database rows without cryptographic chaining.",
    },
    {
        "area": "Identity Discovery",
        "choice": "Deterministic rule-based matching with strong and weak tiers",
        "why": (
            "Every match is explainable by a named rule and prevents destructive false positives "
            "by routing name/address-only look-alikes to human review."
        ),
        "alternative_rejected": "Probabilistic or ML-based entity resolution that can merge distinct people.",
    },
    {
        "area": "Referential Integrity",
        "choice": "Anonymise-in-place user tombstones on erasure",
        "why": (
            "Preserves foreign keys on orders and tickets so non-personal sales facts remain "
            "intact without broken links."
        ),
        "alternative_rejected": "Hard-deleting users rows, which would break foreign keys or destroy order history.",
    },
    {
        "area": "Atomic Erasure",
        "choice": "Files-first, SQL-last execution with idempotent resume",
        "why": (
            "Captures the profile in memory, updates files atomically via temp-file replace, and "
            "commits all SQLite changes in one cross-DB transaction."
        ),
        "alternative_rejected": "Deleting SQLite first (which would lose identifiers needed to scrub files) or keeping undo snapshots.",
    },
    {
        "area": "Retention Safety",
        "choice": "Notice-before-erasure invariant: execute_at = MAX(expires_at, notice_sent_at + notice_days)",
        "why": (
            "Guarantees a recorded advance notice and full notice window even if the demo clock "
            "jumps years ahead in one step."
        ),
        "alternative_rejected": "Executing immediately when expires_at <= now without checking notice_sent_at.",
    },
    {
        "area": "Breach Detection",
        "choice": "Deterministic rules + median/MAD volume anomaly",
        "why": (
            "Explainable thresholds and robust statistics work on small baselines and low-end "
            "devices without training data."
        ),
        "alternative_rejected": "Black-box ML anomaly models that need large datasets and cannot explain alerts plainly.",
    },
    {
        "area": "Baseline Integrity",
        "choice": "Frozen baseline_snapshot at startup",
        "why": (
            "Prevents live or simulated attack traffic appended to access.log from poisoning "
            "the anomaly detection baseline."
        ),
        "alternative_rejected": "Recomputing the baseline dynamically from live access.log on every request.",
    },
    {
        "area": "Access Control",
        "choice": "MONITOR vs. ENFORCE modes",
        "why": (
            "Lets legacy seed endpoints stay callable in monitor mode for baseline observation "
            "while enabling strict RBAC enforcement on demand."
        ),
        "alternative_rejected": "Breaking legacy endpoints immediately without a transition mode.",
    },
    {
        "area": "Time Simulation",
        "choice": "Demo clock with explicit simulated flags",
        "why": (
            "Demonstrates 180-day retention and expiry flows deterministically while marking every "
            "time-shifted record as simulated."
        ),
        "alternative_rejected": "Mutating the host operating system clock or waiting months in real time.",
    },
    {
        "area": "Frontend Security",
        "choice": "Vanilla HTML/CSS/JS with strict CSP and textContent only",
        "why": (
            "Runs with zero build tools or external CDNs on low-end devices and eliminates "
            "DOM XSS and inline script/style risks."
        ),
        "alternative_rejected": "Heavy SPA frameworks, external chart libraries, or innerHTML rendering.",
    },
    {
        "area": "Honest Governance",
        "choice": "No percentage or legal-readiness score",
        "why": (
            "A single number creates false confidence; instead the dashboard surfaces concrete "
            "attention items, limitations, and guidance disclaimers."
        ),
        "alternative_rejected": "Displaying an arbitrary 0-100% score or claiming legal sufficiency.",
    },
]
