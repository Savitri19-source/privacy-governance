"""Drop-in privacy governance engine for the PS6 seed app."""

import os

from . import auth, breach, breach_config, consent, dashboard, db, discovery, erasure, hooks, identity, notifications, policy, rationale, restore, retention, scheduler, verify


def init() -> None:
    """Initialize governance database and seed synthetic demo accounts and purposes."""
    db.init_db()
    auth.seed_demo_accounts()
    consent.seed_purposes_and_registry()
    breach.ensure_baseline_snapshot()
    if os.environ.get("PG_SCHEDULER", "1") != "0":
        scheduler.start()


__all__ = [
    "init",
    "hooks",
    "consent",
    "discovery",
    "identity",
    "erasure",
    "policy",
    "verify",
    "restore",
    "retention",
    "notifications",
    "scheduler",
    "breach",
    "breach_config",
    "dashboard",
    "rationale",
]
