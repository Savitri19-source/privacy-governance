"""Drop-in privacy governance engine for the PS6 seed app."""

import os

from . import auth, consent, db, discovery, erasure, hooks, identity, notifications, policy, restore, retention, scheduler, verify


def init() -> None:
    """Initialize governance database and seed synthetic demo accounts and purposes."""
    db.init_db()
    auth.seed_demo_accounts()
    consent.seed_purposes_and_registry()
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
]
