"""Drop-in privacy governance engine for the PS6 seed app."""

from . import auth, consent, db, discovery, hooks, identity


def init() -> None:
    """Initialize governance database and seed synthetic demo accounts and purposes."""
    db.init_db()
    auth.seed_demo_accounts()
    consent.seed_purposes_and_registry()


__all__ = ["init", "hooks", "consent", "discovery", "identity"]
