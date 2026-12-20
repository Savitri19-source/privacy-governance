"""Shared seeded template cache for fast, isolated test execution."""

import atexit
import os
import shutil
import subprocess
import sys
import tempfile

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ORIG_SEED_APP_DIR = os.path.join(REPO_ROOT, "seed_app")

_TEMPLATE_DIR: str | None = None


def _cleanup_template() -> None:
    global _TEMPLATE_DIR
    if _TEMPLATE_DIR and os.path.exists(_TEMPLATE_DIR):
        shutil.rmtree(_TEMPLATE_DIR, ignore_errors=True)
        _TEMPLATE_DIR = None


atexit.register(_cleanup_template)


def get_seeded_template() -> str:
    """Build and cache one seeded seed_app + governance.db template for the test process."""
    global _TEMPLATE_DIR
    if _TEMPLATE_DIR is not None and os.path.exists(_TEMPLATE_DIR):
        return _TEMPLATE_DIR

    os.environ["PRIVACY_TEST_MODE"] = "1"
    os.environ["PRIVACY_TEST_KDF_ITERATIONS"] = "1000"

    base = tempfile.mkdtemp(prefix="ps6_seed_tpl_")
    seed_dir = os.path.join(base, "seed_app")
    shutil.copytree(
        ORIG_SEED_APP_DIR,
        seed_dir,
        ignore=shutil.ignore_patterns("governance.db", ".audit_key", "__pycache__"),
    )
    subprocess.run(
        [sys.executable, os.path.join(seed_dir, "seed.py")],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    gov_db = os.path.join(base, "governance.db")
    audit_key = os.path.join(base, ".audit_key")

    saved = {
        k: os.environ.get(k)
        for k in ("PG_SEED_APP_DIR", "PG_SHOP_DB", "PG_GOVERNANCE_DB", "PG_AUDIT_KEY_PATH", "PG_SCHEDULER")
    }
    try:
        os.environ["PG_SEED_APP_DIR"] = seed_dir
        os.environ["PG_SHOP_DB"] = os.path.join(seed_dir, "shop.db")
        os.environ["PG_GOVERNANCE_DB"] = gov_db
        os.environ["PG_AUDIT_KEY_PATH"] = audit_key
        os.environ["PG_SCHEDULER"] = "0"
        if ORIG_SEED_APP_DIR not in sys.path:
            sys.path.insert(0, ORIG_SEED_APP_DIR)
        import privacy
        from privacy import seed_consent
        privacy.init()
        seed_consent.seed_baseline()
        privacy.scheduler.stop()
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    _TEMPLATE_DIR = base
    return _TEMPLATE_DIR


def clone_seeded_env(target_dir: str, with_baseline_consent: bool = True) -> None:
    """Copy the cached seeded template into target_dir (seconds -> milliseconds)."""
    tpl = get_seeded_template()
    shutil.copytree(os.path.join(tpl, "seed_app"), os.path.join(target_dir, "seed_app"))
    shutil.copy2(os.path.join(tpl, ".audit_key"), os.path.join(target_dir, ".audit_key"))
    if with_baseline_consent:
        shutil.copy2(os.path.join(tpl, "governance.db"), os.path.join(target_dir, "governance.db"))
