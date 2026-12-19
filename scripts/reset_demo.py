"""Reset the demo environment to a clean baseline (run from workspace root)."""

import os
import subprocess
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SEED_APP_DIR = os.path.join(REPO_ROOT, "seed_app")
GOV_DB_PATH = os.path.join(SEED_APP_DIR, "governance.db")


def main() -> None:
    print("1. Rebuilding shop.db and seed data files via seed_app/seed.py...")
    subprocess.run([sys.executable, os.path.join(SEED_APP_DIR, "seed.py")], check=True)

    if os.path.exists(GOV_DB_PATH):
        os.remove(GOV_DB_PATH)
        print("2. Removed existing seed_app/governance.db (kept .audit_key).")
    else:
        print("2. No existing seed_app/governance.db to remove.")

    if SEED_APP_DIR not in sys.path:
        sys.path.insert(0, SEED_APP_DIR)

    import privacy
    from privacy import seed_consent

    privacy.init()
    print("3. Initialized fresh governance.db with demo accounts and consent purposes.")

    res = seed_consent.seed_baseline()
    summary = privacy.consent.get_summary()
    print(
        f"4. Seeded consent baseline: granted={res['granted']}, unchanged={res['unchanged']}. "
        f"marketing_list_without_consent={summary['marketing_list_without_consent']}."
    )


if __name__ == "__main__":
    main()
