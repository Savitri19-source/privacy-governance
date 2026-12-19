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

    os.environ["PG_SCHEDULER"] = "0"
    import privacy
    from privacy import seed_consent

    privacy.init()
    print("3. Initialized fresh governance.db with demo accounts, consent purposes, default retention policy v1, and clock offset 0.")

    res = seed_consent.seed_baseline()
    summary = privacy.consent.get_summary()
    print(
        f"4. Seeded consent baseline: granted={res['granted']}, unchanged={res['unchanged']}. "
        f"marketing_list_without_consent={summary['marketing_list_without_consent']}."
    )
    print("\nDemo next steps:")
    print("  1. Start the app: cd seed_app && python app.py")
    print("  2. Open /retention as dpo1/admin1 to inspect user_402 preview and advance the demo clock.")
    print("  3. Click 'Run scheduler now' to queue simulated advance notices, then view /consent as cust_402.")
    print("  4. Advance past the notice period and run again to anonymise user_402 with trigger='retention'.")


if __name__ == "__main__":
    main()
