"""Run Stage 6 breach attack simulation scenarios against a running seed_app server.

Usage (with PRIVACY_DEMO_MODE=1):
  python scripts/simulate_attack.py --url http://127.0.0.1:8000 --scenario all
"""

import argparse
import json
import os
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SEED_APP_DIR = os.path.join(REPO_ROOT, "seed_app")
if SEED_APP_DIR not in sys.path:
    sys.path.insert(0, SEED_APP_DIR)

from privacy import simulate_runner


def main() -> None:
    if os.environ.get("PRIVACY_DEMO_MODE") != "1":
        print("Set PRIVACY_DEMO_MODE=1 to run the attack simulator.", file=sys.stderr)
        sys.exit(2)
    parser = argparse.ArgumentParser(description="Stage 6 breach attack simulator")
    parser.add_argument("--url", default="http://127.0.0.1:8000", help="Target server base URL")
    parser.add_argument("--scenario", choices=["all", "a", "b", "c", "d"], default="all")
    args = parser.parse_args()
    res = simulate_runner.run_scenarios(base_url=args.url, scenario=args.scenario)
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
