"""Mutation check script (run manually; NOT part of unittest suite).

Applies targeted mutations to a temp copy of seed_app/privacy and runs the
corresponding test suite to verify our tests catch each regression.
"""

import os
import shutil
import subprocess
import sys
import tempfile

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

MUTATIONS = [
    (
        "M1: BULK_ROWS 50 -> 5000",
        "seed_app/privacy/breach_config.py",
        "BULK_ROWS = 50",
        "BULK_ROWS = 5000",
        ["test_stage6"],
    ),
    (
        "M2: Skip notice-before-erasure check",
        "seed_app/privacy/erasure.py",
        'if clock.now() < _parse_iso(sched["execute_at"]):',
        "if False:",
        ["test_stage5", "test_stage8_edge"],
    ),
    (
        "M3: Skip consent check on marketing send",
        "seed_app/privacy/hooks.py",
        'if route_kind == "marketing_send":\n            if consent.user_exists(target_user_id):',
        'if route_kind == "__disabled__":\n            if consent.user_exists(target_user_id):',
        ["test_stage2"],
    ),
    (
        "M4: Remove RBAC check on dashboard summary",
        "seed_app/privacy/hooks.py",
        'if caller["role"] not in ("dpo", "admin"):\n        _send_json(handler, 403, {"error": "forbidden"})\n        return True\n\n    if path == "/api/governance/dashboard/version":',
        'if False:\n        _send_json(handler, 403, {"error": "forbidden"})\n        return True\n\n    if path == "/api/governance/dashboard/version":',
        ["test_stage8_security"],
    ),
    (
        "M5: Disable baseline freeze (re-read live access.log)",
        "seed_app/privacy/breach.py",
        '    if access_log_path is not None:\n        baseline, _, _ = _compute_baseline_from_file(access_log_path)\n        return baseline\n    return ensure_baseline_snapshot()',
        '    baseline, _, _ = _compute_baseline_from_file(access_log_path)\n    return baseline',
        ["test_stage6b"],
    ),
    (
        "M6: Drop audit prev_hash link",
        "seed_app/privacy/audit.py",
        'prev_hash = last_row["entry_hash"] if last_row is not None else config.GENESIS_HASH',
        "prev_hash = config.GENESIS_HASH",
        ["test_stage1"],
    ),
]


def main() -> None:
    results = []
    for name, rel_path, target, replacement, test_modules in MUTATIONS:
        tmp = tempfile.mkdtemp(prefix="ps6_mut_")
        try:
            work = os.path.join(tmp, "repo")
            shutil.copytree(
                REPO_ROOT,
                work,
                ignore=shutil.ignore_patterns(".git", "__pycache__", "governance.db", ".audit_key"),
            )
            fpath = os.path.join(work, rel_path)
            with open(fpath, "r", encoding="utf-8") as fh:
                src = fh.read()
            if target not in src:
                print(f"MUTATION NOT APPLIED: {name} (target not found)", file=sys.stderr)
                sys.exit(1)
            new_src = src.replace(target, replacement, 1)
            if new_src == src:
                print(f"MUTATION NOT APPLIED: {name} (file unchanged)", file=sys.stderr)
                sys.exit(1)
            with open(fpath, "w", encoding="utf-8") as fh:
                fh.write(new_src)

            env = dict(os.environ)
            env["PRIVACY_TEST_MODE"] = "1"
            env["PRIVACY_TEST_KDF_ITERATIONS"] = "1000"
            env["PYTHONPATH"] = os.path.join(work, "seed_app") + os.pathsep + os.path.join(work, "tests")
            proc = subprocess.run(
                [sys.executable, "-m", "unittest"] + test_modules,
                cwd=os.path.join(work, "tests"),
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=120,
            )
            status = "CAUGHT" if proc.returncode != 0 else "SURVIVED"
            results.append((name, status))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    print("Mutation Check Results:")
    for name, status in results:
        print(f"  {name:<55} {status}")


if __name__ == "__main__":
    main()
