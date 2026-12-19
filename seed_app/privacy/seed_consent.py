"""Idempotent synthetic consent baseline seeder (python -m privacy.seed_consent)."""

from . import clock, consent


def seed_baseline() -> dict:
    """Grant marketing_sms for user_402 and adult marketing_list members with id % 3 == 0."""
    shop_conn = consent._get_shop_connection()
    try:
        rows = shop_conn.execute(
            """
            SELECT DISTINCT u.id, u.dob
            FROM users u
            LEFT JOIN marketing_list ml ON ml.email = u.email
            WHERE u.id = 'user_402' OR ml.email IS NOT NULL
            ORDER BY u.id
            """
        ).fetchall()
    finally:
        shop_conn.close()

    now_dt = clock.now()
    granted = 0
    skipped = 0
    for row in rows:
        uid = row["id"]
        numeric_id = int(uid.split("_")[1])
        is_target = uid == "user_402" or (numeric_id % 3 == 0)
        if not is_target:
            continue
        if consent._compute_age(row["dob"], now_dt) < 18:
            continue

        _, res = consent.record_change(
            user_id=uid,
            purpose_id="marketing_sms",
            action="grant",
            actor="seed_demo",
            actor_role="admin",
            channel="seed_demo",
            extra_audit_payload={"synthetic_baseline": True},
            bypass_rate_limit=True,
        )
        if res.get("changed"):
            granted += 1
        else:
            skipped += 1

    return {"granted": granted, "unchanged": skipped}


if __name__ == "__main__":
    from . import init

    init()
    summary = seed_baseline()
    print(f"seed_consent complete: granted={summary['granted']} unchanged={summary['unchanged']}")
