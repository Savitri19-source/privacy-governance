"""Restore guard: re-apply anonymisation for all users in suppression_list."""

import hashlib
import hmac
import json
import os
import re
import sqlite3
import tempfile

from . import audit, config, db, erasure, identity


def reapply_suppressed() -> dict:
    """Re-apply policy anonymise rules for every user_id in suppression_list."""
    gov_conn = db.get_connection()
    try:
        sup_rows = gov_conn.execute(
            "SELECT user_id, run_id FROM suppression_list ORDER BY erased_at ASC"
        ).fetchall()
        digests_by_user: dict[str, dict[str, set[str]]] = {}
        for sr in sup_rows:
            uid = sr["user_id"]
            drows = gov_conn.execute(
                "SELECT kind, digest FROM identifier_digests WHERE run_id = ?",
                (sr["run_id"],),
            ).fetchall()
            dmap: dict[str, set[str]] = {"phone": set(), "email": set()}
            for dr in drows:
                dmap[dr["kind"]].add(dr["digest"])
            digests_by_user[uid] = dmap
    finally:
        gov_conn.close()

    if not sup_rows:
        return {"users_processed": 0, "changes": {}}

    user_ids = [r["user_id"] for r in sup_rows]
    uid_set = set(user_ids)
    hmac_key = audit._get_hmac_key()
    changes: dict[str, int] = {}

    def bump(key: str, count: int) -> None:
        if count > 0:
            changes[key] = changes.get(key, 0) + count

    # 1. SQLite shop.db
    profiles: dict[str, identity.IdentityProfile] = {}
    shop_path = os.path.realpath(config.get_shop_db_path())
    if os.path.exists(shop_path):
        conn = sqlite3.connect(shop_path, timeout=30.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("BEGIN IMMEDIATE")
            for uid in user_ids:
                prof = identity.build_profile(uid, conn)
                if prof is not None:
                    profiles[uid] = prof

                cur = conn.execute(
                    """
                    UPDATE users
                    SET name = 'Erased user', email = NULL, phone = NULL,
                        dob = NULL, city = NULL, pincode = NULL, address = NULL
                    WHERE id = ?
                      AND (name != 'Erased user' OR email IS NOT NULL OR phone IS NOT NULL
                           OR dob IS NOT NULL OR city IS NOT NULL OR pincode IS NOT NULL
                           OR address IS NOT NULL)
                    """,
                    (uid,),
                )
                bump("sqlite:users", cur.rowcount)

                cur = conn.execute(
                    """
                    UPDATE orders
                    SET ship_address = NULL, ship_phone = NULL
                    WHERE user_id = ? AND (ship_address IS NOT NULL OR ship_phone IS NOT NULL)
                    """,
                    (uid,),
                )
                bump("sqlite:orders", cur.rowcount)

                cur = conn.execute(
                    """
                    UPDATE tickets
                    SET message = '[redacted]'
                    WHERE user_id = ? AND message != '[redacted]'
                    """,
                    (uid,),
                )
                bump("sqlite:tickets", cur.rowcount)

                # Marketing list matched by restored profile or stored identifier digests
                dmap = digests_by_user.get(uid, {"phone": set(), "email": set()})
                ml_rows = conn.execute("SELECT rowid, email, name, phone FROM marketing_list").fetchall()
                for ml in ml_rows:
                    matched = False
                    if ml["email"]:
                        em = ml["email"].strip().lower()
                        if (prof and prof.email == em) or (
                            hmac.new(hmac_key, em.encode("utf-8"), hashlib.sha256).hexdigest() in dmap["email"]
                        ):
                            matched = True
                    if not matched and ml["phone"]:
                        np = identity.normalise_phone(ml["phone"])
                        if np and (
                            (prof and prof.phone10 == np)
                            or (hmac.new(hmac_key, np.encode("utf-8"), hashlib.sha256).hexdigest() in dmap["phone"])
                        ):
                            matched = True
                    if matched and (ml["name"] is not None or ml["phone"] is not None or ml["email"] is not None):
                        conn.execute(
                            "UPDATE marketing_list SET name = NULL, phone = NULL, email = NULL WHERE rowid = ?",
                            (ml["rowid"],),
                        )
                        bump("sqlite:marketing_list", 1)

            conn.commit()
        except Exception:
            if conn.in_transaction:
                conn.rollback()
            raise
        finally:
            conn.close()

    # 2. Files under discovery roots
    seed_dir = os.path.realpath(config.get_seed_app_dir())
    for root in [os.path.realpath(r) for r in config.get_discovery_roots()]:
        if not os.path.isdir(root):
            continue
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = sorted(dirnames)
            for fname in sorted(filenames):
                full_path = os.path.join(dirpath, fname)
                real_path = os.path.realpath(full_path)
                if os.path.commonpath([root, real_path]) != root:
                    continue
                rel_path = os.path.relpath(full_path, seed_dir).replace("\\", "/")

                if rel_path == "data/cache/session_cache.json":
                    try:
                        with open(real_path, "r", encoding="utf-8") as fh:
                            data = json.load(fh)
                    except (OSError, json.JSONDecodeError):
                        continue
                    if isinstance(data, dict):
                        removed = 0
                        for uid in user_ids:
                            if uid in data:
                                del data[uid]
                                removed += 1
                        if removed:
                            _atomic_write_text(real_path, json.dumps(data, indent=1))
                            bump(f"file:{rel_path}", removed)

                elif rel_path.startswith("data/exports/orders_export_") and rel_path.endswith(".json"):
                    try:
                        with open(real_path, "r", encoding="utf-8") as fh:
                            data = json.load(fh)
                    except (OSError, json.JSONDecodeError):
                        continue
                    if isinstance(data, list):
                        mod = 0
                        for rec in data:
                            if isinstance(rec, dict) and rec.get("user_id") in uid_set:
                                if rec.get("ship_address") is not None or rec.get("ship_phone") is not None:
                                    rec["ship_address"] = None
                                    rec["ship_phone"] = None
                                    mod += 1
                        if mod:
                            _atomic_write_text(real_path, json.dumps(data, indent=1))
                            bump(f"file:{rel_path}", mod)

                elif rel_path.startswith("data/backups/users_backup_") and rel_path.endswith(".json"):
                    try:
                        with open(real_path, "r", encoding="utf-8") as fh:
                            data = json.load(fh)
                    except (OSError, json.JSONDecodeError):
                        continue
                    if isinstance(data, list):
                        mod = 0
                        for rec in data:
                            if isinstance(rec, dict) and rec.get("id") in uid_set:
                                if (
                                    rec.get("name") != "Erased user"
                                    or any(rec.get(k) is not None for k in ("email", "phone", "dob", "city", "pincode", "address"))
                                ):
                                    rec["name"] = "Erased user"
                                    for k in ("email", "phone", "dob", "city", "pincode", "address"):
                                        if k in rec:
                                            rec[k] = None
                                    mod += 1
                        if mod:
                            _atomic_write_text(real_path, json.dumps(data, indent=1))
                            bump(f"file:{rel_path}", mod)

                elif rel_path.startswith("data/analytics/events_") and rel_path.endswith(".json"):
                    try:
                        with open(real_path, "r", encoding="utf-8") as fh:
                            data = json.load(fh)
                    except (OSError, json.JSONDecodeError):
                        continue
                    if isinstance(data, list):
                        mod = 0
                        for rec in data:
                            if isinstance(rec, dict) and rec.get("user") in uid_set:
                                if rec.get("phone_hash_hint") is not None or rec.get("city") is not None:
                                    rec["phone_hash_hint"] = None
                                    rec["city"] = None
                                    mod += 1
                        if mod:
                            _atomic_write_text(real_path, json.dumps(data, indent=1))
                            bump(f"file:{rel_path}", mod)

                elif rel_path == "logs/app.log":
                    try:
                        with open(real_path, "r", encoding="utf-8", errors="replace") as fh:
                            lines = fh.read().splitlines()
                    except OSError:
                        continue
                    mod = 0
                    for idx, line in enumerate(lines):
                        m = re.search(r"\buser=(user_\d{3,6})\b", line)
                        if m and m.group(1) in uid_set:
                            uid = m.group(1)
                            prof = profiles.get(uid) or identity.IdentityProfile(uid, None, None, None, None, None)
                            new_line = erasure._transform_app_log_line(line, prof)
                            # Also redact any remaining key=value PII tokens on restored lines
                            new_line = re.sub(r"\bname=[^\s]+(?:\s+[^\s=]+)*(?=\s+(?:phone|total|address|email|msg)=|$)", "name=[ERASED]", new_line)
                            if new_line != line:
                                lines[idx] = new_line
                                mod += 1
                    if mod:
                        _atomic_write_text(real_path, "\n".join(lines) + "\n")
                        bump(f"file:{rel_path}", mod)

    return {"users_processed": len(user_ids), "changes": changes}


def _atomic_write_text(real_path: str, content: str) -> None:
    fd, tmp_path = tempfile.mkstemp(prefix=".pg_guard_", dir=os.path.dirname(real_path))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, real_path)
    except Exception:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
        raise


def main() -> None:
    res = reapply_suppressed()
    print(f"Restore guard processed {res['users_processed']} suppressed user(s).")
    if not res["changes"]:
        print("No changes needed.")
    else:
        for loc, cnt in sorted(res["changes"].items()):
            print(f"  {loc}: {cnt} record(s) re-anonymised")


if __name__ == "__main__":
    main()
