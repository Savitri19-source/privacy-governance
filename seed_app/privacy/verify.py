"""Post-erasure verification: integrity, collateral-damage, raw residue, and digest scans."""

import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import sqlite3

from . import audit, config, identity, policy


def _open_shop_readonly() -> sqlite3.Connection:
    abs_shop = os.path.realpath(config.get_shop_db_path())
    uri = Path(abs_shop).as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=15.0)
    conn.row_factory = sqlite3.Row
    return conn


def _sha256_canon(obj: object) -> str:
    s = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def _non_personal_columns(table: str, target_fields: list[str]) -> list[str]:
    fixed = {
        "users": ["id", "created_at"],
        "orders": ["id", "user_id", "item", "amount", "status", "created_at"],
        "tickets": ["id", "user_id", "subject", "created_at"],
        "marketing_list": ["segment"],
    }
    if table in fixed:
        return fixed[table]
    return []


def compute_collateral_baseline(plan_items: list[dict]) -> dict:
    """Compute SHA-256 hashes of all non-planned records and non-personal columns."""
    planned_sqlite: dict[str, set[str]] = {}
    planned_anon_pks: dict[str, set[str]] = {}
    planned_files: dict[str, set[str]] = {}

    for item in plan_items:
        cat = item["category"]
        if cat not in ("deleted", "anonymised"):
            continue
        loc_obj = json.loads(item["locator"]) if isinstance(item["locator"], str) else item["locator"]
        if item["layer"] == "sqlite":
            tbl = item["location"]
            pk_canon = json.dumps(loc_obj.get("pk", {}), sort_keys=True, separators=(",", ":"))
            planned_sqlite.setdefault(tbl, set()).add(pk_canon)
            if cat == "anonymised":
                planned_anon_pks.setdefault(tbl, set()).add(pk_canon)
        elif item["layer"] == "file":
            rel = item["location"]
            if "index" in loc_obj:
                planned_files.setdefault(rel, set()).add(f"idx:{loc_obj['index']}")
            elif "key" in loc_obj:
                planned_files.setdefault(rel, set()).add(f"key:{loc_obj['key']}")
            elif "line" in loc_obj:
                planned_files.setdefault(rel, set()).add(f"line:{loc_obj['line']}")

    sqlite_hashes: dict[str, dict[str, str]] = {}
    shop_conn = _open_shop_readonly()
    try:
        tables = [
            r[0]
            for r in shop_conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()
        ]
        for tbl in tables:
            cols_info = shop_conn.execute(f"PRAGMA table_info({tbl})").fetchall()
            col_names = [c["name"] for c in cols_info]
            pk_cols = [c["name"] for c in cols_info if c["pk"] > 0]
            select_cols = ", ".join(col_names)
            if pk_cols:
                rows = shop_conn.execute(f"SELECT {select_cols} FROM {tbl}").fetchall()
            else:
                rows = shop_conn.execute(f"SELECT rowid AS _pg_rowid, {select_cols} FROM {tbl}").fetchall()

            planned_pks = planned_sqlite.get(tbl, set())
            anon_pks = planned_anon_pks.get(tbl, set())
            non_planned_rows = []
            anon_non_personal_rows = []
            np_cols = _non_personal_columns(tbl, [])

            for row in rows:
                row_dict = {k: row[k] for k in row.keys() if k != "_pg_rowid"}
                pk_dict = {pk: row_dict[pk] for pk in pk_cols} if pk_cols else {"rowid": row["_pg_rowid"]}
                pk_canon = json.dumps(pk_dict, sort_keys=True, separators=(",", ":"))
                if pk_canon not in planned_pks:
                    non_planned_rows.append((pk_canon, row_dict))
                elif pk_canon in anon_pks and np_cols:
                    anon_non_personal_rows.append(
                        (pk_canon, {c: row_dict.get(c) for c in np_cols if c in row_dict})
                    )

            non_planned_rows.sort(key=lambda x: x[0])
            anon_non_personal_rows.sort(key=lambda x: x[0])
            sqlite_hashes[tbl] = {
                "non_planned_hash": _sha256_canon([r[1] for r in non_planned_rows]),
                "non_personal_hash": _sha256_canon([r[1] for r in anon_non_personal_rows]),
            }
    finally:
        shop_conn.close()

    file_hashes: dict[str, str] = {}
    seed_dir = os.path.realpath(config.get_seed_app_dir())
    for root in [os.path.realpath(r) for r in config.get_discovery_roots()]:
        if not os.path.isdir(root):
            continue
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = [
                d
                for d in sorted(dirnames)
                if not (
                    os.path.islink(os.path.join(dirpath, d))
                    and os.path.commonpath([root, os.path.realpath(os.path.join(dirpath, d))]) != root
                )
            ]
            for fname in sorted(filenames):
                full_path = os.path.join(dirpath, fname)
                real_path = os.path.realpath(full_path)
                if os.path.commonpath([root, real_path]) != root:
                    continue
                rel_path = os.path.relpath(full_path, seed_dir).replace("\\", "/")
                if policy.is_retained_location("file", rel_path):
                    continue
                try:
                    size = os.path.getsize(real_path)
                except OSError:
                    continue
                if size == 0 or size > config.DISCOVERY_MAX_FILE_BYTES:
                    continue
                with open(real_path, "rb") as bf:
                    if b"\x00" in bf.read(4096):
                        continue

                planned_keys = planned_files.get(rel_path, set())
                if fname.lower().endswith(".json"):
                    try:
                        with open(real_path, "r", encoding="utf-8") as jf:
                            data = json.load(jf)
                    except (UnicodeDecodeError, json.JSONDecodeError, OSError):
                        continue
                    if isinstance(data, list):
                        kept = [item for idx, item in enumerate(data) if f"idx:{idx}" not in planned_keys]
                        file_hashes[rel_path] = _sha256_canon(kept)
                    elif isinstance(data, dict):
                        kept = {k: v for k, v in data.items() if f"key:{k}" not in planned_keys}
                        file_hashes[rel_path] = _sha256_canon(kept)
                else:
                    try:
                        with open(real_path, "r", encoding="utf-8", errors="replace") as tf:
                            kept_lines = [
                                line.rstrip("\r\n")
                                for line_no, line in enumerate(tf, 1)
                                if f"line:{line_no}" not in planned_keys
                            ]
                        file_hashes[rel_path] = hashlib.sha256(
                            "\n".join(kept_lines).encode("utf-8")
                        ).hexdigest()
                    except OSError:
                        continue

    return {"sqlite": sqlite_hashes, "files": file_hashes}


def _hmac_digest(key: bytes, norm_value: str) -> str:
    return hmac.new(key, norm_value.encode("utf-8"), hashlib.sha256).hexdigest()


def scan_digests(
    digests_by_kind: dict[str, set[str]],
    exclude_locations: set[tuple[str, str]] | None = None,
) -> dict:
    """Scan shop.db and discovery roots for any phone/email matching identifier_digests."""
    key = audit._get_hmac_key()
    phone_digests = digests_by_kind.get("phone", set())
    email_digests = digests_by_kind.get("email", set())
    excluded = exclude_locations or set()
    hits = 0
    hit_locations: list[str] = []

    def check_text(val: str, loc_label: str) -> None:
        nonlocal hits
        if not val:
            return
        if phone_digests:
            norm_p = identity.normalise_phone(val.strip())
            if norm_p and _hmac_digest(key, norm_p) in phone_digests:
                hits += 1
                if loc_label not in hit_locations:
                    hit_locations.append(loc_label)
                return
            for _, norm, _ in identity.extract_phones(val):
                if _hmac_digest(key, norm) in phone_digests:
                    hits += 1
                    if loc_label not in hit_locations:
                        hit_locations.append(loc_label)
                    return
        if email_digests:
            for em in identity.extract_emails(val):
                if _hmac_digest(key, em) in email_digests:
                    hits += 1
                    if loc_label not in hit_locations:
                        hit_locations.append(loc_label)
                    return

    def walk_json(obj: object, loc_label: str) -> None:
        if isinstance(obj, dict):
            for v in obj.values():
                walk_json(v, loc_label)
        elif isinstance(obj, list):
            for item in obj:
                walk_json(item, loc_label)
        elif isinstance(obj, str):
            check_text(obj, loc_label)

    shop_conn = _open_shop_readonly()
    try:
        tables = [
            r[0]
            for r in shop_conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()
        ]
        for tbl in tables:
            if ("sqlite", tbl) in excluded:
                continue
            cols = [c["name"] for c in shop_conn.execute(f"PRAGMA table_info({tbl})").fetchall()]
            rows = shop_conn.execute(f"SELECT {', '.join(cols)} FROM {tbl}").fetchall()
            for row in rows:
                for col in cols:
                    v = row[col]
                    if isinstance(v, str) and v:
                        check_text(v, f"sqlite:{tbl}")
    finally:
        shop_conn.close()

    seed_dir = os.path.realpath(config.get_seed_app_dir())
    for root in [os.path.realpath(r) for r in config.get_discovery_roots()]:
        if not os.path.isdir(root):
            continue
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = [
                d
                for d in sorted(dirnames)
                if not (
                    os.path.islink(os.path.join(dirpath, d))
                    and os.path.commonpath([root, os.path.realpath(os.path.join(dirpath, d))]) != root
                )
            ]
            for fname in sorted(filenames):
                full_path = os.path.join(dirpath, fname)
                real_path = os.path.realpath(full_path)
                if os.path.commonpath([root, real_path]) != root:
                    continue
                rel_path = os.path.relpath(full_path, seed_dir).replace("\\", "/")
                if ("file", rel_path) in excluded or policy.is_retained_location("file", rel_path):
                    continue
                try:
                    size = os.path.getsize(real_path)
                except OSError:
                    continue
                if size == 0 or size > config.DISCOVERY_MAX_FILE_BYTES:
                    continue
                with open(real_path, "rb") as bf:
                    if b"\x00" in bf.read(4096):
                        continue
                if fname.lower().endswith(".json"):
                    try:
                        with open(real_path, "r", encoding="utf-8") as jf:
                            data = json.load(jf)
                        walk_json(data, f"file:{rel_path}")
                    except (UnicodeDecodeError, json.JSONDecodeError, OSError):
                        continue
                else:
                    try:
                        with open(real_path, "r", encoding="utf-8", errors="replace") as tf:
                            for line in tf:
                                check_text(line, f"file:{rel_path}")
                    except OSError:
                        continue

    return {"passed": hits == 0, "hits": hits, "locations": hit_locations}


def scan_raw_residue(
    profile: identity.IdentityProfile,
    exclude_locations: set[tuple[str, str]] | None = None,
) -> dict:
    """Scan shop.db and discovery roots for any raw identifier from profile."""
    excluded = exclude_locations or set()
    hits = 0
    hit_locations: list[str] = []
    name_l = profile.name.lower() if profile.name else None
    email_l = profile.email.lower() if profile.email else None
    addr_l = profile.address.lower() if profile.address else None

    def check_str(s: str, loc_label: str) -> None:
        nonlocal hits
        if not s:
            return
        sl = s.lower()
        found = False
        if name_l and name_l in sl:
            found = True
        elif email_l and email_l in sl:
            found = True
        elif addr_l and addr_l in sl:
            found = True
        elif profile.phone10:
            if identity.normalise_phone(s.strip()) == profile.phone10:
                found = True
            elif any(n == profile.phone10 for _, n, _ in identity.extract_phones(s)):
                found = True
        if found:
            hits += 1
            if loc_label not in hit_locations:
                hit_locations.append(loc_label)

    def walk_json(obj: object, loc_label: str) -> None:
        if isinstance(obj, dict):
            for v in obj.values():
                walk_json(v, loc_label)
        elif isinstance(obj, list):
            for item in obj:
                walk_json(item, loc_label)
        elif isinstance(obj, str):
            check_str(obj, loc_label)

    shop_conn = _open_shop_readonly()
    try:
        tables = [
            r[0]
            for r in shop_conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()
        ]
        for tbl in tables:
            if ("sqlite", tbl) in excluded:
                continue
            cols = [c["name"] for c in shop_conn.execute(f"PRAGMA table_info({tbl})").fetchall()]
            for row in shop_conn.execute(f"SELECT {', '.join(cols)} FROM {tbl}").fetchall():
                for col in cols:
                    v = row[col]
                    if isinstance(v, str) and v:
                        check_str(v, f"sqlite:{tbl}")
    finally:
        shop_conn.close()

    seed_dir = os.path.realpath(config.get_seed_app_dir())
    for root in [os.path.realpath(r) for r in config.get_discovery_roots()]:
        if not os.path.isdir(root):
            continue
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = [
                d
                for d in sorted(dirnames)
                if not (
                    os.path.islink(os.path.join(dirpath, d))
                    and os.path.commonpath([root, os.path.realpath(os.path.join(dirpath, d))]) != root
                )
            ]
            for fname in sorted(filenames):
                full_path = os.path.join(dirpath, fname)
                real_path = os.path.realpath(full_path)
                if os.path.commonpath([root, real_path]) != root:
                    continue
                rel_path = os.path.relpath(full_path, seed_dir).replace("\\", "/")
                if ("file", rel_path) in excluded or policy.is_retained_location("file", rel_path):
                    continue
                try:
                    size = os.path.getsize(real_path)
                except OSError:
                    continue
                if size == 0 or size > config.DISCOVERY_MAX_FILE_BYTES:
                    continue
                with open(real_path, "rb") as bf:
                    if b"\x00" in bf.read(4096):
                        continue
                if fname.lower().endswith(".json"):
                    try:
                        with open(real_path, "r", encoding="utf-8") as jf:
                            data = json.load(jf)
                        walk_json(data, f"file:{rel_path}")
                    except (UnicodeDecodeError, json.JSONDecodeError, OSError):
                        continue
                else:
                    try:
                        with open(real_path, "r", encoding="utf-8", errors="replace") as tf:
                            for line in tf:
                                check_str(line, f"file:{rel_path}")
                    except OSError:
                        continue

    return {"passed": hits == 0, "hits": hits, "locations": hit_locations}


def run_verification(
    plan_items: list[dict],
    profile: identity.IdentityProfile,
    digests_by_kind: dict[str, set[str]],
    before_collateral: dict,
    expected_counts: dict[str, int],
    mode: str,
) -> dict:
    """Run integrity, collateral, raw residue, digest scan, and structural checks."""
    shop_conn = _open_shop_readonly()
    try:
        fk_rows = shop_conn.execute("PRAGMA foreign_key_check").fetchall()
        ic_row = shop_conn.execute("PRAGMA integrity_check").fetchone()
        integrity_ok_str = ic_row[0] if ic_row else "failed"
        actual_counts = {}
        for tbl in ("users", "orders", "tickets", "marketing_list"):
            actual_counts[tbl] = shop_conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0]
    finally:
        shop_conn.close()

    counts_match = all(actual_counts.get(k) == v for k, v in expected_counts.items())
    integrity_res = {
        "passed": len(fk_rows) == 0 and integrity_ok_str == "ok" and counts_match,
        "foreign_key_check_errors": len(fk_rows),
        "integrity_check": integrity_ok_str,
        "expected_counts": expected_counts,
        "actual_counts": actual_counts,
        "counts_match": counts_match,
    }

    after_collateral = compute_collateral_baseline(plan_items)
    mismatches = []
    for tbl, bvals in before_collateral.get("sqlite", {}).items():
        avals = after_collateral.get("sqlite", {}).get(tbl, {})
        if bvals != avals:
            mismatches.append(f"sqlite:{tbl}")
    for rel, bhash in before_collateral.get("files", {}).items():
        ahash = after_collateral.get("files", {}).get(rel)
        if bhash != ahash:
            mismatches.append(f"file:{rel}")

    collateral_res = {
        "passed": len(mismatches) == 0,
        "mismatches": mismatches,
        "before": before_collateral,
        "after": after_collateral,
    }

    exclude_locs: set[tuple[str, str]] = set()
    for item in plan_items:
        if item["category"] in ("retained", "review"):
            exclude_locs.add((item["layer"], item["location"]))

    raw_res = scan_raw_residue(profile, exclude_locations=exclude_locs)
    digest_res = scan_digests(digests_by_kind, exclude_locations=exclude_locs)
    residue_res = {
        "passed": raw_res["passed"] and digest_res["passed"],
        "raw_residue": raw_res,
        "digest_scan": digest_res,
    }

    # Structural check: verify deleted items are gone and anonymised items are cleared
    structural_errors = []
    shop_conn = _open_shop_readonly()
    try:
        for item in plan_items:
            cat = item["category"]
            if cat not in ("deleted", "anonymised") or item["layer"] != "sqlite":
                continue
            tbl = item["location"]
            loc_obj = json.loads(item["locator"]) if isinstance(item["locator"], str) else item["locator"]
            pk = loc_obj.get("pk", {})
            if "rowid" in pk:
                row = shop_conn.execute(f"SELECT * FROM {tbl} WHERE rowid = ?", (pk["rowid"],)).fetchone()
            else:
                where = " AND ".join(f"{k} = ?" for k in pk)
                row = shop_conn.execute(f"SELECT * FROM {tbl} WHERE {where}", tuple(pk.values())).fetchone()
            if cat == "deleted":
                if row is not None:
                    structural_errors.append(f"{tbl}:{pk}:not_deleted")
            elif cat == "anonymised":
                if row is None:
                    structural_errors.append(f"{tbl}:{pk}:missing")
                elif tbl == "users" and row["name"] != "Erased user":
                    structural_errors.append(f"{tbl}:{pk}:name_not_tombstoned")
                elif tbl == "tickets" and mode == "anonymise" and item["reason"].startswith("Support ticket message"):
                    if row["message"] != "[redacted]":
                        structural_errors.append(f"{tbl}:{pk}:message_not_redacted")
    finally:
        shop_conn.close()

    structural_res = {
        "passed": len(structural_errors) == 0,
        "errors": structural_errors,
    }

    all_passed = (
        integrity_res["passed"]
        and collateral_res["passed"]
        and residue_res["passed"]
        and structural_res["passed"]
    )
    return {
        "passed": all_passed,
        "integrity": integrity_res,
        "collateral": collateral_res,
        "residue": residue_res,
        "structural": structural_res,
    }
