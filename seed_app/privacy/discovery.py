"""Read-only personal data discovery, shadow-data detection, and lineage graph builder."""

import fnmatch
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import sqlite3
import threading
import time

from . import audit, clock, config, db, identity

_RATE_LOCK = threading.Lock()
_DISCOVERY_RATE: dict[str, list[float]] = {}

DECLARED_LINEAGE = [
    ("orders", "users", "foreign_key", "fk:orders.user_id -> users.id"),
    ("tickets", "users", "foreign_key", "fk:tickets.user_id -> users.id"),
    ("users", "marketing_list", "identity_match", "email/phone match"),
    ("users", "data/backups/users_backup_*.json", "backup_copy", "nightly user snapshot"),
    ("orders", "data/exports/orders_export_*.json", "derived_copy", "orders JSON export"),
    ("users", "logs/app.log", "free_text_embed", "user/phone/email in app.log"),
    ("orders", "logs/app.log", "free_text_embed", "order_created in app.log"),
    ("tickets", "logs/app.log", "free_text_embed", "ticket_opened in app.log"),
    ("users", "data/cache/session_cache.json", "derived_copy", "session cache keyed by user_id"),
    ("users", "data/analytics/*.json", "derived_copy", "analytics events user/phone"),
    ("logs/access.log", "users", "access_record", "staff access log"),
]


def _check_rate_limit(actor: str) -> bool:
    now_mono = time.monotonic()
    cutoff = now_mono - config.DISCOVERY_RATE_LIMIT_WINDOW
    with _RATE_LOCK:
        recent = [t for t in _DISCOVERY_RATE.get(actor, []) if t > cutoff]
        if len(recent) >= config.DISCOVERY_RATE_LIMIT_MAX:
            _DISCOVERY_RATE[actor] = recent
            return False
        recent.append(now_mono)
        _DISCOVERY_RATE[actor] = recent
        return True


def clear_rate_limits() -> None:
    with _RATE_LOCK:
        _DISCOVERY_RATE.clear()


def _open_shop_readonly() -> sqlite3.Connection:
    abs_shop = os.path.realpath(config.get_shop_db_path())
    uri = Path(abs_shop).as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=15.0)
    conn.row_factory = sqlite3.Row
    return conn


def _fingerprint(key: bytes, raw_text: str) -> str:
    return hmac.new(key, raw_text.encode("utf-8", errors="replace"), hashlib.sha256).hexdigest()


def _load_registry() -> list[dict]:
    conn = db.get_connection()
    try:
        rows = conn.execute(
            "SELECT layer, location, field, purpose_id, necessity FROM field_registry"
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def _is_registered_file(rel_path: str, registry: list[dict]) -> bool:
    for r in registry:
        if r["layer"] == "file" and fnmatch.fnmatch(rel_path, r["location"]):
            return True
    return False


def _lookup_purposes(
    layer: str, location: str, fields: list[str], registry: list[dict], unregistered: bool = False
) -> tuple[list[str], str]:
    if unregistered:
        return [], "unregistered"
    matched = []
    field_set = set(fields)
    for r in registry:
        if r["layer"] != layer:
            continue
        loc_match = (r["location"] == location) if layer == "sqlite" else fnmatch.fnmatch(location, r["location"])
        if loc_match and (not field_set or r["field"] in field_set):
            matched.append(r["purpose_id"])
    if matched:
        return sorted(set(matched)), "registered"
    return [], "undeclared"


def _scan_sqlite(
    shop_conn: sqlite3.Connection,
    profile: identity.IdentityProfile,
    registry: list[dict],
    hmac_key: bytes,
) -> tuple[list[dict], int]:
    findings: list[dict] = []
    tables = [
        r[0]
        for r in shop_conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
        ).fetchall()
    ]
    uid_re = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(profile.user_id)}(?![A-Za-z0-9_])")
    name_lower = profile.name.lower() if profile.name else None
    addr_lower = profile.address.lower() if profile.address else None

    for table in tables:
        cols_info = shop_conn.execute(f"PRAGMA table_info({table})").fetchall()
        col_names = [c["name"] for c in cols_info]
        pk_cols = [c["name"] for c in cols_info if c["pk"] > 0]
        fk_rows = shop_conn.execute(f"PRAGMA foreign_key_list({table})").fetchall()
        user_fk_cols = [fk["from"] for fk in fk_rows if fk["table"] == "users" and fk["to"] == "id"]

        select_cols = ", ".join(col_names)
        if pk_cols:
            rows = shop_conn.execute(f"SELECT {select_cols} FROM {table}").fetchall()
        else:
            rows = shop_conn.execute(f"SELECT rowid AS _pg_rowid, {select_cols} FROM {table}").fetchall()

        for row in rows:
            row_dict = {k: row[k] for k in row.keys() if k != "_pg_rowid"}
            pk_dict = (
                {pk: row_dict[pk] for pk in pk_cols}
                if pk_cols
                else {"rowid": row["_pg_rowid"]}
            )
            locator = json.dumps({"table": table, "pk": pk_dict}, sort_keys=True, separators=(",", ":"))

            identifiers_found: set[str] = set()
            fields_matched: set[str] = set()
            match_basis: list[str] = []
            has_strong = False
            has_weak = False
            is_free_text = False
            sensitivity_hint = None

            if table == "users" and row_dict.get("id") == profile.user_id:
                has_strong = True
                identifiers_found.add("user_id")
                fields_matched.add("id")
                match_basis.append("pk:users.id")

            for fk_col in user_fk_cols:
                if row_dict.get(fk_col) == profile.user_id:
                    has_strong = True
                    identifiers_found.add("user_id")
                    fields_matched.add(fk_col)
                    match_basis.append(f"fk:{table}.{fk_col}")

            for col in col_names:
                val = row_dict.get(col)
                if not isinstance(val, str) or not val:
                    continue
                val_strip = val.strip()
                val_lower = val_strip.lower()

                # Direct or embedded phone
                norm_p = identity.normalise_phone(val_strip)
                if profile.phone10 and norm_p == profile.phone10:
                    has_strong = True
                    identifiers_found.add("phone")
                    fields_matched.add(col)
                    match_basis.append("phone:normalised")
                else:
                    for _, norm, _ in identity.extract_phones(val_strip):
                        if profile.phone10 and norm == profile.phone10:
                            has_strong = True
                            is_free_text = True
                            identifiers_found.add("phone")
                            fields_matched.add(col)
                            match_basis.append("phone:free_text")
                            break

                # Direct or embedded email
                if profile.email and val_lower == profile.email:
                    has_strong = True
                    identifiers_found.add("email")
                    fields_matched.add(col)
                    match_basis.append("email:exact")
                elif profile.email and profile.email in identity.extract_emails(val_strip):
                    has_strong = True
                    is_free_text = True
                    identifiers_found.add("email")
                    fields_matched.add(col)
                    match_basis.append("email:free_text")

                # Embedded user_id in text column (outside pk/fk)
                if col not in pk_cols and col not in user_fk_cols and uid_re.search(val_strip):
                    has_strong = True
                    is_free_text = True
                    identifiers_found.add("user_id")
                    fields_matched.add(col)
                    match_basis.append("user_id:free_text")

                # Weak name / address equality
                if name_lower and val_lower == name_lower:
                    has_weak = True
                    identifiers_found.add("name")
                    fields_matched.add(col)
                    match_basis.append("name:exact")
                if addr_lower and val_lower == addr_lower:
                    has_weak = True
                    identifiers_found.add("address")
                    fields_matched.add(col)
                    match_basis.append("address:exact")

                if has_strong:
                    hint = identity.detect_sensitivity_hint(val_strip)
                    if hint:
                        sensitivity_hint = hint

            if not has_strong and not has_weak:
                continue

            confidence = "confirmed" if has_strong else "possible"
            if table == "users" and has_strong:
                kind = "structured_link"
            elif user_fk_cols and has_strong:
                kind = "free_text_pii" if is_free_text else "structured_link"
            else:
                kind = "identity_match"

            sample_src = " | ".join(f"{k}={row_dict[k]}" for k in sorted(fields_matched) if k in row_dict)
            masked_sample = identity.mask_text(sample_src, profile)
            fields_list = sorted(fields_matched)
            purposes, status = _lookup_purposes("sqlite", table, fields_list, registry)
            raw_canon = json.dumps(row_dict, sort_keys=True, separators=(",", ":"), ensure_ascii=True)

            findings.append(
                {
                    "layer": "sqlite",
                    "location": table,
                    "locator": locator,
                    "kind": kind,
                    "identifiers_found": sorted(identifiers_found),
                    "fields": fields_list,
                    "match_basis": sorted(set(match_basis)),
                    "confidence": confidence,
                    "masked_sample": masked_sample,
                    "purposes": purposes,
                    "sensitivity_hint": sensitivity_hint if confidence == "confirmed" else None,
                    "status": status,
                    "content_fingerprint": _fingerprint(hmac_key, raw_canon),
                }
            )

    return findings, len(tables)


def _scan_record_values(
    rec: object,
    profile: identity.IdentityProfile,
    uid_re: re.Pattern,
    top_key: str | None = None,
) -> tuple[bool, bool, set[str], set[str], list[str], str | None, str]:
    has_strong = False
    has_weak = False
    identifiers_found: set[str] = set()
    fields_matched: set[str] = set()
    match_basis: list[str] = []
    sensitivity_hint = None
    sample_parts: list[str] = []

    name_lower = profile.name.lower() if profile.name else None
    addr_lower = profile.address.lower() if profile.address else None

    if top_key == profile.user_id:
        has_strong = True
        identifiers_found.add("user_id")
        fields_matched.add("key")
        match_basis.append("key:user_id")
        sample_parts.append(f"key={top_key}")

    def walk(obj: object, key_hint: str | None) -> None:
        nonlocal has_strong, has_weak, sensitivity_hint
        if isinstance(obj, dict):
            for k, v in obj.items():
                walk(v, str(k))
        elif isinstance(obj, list):
            for item in obj:
                walk(item, key_hint)
        elif isinstance(obj, str) and obj:
            s = obj.strip()
            s_lower = s.lower()
            matched_here = False

            if s == profile.user_id or uid_re.search(s):
                has_strong = True
                matched_here = True
                identifiers_found.add("user_id")
                if key_hint:
                    fields_matched.add(key_hint)
                match_basis.append("field:user_id" if s == profile.user_id else "user_id:free_text")

            if profile.phone10:
                norm_p = identity.normalise_phone(s)
                if norm_p == profile.phone10:
                    has_strong = True
                    matched_here = True
                    identifiers_found.add("phone")
                    if key_hint:
                        fields_matched.add(key_hint)
                    match_basis.append("phone:normalised")
                elif any(n == profile.phone10 for _, n, _ in identity.extract_phones(s)):
                    has_strong = True
                    matched_here = True
                    identifiers_found.add("phone")
                    if key_hint:
                        fields_matched.add(key_hint)
                    match_basis.append("phone:normalised")

            if profile.email and (s_lower == profile.email or profile.email in identity.extract_emails(s)):
                has_strong = True
                matched_here = True
                identifiers_found.add("email")
                if key_hint:
                    fields_matched.add(key_hint)
                match_basis.append("email:exact")

            if name_lower and s_lower == name_lower:
                has_weak = True
                matched_here = True
                identifiers_found.add("name")
                if key_hint:
                    fields_matched.add(key_hint)
                match_basis.append("name:exact")

            if addr_lower and s_lower == addr_lower:
                has_weak = True
                matched_here = True
                identifiers_found.add("address")
                if key_hint:
                    fields_matched.add(key_hint)
                match_basis.append("address:exact")

            if matched_here:
                sample_parts.append(f"{key_hint or 'val'}={s}")
                hint = identity.detect_sensitivity_hint(s)
                if hint:
                    sensitivity_hint = hint

    walk(rec, None)
    sample_text = " | ".join(sample_parts)
    return has_strong, has_weak, identifiers_found, fields_matched, match_basis, sensitivity_hint, sample_text


def _scan_files(
    profile: identity.IdentityProfile,
    registry: list[dict],
    hmac_key: bytes,
) -> tuple[list[dict], list[dict], int, list[dict]]:
    findings: list[dict] = []
    scan_errors: list[dict] = []
    unregistered_files: list[dict] = []
    files_scanned = 0

    seed_dir = os.path.realpath(config.get_seed_app_dir())
    roots = [os.path.realpath(r) for r in config.get_discovery_roots()]
    uid_re = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(profile.user_id)}(?![A-Za-z0-9_])")
    name_lower = profile.name.lower() if profile.name else None
    addr_lower = profile.address.lower() if profile.address else None

    for root in roots:
        if not os.path.isdir(root):
            rel_root = os.path.relpath(root, seed_dir).replace("\\", "/")
            scan_errors.append({"location": rel_root, "reason": "discovery root missing"})
            continue

        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            # Guard against symlinked subdirectories pointing outside roots
            kept_dirs = []
            for d in sorted(dirnames):
                full_d = os.path.join(dirpath, d)
                real_d = os.path.realpath(full_d)
                if os.path.islink(full_d) and os.path.commonpath([root, real_d]) != root:
                    rel_d = os.path.relpath(full_d, seed_dir).replace("\\", "/")
                    scan_errors.append({"location": rel_d, "reason": "symlink points outside discovery roots"})
                else:
                    kept_dirs.append(d)
            dirnames[:] = kept_dirs

            for fname in sorted(filenames):
                full_path = os.path.join(dirpath, fname)
                rel_path = os.path.relpath(full_path, seed_dir).replace("\\", "/")
                real_path = os.path.realpath(full_path)

                if os.path.commonpath([root, real_path]) != root:
                    scan_errors.append({"location": rel_path, "reason": "path resolves outside discovery roots"})
                    continue

                try:
                    size = os.path.getsize(real_path)
                except OSError as exc:
                    scan_errors.append({"location": rel_path, "reason": f"stat failed: {type(exc).__name__}"})
                    continue

                is_unreg = not _is_registered_file(rel_path, registry)
                if is_unreg:
                    unregistered_files.append({"location": rel_path, "size_bytes": size})

                if size > config.DISCOVERY_MAX_FILE_BYTES:
                    scan_errors.append({"location": rel_path, "reason": "file exceeds 20 MB limit"})
                    continue

                if size == 0:
                    scan_errors.append({"location": rel_path, "reason": "empty file"})
                    continue

                try:
                    with open(real_path, "rb") as bf:
                        head = bf.read(4096)
                    if b"\x00" in head:
                        scan_errors.append({"location": rel_path, "reason": "binary file skipped"})
                        continue
                except OSError as exc:
                    scan_errors.append({"location": rel_path, "reason": f"read failed: {type(exc).__name__}"})
                    continue

                files_scanned += 1

                if fname.lower().endswith(".json"):
                    try:
                        with open(real_path, "r", encoding="utf-8") as jf:
                            data = json.load(jf)
                    except (UnicodeDecodeError, json.JSONDecodeError, OSError) as exc:
                        scan_errors.append({"location": rel_path, "reason": f"corrupt json: {type(exc).__name__}"})
                        continue

                    records: list[tuple[dict, object, str | None]] = []
                    if isinstance(data, list):
                        for idx, item in enumerate(data):
                            records.append(({"file": rel_path, "index": idx}, item, None))
                    elif isinstance(data, dict):
                        for k, val in data.items():
                            records.append(({"file": rel_path, "key": str(k)}, val, str(k)))

                    for loc_obj, rec, top_key in records:
                        (
                            has_strong,
                            has_weak,
                            id_found,
                            fields_m,
                            basis,
                            hint,
                            sample_src,
                        ) = _scan_record_values(rec, profile, uid_re, top_key=top_key)
                        if not has_strong and not has_weak:
                            continue
                        confidence = "confirmed" if has_strong else "possible"
                        fields_list = sorted(fields_m)
                        purposes, status = _lookup_purposes(
                            "file", rel_path, fields_list, registry, unregistered=is_unreg
                        )
                        raw_canon = json.dumps(rec, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
                        findings.append(
                            {
                                "layer": "file",
                                "location": rel_path,
                                "locator": json.dumps(loc_obj, sort_keys=True, separators=(",", ":")),
                                "kind": "identity_match" if "key:user_id" not in basis else "structured_link",
                                "identifiers_found": sorted(id_found),
                                "fields": fields_list,
                                "match_basis": sorted(set(basis)),
                                "confidence": confidence,
                                "masked_sample": identity.mask_text(sample_src, profile),
                                "purposes": purposes,
                                "sensitivity_hint": hint if confidence == "confirmed" else None,
                                "status": status,
                                "content_fingerprint": _fingerprint(hmac_key, raw_canon),
                            }
                        )
                else:
                    # Line-based log / text file
                    truncated_reported = False
                    try:
                        with open(real_path, "r", encoding="utf-8", errors="replace") as tf:
                            for line_no, raw_line in enumerate(tf, 1):
                                line = raw_line.rstrip("\r\n")
                                if len(line) > config.DISCOVERY_MAX_LINE_CHARS:
                                    line = line[: config.DISCOVERY_MAX_LINE_CHARS]
                                    if not truncated_reported:
                                        scan_errors.append(
                                            {"location": rel_path, "reason": "line truncated (>10000 chars)"}
                                        )
                                        truncated_reported = True

                                line_lower = line.lower()
                                # Fast pre-filter for 20k+ line performance
                                might_match = (
                                    profile.user_id in line
                                    or (profile.email and profile.email in line_lower)
                                    or (profile.phone10 and (profile.phone10[:5] in line or profile.phone10[5:] in line))
                                    or (name_lower and name_lower in line_lower)
                                    or (addr_lower and addr_lower in line_lower)
                                )
                                if not might_match:
                                    continue

                                has_strong = False
                                has_weak = False
                                id_found: set[str] = set()
                                fields_m: set[str] = set()
                                basis: list[str] = []

                                if uid_re.search(line):
                                    has_strong = True
                                    id_found.add("user_id")
                                    fields_m.add("actor" if rel_path == "logs/access.log" else "user_id")
                                    basis.append("token:user_id")

                                if profile.phone10 and any(
                                    n == profile.phone10 for _, n, _ in identity.extract_phones(line)
                                ):
                                    has_strong = True
                                    id_found.add("phone")
                                    fields_m.add("phone")
                                    basis.append("phone:normalised")

                                if profile.email and profile.email in identity.extract_emails(line):
                                    has_strong = True
                                    id_found.add("email")
                                    fields_m.add("email")
                                    basis.append("email:exact")

                                if name_lower and name_lower in line_lower:
                                    has_weak = True
                                    id_found.add("name")
                                    fields_m.add("name")
                                    basis.append("name:substring")

                                if addr_lower and addr_lower in line_lower:
                                    has_weak = True
                                    id_found.add("address")
                                    fields_m.add("address")
                                    basis.append("address:substring")

                                if not has_strong and not has_weak:
                                    continue

                                if "msg=" in line:
                                    fields_m.add("ticket_message")

                                confidence = "confirmed" if has_strong else "possible"
                                is_access = rel_path == "logs/access.log" or "GET /api/" in line or "POST /api/" in line
                                kind = "access_reference" if is_access else "free_text_pii"
                                hint = identity.detect_sensitivity_hint(line) if confidence == "confirmed" else None
                                fields_list = sorted(fields_m)
                                purposes, status = _lookup_purposes(
                                    "file", rel_path, fields_list, registry, unregistered=is_unreg
                                )
                                findings.append(
                                    {
                                        "layer": "file",
                                        "location": rel_path,
                                        "locator": json.dumps(
                                            {"file": rel_path, "line": line_no},
                                            sort_keys=True,
                                            separators=(",", ":"),
                                        ),
                                        "kind": kind,
                                        "identifiers_found": sorted(id_found),
                                        "fields": fields_list,
                                        "match_basis": sorted(set(basis)),
                                        "confidence": confidence,
                                        "masked_sample": identity.mask_text(line, profile),
                                        "purposes": purposes,
                                        "sensitivity_hint": hint,
                                        "status": status,
                                        "content_fingerprint": _fingerprint(hmac_key, line),
                                    }
                                )
                    except OSError as exc:
                        scan_errors.append({"location": rel_path, "reason": f"read failed: {type(exc).__name__}"})
                        continue

    return findings, scan_errors, files_scanned, unregistered_files


def list_unregistered_files() -> list[dict]:
    """List unregistered files under discovery roots (names and sizes only)."""
    registry = _load_registry()
    seed_dir = os.path.realpath(config.get_seed_app_dir())
    roots = [os.path.realpath(r) for r in config.get_discovery_roots()]
    out = []
    for root in roots:
        if not os.path.isdir(root):
            continue
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = [
                d
                for d in sorted(dirnames)
                if not (os.path.islink(os.path.join(dirpath, d)) and os.path.commonpath([root, os.path.realpath(os.path.join(dirpath, d))]) != root)
            ]
            for fname in sorted(filenames):
                full_path = os.path.join(dirpath, fname)
                real_path = os.path.realpath(full_path)
                if os.path.commonpath([root, real_path]) != root:
                    continue
                rel_path = os.path.relpath(full_path, seed_dir).replace("\\", "/")
                if not _is_registered_file(rel_path, registry):
                    try:
                        size = os.path.getsize(real_path)
                    except OSError:
                        size = 0
                    out.append({"location": rel_path, "size_bytes": size})
    return out


def run_discovery(
    user_id: str, actor: str, actor_role: str, bypass_rate_limit: bool = False
) -> tuple[int, dict]:
    """Execute read-only discovery for user_id and persist run + findings + audit atomically."""
    if not bypass_rate_limit and not _check_rate_limit(actor):
        return 429, {"error": "rate_limited", "message": "Too many discovery runs. Please wait."}

    shop_conn = _open_shop_readonly()
    try:
        profile = identity.build_profile(user_id, shop_conn)
        if profile is None:
            return 404, {"error": "user_not_found", "message": "User not found."}

        registry = _load_registry()
        hmac_key = audit._get_hmac_key()

        sqlite_findings, table_count = _scan_sqlite(shop_conn, profile, registry, hmac_key)
    finally:
        shop_conn.close()

    file_findings, scan_errors, files_scanned, _ = _scan_files(profile, registry, hmac_key)

    all_findings = sqlite_findings + file_findings
    all_findings.sort(
        key=lambda f: (
            f["layer"],
            f["location"],
            f["locator"],
            f["kind"],
            f["confidence"],
            f["content_fingerprint"],
        )
    )

    confirmed_records = sum(1 for f in all_findings if f["confidence"] == "confirmed")
    possible_records = sum(1 for f in all_findings if f["confidence"] == "possible")
    locations_with_matches = len({(f["layer"], f["location"]) for f in all_findings if f["confidence"] == "confirmed"})
    locations_scanned = table_count + files_scanned
    status = "completed_with_errors" if scan_errors else "completed"

    canon_findings = json.dumps(all_findings, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    result_hash = hashlib.sha256(canon_findings.encode("utf-8")).hexdigest()
    scan_errors_json = json.dumps(scan_errors, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    ts = clock.now_iso()

    with audit.get_lock():
        conn = db.get_connection()
        try:
            conn.execute("PRAGMA defer_foreign_keys=ON")
            conn.execute("BEGIN IMMEDIATE")

            run_seq_row = conn.execute(
                "SELECT seq FROM sqlite_sequence WHERE name = 'discovery_runs'"
            ).fetchone()
            run_max_row = conn.execute("SELECT MAX(id) AS m FROM discovery_runs").fetchone()
            next_run_id = (
                max(
                    run_seq_row["seq"] if run_seq_row is not None else 0,
                    run_max_row["m"] if run_max_row is not None and run_max_row["m"] is not None else 0,
                )
                + 1
            )

            au_seq_row = conn.execute(
                "SELECT seq FROM sqlite_sequence WHERE name = 'audit_log'"
            ).fetchone()
            au_max_row = conn.execute("SELECT MAX(seq) AS m FROM audit_log").fetchone()
            predicted_audit_seq = (
                max(
                    au_seq_row["seq"] if au_seq_row is not None else 0,
                    au_max_row["m"] if au_max_row is not None and au_max_row["m"] is not None else 0,
                )
                + 1
            )

            conn.execute(
                """
                INSERT INTO discovery_runs
                    (id, user_id, ts, actor, actor_role, status, locations_scanned,
                     locations_with_matches, confirmed_records, possible_records,
                     scan_errors, result_hash, audit_seq)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    next_run_id,
                    user_id,
                    ts,
                    actor,
                    actor_role,
                    status,
                    locations_scanned,
                    locations_with_matches,
                    confirmed_records,
                    possible_records,
                    scan_errors_json,
                    result_hash,
                    predicted_audit_seq,
                ),
            )

            for f in all_findings:
                conn.execute(
                    """
                    INSERT INTO discovery_findings
                        (run_id, layer, location, locator, kind, identifiers_found, fields,
                         match_basis, confidence, masked_sample, purposes, sensitivity_hint,
                         status, content_fingerprint)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        next_run_id,
                        f["layer"],
                        f["location"],
                        f["locator"],
                        f["kind"],
                        json.dumps(f["identifiers_found"]),
                        json.dumps(f["fields"]),
                        json.dumps(f["match_basis"]),
                        f["confidence"],
                        f["masked_sample"],
                        json.dumps(f["purposes"]),
                        f["sensitivity_hint"],
                        f["status"],
                        f["content_fingerprint"],
                    ),
                )

            audit_seq = audit.append(
                actor=actor,
                actor_role=actor_role,
                event_type="data_discovery_run",
                subject_user_id=user_id,
                payload={
                    "run_id": next_run_id,
                    "status": status,
                    "confirmed_records": confirmed_records,
                    "possible_records": possible_records,
                    "locations_scanned": locations_scanned,
                    "locations_with_matches": locations_with_matches,
                    "result_hash": result_hash,
                },
                conn=conn,
            )
            conn.commit()
        except Exception:
            if conn.in_transaction:
                conn.rollback()
            raise
        finally:
            conn.close()

    return 200, {
        "run": {
            "id": next_run_id,
            "user_id": user_id,
            "ts": ts,
            "actor": actor,
            "actor_role": actor_role,
            "status": status,
            "locations_scanned": locations_scanned,
            "locations_with_matches": locations_with_matches,
            "confirmed_records": confirmed_records,
            "possible_records": possible_records,
            "result_hash": result_hash,
            "audit_seq": audit_seq,
        },
        "findings": [
            {
                **f,
                "locator": json.loads(f["locator"]),
            }
            for f in all_findings
        ],
        "scan_errors": scan_errors,
    }


def list_runs(user_id: str | None = None, limit: int = 20) -> list[dict]:
    limit = max(1, min(limit, 100))
    conn = db.get_connection()
    try:
        if user_id:
            rows = conn.execute(
                "SELECT * FROM discovery_runs WHERE user_id = ? ORDER BY id DESC LIMIT ?",
                (user_id, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM discovery_runs ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        out = []
        for r in rows:
            item = dict(r)
            item["scan_errors"] = json.loads(item["scan_errors"])
            out.append(item)
        return out
    finally:
        conn.close()


def get_run_detail(run_id: int) -> dict | None:
    conn = db.get_connection()
    try:
        r = conn.execute("SELECT * FROM discovery_runs WHERE id = ?", (run_id,)).fetchone()
        if r is None:
            return None
        f_rows = conn.execute(
            "SELECT * FROM discovery_findings WHERE run_id = ? ORDER BY id ASC",
            (run_id,),
        ).fetchall()
        run_obj = dict(r)
        run_obj["scan_errors"] = json.loads(run_obj["scan_errors"])
        findings = []
        for f in f_rows:
            fd = dict(f)
            fd["locator"] = json.loads(fd["locator"])
            fd["identifiers_found"] = json.loads(fd["identifiers_found"])
            fd["fields"] = json.loads(fd["fields"])
            fd["match_basis"] = json.loads(fd["match_basis"])
            fd["purposes"] = json.loads(fd["purposes"])
            findings.append(fd)
        return {"run": run_obj, "findings": findings, "scan_errors": run_obj["scan_errors"]}
    finally:
        conn.close()


def _node_kind(layer: str, location: str) -> str:
    if layer == "sqlite":
        return "table"
    if location.startswith("logs/"):
        return "log"
    return "file"


def get_declared_schema_lineage() -> dict:
    """Return the declared lineage graph without subject data."""
    registry = _load_registry()
    nodes = []
    seen = set()
    for r in registry:
        loc = r["location"]
        if loc in seen:
            continue
        seen.add(loc)
        nodes.append(
            {
                "id": loc,
                "kind": _node_kind(r["layer"], loc),
                "layer": r["layer"],
                "label": loc,
                "location": loc,
                "record_count": 0,
                "possible_count": 0,
                "fields_found": [],
                "status": "declared_not_found",
            }
        )
    nodes.append(
        {
            "id": "governance_evidence",
            "kind": "governance",
            "layer": "governance",
            "label": "governance.db (consent_events, audit_log, discovery_*)",
            "location": "governance.db",
            "record_count": 0,
            "possible_count": 0,
            "fields_found": [],
            "status": "observed",
            "retained_as_evidence": True,
        }
    )
    edges = [
        {
            "from": src,
            "to": dst,
            "type": etype,
            "basis": "declared",
            "evidence_count": 0,
            "rule": rule,
        }
        for src, dst, etype, rule in DECLARED_LINEAGE
    ]
    return {"nodes": nodes, "edges": edges}


def build_lineage_graph(user_id: str, run_id: int | None = None) -> dict | None:
    """Build the subject's lineage graph from a stored discovery run."""
    conn = db.get_connection()
    try:
        if run_id is not None:
            run_row = conn.execute(
                "SELECT * FROM discovery_runs WHERE id = ? AND user_id = ?",
                (run_id, user_id),
            ).fetchone()
        else:
            run_row = conn.execute(
                "SELECT * FROM discovery_runs WHERE user_id = ? ORDER BY id DESC LIMIT 1",
                (user_id,),
            ).fetchone()
        if run_row is None:
            return None
        actual_run_id = run_row["id"]
    finally:
        conn.close()

    detail = get_run_detail(actual_run_id)
    assert detail is not None
    findings = detail["findings"]
    scan_errors = detail["scan_errors"]
    error_locs = {e["location"] for e in scan_errors}

    registry = _load_registry()
    reg_locations: list[tuple[str, str]] = []
    seen_reg = set()
    for r in registry:
        key = (r["layer"], r["location"])
        if key not in seen_reg:
            seen_reg.add(key)
            reg_locations.append(key)

    def map_to_node_id(layer: str, location: str) -> str:
        if layer == "sqlite":
            return location
        for reg_layer, reg_loc in reg_locations:
            if reg_layer == "file" and fnmatch.fnmatch(location, reg_loc):
                return reg_loc
        return location

    node_findings: dict[str, list[dict]] = {}
    for f in findings:
        nid = map_to_node_id(f["layer"], f["location"])
        node_findings.setdefault(nid, []).append(f)

    nodes = []
    seed_dir = os.path.realpath(config.get_seed_app_dir())

    for layer, loc in reg_locations:
        f_list = node_findings.get(loc, [])
        confirmed = [f for f in f_list if f["confidence"] == "confirmed"]
        possible = [f for f in f_list if f["confidence"] == "possible"]
        fields_found = sorted({fld for f in f_list for fld in f["fields"]})
        has_err = any(
            (e == loc) or (layer == "file" and fnmatch.fnmatch(e, loc))
            for e in error_locs
        )
        if confirmed:
            status = "observed"
        elif has_err:
            status = "scan_error"
        else:
            status = "declared_not_found"

        node_obj = {
            "id": loc,
            "kind": _node_kind(layer, loc),
            "layer": layer,
            "label": loc,
            "location": loc,
            "record_count": len(confirmed),
            "possible_count": len(possible),
            "fields_found": fields_found,
            "status": status,
        }
        if layer == "file" and "*" in loc:
            # Count matching files on disk
            matched_files = 0
            for root in config.get_discovery_roots():
                if os.path.isdir(root):
                    for dp, _, fns in os.walk(root, followlinks=False):
                        for fn in fns:
                            rel = os.path.relpath(os.path.join(dp, fn), seed_dir).replace("\\", "/")
                            if fnmatch.fnmatch(rel, loc):
                                matched_files += 1
            node_obj["files_scanned"] = matched_files
        nodes.append(node_obj)

    # Unregistered file nodes with matches
    reg_id_set = {loc for _, loc in reg_locations}
    for nid, f_list in sorted(node_findings.items()):
        if nid in reg_id_set:
            continue
        confirmed = [f for f in f_list if f["confidence"] == "confirmed"]
        possible = [f for f in f_list if f["confidence"] == "possible"]
        fields_found = sorted({fld for f in f_list for fld in f["fields"]})
        nodes.append(
            {
                "id": nid,
                "kind": _node_kind("file", nid),
                "layer": "file",
                "label": nid,
                "location": nid,
                "record_count": len(confirmed),
                "possible_count": len(possible),
                "fields_found": fields_found,
                "status": "unregistered",
            }
        )

    # Governance evidence node (informational, excluded from confirmed totals)
    nodes.append(
        {
            "id": "governance_evidence",
            "kind": "governance",
            "layer": "governance",
            "label": "governance.db (consent_events, audit_log, discovery_*)",
            "location": "governance.db",
            "record_count": 0,
            "possible_count": 0,
            "fields_found": [],
            "status": "observed",
            "retained_as_evidence": True,
        }
    )

    confirmed_counts = {n["id"]: n["record_count"] for n in nodes if not n.get("retained_as_evidence")}
    edges = []
    for src, dst, etype, rule in DECLARED_LINEAGE:
        src_cnt = confirmed_counts.get(src, 0)
        dst_cnt = confirmed_counts.get(dst, 0)
        if src_cnt > 0 and dst_cnt > 0:
            edges.append(
                {
                    "from": src,
                    "to": dst,
                    "type": etype,
                    "basis": "observed",
                    "evidence_count": min(src_cnt, dst_cnt),
                    "rule": rule,
                }
            )
        else:
            edges.append(
                {
                    "from": src,
                    "to": dst,
                    "type": etype,
                    "basis": "declared",
                    "evidence_count": 0,
                    "rule": rule,
                }
            )

    subject_nodes = [n for n in nodes if not n.get("retained_as_evidence")]
    per_layer = {
        "sqlite": sum(n["record_count"] for n in subject_nodes if n["layer"] == "sqlite"),
        "file": sum(n["record_count"] for n in subject_nodes if n["layer"] == "file"),
    }
    layers_covered = sorted([k for k, v in per_layer.items() if v > 0])

    return {
        "user_id": user_id,
        "run_id": actual_run_id,
        "nodes": nodes,
        "edges": edges,
        "stats": {
            "total_confirmed_records": sum(n["record_count"] for n in subject_nodes),
            "total_possible_records": sum(n["possible_count"] for n in subject_nodes),
            "locations_with_matches": sum(1 for n in subject_nodes if n["record_count"] > 0),
            "layers_covered": layers_covered,
            "per_layer_counts": per_layer,
            "scan_errors_count": len(scan_errors),
        },
    }
