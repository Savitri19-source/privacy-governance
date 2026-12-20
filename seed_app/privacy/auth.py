"""Authentication, session management, rate limiting, and demo account seeding."""

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
from http.cookies import SimpleCookie
import os
import secrets
import threading
import time

from . import audit, clock, config, db

_RATE_LOCK = threading.Lock()
_FAILED_ATTEMPTS: dict[tuple[str, str], list[float]] = {}

GENERIC_LOGIN_ERROR = "invalid username or password"


def _get_kdf_iterations() -> int:
    if os.environ.get("PRIVACY_TEST_MODE") == "1":
        raw = os.environ.get("PRIVACY_TEST_KDF_ITERATIONS")
        if raw:
            try:
                val = int(raw)
                if val >= 1:
                    return val
            except ValueError:
                pass
    return config.PBKDF2_ITERATIONS


def is_test_kdf_override_active() -> bool:
    return (
        os.environ.get("PRIVACY_TEST_MODE") == "1"
        and bool(os.environ.get("PRIVACY_TEST_KDF_ITERATIONS"))
    )


def _hash_password(password: str, salt: bytes, iterations: int | None = None) -> bytes:
    iters = iterations if iterations is not None else _get_kdf_iterations()
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        iters,
    )
    return f"pbkdf2${iters}$".encode("ascii") + digest


def _verify_stored_password(password: str, salt: bytes, stored_hash: bytes) -> bool:
    if stored_hash.startswith(b"pbkdf2$"):
        parts = stored_hash.split(b"$", 2)
        if len(parts) == 3:
            try:
                iters = int(parts[1].decode("ascii"))
                expected = parts[2]
                candidate = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters)
                return hmac.compare_digest(candidate, expected)
            except (ValueError, UnicodeDecodeError):
                return False
    candidate = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, config.PBKDF2_ITERATIONS
    )
    return hmac.compare_digest(candidate, stored_hash)


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _parse_iso(ts: str) -> datetime:
    if ts.endswith("Z"):
        ts = ts[:-1] + "+00:00"
    dt = datetime.fromisoformat(ts)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def seed_demo_accounts(db_path: str | None = None) -> None:
    """Seed synthetic demo accounts if the accounts table is empty. DEMO ONLY."""
    conn = db.get_connection(db_path)
    try:
        count = conn.execute("SELECT COUNT(*) AS c FROM accounts").fetchone()["c"]
        if count > 0:
            return

        demo_pw = config.get_demo_password()
        now_iso = clock.now_iso()
        # DEMO ONLY: synthetic accounts for hackathon demonstration.
        accounts = [
            ("admin1", "admin", None),
            ("dpo1", "dpo", None),
            ("staff_1", "staff", None),
            ("staff_2", "staff", None),
            ("staff_3", "staff", None),
            ("staff_4", "staff", None),
            ("staff_9", "staff", None),
            ("cust_402", "customer", "user_402"),
        ]
        conn.execute("BEGIN IMMEDIATE")
        for username, role, user_id in accounts:
            salt = os.urandom(config.SALT_BYTES)
            pw_hash = _hash_password(demo_pw, salt)
            conn.execute(
                """
                INSERT OR IGNORE INTO accounts (username, role, user_id, pw_salt, pw_hash, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (username, role, user_id, salt, pw_hash, now_iso),
            )
        conn.commit()
    except Exception:
        if conn.in_transaction:
            conn.rollback()
        raise
    finally:
        conn.close()


def _is_rate_limited(username: str, ip: str) -> bool:
    now_mono = time.monotonic()
    cutoff = now_mono - config.RATE_LIMIT_WINDOW_SECONDS
    with _RATE_LOCK:
        acct_attempts = [t for t in _FAILED_ATTEMPTS.get(("acct", username), []) if t > cutoff]
        ip_attempts = [t for t in _FAILED_ATTEMPTS.get(("ip", ip), []) if t > cutoff]
        _FAILED_ATTEMPTS[("acct", username)] = acct_attempts
        _FAILED_ATTEMPTS[("ip", ip)] = ip_attempts
        return (
            len(acct_attempts) >= config.RATE_LIMIT_MAX_FAILURES
            or len(ip_attempts) >= config.RATE_LIMIT_MAX_FAILURES * 3
        )


def _record_failure(username: str, ip: str) -> None:
    now_mono = time.monotonic()
    cutoff = now_mono - config.RATE_LIMIT_WINDOW_SECONDS
    with _RATE_LOCK:
        for key in (("acct", username), ("ip", ip)):
            attempts = [t for t in _FAILED_ATTEMPTS.get(key, []) if t > cutoff]
            attempts.append(now_mono)
            _FAILED_ATTEMPTS[key] = attempts


def _clear_failures(username: str, ip: str) -> None:
    with _RATE_LOCK:
        _FAILED_ATTEMPTS.pop(("acct", username), None)
        _FAILED_ATTEMPTS.pop(("ip", ip), None)


def clear_rate_limits() -> None:
    """Clear in-memory rate limit state (useful for isolated tests)."""
    with _RATE_LOCK:
        _FAILED_ATTEMPTS.clear()


def login(username: str, password: str, ip: str) -> tuple[int, dict, str | None]:
    """Authenticate a user and issue a session token. Returns (status, body, token_or_none)."""
    if _is_rate_limited(username, ip):
        audit.append(
            actor=f"{username}@{ip}",
            actor_role="anonymous",
            event_type="login_failed",
            subject_user_id=None,
            payload={"username": username, "ip": ip, "reason": "rate_limited"},
        )
        return 429, {"error": "too many failed login attempts"}, None

    conn = db.get_connection()
    try:
        row = conn.execute(
            "SELECT id, username, role, user_id, pw_salt, pw_hash, disabled FROM accounts WHERE username = ?",
            (username,),
        ).fetchone()
    finally:
        conn.close()

    if row is None:
        # Constant-time mitigation: run KDF on dummy salt so unknown-user timing matches known-user
        _hash_password(password, b"\x00" * config.SALT_BYTES)
        _record_failure(username, ip)
        audit.append(
            actor=f"{username}@{ip}",
            actor_role="anonymous",
            event_type="login_failed",
            subject_user_id=None,
            payload={"username": username, "ip": ip, "reason": "invalid_credentials"},
        )
        return 401, {"error": GENERIC_LOGIN_ERROR}, None

    if row["disabled"]:
        _record_failure(username, ip)
        audit.append(
            actor=f"{username}@{ip}",
            actor_role="anonymous",
            event_type="login_failed",
            subject_user_id=row["user_id"],
            payload={"username": username, "ip": ip, "reason": "account_disabled"},
        )
        return 401, {"error": GENERIC_LOGIN_ERROR}, None

    if not _verify_stored_password(password, bytes(row["pw_salt"]), bytes(row["pw_hash"])):
        _record_failure(username, ip)
        audit.append(
            actor=f"{username}@{ip}",
            actor_role="anonymous",
            event_type="login_failed",
            subject_user_id=row["user_id"],
            payload={"username": username, "ip": ip, "reason": "invalid_credentials"},
        )
        return 401, {"error": GENERIC_LOGIN_ERROR}, None

    _clear_failures(username, ip)
    token = secrets.token_urlsafe(32)
    token_hash = _hash_token(token)
    now_dt = clock.real_now()
    created_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    idle_exp_iso = (now_dt + timedelta(seconds=config.IDLE_TIMEOUT_SECONDS)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )

    conn = db.get_connection()
    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("DELETE FROM sessions WHERE account_id = ?", (row["id"],))
        conn.execute(
            """
            INSERT INTO sessions (token_hash, account_id, created_at, expires_at, ip)
            VALUES (?, ?, ?, ?, ?)
            """,
            (token_hash, row["id"], created_iso, idle_exp_iso, ip),
        )
        conn.commit()
    except Exception:
        if conn.in_transaction:
            conn.rollback()
        raise
    finally:
        conn.close()

    audit.append(
        actor=row["username"],
        actor_role=row["role"],
        event_type="login_success",
        subject_user_id=row["user_id"],
        payload={"username": row["username"], "role": row["role"], "ip": ip},
    )

    return (
        200,
        {
            "token": token,
            "expires_at": idle_exp_iso,
            "account": {
                "username": row["username"],
                "role": row["role"],
                "user_id": row["user_id"],
            },
        },
        token,
    )


def extract_token(handler) -> str | None:
    """Extract bearer token or pg_session cookie from an HTTP request handler."""
    auth_header = handler.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        token = auth_header[7:].strip()
        if token:
            return token

    cookie_header = handler.headers.get("Cookie", "")
    if cookie_header:
        cookie = SimpleCookie()
        try:
            cookie.load(cookie_header)
        except Exception:
            return None
        if "pg_session" in cookie:
            val = cookie["pg_session"].value.strip()
            if val:
                return val
    return None


def resolve_caller(handler) -> dict:
    """Resolve the caller identity from session token or return anonymous."""
    client_ip = handler.client_address[0] if handler.client_address else "unknown"
    token = extract_token(handler)
    if not token:
        return {
            "actor": f"anonymous@{client_ip}",
            "role": "anonymous",
            "user_id": None,
            "authenticated": False,
            "ip": client_ip,
        }

    token_hash = _hash_token(token)
    now_dt = clock.real_now()
    conn = db.get_connection()
    try:
        row = conn.execute(
            """
            SELECT s.token_hash, s.created_at, s.expires_at, a.username, a.role, a.user_id, a.disabled
            FROM sessions s
            JOIN accounts a ON a.id = s.account_id
            WHERE s.token_hash = ?
            """,
            (token_hash,),
        ).fetchone()
        if row is None:
            return {
                "actor": f"anonymous@{client_ip}",
                "role": "anonymous",
                "user_id": None,
                "authenticated": False,
                "ip": client_ip,
            }

        if row["disabled"]:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
            conn.commit()
            return {
                "actor": f"anonymous@{client_ip}",
                "role": "anonymous",
                "user_id": None,
                "authenticated": False,
                "ip": client_ip,
            }

        created_dt = _parse_iso(row["created_at"])
        expires_dt = _parse_iso(row["expires_at"])
        abs_exp_dt = created_dt + timedelta(seconds=config.ABSOLUTE_TIMEOUT_SECONDS)

        if now_dt > expires_dt or now_dt > abs_exp_dt:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
            conn.commit()
            return {
                "actor": f"anonymous@{client_ip}",
                "role": "anonymous",
                "user_id": None,
                "authenticated": False,
                "ip": client_ip,
            }

        new_idle_dt = min(now_dt + timedelta(seconds=config.IDLE_TIMEOUT_SECONDS), abs_exp_dt)
        new_idle_iso = new_idle_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            "UPDATE sessions SET expires_at = ? WHERE token_hash = ?",
            (new_idle_iso, token_hash),
        )
        conn.commit()

        return {
            "actor": row["username"],
            "role": row["role"],
            "user_id": row["user_id"],
            "authenticated": True,
            "ip": client_ip,
        }
    except Exception:
        if conn.in_transaction:
            conn.rollback()
        raise
    finally:
        conn.close()


def verify_password(username: str, password: str) -> bool:
    """Re-verify an active account's password without issuing a session."""
    if not isinstance(username, str) or not isinstance(password, str) or not password:
        return False
    conn = db.get_connection()
    try:
        row = conn.execute(
            "SELECT pw_salt, pw_hash, disabled FROM accounts WHERE username = ?",
            (username,),
        ).fetchone()
    finally:
        conn.close()
    if row is None or row["disabled"]:
        return False
    return _verify_stored_password(password, bytes(row["pw_salt"]), bytes(row["pw_hash"]))


def logout(handler, caller: dict) -> dict:
    """Invalidate the caller's session token if present and audit the logout."""
    token = extract_token(handler)
    if token:
        token_hash = _hash_token(token)
        conn = db.get_connection()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
            conn.commit()
        except Exception:
            if conn.in_transaction:
                conn.rollback()
            raise
        finally:
            conn.close()

    audit.append(
        actor=caller["actor"],
        actor_role=caller["role"],
        event_type="logout",
        subject_user_id=caller["user_id"],
        payload={"ip": caller["ip"], "had_token": bool(token)},
    )
    return {"logged_out": True}
