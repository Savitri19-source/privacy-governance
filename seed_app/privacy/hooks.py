"""HTTP request dispatch hook, RBAC enforcement, and governance API handlers."""

import html
import json
import os
import re
import secrets
import traceback
from urllib.parse import parse_qs, unquote, urlparse

from . import audit, auth, breach, breach_config, clock, config, consent, dashboard, db, discovery, erasure, guidance, notifications, retention, scheduler

STRICT_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'none'; "
    "form-action 'self'"
)
_CTRL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

STATIC_DIR = os.path.join(config.PRIVACY_DIR, "static")
STATIC_WHITELIST = {
    "nav.js": "application/javascript; charset=utf-8",
    "nav.css": "text/css; charset=utf-8",
    "dashboard.js": "application/javascript; charset=utf-8",
    "dashboard.css": "text/css; charset=utf-8",
    "consent.js": "application/javascript; charset=utf-8",
    "consent.css": "text/css; charset=utf-8",
    "lineage.js": "application/javascript; charset=utf-8",
    "lineage.css": "text/css; charset=utf-8",
    "erasure.js": "application/javascript; charset=utf-8",
    "erasure.css": "text/css; charset=utf-8",
    "retention.js": "application/javascript; charset=utf-8",
    "retention.css": "text/css; charset=utf-8",
    "breach.js": "application/javascript; charset=utf-8",
    "breach.css": "text/css; charset=utf-8",
}


def _drain_request_body(handler) -> None:
    if getattr(handler, "_pg_body_read", False):
        return
    raw_len = handler.headers.get("Content-Length")
    if raw_len:
        try:
            n = int(raw_len)
            if 0 < n <= config.MAX_JSON_BODY_BYTES:
                handler._pg_body_read = True
                handler.rfile.read(n)
        except Exception:
            pass


def _send_json(
    handler,
    status_code: int,
    obj: dict,
    wrap_guidance: bool = True,
    extra_headers: list[tuple[str, str]] | None = None,
) -> None:
    if status_code >= 400:
        _drain_request_body(handler)
    caller = getattr(handler, "_pg_caller", None)
    if caller is not None:
        parsed = urlparse(handler.path)
        if not parsed.path.startswith("/api/governance/dashboard/"):
            qt = parse_qs(parsed.query).get("table", [None])[0] if parsed.path == "/api/admin/export" else None
            breach.record_access_event(
                caller=caller,
                method=getattr(handler, "command", "GET"),
                path=parsed.path,
                query_table=qt,
                status_code=status_code,
                body_obj=obj,
            )
    payload = guidance.wrap(obj) if wrap_guidance else obj
    body = json.dumps(payload, indent=1).encode("utf-8")
    handler.send_response(status_code)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Content-Security-Policy", STRICT_CSP)
    handler.send_header("X-Content-Type-Options", "nosniff")
    handler.send_header("Referrer-Policy", "no-referrer")
    handler.send_header("Cache-Control", "no-store")
    if extra_headers:
        for name, value in extra_headers:
            handler.send_header(name, value)
    handler.end_headers()
    handler.wfile.write(body)


def _has_control_chars(obj: object) -> bool:
    if isinstance(obj, str):
        return bool(_CTRL_CHARS_RE.search(obj))
    if isinstance(obj, list):
        return any(_has_control_chars(x) for x in obj)
    if isinstance(obj, dict):
        return any(_has_control_chars(k) or _has_control_chars(v) for k, v in obj.items())
    return False


def _read_json_body(handler) -> tuple[dict | None, int, str | None]:
    ct_raw = handler.headers.get("Content-Type", "")
    ct_type = ct_raw.split(";")[0].strip().lower()
    if ct_type != "application/json":
        return None, 415, "content-type must be application/json"

    raw_len = handler.headers.get("Content-Length")
    if raw_len is None:
        return None, 400, "missing content-length"
    try:
        length = int(raw_len)
    except ValueError:
        return None, 400, "invalid content-length"
    if length < 0:
        return None, 400, "invalid content-length"
    if length > config.MAX_JSON_BODY_BYTES:
        audit.append(
            actor=getattr(handler, "_pg_actor", "anonymous"),
            actor_role="anonymous",
            event_type="oversized_request",
            subject_user_id=None,
            payload={"content_length": length},
        )
        return None, 413, "request body too large"
    if length == 0:
        return None, 400, "empty request body"

    handler._pg_body_read = True
    raw = handler.rfile.read(length)
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, 400, "invalid json body"

    if not isinstance(parsed, dict):
        return None, 400, "json object required"
    if _has_control_chars(parsed):
        return None, 400, "invalid control characters in request body"
    return parsed, 200, None


def _send_static_file(handler, filepath: str, content_type: str) -> None:
    with open(filepath, "rb") as fh:
        data = fh.read()
    handler.send_response(200)
    handler.send_header("Content-Type", content_type)
    handler.send_header("Content-Security-Policy", STRICT_CSP)
    handler.send_header("X-Content-Type-Options", "nosniff")
    handler.send_header("Referrer-Policy", "no-referrer")
    handler.send_header("Cache-Control", "no-store")
    handler.end_headers()
    handler.wfile.write(data)


def _get_access_mode() -> str:
    conn = db.get_connection()
    try:
        return db.get_setting(conn, "access_mode", "monitor") or "monitor"
    finally:
        conn.close()


def _set_access_mode(mode: str, actor: str, actor_role: str) -> str:
    conn = db.get_connection()
    try:
        conn.execute("BEGIN IMMEDIATE")
        db.set_setting(conn, "access_mode", mode, clock.now_iso())
        conn.commit()
    except Exception:
        if conn.in_transaction:
            conn.rollback()
        raise
    finally:
        conn.close()

    audit.append(
        actor=actor,
        actor_role=actor_role,
        event_type="mode_changed",
        subject_user_id=None,
        payload={"mode": mode},
    )
    return mode


def _log_internal_error(exc: Exception, correlation_id: str | None = None) -> None:
    log_path = config.get_app_log_path()
    try:
        os.makedirs(os.path.dirname(log_path), exist_ok=True)
        tb = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
        cid_part = f" correlation_id={correlation_id}" if correlation_id else ""
        with open(log_path, "a", encoding="utf-8") as fh:
            fh.write(f"{clock.real_now_iso()} ERROR unhandled_exception{cid_part}\n{tb}\n")
    except OSError:
        pass


def _handle_auth(handler, method: str, path: str, caller: dict) -> bool:
    if path == "/auth/login" and method == "POST":
        body, err_code, err = _read_json_body(handler)
        if err:
            _send_json(handler, err_code, {"error": err})
            return True
        username = body.get("username")
        password = body.get("password")
        if not isinstance(username, str) or not isinstance(password, str) or not username or not password:
            _send_json(handler, 400, {"error": "username and password must be non-empty strings"})
            return True
        status, resp, token = auth.login(username, password, caller["ip"])
        headers = []
        if token is not None:
            is_https = handler.headers.get("X-Forwarded-Proto", "").lower() == "https" or os.environ.get("PG_HTTPS") == "1"
            sec_flag = "; Secure" if is_https else ""
            headers.append(
                ("Set-Cookie", f"pg_session={token}; HttpOnly; SameSite=Strict; Path=/{sec_flag}")
            )
        _send_json(handler, status, resp, extra_headers=headers)
        return True

    if path == "/auth/logout" and method == "POST":
        resp = auth.logout(handler, caller)
        headers = [("Set-Cookie", "pg_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")]
        _send_json(handler, 200, resp, extra_headers=headers)
        return True

    if path == "/auth/me" and method == "GET":
        _send_json(
            handler,
            200,
            {
                "authenticated": caller["authenticated"],
                "actor": caller["actor"],
                "role": caller["role"],
                "user_id": caller["user_id"],
            },
        )
        return True

    return False


def _require_roles(handler, caller: dict, allowed_roles: set[str]) -> bool:
    if not caller["authenticated"]:
        _send_json(handler, 401, {"error": "authentication required"})
        return False
    if caller["role"] not in allowed_roles:
        _send_json(handler, 403, {"error": "forbidden"})
        return False
    return True


def _handle_governance(handler, method: str, path: str, query_str: str, caller: dict) -> bool:
    if path == "/api/governance/health" and method == "GET":
        _send_json(
            handler,
            200,
            {
                "status": "ok",
                "mode": _get_access_mode(),
                "effective_now": clock.now_iso(),
            },
        )
        return True

    if path == "/api/governance/limitations" and method == "GET":
        _send_json(handler, 200, {"limitations": guidance.LIMITATIONS})
        return True

    if path == "/api/governance/mode":
        if method == "GET":
            if not _require_roles(handler, caller, {"admin", "dpo"}):
                return True
            _send_json(handler, 200, {"mode": _get_access_mode()})
            return True
        if method == "POST":
            if not _require_roles(handler, caller, {"admin"}):
                return True
            body, err_code, err = _read_json_body(handler)
            if err:
                _send_json(handler, err_code, {"error": err})
                return True
            mode = body.get("mode")
            if not isinstance(mode, str) or mode not in ("monitor", "enforce"):
                _send_json(handler, 400, {"error": "mode must be 'monitor' or 'enforce'"})
                return True
            _set_access_mode(mode, caller["actor"], caller["role"])
            _send_json(handler, 200, {"mode": mode})
            return True

    if path == "/api/governance/clock":
        if method == "GET":
            if not _require_roles(handler, caller, {"admin", "dpo"}):
                return True
            _send_json(handler, 200, clock.get_status())
            return True
        if method == "POST":
            if not _require_roles(handler, caller, {"admin"}):
                return True
            body, err_code, err = _read_json_body(handler)
            if err:
                _send_json(handler, err_code, {"error": err})
                return True
            if body.get("reset") is True:
                status = clock.reset(caller["actor"], caller["role"])
                _send_json(handler, 200, status)
                return True
            if "advance_days" in body:
                days = body["advance_days"]
                if isinstance(days, bool) or not isinstance(days, int) or days < 0 or days > 3650:
                    _send_json(handler, 400, {"error": "advance_days must be an integer between 0 and 3650"})
                    return True
                status = clock.advance_days(days, caller["actor"], caller["role"])
                _send_json(handler, 200, status)
                return True
            _send_json(handler, 400, {"error": "provide advance_days or reset: true"})
            return True

    if path == "/api/governance/audit" and method == "GET":
        if not _require_roles(handler, caller, {"admin", "dpo"}):
            return True
        qs = parse_qs(query_str, keep_blank_values=False)
        try:
            limit = int(qs.get("limit", ["50"])[0])
            offset = int(qs.get("offset", ["0"])[0])
        except ValueError:
            _send_json(handler, 400, {"error": "limit and offset must be integers"})
            return True
        event_type = qs.get("event_type", [None])[0]
        subject_user_id = qs.get("subject_user_id", [None])[0]
        if subject_user_id is not None and not config.USER_ID_PATTERN.match(subject_user_id):
            _send_json(handler, 400, {"error": "invalid subject_user_id"})
            return True
        entries = audit.query(
            limit=limit,
            offset=offset,
            event_type=event_type,
            subject_user_id=subject_user_id,
        )
        _send_json(handler, 200, {"entries": entries, "count": len(entries)})
        return True

    if path == "/api/governance/audit/verify" and method == "GET":
        if not _require_roles(handler, caller, {"admin", "dpo"}):
            return True
        result = audit.verify()
        audit.append(
            actor=caller["actor"],
            actor_role=caller["role"],
            event_type="audit_verified",
            subject_user_id=None,
            payload={"valid": result["valid"], "entries": result["entries"]},
        )
        _send_json(handler, 200, result)
        return True

    if path.startswith("/api/governance/consent/"):
        return _handle_consent(handler, method, path, query_str, caller)

    if path.startswith("/api/governance/discovery/"):
        return _handle_discovery(handler, method, path, query_str, caller)

    if path.startswith("/api/governance/lineage/"):
        return _handle_lineage(handler, method, path, query_str, caller)

    if path.startswith("/api/governance/erasure/"):
        return _handle_erasure(handler, method, path, query_str, caller)

    if path.startswith("/api/governance/retention/"):
        return _handle_retention(handler, method, path, query_str, caller)

    if path == "/api/governance/notifications" and method == "GET":
        return _handle_notifications(handler, query_str, caller)

    if path.startswith("/api/governance/breach/"):
        return _handle_breach(handler, method, path, query_str, caller)

    if path.startswith("/api/governance/dashboard/"):
        return _handle_dashboard(handler, method, path, query_str, caller)

    return False


def _handle_discovery(handler, method: str, path: str, query_str: str, caller: dict) -> bool:
    if path == "/api/governance/discovery/unregistered" and method == "GET":
        if not _require_roles(handler, caller, {"admin", "dpo"}):
            return True
        files = discovery.list_unregistered_files()
        _send_json(handler, 200, {"files": files, "count": len(files)})
        return True

    if path == "/api/governance/discovery/run" and method == "POST":
        if not caller["authenticated"]:
            _send_json(handler, 401, {"error": "authentication required"})
            return True
        if caller["role"] not in ("customer", "dpo", "admin"):
            _send_json(handler, 403, {"error": "forbidden"})
            return True
        body, err_code, err = _read_json_body(handler)
        if err:
            _send_json(handler, err_code, {"error": err})
            return True
        unknown_keys = set(body.keys()) - {"user_id"}
        if unknown_keys:
            _send_json(handler, 400, {"error": "unknown field in request body"})
            return True
        user_id = body.get("user_id")
        if not isinstance(user_id, str) or not config.USER_ID_PATTERN.match(user_id):
            _send_json(handler, 400, {"error": "invalid user_id"})
            return True
        if caller["role"] == "customer" and caller["user_id"] != user_id:
            _send_json(handler, 403, {"error": "forbidden"})
            return True
        status_code, resp = discovery.run_discovery(user_id, caller["actor"], caller["role"])
        _send_json(handler, status_code, resp)
        return True

    if path == "/api/governance/discovery/runs" and method == "GET":
        if not caller["authenticated"]:
            _send_json(handler, 401, {"error": "authentication required"})
            return True
        if caller["role"] not in ("customer", "dpo", "admin"):
            _send_json(handler, 403, {"error": "forbidden"})
            return True
        qs = parse_qs(query_str, keep_blank_values=False)
        req_uid = qs.get("user_id", [None])[0]
        if req_uid is not None and not config.USER_ID_PATTERN.match(req_uid):
            _send_json(handler, 400, {"error": "invalid user_id"})
            return True
        try:
            limit = int(qs.get("limit", ["20"])[0])
        except ValueError:
            _send_json(handler, 400, {"error": "limit must be an integer"})
            return True
        if caller["role"] == "customer":
            if req_uid is not None and req_uid != caller["user_id"]:
                _send_json(handler, 403, {"error": "forbidden"})
                return True
            req_uid = caller["user_id"]
        runs = discovery.list_runs(user_id=req_uid, limit=limit)
        _send_json(handler, 200, {"runs": runs, "count": len(runs)})
        return True

    parts = [unquote(seg) for seg in path.strip("/").split("/") if seg]
    if len(parts) == 5 and parts[:4] == ["api", "governance", "discovery", "runs"] and method == "GET":
        if not caller["authenticated"]:
            _send_json(handler, 401, {"error": "authentication required"})
            return True
        if caller["role"] not in ("customer", "dpo", "admin"):
            _send_json(handler, 403, {"error": "forbidden"})
            return True
        try:
            run_id = int(parts[4])
        except ValueError:
            _send_json(handler, 400, {"error": "invalid run_id"})
            return True
        detail = discovery.get_run_detail(run_id)
        if detail is None:
            _send_json(handler, 404, {"error": "run not found"})
            return True
        if caller["role"] == "customer" and detail["run"]["user_id"] != caller["user_id"]:
            _send_json(handler, 403, {"error": "forbidden"})
            return True
        _send_json(handler, 200, detail)
        return True

    return False


def _handle_lineage(handler, method: str, path: str, query_str: str, caller: dict) -> bool:
    if path == "/api/governance/lineage/schema" and method == "GET":
        if not _require_roles(handler, caller, {"admin", "dpo"}):
            return True
        _send_json(handler, 200, discovery.get_declared_schema_lineage())
        return True

    parts = [unquote(seg) for seg in path.strip("/").split("/") if seg]
    if len(parts) == 4 and parts[:3] == ["api", "governance", "lineage"] and method == "GET":
        user_id = parts[3]
        if not config.USER_ID_PATTERN.match(user_id):
            _send_json(handler, 400, {"error": "invalid user_id"})
            return True
        if not caller["authenticated"]:
            _send_json(handler, 401, {"error": "authentication required"})
            return True
        if caller["role"] == "customer":
            if caller["user_id"] != user_id:
                _send_json(handler, 403, {"error": "forbidden"})
                return True
        elif caller["role"] not in ("dpo", "admin"):
            _send_json(handler, 403, {"error": "forbidden"})
            return True

        qs = parse_qs(query_str, keep_blank_values=False)
        run_id = None
        if "run_id" in qs:
            try:
                run_id = int(qs["run_id"][0])
            except ValueError:
                _send_json(handler, 400, {"error": "run_id must be an integer"})
                return True
        graph = discovery.build_lineage_graph(user_id, run_id=run_id)
        if graph is None:
            _send_json(handler, 404, {"error": "no_discovery_run"})
            return True
        _send_json(handler, 200, graph)
        return True

    return False


def _handle_consent(handler, method: str, path: str, query_str: str, caller: dict) -> bool:
    if path == "/api/governance/consent/purposes" and method == "GET":
        _send_json(
            handler,
            200,
            {"purposes": consent.get_purposes(), "basis_note": consent.BASIS_NOTE},
        )
        return True

    if path == "/api/governance/consent/summary" and method == "GET":
        if not _require_roles(handler, caller, {"admin", "dpo"}):
            return True
        _send_json(handler, 200, consent.get_summary())
        return True

    if path == "/api/governance/consent/history" and method == "GET":
        if not caller["authenticated"]:
            _send_json(handler, 401, {"error": "authentication required"})
            return True
        qs = parse_qs(query_str, keep_blank_values=False)
        req_uid = qs.get("user_id", [None])[0]
        if req_uid is not None and not config.USER_ID_PATTERN.match(req_uid):
            _send_json(handler, 400, {"error": "invalid user_id"})
            return True
        try:
            limit = int(qs.get("limit", ["50"])[0])
        except ValueError:
            _send_json(handler, 400, {"error": "limit must be an integer"})
            return True

        if caller["role"] == "customer":
            if req_uid is not None and req_uid != caller["user_id"]:
                _send_json(handler, 403, {"error": "forbidden"})
                return True
            req_uid = caller["user_id"]
        elif caller["role"] not in ("staff", "dpo", "admin"):
            _send_json(handler, 403, {"error": "forbidden"})
            return True

        events = consent.get_history(user_id=req_uid, limit=limit)
        _send_json(handler, 200, {"events": events, "count": len(events)})
        return True

    parts = [unquote(seg) for seg in path.strip("/").split("/") if seg]
    if len(parts) == 5 and parts[:4] == ["api", "governance", "consent", "users"] and method == "GET":
        target_uid = parts[4]
        if not config.USER_ID_PATTERN.match(target_uid):
            _send_json(handler, 400, {"error": "invalid user_id"})
            return True
        if not caller["authenticated"]:
            _send_json(handler, 401, {"error": "authentication required"})
            return True
        if caller["role"] == "customer":
            if caller["user_id"] != target_uid:
                _send_json(handler, 403, {"error": "forbidden"})
                return True
        elif caller["role"] not in ("staff", "dpo", "admin"):
            _send_json(handler, 403, {"error": "forbidden"})
            return True
        if not consent.user_exists(target_uid):
            _send_json(handler, 404, {"error": "user not found"})
            return True
        _send_json(handler, 200, consent.get_user_consent_state(target_uid))
        return True

    if path in ("/api/governance/consent/grant", "/api/governance/consent/withdraw") and method == "POST":
        action = "grant" if path.endswith("/grant") else "withdraw"
        if not caller["authenticated"]:
            _send_json(handler, 401, {"error": "authentication required"})
            return True
        body, err_code, err = _read_json_body(handler)
        if err:
            _send_json(handler, err_code, {"error": err})
            return True
        unknown_keys = set(body.keys()) - {"purpose_id", "user_id"}
        if unknown_keys:
            _send_json(handler, 400, {"error": "unknown field in request body"})
            return True

        purpose_id = body.get("purpose_id")
        if not isinstance(purpose_id, str) or not purpose_id:
            _send_json(handler, 400, {"error": "purpose_id must be a non-empty string"})
            return True

        req_uid = body.get("user_id")
        if req_uid is not None and (not isinstance(req_uid, str) or not config.USER_ID_PATTERN.match(req_uid)):
            _send_json(handler, 400, {"error": "invalid user_id"})
            return True

        role = caller["role"]
        if role == "customer":
            if req_uid is not None and req_uid != caller["user_id"]:
                _send_json(handler, 403, {"error": "forbidden"})
                return True
            target_uid = caller["user_id"]
            req_channel = handler.headers.get("X-PG-Channel", "api")
            channel = "customer_ui" if req_channel == "customer_ui" else "api"
        elif role in ("dpo", "admin"):
            if action == "grant":
                _send_json(handler, 403, {"error": "dpo or admin cannot grant consent on behalf of a user"})
                return True
            if not req_uid:
                _send_json(handler, 400, {"error": "user_id is required"})
                return True
            target_uid = req_uid
            channel = "dpo_on_behalf"
        else:
            _send_json(handler, 403, {"error": "forbidden"})
            return True

        status_code, resp = consent.record_change(
            user_id=target_uid,
            purpose_id=purpose_id,
            action=action,
            actor=caller["actor"],
            actor_role=caller["role"],
            channel=channel,
        )
        _send_json(handler, status_code, resp)
        return True

    return False


def _handle_erasure(handler, method: str, path: str, query_str: str, caller: dict) -> bool:
    if not caller["authenticated"]:
        _send_json(handler, 401, {"error": "authentication required"})
        return True
    if caller["role"] not in ("customer", "dpo", "admin"):
        _send_json(handler, 403, {"error": "forbidden"})
        return True

    parts = [unquote(seg) for seg in path.strip("/").split("/") if seg]

    if path == "/api/governance/erasure/plan" and method == "POST":
        body, err_code, err = _read_json_body(handler)
        if err:
            _send_json(handler, err_code, {"error": err})
            return True
        if set(body.keys()) - {"user_id", "mode"}:
            _send_json(handler, 400, {"error": "unknown field in request body"})
            return True
        user_id = body.get("user_id")
        mode = body.get("mode")
        if not isinstance(user_id, str) or not config.USER_ID_PATTERN.match(user_id):
            _send_json(handler, 400, {"error": "invalid user_id"})
            return True
        if not isinstance(mode, str) or mode not in ("erase", "anonymise"):
            _send_json(handler, 400, {"error": "mode must be 'erase' or 'anonymise'"})
            return True
        if caller["role"] == "customer" and caller["user_id"] != user_id:
            _send_json(handler, 403, {"error": "forbidden"})
            return True
        if not consent.user_exists(user_id):
            _send_json(handler, 404, {"error": "user not found"})
            return True
        status_code, resp = erasure.plan(
            user_id=user_id,
            mode=mode,
            actor=caller["actor"],
            actor_role=caller["role"],
            trigger="on_demand",
        )
        _send_json(handler, status_code, resp)
        return True

    if len(parts) == 5 and parts[:4] == ["api", "governance", "erasure", "plans"] and method == "GET":
        try:
            plan_id = int(parts[4])
        except ValueError:
            _send_json(handler, 400, {"error": "invalid plan_id"})
            return True
        plan_obj = erasure.get_plan(plan_id)
        if plan_obj is None:
            _send_json(handler, 404, {"error": "plan not found"})
            return True
        if caller["role"] == "customer" and caller["user_id"] != plan_obj["user_id"]:
            _send_json(handler, 403, {"error": "forbidden"})
            return True
        _send_json(handler, 200, plan_obj)
        return True

    if path == "/api/governance/erasure/execute" and method == "POST":
        body, err_code, err = _read_json_body(handler)
        if err:
            _send_json(handler, err_code, {"error": err})
            return True
        if set(body.keys()) - {"plan_id", "confirm", "password"}:
            _send_json(handler, 400, {"error": "unknown field in request body"})
            return True
        plan_id = body.get("plan_id")
        confirm = body.get("confirm")
        password = body.get("password")
        if isinstance(plan_id, bool) or not isinstance(plan_id, int):
            _send_json(handler, 400, {"error": "plan_id must be an integer"})
            return True
        if not isinstance(confirm, str) or not isinstance(password, str):
            _send_json(handler, 400, {"error": "confirm and password must be strings"})
            return True
        status_code, resp = erasure.execute(
            plan_id=plan_id,
            actor=caller["actor"],
            actor_role=caller["role"],
            caller_user_id=caller["user_id"],
            confirm=confirm,
            password=password,
        )
        _send_json(handler, status_code, resp)
        return True

    if path == "/api/governance/erasure/runs" and method == "GET":
        qs = parse_qs(query_str, keep_blank_values=False)
        req_uid = qs.get("user_id", [None])[0]
        if req_uid is not None and not config.USER_ID_PATTERN.match(req_uid):
            _send_json(handler, 400, {"error": "invalid user_id"})
            return True
        if caller["role"] == "customer":
            if req_uid is not None and req_uid != caller["user_id"]:
                _send_json(handler, 403, {"error": "forbidden"})
                return True
            req_uid = caller["user_id"]
        runs = erasure.list_runs(user_id=req_uid)
        _send_json(handler, 200, {"runs": runs, "count": len(runs)})
        return True

    if len(parts) == 5 and parts[:4] == ["api", "governance", "erasure", "runs"] and method == "GET":
        try:
            run_id = int(parts[4])
        except ValueError:
            _send_json(handler, 400, {"error": "invalid run_id"})
            return True
        run_obj = erasure.get_run_detail(run_id)
        if run_obj is None:
            _send_json(handler, 404, {"error": "run not found"})
            return True
        if caller["role"] == "customer" and caller["user_id"] != run_obj["user_id"]:
            _send_json(handler, 403, {"error": "forbidden"})
            return True
        _send_json(handler, 200, run_obj)
        return True

    if path == "/api/governance/erasure/history" and method == "GET":
        if caller["role"] not in ("dpo", "admin"):
            _send_json(handler, 403, {"error": "forbidden"})
            return True
        runs = erasure.list_runs(user_id=None, limit=100)
        _send_json(handler, 200, {"runs": runs, "count": len(runs)})
        return True

    if len(parts) == 5 and parts[:4] == ["api", "governance", "erasure", "certificates"] and method == "GET":
        try:
            cert_id = int(parts[4])
        except ValueError:
            _send_json(handler, 400, {"error": "invalid certificate_id"})
            return True
        cert = erasure.get_certificate(cert_id)
        if cert is None:
            _send_json(handler, 404, {"error": "certificate not found"})
            return True
        if caller["role"] == "customer" and caller["user_id"] != cert["user_id"]:
            _send_json(handler, 403, {"error": "forbidden"})
            return True
        _send_json(handler, 200, cert)
        return True

    if (
        len(parts) == 6
        and parts[:4] == ["api", "governance", "erasure", "certificates"]
        and parts[5] == "verify"
        and method == "POST"
    ):
        try:
            cert_id = int(parts[4])
        except ValueError:
            _send_json(handler, 400, {"error": "invalid certificate_id"})
            return True
        cert = erasure.get_certificate(cert_id)
        if cert is None:
            _send_json(handler, 404, {"error": "certificate not found"})
            return True
        if caller["role"] == "customer" and caller["user_id"] != cert["user_id"]:
            _send_json(handler, 403, {"error": "forbidden"})
            return True
        res = erasure.verify_certificate(cert_id)
        _send_json(handler, 200, res)
        return True

    return False


def _handle_certificate_html(handler, path: str, caller: dict) -> bool:
    parts = [unquote(seg) for seg in path.strip("/").split("/") if seg]
    if len(parts) != 3 or parts[:2] != ["erasure", "certificate"]:
        return False
    if not caller["authenticated"]:
        _send_json(handler, 401, {"error": "authentication required"})
        return True
    if caller["role"] not in ("customer", "dpo", "admin"):
        _send_json(handler, 403, {"error": "forbidden"})
        return True
    try:
        cert_id = int(parts[2])
    except ValueError:
        _send_json(handler, 400, {"error": "invalid certificate_id"})
        return True
    cert = erasure.get_certificate(cert_id)
    if cert is None:
        _send_json(handler, 404, {"error": "certificate not found"})
        return True
    if caller["role"] == "customer" and caller["user_id"] != cert["user_id"]:
        _send_json(handler, 403, {"error": "forbidden"})
        return True

    b = cert["body"]
    e = html.escape

    def render_cat_rows(cat_name: str, rows: list[dict]) -> str:
        if not rows:
            return f"<tr><td colspan='5'>No {e(cat_name)} items.</td></tr>"
        out_rows = []
        for r in rows:
            fields_str = ", ".join(str(x) for x in r.get("fields", []))
            out_rows.append(
                "<tr>"
                f"<td>{e(str(r.get('layer', '')))}</td>"
                f"<td><code>{e(str(r.get('location', '')))}</code></td>"
                f"<td>{e(str(r.get('records', 0)))}</td>"
                f"<td><code>{e(fields_str)}</code></td>"
                f"<td>{e(str(r.get('reason', '')))}</td>"
                "</tr>"
            )
        return "".join(out_rows)

    cat_sections = []
    for cat_key, cat_title in (
        ("deleted", "Deleted"),
        ("anonymised", "Anonymised"),
        ("retained", "Retained"),
        ("inaccessible", "Inaccessible"),
    ):
        rows = b.get("categories", {}).get(cat_key, [])
        cat_sections.append(
            f"<h2>{e(cat_title)}</h2>"
            "<table><thead><tr><th>Layer</th><th>Location</th><th>Records</th><th>Fields</th><th>Reason</th></tr></thead>"
            f"<tbody>{render_cat_rows(cat_title, rows)}</tbody></table>"
        )

    review_rows = b.get("review_items", [])
    if review_rows:
        rev_html = "".join(
            "<tr>"
            f"<td>{e(str(r.get('layer', '')))}</td>"
            f"<td><code>{e(str(r.get('location', '')))}</code></td>"
            f"<td>{e(str(r.get('note', 'not erased: needs human review')))}</td>"
            f"<td>{e(str(r.get('reason', '')))}</td>"
            "</tr>"
            for r in review_rows
        )
    else:
        rev_html = "<tr><td colspan='4'>None.</td></tr>"

    lims_html = "".join(
        f"<li><strong>{e(str(l.get('title', '')))}:</strong> {e(str(l.get('description', '')))}</li>"
        for l in b.get("limitations", [])
    )

    ver = b.get("verification", {})
    doc = (
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
        f"<title>Erasure Certificate #{e(str(cert['id']))}</title>"
        "<link rel='stylesheet' href='/static/erasure.css'></head><body>"
        "<main class='container cert-page'>"
        f"<h1>Erasure Certificate #{e(str(cert['id']))}</h1>"
        f"<p class='banner'>{e(str(b.get('disclaimer', '')))}</p>"
        "<section class='card'>"
        "<h2>Execution Summary</h2>"
        "<table><tbody>"
        f"<tr><th>User ID</th><td><code>{e(str(b.get('user_id', '')))}</code></td></tr>"
        f"<tr><th>Mode / Trigger</th><td>{e(str(b.get('mode', '')))} / {e(str(b.get('trigger', '')))}</td></tr>"
        f"<tr><th>Run / Plan ID</th><td>Run #{e(str(b.get('run_id', '')))} / Plan #{e(str(b.get('plan_id', '')))}</td></tr>"
        f"<tr><th>Requested By</th><td>{e(str(b.get('requested_by', '')))}</td></tr>"
        f"<tr><th>Executed By</th><td>{e(str(b.get('executed_by', '')))}</td></tr>"
        f"<tr><th>Started / Finished</th><td>{e(str(b.get('started_at', '')))} &rarr; {e(str(b.get('finished_at', '')))}</td></tr>"
        f"<tr><th>Simulated Clock</th><td>{e(str(b.get('simulated_clock', False)))}</td></tr>"
        f"<tr><th>Body SHA-256</th><td><code>{e(str(cert['body_hash']))}</code></td></tr>"
        f"<tr><th>HMAC Signature</th><td><code>{e(str(cert['signature']))}</code></td></tr>"
        f"<tr><th>Audit Seq / Head Hash</th><td>#{e(str(b.get('audit_seq', '')))} / <code>{e(str(b.get('audit_head_hash', '')))}</code></td></tr>"
        f"<tr><th>Verification Passed</th><td>{e(str(ver.get('passed', False)))}</td></tr>"
        "</tbody></table></section>"
        f"{''.join(cat_sections)}"
        "<section class='card'><h2>Needs Human Review (Not Erased)</h2>"
        "<table><thead><tr><th>Layer</th><th>Location</th><th>Status</th><th>Reason</th></tr></thead>"
        f"<tbody>{rev_html}</tbody></table></section>"
        f"<section class='card'><h2>Limitations</h2><ul>{lims_html}</ul></section>"
        "</main></body></html>"
    )
    data = doc.encode("utf-8")
    handler.send_response(200)
    handler.send_header("Content-Type", "text/html; charset=utf-8")
    handler.send_header("Content-Security-Policy", STRICT_CSP)
    handler.send_header("X-Content-Type-Options", "nosniff")
    handler.send_header("Referrer-Policy", "no-referrer")
    handler.send_header("Cache-Control", "no-store")
    handler.end_headers()
    handler.wfile.write(data)
    return True


def _handle_retention(handler, method: str, path: str, query_str: str, caller: dict) -> bool:
    if not caller["authenticated"]:
        _send_json(handler, 401, {"error": "authentication required"})
        return True
    if caller["role"] not in ("customer", "dpo", "admin"):
        _send_json(handler, 403, {"error": "forbidden"})
        return True

    parts = [unquote(seg) for seg in path.strip("/").split("/") if seg]
    qs = parse_qs(query_str, keep_blank_values=False)

    if path == "/api/governance/retention/policy":
        if caller["role"] not in ("dpo", "admin"):
            _send_json(handler, 403, {"error": "forbidden"})
            return True
        if method == "GET":
            _send_json(handler, 200, retention.get_policy_with_history())
            return True
        if method == "POST":
            body, err_code, err = _read_json_body(handler)
            if err:
                _send_json(handler, err_code, {"error": err})
                return True
            allowed = {"inactivity_days", "notice_days", "action_mode", "scope", "max_per_tick", "enabled", "ack_impact"}
            if set(body.keys()) - allowed:
                _send_json(handler, 400, {"error": "unknown field in request body"})
                return True
            code, resp = retention.update_policy(body, caller["actor"], caller["role"])
            _send_json(handler, code, resp)
            return True

    if path == "/api/governance/retention/preview" and method == "GET":
        if caller["role"] not in ("dpo", "admin"):
            _send_json(handler, 403, {"error": "forbidden"})
            return True
        uid = qs.get("user_id", [None])[0]
        if not uid or not config.USER_ID_PATTERN.match(uid):
            _send_json(handler, 400, {"error": "invalid user_id"})
            return True
        code, resp = retention.preview_user(uid)
        _send_json(handler, code, resp)
        return True

    if path == "/api/governance/retention/run" and method == "POST":
        if caller["role"] not in ("dpo", "admin"):
            _send_json(handler, 403, {"error": "forbidden"})
            return True
        body, err_code, err = _read_json_body(handler)
        if err:
            _send_json(handler, err_code, {"error": err})
            return True
        if set(body.keys()) - {"dry_run"}:
            _send_json(handler, 400, {"error": "unknown field in request body"})
            return True
        dry_run = body.get("dry_run", False)
        if not isinstance(dry_run, bool):
            _send_json(handler, 400, {"error": "dry_run must be a boolean"})
            return True
        try:
            res = retention.tick(dry_run=dry_run, actor=caller["actor"], from_api=True)
            _send_json(handler, 200, res)
        except retention.TickInProgressError:
            _send_json(handler, 409, {"error": "tick_in_progress", "message": "A retention tick is already running."})
        except PermissionError:
            _send_json(handler, 429, {"error": "rate_limited", "message": "Too many retention runs. Please wait."})
        return True

    if path == "/api/governance/retention/schedules" and method == "GET":
        status = qs.get("status", [None])[0]
        req_uid = qs.get("user_id", [None])[0]
        if req_uid is not None and not config.USER_ID_PATTERN.match(req_uid):
            _send_json(handler, 400, {"error": "invalid user_id"})
            return True
        try:
            limit = int(qs.get("limit", ["100"])[0])
        except ValueError:
            _send_json(handler, 400, {"error": "limit must be an integer"})
            return True
        if caller["role"] == "customer":
            if req_uid is not None and req_uid != caller["user_id"]:
                _send_json(handler, 403, {"error": "forbidden"})
                return True
            req_uid = caller["user_id"]
        scheds = retention.list_schedules(status=status, user_id=req_uid, limit=limit)
        _send_json(handler, 200, {"schedules": scheds, "count": len(scheds)})
        return True

    if len(parts) == 5 and parts[:4] == ["api", "governance", "retention", "schedules"] and method == "GET":
        try:
            sid = int(parts[4])
        except ValueError:
            _send_json(handler, 400, {"error": "invalid schedule_id"})
            return True
        detail = retention.get_schedule_detail(sid)
        if detail is None:
            _send_json(handler, 404, {"error": "schedule not found"})
            return True
        if caller["role"] == "customer" and detail["user_id"] != caller["user_id"]:
            _send_json(handler, 403, {"error": "forbidden"})
            return True
        _send_json(handler, 200, detail)
        return True

    if (
        len(parts) == 6
        and parts[:4] == ["api", "governance", "retention", "schedules"]
        and parts[5] == "retry"
        and method == "POST"
    ):
        if caller["role"] not in ("dpo", "admin"):
            _send_json(handler, 403, {"error": "forbidden"})
            return True
        try:
            sid = int(parts[4])
        except ValueError:
            _send_json(handler, 400, {"error": "invalid schedule_id"})
            return True
        code, resp = retention.retry_schedule(sid, caller["actor"], caller["role"])
        _send_json(handler, code, resp)
        return True

    if path in ("/api/governance/retention/hold", "/api/governance/retention/release") and method == "POST":
        if caller["role"] not in ("dpo", "admin"):
            _send_json(handler, 403, {"error": "forbidden"})
            return True
        action = "place" if path.endswith("/hold") else "release"
        body, err_code, err = _read_json_body(handler)
        if err:
            _send_json(handler, err_code, {"error": err})
            return True
        if set(body.keys()) - {"user_id", "reason"}:
            _send_json(handler, 400, {"error": "unknown field in request body"})
            return True
        uid = body.get("user_id")
        reason = body.get("reason")
        if not isinstance(uid, str) or not config.USER_ID_PATTERN.match(uid):
            _send_json(handler, 400, {"error": "invalid user_id"})
            return True
        if not isinstance(reason, str):
            _send_json(handler, 400, {"error": "reason must be a string"})
            return True
        code, resp = retention.place_or_release_hold(uid, action, reason, caller["actor"], caller["role"])
        _send_json(handler, code, resp)
        return True

    if path == "/api/governance/retention/holds" and method == "GET":
        if caller["role"] not in ("dpo", "admin"):
            _send_json(handler, 403, {"error": "forbidden"})
            return True
        holds = retention.list_holds()
        _send_json(handler, 200, {"holds": holds, "count": len(holds)})
        return True

    if path == "/api/governance/retention/me" and method == "GET":
        req_uid = qs.get("user_id", [None])[0]
        if caller["role"] == "customer":
            if req_uid is not None and req_uid != caller["user_id"]:
                _send_json(handler, 403, {"error": "forbidden"})
                return True
            target_uid = caller["user_id"]
        else:
            if not req_uid or not config.USER_ID_PATTERN.match(req_uid):
                _send_json(handler, 400, {"error": "invalid user_id"})
                return True
            target_uid = req_uid
        code, resp = retention.get_me(target_uid)
        _send_json(handler, code, resp)
        return True

    if path == "/api/governance/retention/keep" and method == "POST":
        if caller["role"] != "customer":
            _send_json(handler, 403, {"error": "forbidden"})
            return True
        body, err_code, err = _read_json_body(handler)
        if err:
            _send_json(handler, err_code, {"error": err})
            return True
        if set(body.keys()) - {"user_id"}:
            _send_json(handler, 400, {"error": "unknown field in request body"})
            return True
        req_uid = body.get("user_id")
        if req_uid is not None and req_uid != caller["user_id"]:
            _send_json(handler, 403, {"error": "forbidden"})
            return True
        code, resp = retention.keep_account(caller["user_id"], caller["actor"], caller["role"])
        _send_json(handler, code, resp)
        return True

    if path == "/api/governance/retention/summary" and method == "GET":
        if caller["role"] not in ("dpo", "admin"):
            _send_json(handler, 403, {"error": "forbidden"})
            return True
        _send_json(handler, 200, retention.get_summary(scheduler.get_status()))
        return True

    return False


def _handle_notifications(handler, query_str: str, caller: dict) -> bool:
    if not caller["authenticated"]:
        _send_json(handler, 401, {"error": "authentication required"})
        return True
    if caller["role"] not in ("customer", "dpo", "admin"):
        _send_json(handler, 403, {"error": "forbidden"})
        return True
    qs = parse_qs(query_str, keep_blank_values=False)
    req_uid = qs.get("user_id", [None])[0]
    if req_uid is not None and not config.USER_ID_PATTERN.match(req_uid):
        _send_json(handler, 400, {"error": "invalid user_id"})
        return True
    if caller["role"] == "customer":
        if req_uid is not None and req_uid != caller["user_id"]:
            _send_json(handler, 403, {"error": "forbidden"})
            return True
        req_uid = caller["user_id"]
    rows = notifications.list_outbox(user_id=req_uid)
    _send_json(handler, 200, {"notifications": rows, "count": len(rows)})
    return True


def _handle_breach(handler, method: str, path: str, query_str: str, caller: dict) -> bool:
    if not caller["authenticated"]:
        _send_json(handler, 401, {"error": "authentication required"})
        return True

    parts = [unquote(seg) for seg in path.strip("/").split("/") if seg]
    qs = parse_qs(query_str, keep_blank_values=False)

    if path == "/api/governance/breach/rules" and method == "GET":
        _send_json(handler, 200, {"rules": breach_config.RULE_CATALOGUE, "baseline_snapshot": breach.get_baseline_meta()})
        return True

    if path == "/api/governance/breach/my-alerts" and method == "GET":
        if caller["role"] == "customer":
            alerts = breach.get_customer_alerts(caller["user_id"])
            _send_json(handler, 200, {"alerts": alerts, "count": len(alerts)})
            return True
        if caller["role"] in ("dpo", "admin"):
            uid = qs.get("user_id", [None])[0]
            if uid is not None and not config.USER_ID_PATTERN.match(uid):
                _send_json(handler, 400, {"error": "invalid user_id"})
                return True
            alerts = breach.get_customer_alerts(uid) if uid else []
            _send_json(handler, 200, {"alerts": alerts, "count": len(alerts)})
            return True
        _send_json(handler, 403, {"error": "forbidden"})
        return True

    if path == "/api/governance/breach/simulate" and method == "POST":
        if caller["role"] != "admin":
            _send_json(handler, 403, {"error": "forbidden"})
            return True
        if os.environ.get("PRIVACY_DEMO_MODE") != "1":
            _send_json(handler, 403, {"error": "demo_mode_disabled", "message": "Set PRIVACY_DEMO_MODE=1 to run simulator."})
            return True
        host, port = handler.server.server_address[:2]
        from . import simulate_runner
        res = simulate_runner.run_scenarios(f"http://{host}:{port}")
        _send_json(handler, 200, res)
        return True

    if caller["role"] not in ("dpo", "admin"):
        _send_json(handler, 403, {"error": "forbidden"})
        return True

    if path == "/api/governance/breach/scan" and method == "POST":
        res = breach.scan_all(caller["actor"], caller["role"])
        _send_json(handler, 200, res)
        return True

    if path == "/api/governance/breach/incidents" and method == "GET":
        status = qs.get("status", [None])[0]
        severity = qs.get("severity", [None])[0]
        try:
            page = int(qs.get("page", ["1"])[0])
        except ValueError:
            _send_json(handler, 400, {"error": "page must be an integer"})
            return True
        _send_json(handler, 200, breach.list_incidents(status=status, severity=severity, page=page))
        return True

    if len(parts) >= 5 and parts[:4] == ["api", "governance", "breach", "incidents"]:
        try:
            inc_id = int(parts[4])
        except ValueError:
            _send_json(handler, 400, {"error": "invalid incident_id"})
            return True

        if len(parts) == 5 and method == "GET":
            inc = breach.get_incident_detail(inc_id)
            if inc is None:
                _send_json(handler, 404, {"error": "incident not found"})
                return True
            _send_json(handler, 200, inc)
            return True

        if len(parts) == 6 and parts[5] == "exposure" and method == "GET":
            try:
                page = int(qs.get("page", ["1"])[0])
            except ValueError:
                _send_json(handler, 400, {"error": "page must be an integer"})
                return True
            exp = breach.get_incident_exposure(inc_id, page=page)
            if exp is None:
                _send_json(handler, 404, {"error": "incident not found"})
                return True
            _send_json(handler, 200, exp)
            return True

        if len(parts) == 6 and parts[5] == "status" and method == "POST":
            body, err_code, err = _read_json_body(handler)
            if err:
                _send_json(handler, err_code, {"error": err})
                return True
            if set(body.keys()) - {"status"}:
                _send_json(handler, 400, {"error": "unknown field in request body"})
                return True
            new_st = body.get("status")
            if not isinstance(new_st, str):
                _send_json(handler, 400, {"error": "status must be a string"})
                return True
            code, resp = breach.update_incident_status(inc_id, new_st, caller["actor"], caller["role"])
            _send_json(handler, code, resp)
            return True

        if len(parts) == 6 and parts[5] == "notes" and method == "POST":
            body, err_code, err = _read_json_body(handler)
            if err:
                _send_json(handler, err_code, {"error": err})
                return True
            if set(body.keys()) - {"text"}:
                _send_json(handler, 400, {"error": "unknown field in request body"})
                return True
            code, resp = breach.add_incident_note(inc_id, body.get("text", ""), caller["actor"], caller["role"])
            _send_json(handler, code, resp)
            return True

        if len(parts) == 7 and parts[5] == "alerts" and parts[6] == "preview" and method == "GET":
            code, resp = breach.preview_alerts(inc_id)
            _send_json(handler, code, resp)
            return True

        if len(parts) == 7 and parts[5] == "alerts" and parts[6] == "send" and method == "POST":
            code, resp = breach.send_alerts(inc_id, caller["actor"], caller["role"])
            _send_json(handler, code, resp)
            return True

        if len(parts) == 6 and parts[5] == "report" and method == "GET":
            code, resp = breach.generate_report(inc_id)
            _send_json(handler, code, resp)
            return True

    return False


def _handle_dashboard(handler, method: str, path: str, query_str: str, caller: dict) -> bool:
    if method != "GET":
        return False
    if not caller["authenticated"]:
        _send_json(handler, 401, {"error": "authentication required"})
        return True

    qs = parse_qs(query_str, keep_blank_values=False)

    if path == "/api/governance/dashboard/my-privacy":
        if caller["role"] != "customer":
            _send_json(handler, 403, {"error": "forbidden"})
            return True
        if "user_id" in qs:
            _send_json(handler, 400, {"error": "user_id parameter is not allowed"})
            return True
        _send_json(handler, 200, dashboard.get_my_privacy(caller["user_id"]))
        return True

    if caller["role"] not in ("dpo", "admin"):
        _send_json(handler, 403, {"error": "forbidden"})
        return True

    if path == "/api/governance/dashboard/version":
        _send_json(handler, 200, dashboard.get_version())
        return True

    if path == "/api/governance/dashboard/summary":
        _send_json(handler, 200, dashboard.get_summary())
        return True

    if path == "/api/governance/dashboard/consent":
        uid = qs.get("user_id", [None])[0]
        if not uid:
            _send_json(handler, 400, {"error": "user_id is required"})
            return True
        try:
            limit = int(qs.get("limit", ["50"])[0])
        except ValueError:
            _send_json(handler, 400, {"error": "limit must be an integer"})
            return True
        code, resp = dashboard.get_person_consent(uid, limit=limit)
        _send_json(handler, code, resp)
        return True

    if path == "/api/governance/dashboard/consent/purposes":
        _send_json(handler, 200, {"purposes": consent.get_purposes(), "source": ["consent_purposes", "field_registry"]})
        return True

    if path == "/api/governance/dashboard/erasures":
        try:
            page = int(qs.get("page", ["1"])[0])
        except ValueError:
            _send_json(handler, 400, {"error": "page must be an integer"})
            return True
        _send_json(handler, 200, dashboard.get_erasures(page=page))
        return True

    if path == "/api/governance/dashboard/timeline":
        try:
            limit = int(qs.get("limit", ["50"])[0])
        except ValueError:
            _send_json(handler, 400, {"error": "limit must be an integer"})
            return True
        before = qs.get("before", [None])[0]
        ev_type = qs.get("type", [None])[0]
        uid = qs.get("user_id", [None])[0]
        try:
            res = dashboard.get_timeline(limit=limit, before=before, ev_type=ev_type, user_id=uid)
            _send_json(handler, 200, res)
        except ValueError as exc:
            _send_json(handler, 400, {"error": str(exc)})
        return True

    if path == "/api/governance/dashboard/audit":
        _send_json(handler, 200, dashboard.get_audit_status())
        return True

    if path == "/api/governance/dashboard/limitations":
        _send_json(handler, 200, dashboard.get_limitations_grouped())
        return True

    if path == "/api/governance/dashboard/rationale":
        _send_json(handler, 200, dashboard.get_rationale())
        return True

    return False


def _match_seed_route(method: str, path: str) -> tuple[str, str | None] | None:
    parts = [unquote(seg) for seg in path.strip("/").split("/") if seg]
    if method == "GET":
        if len(parts) == 3 and parts[:2] == ["api", "users"]:
            return "users", parts[2]
        if len(parts) == 3 and parts[:2] == ["api", "orders"]:
            return "orders", parts[2]
        if parts == ["api", "admin", "export"]:
            return "export", None
    elif method == "POST":
        if len(parts) == 4 and parts[:3] == ["api", "marketing", "send"]:
            return "marketing_send", parts[3]
    return None


def _is_seed_allowed(route_kind: str, target_user_id: str | None, caller: dict) -> tuple[bool, int, str]:
    if not caller["authenticated"]:
        return False, 401, "authentication required"
    role = caller["role"]
    if route_kind in ("users", "orders"):
        if role in ("staff", "dpo", "admin"):
            return True, 200, ""
        if role == "customer" and caller["user_id"] == target_user_id:
            return True, 200, ""
        return False, 403, "forbidden"
    if route_kind == "export":
        if role in ("dpo", "admin"):
            return True, 200, ""
        return False, 403, "forbidden"
    if route_kind == "marketing_send":
        if role in ("staff", "dpo", "admin"):
            return True, 200, ""
        return False, 403, "forbidden"
    return False, 403, "forbidden"


def _compute_row_count(route_kind: str, status_code: int, obj: object) -> int | None:
    if status_code >= 400:
        return 0
    if route_kind == "users":
        return 1 if isinstance(obj, dict) and bool(obj) else 0
    if route_kind in ("orders", "export"):
        return len(obj) if isinstance(obj, list) else None
    if route_kind == "marketing_send":
        return 1 if status_code == 200 else 0
    return None


def _check_csrf(handler, caller: dict) -> bool:
    """Reject cross-origin state-changing governance POSTs when Origin or Referer mismatches Host."""
    host = (handler.headers.get("Host") or "").strip().lower()
    origin = (handler.headers.get("Origin") or "").strip()
    referer = (handler.headers.get("Referer") or "").strip()
    src = origin or referer
    if src and host:
        src_host = (urlparse(src).netloc or "").strip().lower()
        if src_host and src_host != host:
            audit.append(
                actor=caller["actor"],
                actor_role=caller["role"],
                event_type="csrf_rejected",
                subject_user_id=caller["user_id"],
                payload={"origin_host": src_host, "expected_host": host, "path": urlparse(handler.path).path},
            )
            _send_json(handler, 403, {"error": "csrf_rejected", "message": "Cross-origin request rejected."})
            return False
    return True


def dispatch(handler, method: str) -> bool:
    """Intercept HTTP requests for auth, governance, mode enforcement, and audit logging."""
    try:
        try:
            if getattr(handler, "connection", None) is not None:
                handler.connection.settimeout(15.0)
        except OSError:
            pass

        parsed = urlparse(handler.path)
        path = parsed.path

        if method == "GET" and path == "/consent":
            _send_static_file(
                handler, os.path.join(STATIC_DIR, "consent.html"), "text/html; charset=utf-8"
            )
            return True

        if method == "GET" and path == "/lineage":
            _send_static_file(
                handler, os.path.join(STATIC_DIR, "lineage.html"), "text/html; charset=utf-8"
            )
            return True

        if method == "GET" and path == "/erasure":
            _send_static_file(
                handler, os.path.join(STATIC_DIR, "erasure.html"), "text/html; charset=utf-8"
            )
            return True

        if method == "GET" and path == "/retention":
            _send_static_file(
                handler, os.path.join(STATIC_DIR, "retention.html"), "text/html; charset=utf-8"
            )
            return True

        if method == "GET" and path == "/breach":
            _send_static_file(
                handler, os.path.join(STATIC_DIR, "breach.html"), "text/html; charset=utf-8"
            )
            return True

        if method == "GET" and path == "/dashboard":
            _send_static_file(
                handler, os.path.join(STATIC_DIR, "dashboard.html"), "text/html; charset=utf-8"
            )
            return True

        if method == "GET" and path.startswith("/erasure/certificate/"):
            caller = auth.resolve_caller(handler)
            return _handle_certificate_html(handler, path, caller)

        if method == "GET" and path.startswith("/static/"):
            rel_name = path[len("/static/"):]
            if "/" in rel_name or "\\" in rel_name or ".." in rel_name or rel_name not in STATIC_WHITELIST:
                _send_json(handler, 404, {"error": "not found"}, wrap_guidance=False)
                return True
            _send_static_file(
                handler, os.path.join(STATIC_DIR, rel_name), STATIC_WHITELIST[rel_name]
            )
            return True

        try:
            caller = auth.resolve_caller(handler)
        except Exception as exc:
            if path.startswith("/api/governance/") or path.startswith("/auth/"):
                raise
            _log_internal_error(exc)
            caller = {
                "actor": "anonymous",
                "role": "anonymous",
                "user_id": None,
                "authenticated": False,
                "ip": handler.client_address[0] if handler.client_address else "unknown",
            }
        handler._pg_actor = caller["actor"] if caller["authenticated"] else "anonymous"
        handler._pg_caller = caller

        if path.startswith("/auth/"):
            if _handle_auth(handler, method, path, caller):
                return True
            _send_json(handler, 404, {"error": "not found"})
            return True

        if path.startswith("/api/governance/"):
            if method not in ("GET", "POST", "HEAD", "OPTIONS"):
                _send_json(handler, 405, {"error": "method not allowed"})
                return True
            if method == "POST" and not _check_csrf(handler, caller):
                return True
            if _handle_governance(handler, method, path, parsed.query, caller):
                return True
            _send_json(handler, 404, {"error": "not found"})
            return True

        seed_match = _match_seed_route(method, path)
        if seed_match is None:
            return False

        route_kind, target_user_id = seed_match
        if target_user_id is not None and not config.USER_ID_PATTERN.match(target_user_id):
            _send_json(handler, 400, {"error": "invalid user id"}, wrap_guidance=False)
            return True

        try:
            mode = _get_access_mode()
        except Exception as exc:
            if route_kind == "marketing_send":
                _log_internal_error(exc)
                _send_json(handler, 503, {"error": "consent_check_unavailable"}, wrap_guidance=False)
                return True
            _log_internal_error(exc)
            mode = "monitor"
        if mode == "enforce":
            allowed, deny_code, deny_msg = _is_seed_allowed(route_kind, target_user_id, caller)
            if not allowed:
                audit.append(
                    actor=caller["actor"],
                    actor_role=caller["role"],
                    event_type="api_denied",
                    subject_user_id=target_user_id,
                    payload={
                        "authenticated": caller["authenticated"],
                        "endpoint": path,
                        "method": method,
                        "status": deny_code,
                        "mode": mode,
                    },
                )
                _send_json(handler, deny_code, {"error": deny_msg}, wrap_guidance=False)
                return True

        consent_check_res = None
        if route_kind == "marketing_send":
            if consent.user_exists(target_user_id):
                try:
                    consent_check_res = consent.check(target_user_id, "marketing_sms")
                except Exception as exc:
                    _log_internal_error(exc)
                    _send_json(
                        handler,
                        503,
                        {"error": "consent_check_unavailable"},
                        wrap_guidance=False,
                    )
                    return True
                if not consent_check_res["allowed"]:
                    audit.append(
                        actor=caller["actor"],
                        actor_role=caller["role"],
                        event_type="consent_enforcement_block",
                        subject_user_id=target_user_id,
                        payload={
                            "purpose": "marketing_sms",
                            "status": consent_check_res["status"],
                            "mode": mode,
                        },
                    )
                    _send_json(
                        handler,
                        403,
                        {
                            "error": "consent_required",
                            "purpose": "marketing_sms",
                            "user_id": target_user_id,
                            "status": consent_check_res["status"],
                            "message": consent_check_res["reason"],
                        },
                        wrap_guidance=True,
                    )
                    return True

        original_out = handler.out
        query_table = (
            parse_qs(parsed.query).get("table", ["users"])[0]
            if route_kind == "export"
            else None
        )

        def audited_out(status_code: int, obj: object) -> None:
            try:
                breach.record_access_event(
                    caller=caller,
                    method=method,
                    path=path,
                    query_table=query_table,
                    status_code=status_code,
                    body_obj=obj,
                )
            except Exception:
                pass
            original_out(status_code, obj)
            row_count = _compute_row_count(route_kind, status_code, obj)
            try:
                audit.append(
                    actor=caller["actor"],
                    actor_role=caller["role"],
                    event_type="api_access",
                    subject_user_id=target_user_id,
                    payload={
                        "authenticated": caller["authenticated"],
                        "endpoint": path,
                        "method": method,
                        "requested_user_id": target_user_id,
                        "row_count": row_count,
                        "status": status_code,
                        "mode": mode,
                    },
                )
                if route_kind == "marketing_send" and consent_check_res is not None and status_code == 200:
                    audit.append(
                        actor=caller["actor"],
                        actor_role=caller["role"],
                        event_type="consent_enforcement_allow",
                        subject_user_id=target_user_id,
                        payload={
                            "purpose": "marketing_sms",
                            "event_id": consent_check_res["event_id"],
                            "mode": mode,
                        },
                    )
            except Exception:
                pass

        handler.out = audited_out
        return False
    except Exception as exc:
        cid = secrets.token_hex(8)
        _log_internal_error(exc, correlation_id=cid)
        parsed_path = urlparse(handler.path).path
        if method == "POST" and parsed_path.startswith("/api/marketing/send/"):
            _send_json(handler, 503, {"error": "consent_check_unavailable"}, wrap_guidance=False)
            return True
        _send_json(handler, 500, {"error": "internal error", "correlation_id": cid}, wrap_guidance=False)
        return True
