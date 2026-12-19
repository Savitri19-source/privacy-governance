"""Read-only HTTP attack simulator for breach detection demonstrations."""

import json
import urllib.error
import urllib.request

from . import config, db


def _http_json(url: str, method: str = "GET", body: dict | None = None, token: str | None = None) -> tuple[int, object]:
    headers = {}
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode("utf-8", errors="replace")


def _login(base_url: str, username: str) -> str:
    pw = config.get_demo_password()
    code, data = _http_json(f"{base_url}/auth/login", method="POST", body={"username": username, "password": pw})
    if code != 200 or not isinstance(data, dict):
        raise RuntimeError(f"Login failed for {username}: {code}")
    return data["token"]


def run_scenarios(base_url: str = "http://127.0.0.1:8000", scenario: str = "all") -> dict:
    """Run live HTTP breach simulation scenarios against a running server (read-only on shop.db)."""
    base_url = base_url.rstrip("/")
    results = {}

    if scenario in ("all", "a"):
        code, _ = _http_json(f"{base_url}/api/admin/export?table=users")
        results["a_anonymous_export_users"] = {"status": code}

    if scenario in ("all", "b"):
        tok9 = _login(base_url, "staff_9")
        code, _ = _http_json(f"{base_url}/api/admin/export?table=orders", token=tok9)
        results["b_staff9_export_orders"] = {"status": code}

    if scenario in ("all", "c"):
        tok2 = _login(base_url, "staff_2")
        statuses = []
        for i in range(1, 151):
            c, _ = _http_json(f"{base_url}/api/users/user_{i:03d}", token=tok2)
            statuses.append(c)
        results["c_staff2_enumeration"] = {"requests": len(statuses), "ok": statuses.count(200)}

    if scenario in ("all", "d"):
        tok1 = _login(base_url, "staff_1")
        ok_cnt = 0
        for uid in ("user_001", "user_002", "user_003"):
            c, _ = _http_json(f"{base_url}/api/users/{uid}", token=tok1)
            if c == 200:
                ok_cnt += 1
        results["d_normal_day_staff1"] = {"requests": 3, "ok": ok_cnt}

    # Mark incidents created/updated by the simulator as simulated=1
    conn = db.get_connection()
    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("UPDATE incidents SET simulated = 1 WHERE actor_key IN ('staff_9', 'staff_2') OR actor_key LIKE 'anonymous@%'")
        conn.commit()
    finally:
        conn.close()

    return {
        "simulated": True,
        "warning": "Note: HTTP requests appended lines to logs/access.log; run scripts/reset_demo.py to restore it.",
        "scenarios": results,
    }
