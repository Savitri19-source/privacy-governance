import http.client
import json
import os
import sqlite3
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ORIG_SEED_APP_DIR = os.path.join(REPO_ROOT, "seed_app")
if ORIG_SEED_APP_DIR not in sys.path:
    sys.path.insert(0, ORIG_SEED_APP_DIR)

import app as seed_app_module
import privacy
from _test_helpers import clone_seeded_env


class TempEnv:
    def __init__(self):
        self.tmpdir = tempfile.mkdtemp(prefix="ps6_stage8_sec_")
        clone_seeded_env(self.tmpdir, with_baseline_consent=True)
        self.seed_dir = os.path.join(self.tmpdir, "seed_app")
        self.shop_db = os.path.join(self.seed_dir, "shop.db")
        self.gov_db = os.path.join(self.tmpdir, "governance.db")
        self.audit_key = os.path.join(self.tmpdir, ".audit_key")
        self.server_log = os.path.join(self.tmpdir, "server_app.log")
        open(self.server_log, "w", encoding="utf-8").close()
        self.server = None
        self.thread = None
        self.port = None
        self._orig_db = seed_app_module.DB
        self._orig_log = seed_app_module.log

    def __enter__(self):
        os.environ["PG_SEED_APP_DIR"] = self.seed_dir
        os.environ["PG_SHOP_DB"] = self.shop_db
        os.environ["PG_GOVERNANCE_DB"] = self.gov_db
        os.environ["PG_AUDIT_KEY_PATH"] = self.audit_key
        os.environ["PG_APP_LOG"] = self.server_log
        os.environ["PG_SCHEDULER"] = "0"
        seed_app_module.DB = self.shop_db
        seed_app_module.log = lambda f, l: open(self.server_log, "a", encoding="utf-8").write(l + "\n")
        privacy.scheduler.stop()
        privacy.auth.clear_rate_limits()
        privacy.discovery.clear_rate_limits()
        privacy.erasure.clear_rate_limits()
        privacy.consent.clear_rate_limits()
        privacy.retention.clear_rate_limits()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), seed_app_module.H)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        privacy.scheduler.stop()
        if self.server:
            self.server.shutdown()
            self.server.server_close()
        seed_app_module.DB = self._orig_db
        seed_app_module.log = self._orig_log
        for v in ("PG_SEED_APP_DIR", "PG_SHOP_DB", "PG_GOVERNANCE_DB", "PG_AUDIT_KEY_PATH", "PG_APP_LOG", "PG_SCHEDULER"):
            os.environ.pop(v, None)
        import shutil
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def request(self, method, path, body=None, headers=None, raw_body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        hdrs = dict(headers or {})
        raw = raw_body
        if body is not None and raw is None:
            raw = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
            hdrs["Content-Length"] = str(len(raw))
        elif raw is not None:
            hdrs.setdefault("Content-Type", "application/json")
            hdrs["Content-Length"] = str(len(raw))
        conn.request(method, path, body=raw, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read().decode("utf-8", errors="replace")
        conn.close()
        try:
            parsed = json.loads(data)
        except Exception:
            parsed = data
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, parsed

    def login(self, username, password=None):
        pw = password or privacy.config.get_demo_password()
        c, hdrs, d = self.request("POST", "/auth/login", {"username": username, "password": pw})
        if c != 200:
            raise AssertionError(f"Login failed for {username}: {c} {d}")
        return d["token"], hdrs


class Stage8SecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._ctx = TempEnv()
        cls.env = cls._ctx.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls._ctx.__exit__(None, None, None)

    def setUp(self):
        privacy.auth.clear_rate_limits()

    def test_01_login_bruteforce_throttle_and_generic_error(self):
        for i in range(5):
            c, _, d = self.env.request("POST", "/auth/login", {"username": "dpo1", "password": f"Wrong{i}"})
            self.assertEqual(c, 401)
            self.assertEqual(d["error"], "invalid username or password")
        c6, _, _ = self.env.request("POST", "/auth/login", {"username": "dpo1", "password": "WrongAgain"})
        self.assertEqual(c6, 429)

    def test_02_session_rotation_on_login_and_cookie_flags(self):
        tok1, hdrs = self.env.login("dpo1")
        cookie = hdrs.get("set-cookie", "")
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)
        tok2, _ = self.env.login("dpo1")
        # Old session must be invalidated on new login (rotation)
        _, _, me1 = self.env.request("GET", "/auth/me", headers={"Authorization": f"Bearer {tok1}"})
        self.assertFalse(me1["authenticated"])
        _, _, me2 = self.env.request("GET", "/auth/me", headers={"Authorization": f"Bearer {tok2}"})
        self.assertTrue(me2["authenticated"])

    def test_03_csrf_cross_origin_post_rejected(self):
        tok, _ = self.env.login("cust_402")
        c_bad, _, _ = self.env.request(
            "POST",
            "/api/governance/consent/withdraw",
            {"purpose_id": "marketing_sms"},
            headers={"Authorization": f"Bearer {tok}", "Origin": "https://evil.example"},
        )
        self.assertEqual(c_bad, 403)
        c_ok, _, _ = self.env.request(
            "POST",
            "/api/governance/consent/withdraw",
            {"purpose_id": "marketing_sms"},
            headers={"Authorization": f"Bearer {tok}", "Origin": f"http://127.0.0.1:{self.env.port}"},
        )
        self.assertEqual(c_ok, 200)

    def test_04_strict_security_headers_on_pages_and_api(self):
        tok, _ = self.env.login("dpo1")
        for path in ("/dashboard", "/consent", "/breach", "/api/governance/dashboard/summary"):
            c, hdrs, _ = self.env.request("GET", path, headers={"Authorization": f"Bearer {tok}"})
            self.assertEqual(c, 200, path)
            csp = hdrs.get("content-security-policy", "")
            self.assertIn("default-src 'self'", csp)
            self.assertIn("frame-ancestors 'none'", csp)
            self.assertIn("base-uri 'none'", csp)
            self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
            self.assertEqual(hdrs.get("referrer-policy"), "no-referrer")

    def test_05_oversized_body_413_and_control_chars_rejected(self):
        tok, _ = self.env.login("dpo1")
        big = b'{"x":"' + (b"a" * 11000) + b'"}'
        c_big, _, _ = self.env.request("POST", "/api/governance/erasure/plan", raw_body=big, headers={"Authorization": f"Bearer {tok}"})
        self.assertEqual(c_big, 413)

        c_nul, _, _ = self.env.request(
            "POST",
            "/api/governance/retention/hold",
            {"user_id": "user_402", "reason": "bad\x00reason"},
            headers={"Authorization": f"Bearer {tok}"},
        )
        self.assertEqual(c_nul, 400)

    def test_06_sql_injection_and_07_path_traversal(self):
        from urllib.parse import quote
        tok, _ = self.env.login("dpo1")
        for payload in ("user_402' OR '1'='1", "user_402; DROP TABLE users;--", "user_402 UNION SELECT 1"):
            qp = quote(payload, safe="")
            c, _, _ = self.env.request(
                "GET",
                f"/api/governance/dashboard/consent?user_id={qp}",
                headers={"Authorization": f"Bearer {tok}"},
            )
            self.assertIn(c, (400, 404))
            c2, _, _ = self.env.request("GET", f"/api/users/{qp}")
            self.assertEqual(c2, 400)

        for trav in ("/static/../auth.py", "/static/%2e%2e/auth.py", "/static/..%5cauth.py", "/static/consent.js%00.txt"):
            c, _, _ = self.env.request("GET", trav)
            self.assertEqual(c, 404, trav)

    def test_08_error_handling_correlation_id_no_stack_trace(self):
        tok, _ = self.env.login("dpo1")
        orig = privacy.dashboard.get_summary
        privacy.dashboard.get_summary = lambda: (_ for _ in ()).throw(RuntimeError("secret_db_path_leak"))
        try:
            c, _, body = self.env.request("GET", "/api/governance/dashboard/summary", headers={"Authorization": f"Bearer {tok}"})
            self.assertEqual(c, 500)
            self.assertIn("correlation_id", body)
            self.assertNotIn("secret_db_path_leak", json.dumps(body))
            self.assertNotIn("Traceback", json.dumps(body))
        finally:
            privacy.dashboard.get_summary = orig

    def test_09_secrets_not_leaked_and_10_audit_hygiene(self):
        tok, _ = self.env.login("dpo1")
        with open(self.env.audit_key, "rb") as fh:
            key_hex = fh.read().hex()
        _, _, summary = self.env.request("GET", "/api/governance/dashboard/summary", headers={"Authorization": f"Bearer {tok}"})
        self.assertNotIn(key_hex, json.dumps(summary))

        gconn = sqlite3.connect(self.env.gov_db)
        dump = "\n".join(str(r) for r in gconn.execute("SELECT payload FROM audit_log").fetchall())
        gconn.close()
        self.assertNotIn(privacy.config.get_demo_password(), dump)
        self.assertNotIn(tok, dump)

    def test_11_deny_by_default_rbac_every_route_and_12_http_edge_cases(self):
        dpo_tok, _ = self.env.login("dpo1")
        staff_tok, _ = self.env.login("staff_1")
        cust_tok, _ = self.env.login("cust_402")

        routes = [
            ("GET", "/api/governance/mode"),
            ("GET", "/api/governance/clock"),
            ("GET", "/api/governance/audit"),
            ("GET", "/api/governance/consent/summary"),
            ("GET", "/api/governance/discovery/unregistered"),
            ("GET", "/api/governance/erasure/history"),
            ("GET", "/api/governance/retention/summary"),
            ("GET", "/api/governance/breach/incidents"),
            ("GET", "/api/governance/dashboard/summary"),
        ]
        for m, p in routes:
            self.assertEqual(self.env.request(m, p)[0], 401, f"anon {p}")
            self.assertEqual(self.env.request(m, p, headers={"Authorization": f"Bearer {staff_tok}"})[0], 403, f"staff {p}")
            self.assertEqual(self.env.request(m, p, headers={"Authorization": f"Bearer {cust_tok}"})[0], 403, f"cust {p}")
            self.assertEqual(self.env.request(m, p, headers={"Authorization": f"Bearer {dpo_tok}"})[0], 200, f"dpo {p}")

        # Unsupported method -> 405 or 501 (BaseHTTPRequestHandler)
        c_del, _, _ = self.env.request("DELETE", "/api/governance/dashboard/summary", headers={"Authorization": f"Bearer {dpo_tok}"})
        self.assertIn(c_del, (405, 501))


if __name__ == "__main__":
    unittest.main()
