import http.client
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from http.server import ThreadingHTTPServer
from urllib.parse import quote

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SEED_APP_DIR = os.path.join(REPO_ROOT, "seed_app")
FIXTURES_DIR = os.path.join(REPO_ROOT, "tests", "fixtures")

if SEED_APP_DIR not in sys.path:
    sys.path.insert(0, SEED_APP_DIR)


class Stage1GovernanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmpdir = tempfile.mkdtemp(prefix="ps6_stage1_test_")
        cls.temp_shop_db = os.path.join(cls.tmpdir, "shop.db")
        cls.temp_gov_db = os.path.join(cls.tmpdir, "governance.db")
        cls.temp_audit_key = os.path.join(cls.tmpdir, ".audit_key")
        cls.temp_app_log = os.path.join(cls.tmpdir, "app.log")
        cls.temp_access_log = os.path.join(cls.tmpdir, "access.log")

        shutil.copy2(os.path.join(SEED_APP_DIR, "shop.db"), cls.temp_shop_db)

        os.environ["PG_GOVERNANCE_DB"] = cls.temp_gov_db
        os.environ["PG_SHOP_DB"] = cls.temp_shop_db
        os.environ["PG_AUDIT_KEY_PATH"] = cls.temp_audit_key
        os.environ["PG_APP_LOG"] = cls.temp_app_log

        import app as seed_app_module
        import privacy

        cls.app_mod = seed_app_module
        cls.privacy = privacy

        # Point seed app's DB and log() to temp files so real seed_app files are untouched
        cls._orig_db = cls.app_mod.DB
        cls._orig_log = cls.app_mod.log
        cls.app_mod.DB = cls.temp_shop_db

        def temp_log(filename, line):
            target = cls.temp_app_log if filename == "app.log" else cls.temp_access_log
            with open(target, "a", encoding="utf-8") as fh:
                fh.write("2026-12-20 00:00:00 " + line + "\n")

        cls.app_mod.log = temp_log
        cls.privacy.init()
        try:
            from privacy import seed_consent

            seed_consent.seed_baseline()
        except ImportError:
            pass

        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), cls.app_mod.H)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.app_mod.DB = cls._orig_db
        cls.app_mod.log = cls._orig_log
        for var in ("PG_GOVERNANCE_DB", "PG_SHOP_DB", "PG_AUDIT_KEY_PATH", "PG_APP_LOG"):
            os.environ.pop(var, None)
        shutil.rmtree(cls.tmpdir, ignore_errors=True)

    def setUp(self):
        # Reset mode to monitor, clock to 0, clear rate limits before each test
        self.privacy.auth.clear_rate_limits()
        conn = self.privacy.db.get_connection()
        try:
            conn.execute("BEGIN IMMEDIATE")
            now_iso = self.privacy.clock.real_now_iso()
            self.privacy.db.set_setting(conn, "access_mode", "monitor", now_iso)
            self.privacy.db.set_setting(conn, "clock_offset_seconds", "0", now_iso)
            conn.commit()
        finally:
            conn.close()

    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        hdrs = dict(headers or {})
        raw_body = None
        if body is not None:
            raw_body = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
            hdrs["Content-Length"] = str(len(raw_body))
        conn.request(method, path, body=raw_body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read().decode("utf-8")
        resp_headers = dict(resp.getheaders())
        conn.close()
        try:
            parsed = json.loads(data)
        except json.JSONDecodeError:
            parsed = data
        return resp.status, resp_headers, data, parsed

    def login_as(self, username, password=None):
        pw = password if password is not None else self.privacy.config.get_demo_password()
        status, headers, _, parsed = self.request(
            "POST", "/auth/login", {"username": username, "password": pw}
        )
        return status, headers, parsed

    def test_01_monitor_mode_matches_baseline_and_audits(self):
        endpoints = [
            ("GET", "/api/users/user_402", "user_402.json", "user_402"),
            ("GET", "/api/orders/user_402", "orders_user_402.json", "user_402"),
            ("GET", "/api/admin/export?table=users", "export_users.json", None),
            ("POST", "/api/marketing/send/user_402", "marketing_send_user_402.json", "user_402"),
        ]
        for method, path, fixture_name, req_uid in endpoints:
            with open(os.path.join(FIXTURES_DIR, fixture_name), "r", encoding="utf-8") as fh:
                expected_json = json.load(fh)

            status, headers, _, parsed = self.request(method, path)
            self.assertEqual(status, 200)
            self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
            self.assertEqual(headers.get("Cache-Control"), "no-store")
            if fixture_name == "marketing_send_user_402.json":
                self.assertEqual(set(parsed.keys()), set(expected_json.keys()))
                self.assertEqual(parsed, expected_json)
            else:
                self.assertEqual(parsed, expected_json)

            entries = self.privacy.audit.query(limit=1, event_type="api_access")
            self.assertEqual(len(entries), 1)
            entry = entries[0]
            self.assertTrue(entry["actor"].startswith("anonymous@"))
            self.assertEqual(entry["actor_role"], "anonymous")
            self.assertFalse(entry["payload"]["authenticated"])
            self.assertEqual(entry["payload"]["requested_user_id"], req_uid)

    def test_02_enforce_mode_rbac(self):
        _, _, admin_login = self.login_as("admin1")
        admin_hdr = {"Authorization": f"Bearer {admin_login['token']}"}
        status, _, _, _ = self.request(
            "POST", "/api/governance/mode", {"mode": "enforce"}, headers=admin_hdr
        )
        self.assertEqual(status, 200)

        # Unauthenticated -> 401
        status, _, _, _ = self.request("GET", "/api/users/user_402")
        self.assertEqual(status, 401)
        denied = self.privacy.audit.query(limit=1, event_type="api_denied")
        self.assertEqual(len(denied), 1)

        # staff_1 can read user_402, 403 on export
        _, _, staff_login = self.login_as("staff_1")
        staff_hdr = {"Authorization": f"Bearer {staff_login['token']}"}
        s1, _, _, _ = self.request("GET", "/api/users/user_402", headers=staff_hdr)
        self.assertEqual(s1, 200)
        s2, _, _, _ = self.request("GET", "/api/admin/export?table=users", headers=staff_hdr)
        self.assertEqual(s2, 403)

        # dpo1 gets 200 on export
        _, _, dpo_login = self.login_as("dpo1")
        dpo_hdr = {"Authorization": f"Bearer {dpo_login['token']}"}
        s3, _, _, _ = self.request("GET", "/api/admin/export?table=users", headers=dpo_hdr)
        self.assertEqual(s3, 200)

        # cust_402 can read user_402, 403 on user_401
        _, _, cust_login = self.login_as("cust_402")
        cust_hdr = {"Authorization": f"Bearer {cust_login['token']}"}
        s4, _, _, _ = self.request("GET", "/api/users/user_402", headers=cust_hdr)
        self.assertEqual(s4, 200)
        s5, _, _, _ = self.request("GET", "/api/users/user_401", headers=cust_hdr)
        self.assertEqual(s5, 403)

    def test_03_non_admin_cannot_change_mode_or_clock(self):
        for user in ("dpo1", "staff_1", "cust_402"):
            _, _, login_data = self.login_as(user)
            hdr = {"Authorization": f"Bearer {login_data['token']}"}
            s1, _, _, _ = self.request(
                "POST", "/api/governance/mode", {"mode": "enforce"}, headers=hdr
            )
            self.assertEqual(s1, 403)
            s2, _, _, _ = self.request(
                "POST", "/api/governance/clock", {"advance_days": 5}, headers=hdr
            )
            self.assertEqual(s2, 403)

    def test_04_rate_limit_and_identical_login_errors(self):
        s_unk, _, body_unk = self.login_as("no_such_user_xyz", "WrongPass1!")
        s_bad, _, body_bad = self.login_as("staff_2", "WrongPass1!")
        self.assertEqual(s_unk, 401)
        self.assertEqual(s_bad, 401)
        self.assertEqual(body_unk["error"], body_bad["error"])

        # staff_2 already has 1 failure; 4 more failures -> 401, 6th -> 429
        for _ in range(4):
            s, _, _ = self.login_as("staff_2", "WrongPass1!")
            self.assertEqual(s, 401)
        s6, _, _ = self.login_as("staff_2", "WrongPass1!")
        self.assertEqual(s6, 429)

    def test_05_audit_verify_and_tamper_detection(self):
        # Ensure several ops exist and verify() is valid
        self.privacy.audit.append("tester", "admin", "test_op_1", None, {"k": "v1"})
        self.privacy.audit.append("tester", "admin", "test_op_2", None, {"k": "v2"})
        res = self.privacy.audit.verify()
        self.assertTrue(res["valid"])
        self.assertIsNone(res["first_broken_seq"])

        # With triggers present, UPDATE and DELETE must raise
        conn = self.privacy.db.get_connection()
        try:
            with self.assertRaises(sqlite3.DatabaseError):
                conn.execute("UPDATE audit_log SET actor = 'evil' WHERE seq = 1")
            with self.assertRaises(sqlite3.DatabaseError):
                conn.execute("DELETE FROM audit_log WHERE seq = 1")
        finally:
            conn.close()

        # Copy governance.db to an isolated temp file to test tamper detection
        tamper_db = os.path.join(self.tmpdir, "tamper_gov.db")
        shutil.copy2(self.temp_gov_db, tamper_db)
        orig_env = os.environ["PG_GOVERNANCE_DB"]
        os.environ["PG_GOVERNANCE_DB"] = tamper_db
        try:
            # Drop triggers and modify row 2
            tconn = sqlite3.connect(tamper_db)
            tconn.execute("DROP TRIGGER trg_audit_no_update")
            tconn.execute("DROP TRIGGER trg_audit_no_delete")
            tconn.execute("UPDATE audit_log SET actor = 'tampered' WHERE seq = 2")
            tconn.commit()
            tconn.close()

            bad_res = self.privacy.audit.verify()
            self.assertFalse(bad_res["valid"])
            self.assertEqual(bad_res["first_broken_seq"], 2)

            # Restore row 2? Better: re-copy and test DELETE detection
            shutil.copy2(self.temp_gov_db, tamper_db)
            tconn = sqlite3.connect(tamper_db)
            tconn.execute("DROP TRIGGER trg_audit_no_delete")
            tconn.execute("DELETE FROM audit_log WHERE seq = 2")
            tconn.commit()
            tconn.close()

            del_res = self.privacy.audit.verify()
            self.assertFalse(del_res["valid"])
            self.assertEqual(del_res["first_broken_seq"], 2)
        finally:
            os.environ["PG_GOVERNANCE_DB"] = orig_env

    def test_06_concurrent_audit_appends(self):
        before = self.privacy.audit.verify()["entries"]
        errors = []

        def worker(tid):
            try:
                for i in range(25):
                    self.privacy.audit.append(
                        f"worker_{tid}", "staff", "concurrent_test", None, {"i": i}
                    )
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(t,)) for t in range(20)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(errors, [])
        res = self.privacy.audit.verify()
        self.assertTrue(res["valid"], msg=res)
        self.assertEqual(res["entries"], before + 500)

    def test_07_no_raw_token_or_password_stored_or_logged(self):
        demo_pw = self.privacy.config.get_demo_password()
        status, _, login_data = self.login_as("staff_3", demo_pw)
        self.assertEqual(status, 200)
        raw_token = login_data["token"]

        conn = self.privacy.db.get_connection()
        try:
            sess_rows = conn.execute("SELECT token_hash FROM sessions").fetchall()
            self.assertTrue(len(sess_rows) >= 1)
            for row in sess_rows:
                self.assertNotEqual(row["token_hash"], raw_token)
                self.assertEqual(len(row["token_hash"]), 64)

            audit_rows = conn.execute("SELECT payload FROM audit_log").fetchall()
            for row in audit_rows:
                self.assertNotIn(raw_token, row["payload"])
                self.assertNotIn(demo_pw, row["payload"])
        finally:
            conn.close()

    def test_08_sql_injection_in_id_path_rejected(self):
        malicious = quote("user_402' OR '1'='1")
        for method, path in (
            ("GET", f"/api/users/{malicious}"),
            ("GET", f"/api/orders/{malicious}"),
            ("POST", f"/api/marketing/send/{malicious}"),
        ):
            status, _, _, parsed = self.request(method, path)
            self.assertEqual(status, 400)
            self.assertIn("error", parsed)

    def test_09_guidance_present_and_no_compliance_claims(self):
        _, _, admin_login = self.login_as("admin1")
        admin_hdr = {"Authorization": f"Bearer {admin_login['token']}"}

        # Check all /auth/* and /api/governance/* endpoints
        cases = [
            ("GET", "/api/governance/health", None, None),
            ("GET", "/api/governance/limitations", None, None),
            ("GET", "/auth/me", None, admin_hdr),
            ("GET", "/api/governance/mode", None, admin_hdr),
            ("GET", "/api/governance/clock", None, admin_hdr),
            ("GET", "/api/governance/audit?limit=5", None, admin_hdr),
            ("GET", "/api/governance/audit/verify", None, admin_hdr),
            ("POST", "/auth/logout", None, admin_hdr),
        ]
        disclaimer = self.privacy.guidance.DISCLAIMER
        limitations_text = json.dumps(self.privacy.guidance.LIMITATIONS)

        for method, path, body, hdr in cases:
            status, _, raw_text, parsed = self.request(method, path, body=body, headers=hdr)
            self.assertEqual(status, 200, msg=f"{method} {path} returned {status}: {raw_text}")
            self.assertEqual(parsed.get("guidance"), disclaimer)

            # Strip DISCLAIMER and LIMITATIONS before scanning for "compliant" / "compliance"
            cleaned = raw_text.replace(disclaimer, "").replace(limitations_text, "")
            # Also check parsed JSON without guidance/limitations keys
            stripped = dict(parsed)
            stripped.pop("guidance", None)
            stripped.pop("limitations", None)
            stripped_lower = json.dumps(stripped).lower()
            self.assertNotIn("compliant", stripped_lower, msg=f"Found in {path}")
            self.assertNotIn("compliance", stripped_lower, msg=f"Found in {path}")
            self.assertNotIn("compliant", cleaned.lower(), msg=f"Found in raw {path}")

    def test_10_demo_clock_advance_and_reset(self):
        _, _, admin_login = self.login_as("admin1")
        admin_hdr = {"Authorization": f"Bearer {admin_login['token']}"}

        s1, _, _, adv = self.request(
            "POST", "/api/governance/clock", {"advance_days": 30}, headers=admin_hdr
        )
        self.assertEqual(s1, 200)
        self.assertTrue(adv["simulated"])
        self.assertEqual(adv["offset_seconds"], 30 * 86400)

        real_dt = datetime.fromisoformat(adv["real_now"].replace("Z", "+00:00"))
        eff_dt = datetime.fromisoformat(adv["effective_now"].replace("Z", "+00:00"))
        diff_days = round((eff_dt - real_dt).total_seconds() / 86400)
        self.assertEqual(diff_days, 30)

        sim_rows = self.privacy.audit.query(limit=5, event_type="clock_advanced")
        self.assertTrue(any(r["simulated"] for r in sim_rows))

        s2, _, _, rst = self.request(
            "POST", "/api/governance/clock", {"reset": True}, headers=admin_hdr
        )
        self.assertEqual(s2, 200)
        self.assertFalse(rst["simulated"])
        self.assertEqual(rst["offset_seconds"], 0)


if __name__ == "__main__":
    unittest.main()
