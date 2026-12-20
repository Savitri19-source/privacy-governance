import glob
import http.client
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SEED_APP_DIR = os.path.join(REPO_ROOT, "seed_app")
FIXTURES_DIR = os.path.join(REPO_ROOT, "tests", "fixtures")

if SEED_APP_DIR not in sys.path:
    sys.path.insert(0, SEED_APP_DIR)


class Stage2ConsentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmpdir = tempfile.mkdtemp(prefix="ps6_stage2_test_")
        cls.temp_shop_db = os.path.join(cls.tmpdir, "shop.db")
        cls.temp_gov_db = os.path.join(cls.tmpdir, "governance.db")
        cls.temp_audit_key = os.path.join(cls.tmpdir, ".audit_key")
        cls.temp_app_log = os.path.join(cls.tmpdir, "app.log")
        cls.temp_access_log = os.path.join(cls.tmpdir, "access.log")

        shutil.copy2(os.path.join(SEED_APP_DIR, "shop.db"), cls.temp_shop_db)
        open(cls.temp_app_log, "w", encoding="utf-8").close()
        open(cls.temp_access_log, "w", encoding="utf-8").close()

        os.environ["PG_GOVERNANCE_DB"] = cls.temp_gov_db
        os.environ["PG_SHOP_DB"] = cls.temp_shop_db
        os.environ["PG_AUDIT_KEY_PATH"] = cls.temp_audit_key
        os.environ["PG_APP_LOG"] = cls.temp_app_log

        import app as seed_app_module
        import privacy
        from privacy import seed_consent

        cls.app_mod = seed_app_module
        cls.privacy = privacy
        cls.seed_consent = seed_consent

        cls._orig_db = cls.app_mod.DB
        cls._orig_log = cls.app_mod.log
        cls.app_mod.DB = cls.temp_shop_db

        def temp_log(filename, line):
            target = cls.temp_app_log if filename == "app.log" else cls.temp_access_log
            with open(target, "a", encoding="utf-8") as fh:
                fh.write("2026-12-20 00:00:00 " + line + "\n")

        cls.app_mod.log = temp_log
        cls.privacy.init()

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
        self.privacy.auth.clear_rate_limits()
        self.privacy.consent.clear_rate_limits()
        conn = self.privacy.db.get_connection()
        try:
            conn.execute("BEGIN IMMEDIATE")
            now_iso = self.privacy.clock.real_now_iso()
            self.privacy.db.set_setting(conn, "access_mode", "monitor", now_iso)
            self.privacy.db.set_setting(conn, "clock_offset_seconds", "0", now_iso)
            conn.commit()
        finally:
            conn.close()

    def request(self, method, path, body=None, headers=None, raw_body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        hdrs = dict(headers or {})
        payload = raw_body
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        if payload is not None:
            hdrs["Content-Length"] = str(len(payload))
        conn.request(method, path, body=payload, headers=hdrs)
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

    def test_01_schema_and_json_coverage(self):
        reg_set = {(l, loc, f) for l, loc, f, _, _ in self.privacy.consent.FIELD_REGISTRY}
        non_personal = self.privacy.consent.NON_PERSONAL

        def check_fields(layer, location, fields):
            allowed_np = non_personal.get((layer, location), set())
            for f in fields:
                self.assertTrue(
                    (layer, location, f) in reg_set or f in allowed_np,
                    msg=f"Unregistered field {layer}:{location}.{f}",
                )

        sconn = sqlite3.connect(self.temp_shop_db)
        try:
            tables = [
                r[0]
                for r in sconn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            ]
            for tbl in tables:
                cols = [r[1] for r in sconn.execute(f"PRAGMA table_info({tbl})").fetchall()]
                check_fields("sqlite", tbl, cols)

            # Adding an unregistered column in a temp DB must fail coverage
            sconn.execute("ALTER TABLE users ADD COLUMN unregistered_col TEXT")
            cols_with_extra = [
                r[1] for r in sconn.execute("PRAGMA table_info(users)").fetchall()
            ]
            with self.assertRaises(AssertionError):
                check_fields("sqlite", "users", cols_with_extra)
        finally:
            sconn.close()

        # Restore clean temp_shop_db
        shutil.copy2(os.path.join(SEED_APP_DIR, "shop.db"), self.temp_shop_db)

        # JSON files
        an_files = glob.glob(os.path.join(SEED_APP_DIR, "data", "analytics", "*.json"))
        for fp in an_files:
            rows = json.load(open(fp, "r", encoding="utf-8"))
            check_fields("file", "data/analytics/*.json", rows[0].keys())

        ex_files = glob.glob(os.path.join(SEED_APP_DIR, "data", "exports", "*.json"))
        for fp in ex_files:
            rows = json.load(open(fp, "r", encoding="utf-8"))
            check_fields("file", "data/exports/orders_export_*.json", rows[0].keys())

        cache = json.load(
            open(os.path.join(SEED_APP_DIR, "data", "cache", "session_cache.json"), "r", encoding="utf-8")
        )
        check_fields("file", "data/cache/session_cache.json", next(iter(cache.values())).keys())

        bk_files = glob.glob(os.path.join(SEED_APP_DIR, "data", "backups", "*.json"))
        for fp in bk_files:
            rows = json.load(open(fp, "r", encoding="utf-8"))
            check_fields("file", "data/backups/users_backup_*.json", rows[0].keys())

    def test_02_default_opt_in_blocks_user_401(self):
        before_log = open(self.temp_app_log, "r", encoding="utf-8").read()
        status, _, raw, parsed = self.request("POST", "/api/marketing/send/user_401")
        self.assertEqual(status, 403)
        self.assertEqual(parsed["error"], "consent_required")
        self.assertEqual(parsed["status"], "never_granted")
        self.assertNotIn("99999", raw)
        after_log = open(self.temp_app_log, "r", encoding="utf-8").read()
        self.assertEqual(before_log, after_log)

    def test_03_seed_consent_allows_user_402(self):
        res1 = self.seed_consent.seed_baseline()
        self.assertGreater(res1["granted"], 0)
        # Test 14: idempotent second run
        res2 = self.seed_consent.seed_baseline()
        self.assertEqual(res2["granted"], 0)

        with open(os.path.join(FIXTURES_DIR, "marketing_send_user_402.json"), "r", encoding="utf-8") as fh:
            baseline = json.load(fh)

        before_lines = open(self.temp_app_log, "r", encoding="utf-8").read().splitlines()
        status, _, _, parsed = self.request("POST", "/api/marketing/send/user_402")
        self.assertEqual(status, 200)
        self.assertEqual(set(parsed.keys()), set(baseline.keys()))
        self.assertEqual(parsed, baseline)
        after_lines = open(self.temp_app_log, "r", encoding="utf-8").read().splitlines()
        self.assertEqual(len(after_lines), len(before_lines) + 1)

    def test_04_withdraw_blocks_and_regrant_allows(self):
        self.seed_consent.seed_baseline()
        _, _, cust_login = self.login_as("cust_402")
        hdr = {"Authorization": f"Bearer {cust_login['token']}"}

        # Withdraw
        s_w, _, _, w_resp = self.request(
            "POST", "/api/governance/consent/withdraw", {"purpose_id": "marketing_sms"}, headers=hdr
        )
        self.assertEqual(s_w, 200)
        self.assertEqual(w_resp["status"], "withdrawn")
        self.assertTrue(w_resp["changed"])

        before_log = open(self.temp_app_log, "r", encoding="utf-8").read()
        s_send, _, _, send_resp = self.request("POST", "/api/marketing/send/user_402")
        self.assertEqual(s_send, 403)
        self.assertEqual(send_resp["status"], "withdrawn")
        self.assertEqual(before_log, open(self.temp_app_log, "r", encoding="utf-8").read())

        blk = self.privacy.audit.query(limit=1, event_type="consent_enforcement_block")
        self.assertEqual(len(blk), 1)

        # Re-grant (same request/response shape)
        s_g, _, _, g_resp = self.request(
            "POST", "/api/governance/consent/grant", {"purpose_id": "marketing_sms"}, headers=hdr
        )
        self.assertEqual(s_g, 200)
        self.assertEqual(set(w_resp.keys()), set(g_resp.keys()))
        self.assertEqual(g_resp["status"], "granted")

        s_send2, _, _, _ = self.request("POST", "/api/marketing/send/user_402")
        self.assertEqual(s_send2, 200)

    def test_05_authorisation_asymmetry(self):
        self.seed_consent.seed_baseline()
        # Unauthenticated -> 401
        s_unauth, _, _, _ = self.request(
            "POST", "/api/governance/consent/withdraw", {"purpose_id": "marketing_sms"}
        )
        self.assertEqual(s_unauth, 401)

        _, _, cust = self.login_as("cust_402")
        cust_hdr = {"Authorization": f"Bearer {cust['token']}"}
        s_c_other, _, _, _ = self.request(
            "POST",
            "/api/governance/consent/grant",
            {"purpose_id": "marketing_sms", "user_id": "user_401"},
            headers=cust_hdr,
        )
        self.assertEqual(s_c_other, 403)

        _, _, staff = self.login_as("staff_1")
        staff_hdr = {"Authorization": f"Bearer {staff['token']}"}
        for ep in ("grant", "withdraw"):
            s_st, _, _, _ = self.request(
                "POST",
                f"/api/governance/consent/{ep}",
                {"purpose_id": "marketing_sms", "user_id": "user_402"},
                headers=staff_hdr,
            )
            self.assertEqual(s_st, 403)

        _, _, dpo = self.login_as("dpo1")
        dpo_hdr = {"Authorization": f"Bearer {dpo['token']}"}
        s_dpo_g, _, _, _ = self.request(
            "POST",
            "/api/governance/consent/grant",
            {"purpose_id": "marketing_sms", "user_id": "user_402"},
            headers=dpo_hdr,
        )
        self.assertEqual(s_dpo_g, 403)
        s_dpo_w, _, _, _ = self.request(
            "POST",
            "/api/governance/consent/withdraw",
            {"purpose_id": "marketing_sms", "user_id": "user_402"},
            headers=dpo_hdr,
        )
        self.assertEqual(s_dpo_w, 200)

    def test_06_non_consent_purpose_returns_409(self):
        _, _, cust = self.login_as("cust_402")
        hdr = {"Authorization": f"Bearer {cust['token']}"}
        for ep in ("grant", "withdraw"):
            s, _, _, parsed = self.request(
                "POST",
                f"/api/governance/consent/{ep}",
                {"purpose_id": "order_fulfilment"},
                headers=hdr,
            )
            self.assertEqual(s, 409)
            self.assertEqual(parsed["error"], "not_consent_based")

    def test_07_minor_age_restriction(self):
        sconn = sqlite3.connect(self.temp_shop_db)
        minor_row = sconn.execute(
            "SELECT id, dob FROM users WHERE dob > '2010-01-01' LIMIT 1"
        ).fetchone()
        sconn.close()
        self.assertIsNotNone(minor_row)
        minor_uid = minor_row[0]

        # Create customer account for minor in temp governance.db
        pw = self.privacy.config.get_demo_password()
        salt = os.urandom(16)
        pw_hash = self.privacy.auth._hash_password(pw, salt)
        gconn = self.privacy.db.get_connection()
        gconn.execute("BEGIN IMMEDIATE")
        gconn.execute(
            "INSERT OR IGNORE INTO accounts (username, role, user_id, pw_salt, pw_hash, created_at) VALUES (?, 'customer', ?, ?, ?, ?)",
            ("cust_minor", minor_uid, salt, pw_hash, self.privacy.clock.now_iso()),
        )
        gconn.commit()
        gconn.close()

        _, _, m_login = self.login_as("cust_minor")
        m_hdr = {"Authorization": f"Bearer {m_login['token']}"}
        s, _, _, parsed = self.request(
            "POST",
            "/api/governance/consent/grant",
            {"purpose_id": "marketing_sms"},
            headers=m_hdr,
        )
        self.assertEqual(s, 403)
        self.assertEqual(parsed["error"], "age_restricted")

        s_send, _, _, send_parsed = self.request("POST", f"/api/marketing/send/{minor_uid}")
        self.assertEqual(s_send, 403)
        self.assertEqual(send_parsed["status"], "age_restricted")

    def test_08_idempotency(self):
        _, _, cust = self.login_as("cust_402")
        hdr = {"Authorization": f"Bearer {cust['token']}"}
        self.request("POST", "/api/governance/consent/withdraw", {"purpose_id": "marketing_email"}, headers=hdr)
        cnt_before = len(self.privacy.consent.get_history("user_402", limit=200))
        s2, _, _, r2 = self.request(
            "POST", "/api/governance/consent/withdraw", {"purpose_id": "marketing_email"}, headers=hdr
        )
        self.assertEqual(s2, 200)
        self.assertFalse(r2["changed"])
        cnt_after = len(self.privacy.consent.get_history("user_402", limit=200))
        self.assertEqual(cnt_before, cnt_after)

    def test_09_atomicity_rollback_when_audit_fails(self):
        _, _, cust = self.login_as("cust_402")
        hdr = {"Authorization": f"Bearer {cust['token']}"}
        before_events = len(self.privacy.consent.get_history("user_402", limit=200))
        before_state = self.privacy.consent.check("user_402", "analytics")["status"]

        orig_append = self.privacy.audit.append

        def boom(*args, **kwargs):
            if kwargs.get("conn") is not None:
                raise RuntimeError("simulated audit failure")
            return orig_append(*args, **kwargs)

        self.privacy.audit.append = boom
        try:
            s, _, _, parsed = self.request(
                "POST", "/api/governance/consent/grant", {"purpose_id": "analytics"}, headers=hdr
            )
            self.assertEqual(s, 500)
            self.assertEqual(parsed["error"], "internal error")
        finally:
            self.privacy.audit.append = orig_append

        after_events = len(self.privacy.consent.get_history("user_402", limit=200))
        after_state = self.privacy.consent.check("user_402", "analytics")["status"]
        self.assertEqual(before_events, after_events)
        self.assertEqual(before_state, after_state)

    def test_10_chain_integrity_and_triggers(self):
        _, _, dpo = self.login_as("dpo1")
        dpo_hdr = {"Authorization": f"Bearer {dpo['token']}"}
        s_v, _, _, v_res = self.request("GET", "/api/governance/audit/verify", headers=dpo_hdr)
        self.assertEqual(s_v, 200)
        self.assertTrue(v_res["valid"])

        conn = self.privacy.db.get_connection()
        try:
            with self.assertRaises(sqlite3.DatabaseError):
                conn.execute("UPDATE consent_events SET action = 'withdraw' WHERE id = 1")
            with self.assertRaises(sqlite3.DatabaseError):
                conn.execute("DELETE FROM consent_events WHERE id = 1")
        finally:
            conn.close()

    def test_11_fail_closed_when_governance_db_unavailable(self):
        with open(self.temp_app_log, "r", encoding="utf-8") as fh:
            before_log = fh.read()
        orig = os.environ["PG_GOVERNANCE_DB"]
        os.environ["PG_GOVERNANCE_DB"] = os.path.join(self.tmpdir, "nonexistent_dir", "missing.db")
        try:
            s, _, _, parsed = self.request("POST", "/api/marketing/send/user_402")
            self.assertEqual(s, 503)
            self.assertEqual(parsed["error"], "consent_check_unavailable")
        finally:
            os.environ["PG_GOVERNANCE_DB"] = orig
        with open(self.temp_app_log, "r", encoding="utf-8") as fh:
            after_log = fh.read()
        self.assertNotIn("marketing_sms_sent", after_log[len(before_log):])

    def test_12_concurrent_grant_withdraw(self):
        errors = []

        def worker(idx):
            try:
                for step in range(20):
                    act = "grant" if (idx + step) % 2 == 0 else "withdraw"
                    self.privacy.consent.record_change(
                        user_id="user_405",
                        purpose_id="analytics",
                        action=act,
                        actor=f"worker_{idx}",
                        actor_role="customer",
                        channel="api",
                        bypass_rate_limit=True,
                    )
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(errors, [])
        conn = self.privacy.db.get_connection()
        try:
            last = conn.execute(
                "SELECT id, action FROM consent_events WHERE user_id = 'user_405' AND purpose_id = 'analytics' ORDER BY id DESC LIMIT 1"
            ).fetchone()
            cur = conn.execute(
                "SELECT status, last_event_id FROM consent_current WHERE user_id = 'user_405' AND purpose_id = 'analytics'"
            ).fetchone()
            expected_status = "granted" if last["action"] == "grant" else "withdrawn"
            self.assertEqual(cur["status"], expected_status)
            self.assertEqual(cur["last_event_id"], last["id"])
        finally:
            conn.close()
        self.assertTrue(self.privacy.audit.verify()["valid"])

    def test_13_both_modes_block_withdrawn_sms(self):
        _, _, admin = self.login_as("admin1")
        admin_hdr = {"Authorization": f"Bearer {admin['token']}"}
        _, _, cust = self.login_as("cust_402")
        cust_hdr = {"Authorization": f"Bearer {cust['token']}"}
        _, _, staff = self.login_as("staff_1")
        staff_hdr = {"Authorization": f"Bearer {staff['token']}"}

        self.request(
            "POST", "/api/governance/consent/withdraw", {"purpose_id": "marketing_sms"}, headers=cust_hdr
        )
        # Monitor mode
        s_mon, _, _, _ = self.request("POST", "/api/marketing/send/user_402", headers=staff_hdr)
        self.assertEqual(s_mon, 403)
        # Enforce mode
        self.request("POST", "/api/governance/mode", {"mode": "enforce"}, headers=admin_hdr)
        s_enf, _, _, _ = self.request("POST", "/api/marketing/send/user_402", headers=staff_hdr)
        self.assertEqual(s_enf, 403)

    def test_15_static_whitelist_csp_and_no_innerhtml(self):
        s_page, hdrs, _, _ = self.request("GET", "/consent")
        self.assertEqual(s_page, 200)
        self.assertIn("default-src 'self'", hdrs.get("Content-Security-Policy", ""))
        self.assertEqual(hdrs.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(hdrs.get("Referrer-Policy"), "no-referrer")

        for bad in ("/static/../app.py", "/static/privacy.db", "/static/consent.html"):
            s_bad, _, _, _ = self.request("GET", bad)
            self.assertEqual(s_bad, 404)

        js_path = os.path.join(SEED_APP_DIR, "privacy", "static", "consent.js")
        js_src = open(js_path, "r", encoding="utf-8").read()
        self.assertNotIn("innerHTML", js_src)

    def test_16_post_wrong_content_type_returns_415(self):
        _, _, cust = self.login_as("cust_402")
        s, _, _, _ = self.request(
            "POST",
            "/api/governance/consent/grant",
            headers={
                "Authorization": f"Bearer {cust['token']}",
                "Content-Type": "text/plain",
            },
            raw_body=b'{"purpose_id":"marketing_sms"}',
        )
        self.assertEqual(s, 415)

    def test_17_guidance_and_no_compliance_wording(self):
        _, _, admin = self.login_as("admin1")
        admin_hdr = {"Authorization": f"Bearer {admin['token']}"}
        disclaimer = self.privacy.guidance.DISCLAIMER

        for path, hdr in (
            ("/api/governance/consent/purposes", None),
            ("/api/governance/consent/users/user_402", admin_hdr),
            ("/api/governance/consent/history?user_id=user_402", admin_hdr),
            ("/api/governance/consent/summary", admin_hdr),
        ):
            s, _, raw, parsed = self.request("GET", path, headers=hdr)
            self.assertEqual(s, 200)
            self.assertEqual(parsed.get("guidance"), disclaimer)
            cleaned = raw.replace(disclaimer, "")
            self.assertNotIn("compliant", cleaned.lower())
            self.assertNotIn("compliance", cleaned.lower())


if __name__ == "__main__":
    unittest.main()
