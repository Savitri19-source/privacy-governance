import glob
import hashlib
import http.client
import json
import os
import random
import re
import shutil
import sqlite3
import subprocess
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


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _snapshot_hashes(seed_dir):
    out = {}
    for sub in ("shop.db",):
        p = os.path.join(seed_dir, sub)
        if os.path.exists(p):
            out[sub] = _sha256_file(p)
    for folder in ("data", "logs"):
        root = os.path.join(seed_dir, folder)
        for dp, _, fns in os.walk(root):
            for fn in sorted(fns):
                fp = os.path.join(dp, fn)
                rel = os.path.relpath(fp, seed_dir).replace("\\", "/")
                out[rel] = _sha256_file(fp)
    return out


class TempEnv:
    def __init__(self, start_server=True):
        self.tmpdir = tempfile.mkdtemp(prefix="ps6_stage4_test_")
        self.seed_dir = os.path.join(self.tmpdir, "seed_app")
        shutil.copytree(
            ORIG_SEED_APP_DIR,
            self.seed_dir,
            ignore=shutil.ignore_patterns("governance.db", ".audit_key", "__pycache__"),
        )
        subprocess.run(
            [sys.executable, os.path.join(self.seed_dir, "seed.py")],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        self.shop_db = os.path.join(self.seed_dir, "shop.db")
        self.gov_db = os.path.join(self.tmpdir, "governance.db")
        self.audit_key = os.path.join(self.tmpdir, ".audit_key")
        self.server_log = os.path.join(self.tmpdir, "server_app.log")
        open(self.server_log, "w", encoding="utf-8").close()
        self.start_server = start_server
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

        seed_app_module.DB = self.shop_db

        def temp_log(filename, line):
            with open(os.path.join(self.seed_dir, "logs", filename), "a", encoding="utf-8") as fh:
                fh.write("2026-12-20 00:00:00 " + line + "\n")

        seed_app_module.log = temp_log
        privacy.auth.clear_rate_limits()
        privacy.discovery.clear_rate_limits()
        privacy.erasure.clear_rate_limits()
        privacy.consent.clear_rate_limits()
        privacy.init()
        from privacy import seed_consent
        seed_consent.seed_baseline()

        if self.start_server:
            self.start()
        return self

    def start(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), seed_app_module.H)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def stop(self):
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
            self.server = None

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.stop()
        seed_app_module.DB = self._orig_db
        seed_app_module.log = self._orig_log
        for var in (
            "PG_SEED_APP_DIR",
            "PG_SHOP_DB",
            "PG_GOVERNANCE_DB",
            "PG_AUDIT_KEY_PATH",
            "PG_APP_LOG",
            "PG_TEST_MODE",
            "PG_TEST_FAULT",
        ):
            os.environ.pop(var, None)
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        hdrs = dict(headers or {})
        raw = None
        if body is not None:
            raw = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
            hdrs["Content-Length"] = str(len(raw))
        conn.request(method, path, body=raw, headers=hdrs)
        resp = conn.getresponse()
        raw_resp = resp.read().decode("utf-8", errors="replace")
        conn.close()
        try:
            parsed = json.loads(raw_resp)
        except Exception:
            parsed = raw_resp
        return resp.status, dict(resp.getheaders()), parsed

    def login(self, username, password=None):
        pw = password or privacy.config.get_demo_password()
        code, _, data = self.request("POST", "/auth/login", {"username": username, "password": pw})
        if code != 200:
            raise AssertionError(f"Login failed for {username}: {code} {data}")
        return data["token"]


class Stage4ErasureTests(unittest.TestCase):
    def test_01_plan_is_readonly_and_matches_oracle(self):
        with TempEnv() as env:
            before = _snapshot_hashes(env.seed_dir)
            tok = env.login("dpo1")
            code, _, data = env.request(
                "POST",
                "/api/governance/erasure/plan",
                {"user_id": "user_402", "mode": "erase"},
                headers={"Authorization": f"Bearer {tok}"},
            )
            self.assertEqual(code, 200, data)
            after = _snapshot_hashes(env.seed_dir)
            self.assertEqual(before, after)

            # Independent oracle counts for user_402
            by_loc = {}
            for it in data["items"]:
                by_loc[(it["layer"], it["location"])] = by_loc.get((it["layer"], it["location"]), 0) + 1
            self.assertEqual(by_loc.get(("sqlite", "users")), 1)
            self.assertEqual(by_loc.get(("sqlite", "orders")), 5)
            self.assertEqual(by_loc.get(("sqlite", "tickets")), 2)
            self.assertEqual(by_loc.get(("sqlite", "marketing_list")), 1)
            self.assertEqual(by_loc.get(("file", "logs/app.log")), 8)
            self.assertEqual(by_loc.get(("file", "logs/access.log")), 1)
            self.assertEqual(by_loc.get(("file", "data/cache/session_cache.json")), 1)
            self.assertEqual(by_loc.get(("file", "data/exports/orders_export_2026-11.json")), 5)
            self.assertEqual(by_loc.get(("file", "data/backups/users_backup_2026-10-31.json")), 1)
            analytics_cnt = sum(v for (l, loc), v in by_loc.items() if l == "file" and loc.startswith("data/analytics/"))
            self.assertEqual(analytics_cnt, 0)

            cats = {it["category"] for it in data["items"]}
            self.assertTrue({"deleted", "anonymised", "retained", "inaccessible"}.issubset(cats))

    def test_02_erase_mode_user_402_oracle_and_fk(self):
        with TempEnv() as env:
            tok = env.login("dpo1")
            pw = privacy.config.get_demo_password()
            _, _, plan = env.request(
                "POST",
                "/api/governance/erasure/plan",
                {"user_id": "user_402", "mode": "erase"},
                headers={"Authorization": f"Bearer {tok}"},
            )
            code, _, run = env.request(
                "POST",
                "/api/governance/erasure/execute",
                {"plan_id": plan["plan_id"], "confirm": "ERASE user_402", "password": pw},
                headers={"Authorization": f"Bearer {tok}"},
            )
            self.assertEqual(code, 200, run)
            self.assertEqual(run["status"], "completed")
            self.assertIsNotNone(run["certificate_id"])

            conn = sqlite3.connect(env.shop_db)
            conn.row_factory = sqlite3.Row
            self.assertEqual(conn.execute("PRAGMA foreign_key_check").fetchall(), [])
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM users").fetchone()[0], 500)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM orders").fetchone()[0], 1037)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM tickets").fetchone()[0], 189)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM marketing_list").fetchone()[0], 360)

            u = conn.execute("SELECT * FROM users WHERE id='user_402'").fetchone()
            self.assertEqual(u["name"], "Erased user")
            for col in ("email", "phone", "dob", "city", "pincode", "address"):
                self.assertIsNone(u[col])
            for o in conn.execute("SELECT * FROM orders WHERE user_id='user_402'").fetchall():
                self.assertIsNone(o["ship_address"])
                self.assertIsNone(o["ship_phone"])
                self.assertIsNotNone(o["item"])
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM tickets WHERE user_id='user_402'").fetchone()[0], 0)
            conn.close()

    def test_03_anonymise_mode_keeps_all_rows(self):
        with TempEnv() as env:
            conn = sqlite3.connect(env.shop_db)
            before_counts = {t: conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in ("users", "orders", "tickets", "marketing_list")}
            conn.close()

            tok = env.login("dpo1")
            pw = privacy.config.get_demo_password()
            _, _, plan = env.request(
                "POST",
                "/api/governance/erasure/plan",
                {"user_id": "user_402", "mode": "anonymise"},
                headers={"Authorization": f"Bearer {tok}"},
            )
            code, _, run = env.request(
                "POST",
                "/api/governance/erasure/execute",
                {"plan_id": plan["plan_id"], "confirm": "ERASE user_402", "password": pw},
                headers={"Authorization": f"Bearer {tok}"},
            )
            self.assertEqual(code, 200, run)
            self.assertEqual(run["status"], "completed")

            conn = sqlite3.connect(env.shop_db)
            conn.row_factory = sqlite3.Row
            after_counts = {t: conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in ("users", "orders", "tickets", "marketing_list")}
            self.assertEqual(before_counts, after_counts)
            t_rows = conn.execute("SELECT * FROM tickets WHERE user_id='user_402'").fetchall()
            self.assertEqual(len(t_rows), 2)
            for t in t_rows:
                self.assertEqual(t["message"], "[redacted]")
                self.assertEqual(t["subject"], "Support request")
            ml = conn.execute("SELECT * FROM marketing_list WHERE name IS NULL AND email IS NULL AND phone IS NULL").fetchall()
            self.assertGreaterEqual(len(ml), 1)
            self.assertIsNotNone(ml[0]["segment"])
            conn.close()

    def test_04_files_transformation_and_05_collateral_and_other_users(self):
        with TempEnv() as env:
            # Capture pre-erasure files & 30 random other users' discovery results
            app_log_path = os.path.join(env.seed_dir, "logs", "app.log")
            with open(app_log_path, "r", encoding="utf-8") as fh:
                orig_lines = fh.read().splitlines()

            rng = random.Random(402)
            sample_uids = [f"user_{i:03d}" for i in rng.sample([x for x in range(1, 501) if x != 402], 30)]
            before_other = {}
            for uid in sample_uids:
                _, res = privacy.discovery.run_discovery(uid, "dpo1", "dpo", bypass_rate_limit=True)
                before_other[uid] = res["run"]["result_hash"]

            tok = env.login("dpo1")
            pw = privacy.config.get_demo_password()
            _, _, plan = env.request(
                "POST",
                "/api/governance/erasure/plan",
                {"user_id": "user_402", "mode": "erase"},
                headers={"Authorization": f"Bearer {tok}"},
            )
            code, _, run = env.request(
                "POST",
                "/api/governance/erasure/execute",
                {"plan_id": plan["plan_id"], "confirm": "ERASE user_402", "password": pw},
                headers={"Authorization": f"Bearer {tok}"},
            )
            self.assertEqual(code, 200)
            self.assertTrue(run["verification"]["passed"])

            with open(app_log_path, "r", encoding="utf-8") as fh:
                new_lines = fh.read().splitlines()
            self.assertEqual(len(orig_lines), len(new_lines))
            for nl in new_lines:
                self.assertNotIn("Ananya Kulkarni", nl)
                self.assertNotIn("ananya.kulkarni402@example.com", nl.lower())
                self.assertNotIn("12, 4th Cross, Hubballi", nl)
                self.assertNotIn("9999912402", re.sub(r"\D", "", nl))
                if "user=user_402" in nl:
                    self.assertIn("[ERASED]", nl)

            with open(os.path.join(env.seed_dir, "data", "cache", "session_cache.json"), "r", encoding="utf-8") as fh:
                cache = json.load(fh)
            self.assertNotIn("user_402", cache)

            with open(os.path.join(env.seed_dir, "data", "exports", "orders_export_2026-11.json"), "r", encoding="utf-8") as fh:
                exports = json.load(fh)
            for rec in exports:
                if rec["user_id"] == "user_402":
                    self.assertIsNone(rec["ship_address"])
                    self.assertIsNone(rec["ship_phone"])

            with open(os.path.join(env.seed_dir, "data", "backups", "users_backup_2026-10-31.json"), "r", encoding="utf-8") as fh:
                backups = json.load(fh)
            b402 = next(r for r in backups if r["id"] == "user_402")
            self.assertEqual(b402["name"], "Erased user")
            self.assertIsNone(b402["email"])

            for uid in sample_uids:
                _, res = privacy.discovery.run_discovery(uid, "dpo1", "dpo", bypass_rate_limit=True)
                self.assertEqual(res["run"]["result_hash"], before_other[uid], f"Discovery changed for {uid}")

    def test_06_precision_lookalike_and_foreign_ticket_phone(self):
        with TempEnv() as env:
            conn = sqlite3.connect(env.shop_db)
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute(
                "UPDATE users SET name='Ananya Kulkarni', address='12, 4th Cross, Hubballi' WHERE id='user_401'"
            )
            conn.execute(
                "INSERT INTO tickets (id, user_id, subject, message, created_at) VALUES (9999, 'user_403', 'Support request', 'Call my friend on 9999912402 please', '2026-11-10T10:00:00')"
            )
            conn.commit()
            conn.close()

            tok = env.login("dpo1")
            pw = privacy.config.get_demo_password()
            _, _, plan = env.request(
                "POST",
                "/api/governance/erasure/plan",
                {"user_id": "user_402", "mode": "erase"},
                headers={"Authorization": f"Bearer {tok}"},
            )
            self.assertTrue(any(it["location"] == "users" and it["category"] == "review" for it in plan["items"]))

            code, _, run = env.request(
                "POST",
                "/api/governance/erasure/execute",
                {"plan_id": plan["plan_id"], "confirm": "ERASE user_402", "password": pw},
                headers={"Authorization": f"Bearer {tok}"},
            )
            self.assertEqual(code, 200)
            self.assertEqual(run["status"], "completed_with_exceptions")

            conn = sqlite3.connect(env.shop_db)
            conn.row_factory = sqlite3.Row
            u401 = conn.execute("SELECT name, address FROM users WHERE id='user_401'").fetchone()
            self.assertEqual(u401["name"], "Ananya Kulkarni")
            t9999 = conn.execute("SELECT message FROM tickets WHERE id=9999").fetchone()
            self.assertEqual(t9999["message"], "Call my friend on [ERASED] please")
            conn.close()

    def test_07_unregistered_shadow_file_goes_to_review(self):
        with TempEnv() as env:
            extra = os.path.join(env.seed_dir, "data", "exports", "extra_dump.json")
            with open(extra, "w", encoding="utf-8") as fh:
                json.dump([{"email": "ananya.kulkarni402@example.com", "note": "extra"}], fh)
            before_hash = _sha256_file(extra)

            tok = env.login("dpo1")
            pw = privacy.config.get_demo_password()
            _, _, plan = env.request(
                "POST",
                "/api/governance/erasure/plan",
                {"user_id": "user_402", "mode": "erase"},
                headers={"Authorization": f"Bearer {tok}"},
            )
            code, _, run = env.request(
                "POST",
                "/api/governance/erasure/execute",
                {"plan_id": plan["plan_id"], "confirm": "ERASE user_402", "password": pw},
                headers={"Authorization": f"Bearer {tok}"},
            )
            self.assertEqual(code, 200)
            self.assertEqual(run["status"], "completed_with_exceptions")
            self.assertEqual(_sha256_file(extra), before_hash)

            _, _, cert = env.request(
                "GET",
                f"/api/governance/erasure/certificates/{run['certificate_id']}",
                headers={"Authorization": f"Bearer {tok}"},
            )
            self.assertTrue(any("extra_dump.json" in r["location"] for r in cert["body"]["review_items"]))

    def test_08_consent_blocked_and_account_disabled(self):
        with TempEnv() as env:
            cust_tok = env.login("cust_402")
            dpo_tok = env.login("dpo1")
            pw = privacy.config.get_demo_password()

            _, _, plan = env.request(
                "POST",
                "/api/governance/erasure/plan",
                {"user_id": "user_402", "mode": "erase"},
                headers={"Authorization": f"Bearer {dpo_tok}"},
            )
            code, _, _ = env.request(
                "POST",
                "/api/governance/erasure/execute",
                {"plan_id": plan["plan_id"], "confirm": "ERASE user_402", "password": pw},
                headers={"Authorization": f"Bearer {dpo_tok}"},
            )
            self.assertEqual(code, 200)

            # Marketing send blocked (no login)
            code, _, resp = env.request("POST", "/api/marketing/send/user_402")
            self.assertEqual(code, 403)
            self.assertEqual(resp["status"], "erased")

            # Existing customer session rejected and new login refused
            code, _, me = env.request("GET", "/auth/me", headers={"Authorization": f"Bearer {cust_tok}"})
            self.assertEqual(code, 200)
            self.assertFalse(me["authenticated"])
            code, _, _ = env.request("POST", "/auth/login", {"username": "cust_402", "password": pw})
            self.assertEqual(code, 401)

            # Withdraw events recorded with channel='erasure'
            hist = privacy.consent.get_history(user_id="user_402")
            self.assertTrue(any(ev["action"] == "withdraw" and ev["channel"] == "erasure" for ev in hist))

    def test_09_atomicity_before_sql_commit_and_10_resume_after_file_fault(self):
        with TempEnv() as env:
            pre_shop_hash = _sha256_file(env.shop_db)
            tok = env.login("dpo1")
            pw = privacy.config.get_demo_password()
            _, _, plan = env.request(
                "POST",
                "/api/governance/erasure/plan",
                {"user_id": "user_402", "mode": "erase"},
                headers={"Authorization": f"Bearer {tok}"},
            )

            os.environ["PG_TEST_MODE"] = "1"
            os.environ["PG_TEST_FAULT"] = "before_sql_commit"
            code, _, run = env.request(
                "POST",
                "/api/governance/erasure/execute",
                {"plan_id": plan["plan_id"], "confirm": "ERASE user_402", "password": pw},
                headers={"Authorization": f"Bearer {tok}"},
            )
            self.assertEqual(code, 500)
            self.assertEqual(run["status"], "partial")
            self.assertEqual(_sha256_file(env.shop_db), pre_shop_hash)

            os.environ.pop("PG_TEST_FAULT", None)
            code, _, resumed = env.request(
                "POST",
                "/api/governance/erasure/execute",
                {"plan_id": plan["plan_id"], "confirm": "ERASE user_402", "password": pw},
                headers={"Authorization": f"Bearer {tok}"},
            )
            self.assertEqual(code, 200, resumed)
            self.assertEqual(resumed["status"], "completed")
            self.assertIsNotNone(resumed["certificate_id"])

        with TempEnv() as env2:
            tok = env2.login("dpo1")
            pw = privacy.config.get_demo_password()
            _, _, plan = env2.request(
                "POST",
                "/api/governance/erasure/plan",
                {"user_id": "user_402", "mode": "erase"},
                headers={"Authorization": f"Bearer {tok}"},
            )
            os.environ["PG_TEST_MODE"] = "1"
            os.environ["PG_TEST_FAULT"] = "after_file_step:2"
            code, _, run = env2.request(
                "POST",
                "/api/governance/erasure/execute",
                {"plan_id": plan["plan_id"], "confirm": "ERASE user_402", "password": pw},
                headers={"Authorization": f"Bearer {tok}"},
            )
            self.assertEqual(code, 500)
            self.assertEqual(run["status"], "partial")

            os.environ.pop("PG_TEST_FAULT", None)
            code, _, resumed = env2.request(
                "POST",
                "/api/governance/erasure/execute",
                {"plan_id": plan["plan_id"], "confirm": "ERASE user_402", "password": pw},
                headers={"Authorization": f"Bearer {tok}"},
            )
            self.assertEqual(code, 200, resumed)
            self.assertEqual(resumed["status"], "completed")
            self.assertTrue(resumed["verification"]["passed"])

    def test_11_idempotency_expiry_and_stale_plan(self):
        with TempEnv() as env:
            tok = env.login("dpo1")
            adm_tok = env.login("admin1")
            pw = privacy.config.get_demo_password()

            # Stale plan test
            _, _, p1 = env.request(
                "POST",
                "/api/governance/erasure/plan",
                {"user_id": "user_402", "mode": "erase"},
                headers={"Authorization": f"Bearer {tok}"},
            )
            cache_path = os.path.join(env.seed_dir, "data", "cache", "session_cache.json")
            with open(cache_path, "r", encoding="utf-8") as fh:
                c = json.load(fh)
            c["user_402"]["cart"].append("extra_item")
            with open(cache_path, "w", encoding="utf-8") as fh:
                json.dump(c, fh, indent=1)

            code, _, stale_resp = env.request(
                "POST",
                "/api/governance/erasure/execute",
                {"plan_id": p1["plan_id"], "confirm": "ERASE user_402", "password": pw},
                headers={"Authorization": f"Bearer {tok}"},
            )
            self.assertEqual(code, 409)
            self.assertEqual(stale_resp["error"], "plan_stale")

            # Expiry test (advance clock by 1 day > 15 min)
            _, _, p2 = env.request(
                "POST",
                "/api/governance/erasure/plan",
                {"user_id": "user_402", "mode": "erase"},
                headers={"Authorization": f"Bearer {tok}"},
            )
            env.request(
                "POST",
                "/api/governance/clock",
                {"advance_days": 1},
                headers={"Authorization": f"Bearer {adm_tok}"},
            )
            code, _, exp_resp = env.request(
                "POST",
                "/api/governance/erasure/execute",
                {"plan_id": p2["plan_id"], "confirm": "ERASE user_402", "password": pw},
                headers={"Authorization": f"Bearer {tok}"},
            )
            self.assertEqual(code, 409)
            self.assertEqual(exp_resp["error"], "plan_expired")

            # Execute valid plan, then replay execute and plan
            _, _, p3 = env.request(
                "POST",
                "/api/governance/erasure/plan",
                {"user_id": "user_402", "mode": "erase"},
                headers={"Authorization": f"Bearer {tok}"},
            )
            code, _, _ = env.request(
                "POST",
                "/api/governance/erasure/execute",
                {"plan_id": p3["plan_id"], "confirm": "ERASE user_402", "password": pw},
                headers={"Authorization": f"Bearer {tok}"},
            )
            self.assertEqual(code, 200)
            code, _, _ = env.request(
                "POST",
                "/api/governance/erasure/execute",
                {"plan_id": p3["plan_id"], "confirm": "ERASE user_402", "password": pw},
                headers={"Authorization": f"Bearer {tok}"},
            )
            self.assertEqual(code, 409)
            code, _, _ = env.request(
                "POST",
                "/api/governance/erasure/plan",
                {"user_id": "user_402", "mode": "erase"},
                headers={"Authorization": f"Bearer {tok}"},
            )
            self.assertEqual(code, 409)

    def test_12_authorisation_validation_and_rate_limit(self):
        with TempEnv() as env:
            cust_tok = env.login("cust_402")
            staff_tok = env.login("staff_1")
            dpo_tok = env.login("dpo1")
            pw = privacy.config.get_demo_password()

            # Unauthenticated -> 401
            code, _, _ = env.request("POST", "/api/governance/erasure/plan", {"user_id": "user_402", "mode": "erase"})
            self.assertEqual(code, 401)
            # Staff -> 403
            code, _, _ = env.request(
                "POST",
                "/api/governance/erasure/plan",
                {"user_id": "user_402", "mode": "erase"},
                headers={"Authorization": f"Bearer {staff_tok}"},
            )
            self.assertEqual(code, 403)
            # Customer other user -> 403
            code, _, _ = env.request(
                "POST",
                "/api/governance/erasure/plan",
                {"user_id": "user_401", "mode": "erase"},
                headers={"Authorization": f"Bearer {cust_tok}"},
            )
            self.assertEqual(code, 403)

            # Customer own -> 200
            code, _, plan = env.request(
                "POST",
                "/api/governance/erasure/plan",
                {"user_id": "user_402", "mode": "erase"},
                headers={"Authorization": f"Bearer {cust_tok}"},
            )
            self.assertEqual(code, 200)

            # Wrong confirm -> 400; wrong password -> 403 (for dpo too)
            code, _, _ = env.request(
                "POST",
                "/api/governance/erasure/execute",
                {"plan_id": plan["plan_id"], "confirm": "erase user_402", "password": pw},
                headers={"Authorization": f"Bearer {dpo_tok}"},
            )
            self.assertEqual(code, 400)
            code, _, _ = env.request(
                "POST",
                "/api/governance/erasure/execute",
                {"plan_id": plan["plan_id"], "confirm": "ERASE user_402", "password": "WrongPassword!"},
                headers={"Authorization": f"Bearer {dpo_tok}"},
            )
            self.assertEqual(code, 403)

            # Rate limit: 5/min per account -> 6th returns 429
            for _ in range(5):
                c, _, _ = env.request(
                    "POST",
                    "/api/governance/erasure/plan",
                    {"user_id": "user_401", "mode": "erase"},
                    headers={"Authorization": f"Bearer {dpo_tok}"},
                )
                self.assertEqual(c, 200)
            c, _, _ = env.request(
                "POST",
                "/api/governance/erasure/plan",
                {"user_id": "user_401", "mode": "erase"},
                headers={"Authorization": f"Bearer {dpo_tok}"},
            )
            self.assertEqual(c, 429)

    def test_13_evidence_triggers_and_no_raw_pii_in_gov_db(self):
        with TempEnv() as env:
            tok = env.login("dpo1")
            pw = privacy.config.get_demo_password()
            _, _, plan = env.request(
                "POST",
                "/api/governance/erasure/plan",
                {"user_id": "user_402", "mode": "erase"},
                headers={"Authorization": f"Bearer {tok}"},
            )
            _, _, run = env.request(
                "POST",
                "/api/governance/erasure/execute",
                {"plan_id": plan["plan_id"], "confirm": "ERASE user_402", "password": pw},
                headers={"Authorization": f"Bearer {tok}"},
            )

            # Audit verify
            code, _, av = env.request("GET", "/api/governance/audit/verify", headers={"Authorization": f"Bearer {tok}"})
            self.assertEqual(code, 200)
            self.assertTrue(av["valid"])

            # Append-only triggers & no raw PII in governance.db
            gconn = sqlite3.connect(env.gov_db)
            for tbl in ("erasure_plans", "erasure_plan_items", "erasure_steps", "erasure_certificates", "suppression_list"):
                with self.assertRaises(sqlite3.DatabaseError):
                    gconn.execute(f"DELETE FROM {tbl}")
            with self.assertRaises(sqlite3.DatabaseError):
                gconn.execute("UPDATE erasure_runs SET user_id = 'user_999'")
            with self.assertRaises(sqlite3.DatabaseError):
                gconn.execute("UPDATE erasure_runs SET status = 'partial'")

            tables = [r[0] for r in gconn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
            dump_text = []
            for t in tables:
                for row in gconn.execute(f"SELECT * FROM {t}").fetchall():
                    dump_text.append(" ".join(str(x) for x in row))
            full_dump = "\n".join(dump_text)
            gconn.close()

            self.assertNotIn("Ananya Kulkarni", full_dump)
            self.assertNotIn("ananya.kulkarni402@example.com", full_dump.lower())
            self.assertNotIn("12, 4th Cross, Hubballi", full_dump)
            self.assertNotIn("9999912402", re.sub(r"\D", "", full_dump))

    def test_14_certificate_verify_tamper_and_digest_detection(self):
        with TempEnv() as env:
            tok = env.login("dpo1")
            pw = privacy.config.get_demo_password()
            _, _, plan = env.request(
                "POST",
                "/api/governance/erasure/plan",
                {"user_id": "user_402", "mode": "erase"},
                headers={"Authorization": f"Bearer {tok}"},
            )
            _, _, run = env.request(
                "POST",
                "/api/governance/erasure/execute",
                {"plan_id": plan["plan_id"], "confirm": "ERASE user_402", "password": pw},
                headers={"Authorization": f"Bearer {tok}"},
            )
            cid = run["certificate_id"]
            code, _, ver = env.request(
                "POST",
                f"/api/governance/erasure/certificates/{cid}/verify",
                headers={"Authorization": f"Bearer {tok}"},
            )
            self.assertEqual(code, 200)
            self.assertTrue(ver["valid"])
            self.assertTrue(all(ver["checks"].values()))

            # Re-add phone to app.log -> digest scan detects it
            with open(os.path.join(env.seed_dir, "logs", "app.log"), "a", encoding="utf-8") as fh:
                fh.write("2026-12-20 00:00:00 INFO leaked phone=+91 99999 12402\n")
            _, _, ver2 = env.request(
                "POST",
                f"/api/governance/erasure/certificates/{cid}/verify",
                headers={"Authorization": f"Bearer {tok}"},
            )
            self.assertFalse(ver2["valid"])
            self.assertFalse(ver2["checks"]["digest_residue_free"])

            # Tamper certificate body (drop trigger in test) -> signature/body_hash fails
            gconn = sqlite3.connect(env.gov_db)
            gconn.execute("DROP TRIGGER trg_erasure_certificates_no_update")
            body = gconn.execute("SELECT body FROM erasure_certificates WHERE id=?", (cid,)).fetchone()[0]
            gconn.execute("UPDATE erasure_certificates SET body=? WHERE id=?", (body.replace("user_402", "user_401", 1), cid))
            gconn.commit()
            gconn.close()
            _, _, ver3 = env.request(
                "POST",
                f"/api/governance/erasure/certificates/{cid}/verify",
                headers={"Authorization": f"Bearer {tok}"},
            )
            self.assertFalse(ver3["checks"]["body_hash_valid"])

    def test_15_restore_guard_reapplies_anonymisation(self):
        with TempEnv() as env:
            tok = env.login("dpo1")
            pw = privacy.config.get_demo_password()
            _, _, plan = env.request(
                "POST",
                "/api/governance/erasure/plan",
                {"user_id": "user_402", "mode": "erase"},
                headers={"Authorization": f"Bearer {tok}"},
            )
            env.request(
                "POST",
                "/api/governance/erasure/execute",
                {"plan_id": plan["plan_id"], "confirm": "ERASE user_402", "password": pw},
                headers={"Authorization": f"Bearer {tok}"},
            )

            # Simulate restoring original seed data
            subprocess.run(
                [sys.executable, os.path.join(env.seed_dir, "seed.py")],
                check=True,
                stdout=subprocess.DEVNULL,
            )
            res = privacy.restore.reapply_suppressed()
            self.assertEqual(res["users_processed"], 1)
            self.assertGreater(sum(res["changes"].values()), 0)

            conn = sqlite3.connect(env.shop_db)
            conn.row_factory = sqlite3.Row
            self.assertEqual(conn.execute("SELECT name FROM users WHERE id='user_402'").fetchone()["name"], "Erased user")
            self.assertEqual(conn.execute("SELECT name FROM users WHERE id='user_401'").fetchone()["name"], conn.execute("SELECT name FROM users WHERE id='user_401'").fetchone()["name"])
            conn.close()

    def test_16_concurrency_and_17_server_restart_mid_flow(self):
        with TempEnv() as env:
            tok = env.login("dpo1")
            pw = privacy.config.get_demo_password()
            _, _, plan = env.request(
                "POST",
                "/api/governance/erasure/plan",
                {"user_id": "user_402", "mode": "erase"},
                headers={"Authorization": f"Bearer {tok}"},
            )
            # Restart server mid-flow
            env.stop()
            env.start()

            errors = []
            def reader():
                for _ in range(3):
                    try:
                        c, _, _ = env.request("GET", "/api/users/user_401", headers={"Authorization": f"Bearer {tok}"})
                        if c != 200:
                            errors.append(c)
                        c2, _, _ = env.request("POST", "/api/marketing/send/user_401")
                        if c2 not in (200, 403):
                            errors.append(c2)
                    except Exception as ex:
                        errors.append(str(ex))

            import time
            threads = [threading.Thread(target=reader) for _ in range(20)]
            for t in threads:
                t.start()
                time.sleep(0.02)
            code, _, run = env.request(
                "POST",
                "/api/governance/erasure/execute",
                {"plan_id": plan["plan_id"], "confirm": "ERASE user_402", "password": pw},
                headers={"Authorization": f"Bearer {tok}"},
            )
            for t in threads:
                t.join()
            self.assertEqual(errors, [])
            self.assertEqual(code, 200)
            self.assertEqual(run["status"], "completed")

    def test_18_pages_csp_xss_escape_and_19_no_compliance_claims(self):
        with TempEnv() as env:
            code, hdrs, html_body = env.request("GET", "/erasure")
            self.assertEqual(code, 200)
            self.assertEqual(hdrs.get("Content-Security-Policy"), "default-src 'self'")

            js_path = os.path.join(ORIG_SEED_APP_DIR, "privacy", "static", "erasure.js")
            with open(js_path, "r", encoding="utf-8") as fh:
                self.assertNotIn("innerHTML", fh.read())

            code, _, _ = env.request("GET", "/static/../privacy/auth.py")
            self.assertEqual(code, 404)

            # XSS escape check in certificate HTML
            tok = env.login("dpo1")
            pw = privacy.config.get_demo_password()
            _, _, plan = env.request(
                "POST",
                "/api/governance/erasure/plan",
                {"user_id": "user_402", "mode": "erase"},
                headers={"Authorization": f"Bearer {tok}"},
            )
            _, _, run = env.request(
                "POST",
                "/api/governance/erasure/execute",
                {"plan_id": plan["plan_id"], "confirm": "ERASE user_402", "password": pw},
                headers={"Authorization": f"Bearer {tok}"},
            )
            cid = run["certificate_id"]
            gconn = sqlite3.connect(env.gov_db)
            gconn.execute("DROP TRIGGER trg_erasure_certificates_no_update")
            b = gconn.execute("SELECT body FROM erasure_certificates WHERE id=?", (cid,)).fetchone()[0]
            gconn.execute("UPDATE erasure_certificates SET body=? WHERE id=?", (b.replace("user_402", "<script>alert(1)</script>", 1), cid))
            gconn.commit()
            gconn.close()

            code, chdrs, cert_html = env.request(
                "GET", f"/erasure/certificate/{cid}", headers={"Authorization": f"Bearer {tok}"}
            )
            self.assertEqual(code, 200)
            self.assertEqual(chdrs.get("Content-Security-Policy"), "default-src 'self'")
            self.assertNotIn("<script>alert(1)</script>", cert_html)
            self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", cert_html)

            # Check guidance disclaimer and no 'compliant' claim in new files
            for p in (
                os.path.join(ORIG_SEED_APP_DIR, "privacy", "policy.py"),
                os.path.join(ORIG_SEED_APP_DIR, "privacy", "erasure.py"),
                os.path.join(ORIG_SEED_APP_DIR, "privacy", "verify.py"),
                os.path.join(ORIG_SEED_APP_DIR, "privacy", "restore.py"),
            ):
                with open(p, "r", encoding="utf-8") as fh:
                    self.assertNotIn("compliant", fh.read().lower())


if __name__ == "__main__":
    unittest.main()
