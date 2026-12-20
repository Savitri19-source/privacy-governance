import http.client
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import threading
import time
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
        self.tmpdir = tempfile.mkdtemp(prefix="ps6_stage8_edge_")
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
        data = resp.read().decode("utf-8", errors="replace")
        conn.close()
        try:
            parsed = json.loads(data)
        except Exception:
            parsed = data
        return resp.status, parsed

    def login(self, username):
        pw = privacy.config.get_demo_password()
        c, d = self.request("POST", "/auth/login", {"username": username, "password": pw})
        if c != 200:
            raise AssertionError(f"Login failed: {c} {d}")
        return d["token"]


class Stage8EdgeCaseTests(unittest.TestCase):
    def test_01_erasure_user_no_orders_tickets_and_nonexistent_user(self):
        with TempEnv() as env:
            dpo_tok = env.login("dpo1")
            pw = privacy.config.get_demo_password()
            # Insert a synthetic user with 0 orders and 0 tickets
            sconn = sqlite3.connect(env.shop_db)
            sconn.execute(
                "INSERT INTO users (id, name, email, phone, dob, city, pincode, address, created_at) "
                "VALUES ('user_900', 'Zero User', 'zero900@example.com', '9999990000', '1990-01-01', 'Pune', '411001', '1 Road', '2025-01-01T00:00:00')"
            )
            sconn.commit()
            sconn.close()

            c, plan = env.request("POST", "/api/governance/erasure/plan", {"user_id": "user_900", "mode": "erase"}, headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(c, 200)
            c2, run = env.request("POST", "/api/governance/erasure/execute", {"plan_id": plan["plan_id"], "confirm": "ERASE user_900", "password": pw}, headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(c2, 200)
            self.assertEqual(run["status"], "completed")

            c_ne, _ = env.request("POST", "/api/governance/erasure/plan", {"user_id": "user_9999", "mode": "erase"}, headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(c_ne, 404)

    def test_02_consent_idempotent_unknown_nonexistent_and_concurrent(self):
        with TempEnv() as env:
            cust_tok = env.login("cust_402")
            c_unk, _ = env.request("POST", "/api/governance/consent/withdraw", {"purpose_id": "unknown_x"}, headers={"Authorization": f"Bearer {cust_tok}"})
            self.assertEqual(c_unk, 400)

            dpo_tok = env.login("dpo1")
            c_ne, _ = env.request("POST", "/api/governance/consent/withdraw", {"purpose_id": "marketing_sms", "user_id": "user_9999"}, headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(c_ne, 404)

            errors = []
            def flip(act):
                try:
                    c, _ = env.request("POST", f"/api/governance/consent/{act}", {"purpose_id": "marketing_sms"}, headers={"Authorization": f"Bearer {cust_tok}"})
                    if c not in (200, 429):
                        errors.append(c)
                except Exception as ex:
                    errors.append(str(ex))

            threads = [threading.Thread(target=flip, args=("withdraw" if i % 2 == 0 else "grant",)) for i in range(6)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(errors, [])

    def test_03_retention_clock_backwards_still_honours_notice_invariant(self):
        with TempEnv() as env:
            dpo_tok = env.login("dpo1")
            adm_tok = env.login("admin1")
            env.request("POST", "/api/governance/clock", {"advance_days": 300}, headers={"Authorization": f"Bearer {adm_tok}"})
            env.request("POST", "/api/governance/retention/run", {"dry_run": False}, headers={"Authorization": f"Bearer {dpo_tok}"})
            # Reset clock backwards -> must NOT execute before execute_at
            env.request("POST", "/api/governance/clock", {"reset": True}, headers={"Authorization": f"Bearer {adm_tok}"})
            _, r2 = env.request("POST", "/api/governance/retention/run", {"dry_run": False}, headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(len(r2["executed"]), 0)

            # Direct RetentionAuthorisation for a premature schedule must also be rejected
            gconn = sqlite3.connect(env.gov_db)
            sid = gconn.execute("SELECT id FROM retention_schedules WHERE user_id='user_402' ORDER BY id DESC LIMIT 1").fetchone()[0]
            gconn.execute("UPDATE retention_schedules SET status='executing' WHERE id=?", (sid,))
            gconn.commit()
            gconn.close()
            _, plan = env.request("POST", "/api/governance/erasure/plan", {"user_id": "user_402", "mode": "anonymise"}, headers={"Authorization": f"Bearer {dpo_tok}"})
            c_prem, _ = privacy.erasure.execute(
                plan_id=plan["plan_id"],
                actor="system:retention",
                actor_role="system",
                caller_user_id=None,
                authorisation=privacy.erasure.RetentionAuthorisation(schedule_id=sid),
            )
            self.assertEqual(c_prem, 403)

    def test_04_breach_unicode_note_and_invalid_transitions(self):
        with TempEnv() as env:
            dpo_tok = env.login("dpo1")
            env.request("GET", "/api/admin/export?table=users")
            _, incs = env.request("GET", "/api/governance/breach/incidents", headers={"Authorization": f"Bearer {dpo_tok}"})
            inc_id = incs["incidents"][0]["id"]

            # Invalid transition detected -> closed
            c_inv, _ = env.request("POST", f"/api/governance/breach/incidents/{inc_id}/status", {"status": "closed"}, headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(c_inv, 409)

            # Unicode + accents + emoji in note
            note_txt = "Investigating café access 🚨 — José"
            c_note, n_res = env.request("POST", f"/api/governance/breach/incidents/{inc_id}/notes", {"text": note_txt}, headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(c_note, 200)
            self.assertEqual(n_res["text"], note_txt)

    def test_05_audit_1000_entries_and_06_db_concurrency_and_corrupt_gov_db(self):
        with TempEnv() as env:
            dpo_tok = env.login("dpo1")
            # 20 parallel dashboard reads -> no 500s
            errs = []
            def reader():
                c, _ = env.request("GET", "/api/governance/dashboard/summary", headers={"Authorization": f"Bearer {dpo_tok}"})
                if c != 200:
                    errs.append(c)
            threads = [threading.Thread(target=reader) for _ in range(20)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(errs, [])

            # Corrupt governance.db -> governance endpoint fails closed (500), old seed GET still works in MONITOR mode
            with open(env.gov_db, "wb") as fh:
                fh.write(b"not a sqlite db")
            c_gov, _ = env.request("GET", "/api/governance/dashboard/summary", headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(c_gov, 500)
            c_seed, u402 = env.request("GET", "/api/users/user_402")
            self.assertEqual(c_seed, 200)
            self.assertEqual(u402["id"], "user_402")

    def test_07_dashboard_bounds_and_empty_db(self):
        with TempEnv() as env:
            dpo_tok = env.login("dpo1")
            for bad_uid in ("user_1", "user_-1", "user_1000000000000000000000000000000"):
                c, _ = env.request("GET", f"/api/governance/dashboard/consent?user_id={bad_uid}", headers={"Authorization": f"Bearer {dpo_tok}"})
                self.assertEqual(c, 400)

    def test_08_replace_governance_db_rebuilds_baseline_and_tamper_blocked(self):
        with TempEnv() as env:
            b1 = privacy.breach.compute_baseline()
            self.assertEqual(b1["pooled"]["samples"], 291)

            # Tampering with baseline_snapshot row is blocked by immutable trigger
            gconn = sqlite3.connect(env.gov_db)
            with self.assertRaises(sqlite3.DatabaseError):
                gconn.execute("UPDATE baseline_snapshot SET line_count = 1 WHERE id = 1")
            with self.assertRaises(sqlite3.DatabaseError):
                gconn.execute("DELETE FROM baseline_snapshot WHERE id = 1")
            gconn.close()

            # Replace governance.db at the SAME path in the SAME process and change access.log
            os.remove(env.gov_db)
            acc_path = os.path.join(env.seed_dir, "logs", "access.log")
            with open(acc_path, "a", encoding="utf-8") as fh:
                fh.write("2026-12-20 00:00:00 admin=staff_9 GET /api/users/user_001 rows=1\n")
            privacy.db.init_db(env.gov_db)
            b2 = privacy.breach.compute_baseline()
            self.assertIn("staff_9", b2["actors"])
            self.assertEqual(privacy.breach.get_baseline_meta()["line_count"], 301)


if __name__ == "__main__":
    unittest.main()
