import http.client
import json
import os
import re
import shutil
import sqlite3
import statistics
import subprocess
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


class TempEnv:
    def __init__(self):
        self.tmpdir = tempfile.mkdtemp(prefix="ps6_stage6_test_")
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

        def temp_log(filename, line):
            with open(os.path.join(self.seed_dir, "logs", filename), "a", encoding="utf-8") as fh:
                fh.write("2026-12-20 00:00:00 " + line + "\n")

        seed_app_module.log = temp_log
        privacy.scheduler.stop()
        privacy.auth.clear_rate_limits()
        privacy.discovery.clear_rate_limits()
        privacy.erasure.clear_rate_limits()
        privacy.consent.clear_rate_limits()
        privacy.retention.clear_rate_limits()
        privacy.init()

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), seed_app_module.H)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        privacy.scheduler.stop()
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
        seed_app_module.DB = self._orig_db
        seed_app_module.log = self._orig_log
        for var in (
            "PG_SEED_APP_DIR",
            "PG_SHOP_DB",
            "PG_GOVERNANCE_DB",
            "PG_AUDIT_KEY_PATH",
            "PG_APP_LOG",
            "PG_SCHEDULER",
            "PRIVACY_DEMO_MODE",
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


class Stage6BreachTests(unittest.TestCase):
    def test_01_rule_unit_thresholds_mad_zero_and_unknown_actor(self):
        base = {"actors": {"staff_1": {"median": 2.0, "mad": 0.0, "samples": 5}}, "pooled": {"median": 2.0, "mad": 0.0, "samples": 5}}
        # Threshold - 1 does not fire R1 (49 subjects)
        ev49 = {"id": 1, "ts": "2026-12-20T00:00:00Z", "actor_key": "dpo1", "actor_role": "dpo", "path": "/api/admin/export", "status": 200, "anonymous": 0}
        subs49 = [{"event_id": 1, "user_id": f"user_{i:03d}", "confidence": "confirmed"} for i in range(1, 50)]
        res49 = privacy.breach.evaluate_event_dict(ev49, [ev49], subs49, base)
        self.assertIn("R3", res49["rules"])
        self.assertNotIn("R1", res49["rules"])

        # Threshold 50 fires R1
        subs50 = subs49 + [{"event_id": 1, "user_id": "user_050", "confidence": "confirmed"}]
        res50 = privacy.breach.evaluate_event_dict(ev49, [ev49], subs50, base)
        self.assertIn("R1", res50["rules"])

        # Unknown actor with MAD == 0 uses pooled fallback and notes unknown actor
        ev_unk = {"id": 2, "ts": "2026-12-20T00:00:00Z", "actor_key": "staff_9", "actor_role": "staff", "path": "/api/users/user_001", "status": 200, "anonymous": 0}
        subs15 = [{"event_id": 2, "user_id": f"user_{i:03d}", "confidence": "confirmed"} for i in range(1, 16)]
        res_unk = privacy.breach.evaluate_event_dict(ev_unk, [ev_unk], subs15, base)
        self.assertIn("R3", res_unk["rules"])
        self.assertIn("unknown actor", res_unk["explanations"][0]["detail"])

        # Enumeration threshold - 1 (29) vs 30
        evs29 = [{"id": i, "ts": "2026-12-20T00:00:00Z", "actor_key": "staff_1", "actor_role": "staff", "path": f"/api/users/user_{i:03d}", "status": 404, "anonymous": 0} for i in range(1, 30)]
        self.assertIsNone(privacy.breach.evaluate_event_dict(evs29[-1], evs29, [], base))
        evs30 = evs29 + [{"id": 30, "ts": "2026-12-20T00:00:00Z", "actor_key": "staff_1", "actor_role": "staff", "path": "/api/users/user_030", "status": 404, "anonymous": 0}]
        res30 = privacy.breach.evaluate_event_dict(evs30[-1], evs30, [], base)
        self.assertEqual(res30["rules"], ["R4"])

    def test_02_http_integration_normal_anonymous_exports_and_enumeration(self):
        with TempEnv() as env:
            dpo_tok = env.login("dpo1")
            staff1_tok = env.login("staff_1")
            staff9_tok = env.login("staff_9")
            staff2_tok = env.login("staff_2")

            # (a) Normal reads by staff_1 -> no incident
            for uid in ("user_001", "user_002", "user_003"):
                c, _, _ = env.request("GET", f"/api/users/{uid}", headers={"Authorization": f"Bearer {staff1_tok}"})
                self.assertEqual(c, 200)
            _, _, incs = env.request("GET", "/api/governance/breach/incidents", headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(incs["total"], 0)

            # (b) Single anonymous GET /api/users/user_402 -> anonymous event, no incident
            c, _, u402 = env.request("GET", "/api/users/user_402")
            self.assertEqual(c, 200)
            self.assertEqual(u402["id"], "user_402")
            _, _, incs = env.request("GET", "/api/governance/breach/incidents", headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(incs["total"], 0)

            # (c) Anonymous export table=users -> incident with all 500 users and exact columns
            t0 = time.perf_counter()
            c, _, exp_users = env.request("GET", "/api/admin/export?table=users")
            dt_ms = (time.perf_counter() - t0) * 1000.0
            print(f"[INFO] 500-row instrumented export latency: {dt_ms:.1f} ms")
            self.assertEqual(c, 200)
            self.assertEqual(len(exp_users), 500)

            _, _, incs = env.request("GET", "/api/governance/breach/incidents", headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(incs["total"], 1)
            inc = incs["incidents"][0]
            self.assertIn(inc["severity"], ("high", "critical"))
            self.assertEqual(inc["exposed_people_count"], 500)

            sconn = sqlite3.connect(env.shop_db)
            oracle_cols = sorted(r[1] for r in sconn.execute("PRAGMA table_info(users)").fetchall())
            oracle_orders_uids = {r[0] for r in sconn.execute("SELECT DISTINCT user_id FROM orders").fetchall()}
            sconn.close()
            _, _, exp_detail = env.request("GET", f"/api/governance/breach/incidents/{inc['id']}/exposure", headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(exp_detail["exposed"][0]["fields"], oracle_cols)

            # (d) staff_9 export orders -> exposed people == distinct user_id in orders
            c, _, _ = env.request("GET", "/api/admin/export?table=orders", headers={"Authorization": f"Bearer {staff9_tok}"})
            self.assertEqual(c, 200)
            _, _, incs = env.request("GET", "/api/governance/breach/incidents", headers={"Authorization": f"Bearer {dpo_tok}"})
            inc_orders = incs["incidents"][0]
            self.assertEqual(inc_orders["exposed_people_count"], len(oracle_orders_uids))

            # (e) Enumeration by staff_2 -> fires R4
            for i in range(1, 32):
                env.request("GET", f"/api/users/user_{i:03d}", headers={"Authorization": f"Bearer {staff2_tok}"})
            _, _, incs = env.request("GET", "/api/governance/breach/incidents", headers={"Authorization": f"Bearer {dpo_tok}"})
            staff2_incs = [x for x in incs["incidents"] if x["actor_key"] == "staff_2"]
            self.assertEqual(len(staff2_incs), 1)
            self.assertIn("R4", staff2_incs[0]["rules"])

            # (f) empty user lookup / 404 / invalid table expose nobody
            c_empty, _, empty_u = env.request("GET", "/api/users/user_999999")
            self.assertEqual(c_empty, 200)
            self.assertEqual(empty_u, {})
            c400, _, _ = env.request("GET", "/api/admin/export?table=bad")
            self.assertEqual(c400, 400)
            gconn = sqlite3.connect(env.gov_db)
            bad_subs = gconn.execute(
                "SELECT COUNT(*) FROM access_event_subjects s JOIN access_events e ON e.id = s.event_id WHERE e.status >= 400 OR e.rows_returned = 0"
            ).fetchone()[0]
            gconn.close()
            self.assertEqual(bad_subs, 0)

    def test_03_idempotency_failsafe_and_privacy_of_logs(self):
        with TempEnv() as env:
            dpo_tok = env.login("dpo1")
            env.request("GET", "/api/admin/export?table=users")
            env.request("GET", "/api/admin/export?table=users")
            _, _, incs = env.request("GET", "/api/governance/breach/incidents", headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(incs["total"], 1)

            c, _, _ = env.request("POST", "/api/governance/breach/scan", headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(c, 200)
            _, _, incs2 = env.request("GET", "/api/governance/breach/incidents", headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(incs2["total"], 1)

            # Fail-safe instrumentation
            orig_extract = privacy.breach._extract_subjects
            def boom(*a, **kw):
                raise RuntimeError("injected_boom")
            privacy.breach._extract_subjects = boom
            try:
                c, _, u402 = env.request("GET", "/api/users/user_402")
                self.assertEqual(c, 200)
                self.assertEqual(u402["id"], "user_402")
            finally:
                privacy.breach._extract_subjects = orig_extract

            # No raw PII of user_402 in governance.db access/incident/audit tables
            gconn = sqlite3.connect(env.gov_db)
            dump = "\n".join(
                " ".join(str(x) for x in row)
                for t in ("access_events", "access_event_subjects", "incidents", "incident_notes", "audit_log")
                for row in gconn.execute(f"SELECT * FROM {t}").fetchall()
            )
            self.assertTrue(gconn.execute("SELECT 1 FROM audit_log WHERE event_type='instrumentation_error'").fetchone())
            gconn.close()
            self.assertNotIn("Ananya Kulkarni", dump)
            self.assertNotIn("ananya.kulkarni402@example.com", dump.lower())
            self.assertNotIn("12, 4th Cross, Hubballi", dump)
            self.assertNotIn("9999912402", re.sub(r"\D", "", dump))

    def test_04_append_only_evidence_tamper_alerts_erasure_and_report(self):
        with TempEnv() as env:
            dpo_tok = env.login("dpo1")
            cust_tok = env.login("cust_402")
            adm_tok = env.login("admin1")

            env.request("GET", "/api/admin/export?table=users")
            _, _, incs = env.request("GET", "/api/governance/breach/incidents", headers={"Authorization": f"Bearer {dpo_tok}"})
            inc_id = incs["incidents"][0]["id"]

            # Append-only triggers
            gconn = sqlite3.connect(env.gov_db)
            with self.assertRaises(sqlite3.DatabaseError):
                gconn.execute("DELETE FROM access_events")
            with self.assertRaises(sqlite3.DatabaseError):
                gconn.execute("UPDATE access_events SET status = 500")
            gconn.close()

            # Send alerts requires confirmed status
            c_unconf, _, _ = env.request("POST", f"/api/governance/breach/incidents/{inc_id}/alerts/send", headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(c_unconf, 409)

            env.request("POST", f"/api/governance/breach/incidents/{inc_id}/status", {"status": "confirmed"}, headers={"Authorization": f"Bearer {dpo_tok}"})
            env.request("POST", f"/api/governance/breach/incidents/{inc_id}/notes", {"text": "Containment started"}, headers={"Authorization": f"Bearer {dpo_tok}"})

            _, _, prev = env.request("GET", f"/api/governance/breach/incidents/{inc_id}/alerts/preview", headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(prev["count"], 500)
            self.assertIn("SIMULATED", prev["alerts"][0]["body"])
            self.assertIn("your phone number", prev["alerts"][0]["body"])

            c_send, _, d_send = env.request("POST", f"/api/governance/breach/incidents/{inc_id}/alerts/send", headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(c_send, 200)
            self.assertEqual(d_send["queued"], 500)
            # Idempotent send
            _, _, d_send2 = env.request("POST", f"/api/governance/breach/incidents/{inc_id}/alerts/send", headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(d_send2["queued"], 0)

            # Customer my-alerts isolation
            _, _, my_a = env.request("GET", "/api/governance/breach/my-alerts", headers={"Authorization": f"Bearer {cust_tok}"})
            self.assertEqual(my_a["count"], 1)
            self.assertEqual(my_a["alerts"][0]["user_id"], "user_402")

            # Report schema validation
            _, _, rep = env.request("GET", f"/api/governance/breach/incidents/{inc_id}/report", headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(privacy.breach.validate_report_schema(rep), [])

            # Erasure interplay: erase user_402, incident stays intact, preview shows erased-subject text
            pw = privacy.config.get_demo_password()
            _, _, plan = env.request("POST", "/api/governance/erasure/plan", {"user_id": "user_402", "mode": "erase"}, headers={"Authorization": f"Bearer {dpo_tok}"})
            env.request("POST", "/api/governance/erasure/execute", {"plan_id": plan["plan_id"], "confirm": "ERASE user_402", "password": pw}, headers={"Authorization": f"Bearer {dpo_tok}"})
            _, _, prev_after = env.request("GET", f"/api/governance/breach/incidents/{inc_id}/alerts/preview", headers={"Authorization": f"Bearer {dpo_tok}"})
            a402 = next(a for a in prev_after["alerts"] if a["user_id"] == "user_402")
            self.assertTrue(a402["erased"])
            self.assertIn("erased subject", a402["to_masked"])

            # Evidence tamper check
            gconn = sqlite3.connect(env.gov_db)
            gconn.execute("DROP TRIGGER trg_access_events_no_update")
            gconn.execute("UPDATE access_events SET rows_returned = 1 WHERE id = 1")
            gconn.commit()
            gconn.close()
            _, _, inc_det = env.request("GET", f"/api/governance/breach/incidents/{inc_id}", headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertFalse(inc_det["evidence_intact"])

    def test_05_rbac_pages_simulator_and_no_compliance_claims(self):
        with TempEnv() as env:
            staff_tok = env.login("staff_1")
            cust_tok = env.login("cust_402")
            adm_tok = env.login("admin1")

            self.assertEqual(env.request("GET", "/api/governance/breach/incidents")[0], 401)
            self.assertEqual(env.request("GET", "/api/governance/breach/incidents", headers={"Authorization": f"Bearer {staff_tok}"})[0], 403)
            self.assertEqual(env.request("GET", "/api/governance/breach/incidents", headers={"Authorization": f"Bearer {cust_tok}"})[0], 403)

            c_page, hdrs, _ = env.request("GET", "/breach")
            self.assertEqual(c_page, 200)
            self.assertEqual(hdrs.get("Content-Security-Policy"), "default-src 'self'")

            with open(os.path.join(ORIG_SEED_APP_DIR, "privacy", "static", "breach.js"), "r", encoding="utf-8") as fh:
                self.assertNotIn("innerHTML", fh.read())

            for fn in ("breach.py", "breach_config.py", "simulate_runner.py"):
                with open(os.path.join(ORIG_SEED_APP_DIR, "privacy", fn), "r", encoding="utf-8") as fh:
                    self.assertNotIn("compliant", fh.read().lower())

            # Simulator gated by PRIVACY_DEMO_MODE=1
            self.assertEqual(env.request("POST", "/api/governance/breach/simulate", headers={"Authorization": f"Bearer {adm_tok}"})[0], 403)
            os.environ["PRIVACY_DEMO_MODE"] = "1"
            c_sim, _, sim_res = env.request("POST", "/api/governance/breach/simulate", headers={"Authorization": f"Bearer {adm_tok}"})
            self.assertEqual(c_sim, 200)
            self.assertTrue(sim_res["simulated"])


if __name__ == "__main__":
    unittest.main()
