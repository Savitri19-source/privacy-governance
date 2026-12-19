import hashlib
import http.client
import json
import os
import re
import shutil
import sqlite3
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


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


class TempEnv:
    def __init__(self):
        self.tmpdir = tempfile.mkdtemp(prefix="ps6_stage6b_test_")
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

        # Mimic real app.py behaviour: write to logs/access.log inside seed_dir
        def temp_log(filename, line):
            with open(os.path.join(self.seed_dir, "logs", filename), "a", encoding="utf-8") as fh:
                fh.write(time.strftime("%Y-%m-%d %H:%M:%S ") + line + "\n")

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


class Stage6bBaselineAndCoverageTests(unittest.TestCase):
    def test_00a_baseline_not_contaminated_by_live_traffic(self):
        with TempEnv() as env:
            b_before = privacy.breach.compute_baseline()
            known_before = set(b_before["actors"].keys())
            self.assertNotIn("staff_9", known_before)
            self.assertNotIn("anonymous", known_before)

            os.environ["PRIVACY_DEMO_MODE"] = "1"
            adm_tok = env.login("admin1")
            c, _, _ = env.request("POST", "/api/governance/breach/simulate", headers={"Authorization": f"Bearer {adm_tok}"})
            self.assertEqual(c, 200)

            b_after = privacy.breach.compute_baseline()
            self.assertEqual(b_before, b_after)
            self.assertNotIn("staff_9", b_after["actors"])
            self.assertNotIn("anonymous", b_after["actors"])

    def test_00b_repeat_simulator_same_r3_decision(self):
        with TempEnv() as env:
            os.environ["PRIVACY_DEMO_MODE"] = "1"
            adm_tok = env.login("admin1")
            dpo_tok = env.login("dpo1")
            env.request("POST", "/api/governance/breach/simulate", headers={"Authorization": f"Bearer {adm_tok}"})
            _, _, incs1 = env.request("GET", "/api/governance/breach/incidents", headers={"Authorization": f"Bearer {dpo_tok}"})
            r3_1 = {
                i["actor_key"]: [e["detail"] for e in i["explanations"] if e["rule"] == "R3"]
                for i in incs1["incidents"]
            }

            # Run simulator again in a fresh time bucket -> R3 baseline & decision must match
            privacy.clock.advance_days(1, "admin1", "admin")
            env.request("POST", "/api/governance/breach/simulate", headers={"Authorization": f"Bearer {adm_tok}"})
            _, _, incs2 = env.request("GET", "/api/governance/breach/incidents", headers={"Authorization": f"Bearer {dpo_tok}"})
            r3_2_latest = {}
            for i in reversed(incs2["incidents"]):
                r3_2_latest[i["actor_key"]] = [e["detail"] for e in i["explanations"] if e["rule"] == "R3"]
            self.assertEqual(r3_1, r3_2_latest)

    def test_00c_reset_demo_restores_pristine_access_log(self):
        # Verify seed.py deterministically produces the exact committed logs/access.log
        tmp = tempfile.mkdtemp(prefix="ps6_seed_det_")
        try:
            sd = os.path.join(tmp, "seed_app")
            shutil.copytree(ORIG_SEED_APP_DIR, sd, ignore=shutil.ignore_patterns("governance.db", ".audit_key", "__pycache__"))
            subprocess.run([sys.executable, os.path.join(sd, "seed.py")], check=True, stdout=subprocess.DEVNULL)
            committed_log = os.path.join(ORIG_SEED_APP_DIR, "logs", "access.log")
            seeded_log = os.path.join(sd, "logs", "access.log")
            self.assertEqual(_sha256_file(committed_log), _sha256_file(seeded_log))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_01_rule_unit_empty_and_short_baseline_fallback(self):
        empty_base = {"actors": {}, "pooled": {"median": 0.0, "mad": 0.0, "samples": 0}}
        ev = {"id": 1, "ts": "2026-12-20T00:00:00Z", "actor_key": "staff_1", "actor_role": "staff", "path": "/api/users/user_001", "status": 200, "anonymous": 0}
        subs = [{"event_id": 1, "user_id": f"user_{i:03d}", "confidence": "confirmed"} for i in range(1, 16)]
        res = privacy.breach.evaluate_event_dict(ev, [ev], subs, empty_base)
        self.assertIn("R3", res["rules"])
        self.assertIn("pooled staff baseline fallback", res["explanations"][0]["detail"])

        short_base = {"actors": {"staff_1": {"median": 100.0, "mad": 0.0, "samples": 2}}, "pooled": {"median": 1.0, "mad": 0.0, "samples": 10}}
        res2 = privacy.breach.evaluate_event_dict(ev, [ev], subs, short_base)
        self.assertIn("R3", res2["rules"])
        self.assertIn("short history", res2["explanations"][0]["detail"])

    def test_02_tickets_export_oracle_and_03_new_window_new_incident(self):
        with TempEnv() as env:
            dpo_tok = env.login("dpo1")
            staff9_tok = env.login("staff_9")
            c, _, _ = env.request("GET", "/api/admin/export?table=tickets", headers={"Authorization": f"Bearer {staff9_tok}"})
            self.assertEqual(c, 200)

            sconn = sqlite3.connect(env.shop_db)
            oracle_uids = {r[0] for r in sconn.execute("SELECT DISTINCT user_id FROM tickets").fetchall()}
            sconn.close()

            _, _, incs = env.request("GET", "/api/governance/breach/incidents", headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(incs["total"], 1)
            self.assertEqual(incs["incidents"][0]["exposed_people_count"], len(oracle_uids))

            # New window -> new incident
            privacy.clock.advance_days(1, "admin1", "admin")
            c2, _, _ = env.request("GET", "/api/admin/export?table=tickets", headers={"Authorization": f"Bearer {staff9_tok}"})
            self.assertEqual(c2, 200)
            _, _, incs2 = env.request("GET", "/api/governance/breach/incidents", headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(incs2["total"], 2)

    def test_06_append_only_subjects_notes_and_07_audit_verify_tamper(self):
        with TempEnv() as env:
            dpo_tok = env.login("dpo1")
            env.request("GET", "/api/admin/export?table=users")
            _, _, incs = env.request("GET", "/api/governance/breach/incidents", headers={"Authorization": f"Bearer {dpo_tok}"})
            inc_id = incs["incidents"][0]["id"]
            env.request("POST", f"/api/governance/breach/incidents/{inc_id}/notes", {"text": "First note"}, headers={"Authorization": f"Bearer {dpo_tok}"})

            gconn = sqlite3.connect(env.gov_db)
            for tbl in ("access_event_subjects", "incident_notes", "baseline_snapshot"):
                with self.assertRaises(sqlite3.DatabaseError):
                    gconn.execute(f"DELETE FROM {tbl}")
                with self.assertRaises(sqlite3.DatabaseError):
                    gconn.execute(f"UPDATE {tbl} SET id = 999")
            gconn.close()

            _, _, av1 = env.request("GET", "/api/governance/audit/verify", headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertTrue(av1["valid"])

            gconn = sqlite3.connect(env.gov_db)
            gconn.execute("DROP TRIGGER trg_audit_no_update")
            gconn.execute("UPDATE audit_log SET payload = '{}' WHERE seq = 1")
            gconn.commit()
            gconn.close()
            _, _, av2 = env.request("GET", "/api/governance/audit/verify", headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertFalse(av2["valid"])

    def test_08_alerts_plain_labels_and_send_rbac_and_11_full_rbac_matrix(self):
        with TempEnv() as env:
            dpo_tok = env.login("dpo1")
            adm_tok = env.login("admin1")
            staff_tok = env.login("staff_1")
            cust_tok = env.login("cust_402")

            env.request("GET", "/api/admin/export?table=users")
            _, _, incs = env.request("GET", "/api/governance/breach/incidents", headers={"Authorization": f"Bearer {dpo_tok}"})
            inc_id = incs["incidents"][0]["id"]

            _, _, prev = env.request("GET", f"/api/governance/breach/incidents/{inc_id}/alerts/preview", headers={"Authorization": f"Bearer {dpo_tok}"})
            body0 = prev["alerts"][0]["body"]
            self.assertNotIn("ship_phone", body0)
            self.assertNotIn("compliant", body0.lower())
            self.assertIn("your phone number", body0)

            endpoints = [
                ("GET", "/api/governance/breach/incidents", None),
                ("GET", f"/api/governance/breach/incidents/{inc_id}", None),
                ("GET", f"/api/governance/breach/incidents/{inc_id}/exposure", None),
                ("POST", f"/api/governance/breach/incidents/{inc_id}/status", {"status": "confirmed"}),
                ("POST", f"/api/governance/breach/incidents/{inc_id}/notes", {"text": "note"}),
                ("GET", f"/api/governance/breach/incidents/{inc_id}/alerts/preview", None),
                ("POST", f"/api/governance/breach/incidents/{inc_id}/alerts/send", None),
                ("GET", f"/api/governance/breach/incidents/{inc_id}/report", None),
                ("POST", "/api/governance/breach/scan", None),
            ]
            for method, path, payload in endpoints:
                self.assertEqual(env.request(method, path, payload)[0], 401, f"anon {method} {path}")
                self.assertEqual(env.request(method, path, payload, headers={"Authorization": f"Bearer {staff_tok}"})[0], 403, f"staff {method} {path}")
                self.assertEqual(env.request(method, path, payload, headers={"Authorization": f"Bearer {cust_tok}"})[0], 403, f"cust {method} {path}")

            # DPO/Admin succeed on status + send
            self.assertEqual(env.request("POST", f"/api/governance/breach/incidents/{inc_id}/status", {"status": "confirmed"}, headers={"Authorization": f"Bearer {adm_tok}"})[0], 200)
            self.assertEqual(env.request("POST", f"/api/governance/breach/incidents/{inc_id}/alerts/send", headers={"Authorization": f"Bearer {dpo_tok}"})[0], 200)

    def test_12_wording_13_old_endpoints_golden_and_14_static_hygiene(self):
        with TempEnv() as env:
            # 13. Old endpoints byte-identical to golden JSON from oracle
            sconn = sqlite3.connect(env.shop_db)
            sconn.row_factory = sqlite3.Row
            oracle_u402 = dict(sconn.execute("SELECT * FROM users WHERE id='user_402'").fetchone())
            oracle_users = [dict(r) for r in sconn.execute("SELECT * FROM users").fetchall()]
            sconn.close()

            c1, _, resp_u402 = env.request("GET", "/api/users/user_402")
            self.assertEqual(c1, 200)
            self.assertEqual(json.dumps(resp_u402, indent=1), json.dumps(oracle_u402, indent=1))

            c2, _, resp_exp = env.request("GET", "/api/admin/export?table=users")
            self.assertEqual(c2, 200)
            self.assertEqual(json.dumps(resp_exp, indent=1), json.dumps(oracle_users, indent=1))

        # 12. Wording scan on all Stage 6 files
        for rel in (
            "privacy/breach.py",
            "privacy/breach_config.py",
            "privacy/simulate_runner.py",
            "privacy/static/breach.html",
            "privacy/static/breach.js",
        ):
            with open(os.path.join(ORIG_SEED_APP_DIR, rel), "r", encoding="utf-8") as fh:
                self.assertNotIn("compliant", fh.read().lower(), msg=f"Found 'compliant' in {rel}")

        # 14. Static-asset hygiene across all files in seed_app/privacy/static/
        static_dir = os.path.join(ORIG_SEED_APP_DIR, "privacy", "static")
        bad_patterns = [
            re.compile(r"style\s*=", re.IGNORECASE),
            re.compile(r"\bon[a-z]+\s*=", re.IGNORECASE),
            re.compile(r"<script[^>]*>[^<]+</script>", re.IGNORECASE),
            re.compile(r"\b(?:innerHTML|outerHTML|insertAdjacentHTML|eval\(|new Function)\b"),
            re.compile(r"https?://", re.IGNORECASE),
        ]
        for fname in sorted(os.listdir(static_dir)):
            fpath = os.path.join(static_dir, fname)
            if not os.path.isfile(fpath):
                continue
            with open(fpath, "r", encoding="utf-8") as fh:
                content = fh.read().replace("http://www.w3.org/2000/svg", "")
            for pat in bad_patterns:
                self.assertIsNone(pat.search(content), msg=f"Hygiene violation {pat.pattern} in {fname}")


if __name__ == "__main__":
    unittest.main()
