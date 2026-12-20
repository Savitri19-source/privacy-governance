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
        self.tmpdir = tempfile.mkdtemp(prefix="ps6_stage7_test_")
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
            with open(self.server_log, "a", encoding="utf-8") as fh:
                fh.write("2026-12-20 00:00:00 " + line + "\n")

        seed_app_module.log = temp_log
        privacy.scheduler.stop()
        privacy.auth.clear_rate_limits()
        privacy.discovery.clear_rate_limits()
        privacy.erasure.clear_rate_limits()
        privacy.consent.clear_rate_limits()
        privacy.retention.clear_rate_limits()
        privacy.init()
        from privacy import seed_consent
        seed_consent.seed_baseline()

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


class Stage7ReadOnlyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._ctx = TempEnv()
        cls.env = cls._ctx.__enter__()
        cls.dpo_tok = cls.env.login("dpo1")
        cls.adm_tok = cls.env.login("admin1")
        cls.staff_tok = cls.env.login("staff_1")
        cls.cust_tok = cls.env.login("cust_402")

    @classmethod
    def tearDownClass(cls):
        cls._ctx.__exit__(None, None, None)

    def test_01_summary_counts_match_oracle_sql(self):
        t0 = time.perf_counter()
        c, _, sum_data = self.env.request(
            "GET", "/api/governance/dashboard/summary", headers={"Authorization": f"Bearer {self.dpo_tok}"}
        )
        dt_ms = (time.perf_counter() - t0) * 1000.0
        print(f"[INFO] dashboard summary latency: {dt_ms:.1f} ms")
        self.assertEqual(c, 200)

        sconn = sqlite3.connect(self.env.shop_db)
        oracle_people = sconn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        sconn.close()
        self.assertEqual(sum_data["consent"]["total_people"], oracle_people)

        gconn = sqlite3.connect(self.env.gov_db)
        oracle_sms_granted = gconn.execute(
            "SELECT COUNT(*) FROM consent_current WHERE purpose_id='marketing_sms' AND status='granted'"
        ).fetchone()[0]
        oracle_plans = gconn.execute("SELECT COUNT(*) FROM erasure_plans").fetchone()[0]
        oracle_inc = gconn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
        gconn.close()

        sms_entry = next(p for p in sum_data["consent"]["purposes"] if p["purpose_id"] == "marketing_sms")
        self.assertEqual(sms_entry["granted"], oracle_sms_granted)
        self.assertEqual(sum_data["erasure"]["plans_total"], oracle_plans)
        self.assertEqual(sum(sum_data["incidents"]["by_status"].values()), oracle_inc)

    def test_06_no_pii_in_dashboard_endpoints(self):
        endpoints = [
            "/api/governance/dashboard/version",
            "/api/governance/dashboard/summary",
            "/api/governance/dashboard/consent?user_id=user_402",
            "/api/governance/dashboard/consent/purposes",
            "/api/governance/dashboard/erasures",
            "/api/governance/dashboard/timeline",
            "/api/governance/dashboard/audit",
            "/api/governance/dashboard/limitations",
            "/api/governance/dashboard/rationale",
        ]
        for ep in endpoints:
            c, _, data = self.env.request("GET", ep, headers={"Authorization": f"Bearer {self.dpo_tok}"})
            self.assertEqual(c, 200, ep)
            txt = json.dumps(data)
            self.assertNotIn("Ananya Kulkarni", txt)
            self.assertNotIn("ananya.kulkarni402@example.com", txt.lower())
            self.assertNotIn("12, 4th Cross, Hubballi", txt)
            self.assertNotIn("9999912402", re.sub(r"\D", "", txt))

        # Reject name/email/phone lookup
        c_bad, _, _ = self.env.request(
            "GET", "/api/governance/dashboard/consent?user_id=Ananya", headers={"Authorization": f"Bearer {self.dpo_tok}"}
        )
        self.assertEqual(c_bad, 400)

    def test_07_static_hygiene_all_files(self):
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

    def test_08_wording_no_compliance_claims(self):
        for rel in (
            "privacy/dashboard.py",
            "privacy/rationale.py",
            "privacy/static/dashboard.html",
            "privacy/static/dashboard.js",
            "privacy/static/nav.js",
        ):
            with open(os.path.join(ORIG_SEED_APP_DIR, rel), "r", encoding="utf-8") as fh:
                txt = fh.read().replace(privacy.guidance.DISCLAIMER, "")
            self.assertNotIn("compliant", txt.lower(), msg=f"Found 'compliant' in {rel}")
            self.assertNotIn("compliance score", txt.lower(), msg=f"Found 'compliance score' in {rel}")

    def test_09_rbac_matrix_and_customer_my_privacy(self):
        dpo_endpoints = [
            "/api/governance/dashboard/version",
            "/api/governance/dashboard/summary",
            "/api/governance/dashboard/consent?user_id=user_402",
            "/api/governance/dashboard/consent/purposes",
            "/api/governance/dashboard/erasures",
            "/api/governance/dashboard/timeline",
            "/api/governance/dashboard/audit",
            "/api/governance/dashboard/limitations",
            "/api/governance/dashboard/rationale",
        ]
        for ep in dpo_endpoints:
            self.assertEqual(self.env.request("GET", ep)[0], 401, f"anon {ep}")
            self.assertEqual(self.env.request("GET", ep, headers={"Authorization": f"Bearer {self.staff_tok}"})[0], 403, f"staff {ep}")
            self.assertEqual(self.env.request("GET", ep, headers={"Authorization": f"Bearer {self.cust_tok}"})[0], 403, f"cust {ep}")
            self.assertEqual(self.env.request("GET", ep, headers={"Authorization": f"Bearer {self.dpo_tok}"})[0], 200, f"dpo {ep}")
            self.assertEqual(self.env.request("GET", ep, headers={"Authorization": f"Bearer {self.adm_tok}"})[0], 200, f"admin {ep}")

        # my-privacy: customer only, rejects user_id param
        self.assertEqual(self.env.request("GET", "/api/governance/dashboard/my-privacy")[0], 401)
        self.assertEqual(self.env.request("GET", "/api/governance/dashboard/my-privacy", headers={"Authorization": f"Bearer {self.staff_tok}"})[0], 403)
        self.assertEqual(self.env.request("GET", "/api/governance/dashboard/my-privacy", headers={"Authorization": f"Bearer {self.dpo_tok}"})[0], 403)
        self.assertEqual(self.env.request("GET", "/api/governance/dashboard/my-privacy?user_id=user_401", headers={"Authorization": f"Bearer {self.cust_tok}"})[0], 400)
        c, _, mp = self.env.request("GET", "/api/governance/dashboard/my-privacy", headers={"Authorization": f"Bearer {self.cust_tok}"})
        self.assertEqual(c, 200)
        self.assertEqual(mp["user_id"], "user_402")

    def test_10_limitations_and_rationale_and_11_provenance_and_12_nav(self):
        _, _, lims = self.env.request("GET", "/api/governance/dashboard/limitations", headers={"Authorization": f"Bearer {self.dpo_tok}"})
        self.assertEqual(set(lims["groups"].keys()), {"consent", "erasure", "breach", "audit", "general"})
        self.assertTrue(all(len(v) > 0 for v in lims["groups"].values()))

        _, _, rat = self.env.request("GET", "/api/governance/dashboard/rationale", headers={"Authorization": f"Bearer {self.dpo_tok}"})
        self.assertGreaterEqual(len(rat["rationale"]), 12)
        for item in rat["rationale"]:
            self.assertEqual(set(item.keys()), {"area", "choice", "why", "alternative_rejected"})

        _, _, sum_d = self.env.request("GET", "/api/governance/dashboard/summary", headers={"Authorization": f"Bearer {self.dpo_tok}"})
        self.assertEqual(set(sum_d["provenance"].keys()), {"consent", "erasure", "retention", "incidents", "attention_items"})

        # Nav: every page includes nav.js, and nav.js puts /dashboard first
        for page in ("/dashboard", "/consent", "/lineage", "/erasure", "/retention", "/breach"):
            c, hdrs, body = self.env.request("GET", page)
            self.assertEqual(c, 200, page)
            self.assertEqual(hdrs.get("Content-Security-Policy"), "default-src 'self'")
            self.assertIn("/static/nav.js", body)
        with open(os.path.join(ORIG_SEED_APP_DIR, "privacy", "static", "nav.js"), "r", encoding="utf-8") as fh:
            nav_js = fh.read()
        self.assertLess(nav_js.index("/dashboard"), nav_js.index("/consent"))

    def test_13_dashboard_readonly_and_14_access_log_intact(self):
        shop_before = _sha256_file(self.env.shop_db)
        acc_path = os.path.join(self.env.seed_dir, "logs", "access.log")
        acc_before = _sha256_file(acc_path)
        gconn = sqlite3.connect(self.env.gov_db)
        snap_before = gconn.execute("SELECT sha256 FROM baseline_snapshot WHERE id=1").fetchone()[0]
        counts_before = {
            t: gconn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
            for t in ("audit_log", "consent_events", "erasure_runs", "retention_schedules", "incidents", "access_events")
        }
        gconn.close()

        for ep in (
            "/api/governance/dashboard/version",
            "/api/governance/dashboard/summary",
            "/api/governance/dashboard/timeline",
            "/api/governance/dashboard/audit",
            "/api/governance/dashboard/erasures",
        ):
            self.env.request("GET", ep, headers={"Authorization": f"Bearer {self.dpo_tok}"})

        self.assertEqual(_sha256_file(self.env.shop_db), shop_before)
        self.assertEqual(_sha256_file(acc_path), acc_before)
        gconn = sqlite3.connect(self.env.gov_db)
        self.assertEqual(gconn.execute("SELECT sha256 FROM baseline_snapshot WHERE id=1").fetchone()[0], snap_before)
        counts_after = {
            t: gconn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
            for t in ("audit_log", "consent_events", "erasure_runs", "retention_schedules", "incidents", "access_events")
        }
        gconn.close()
        self.assertEqual(counts_before, counts_after)


class Stage7MutableTests(unittest.TestCase):
    def test_02_live_updates_consent_erasure_and_breach(self):
        with TempEnv() as env:
            dpo_tok = env.login("dpo1")
            cust_tok = env.login("cust_402")
            adm_tok = env.login("admin1")

            _, _, v0 = env.request("GET", "/api/governance/dashboard/version", headers={"Authorization": f"Bearer {dpo_tok}"})
            _, _, s0 = env.request("GET", "/api/governance/dashboard/summary", headers={"Authorization": f"Bearer {dpo_tok}"})
            g0 = next(p for p in s0["consent"]["purposes"] if p["purpose_id"] == "marketing_sms")["granted"]

            # Withdraw marketing_sms -> version changes, granted drops by 1, timeline shows it
            env.request("POST", "/api/governance/consent/withdraw", {"purpose_id": "marketing_sms"}, headers={"Authorization": f"Bearer {cust_tok}"})
            _, _, v1 = env.request("GET", "/api/governance/dashboard/version", headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertNotEqual(v0["consent"], v1["consent"])
            _, _, s1 = env.request("GET", "/api/governance/dashboard/summary", headers={"Authorization": f"Bearer {dpo_tok}"})
            g1 = next(p for p in s1["consent"]["purposes"] if p["purpose_id"] == "marketing_sms")["granted"]
            self.assertEqual(g1, g0 - 1)

            t0 = time.perf_counter()
            _, _, tl = env.request("GET", "/api/governance/dashboard/timeline?limit=5", headers={"Authorization": f"Bearer {dpo_tok}"})
            print(f"[INFO] dashboard timeline latency: {(time.perf_counter() - t0) * 1000.0:.1f} ms")
            self.assertTrue(any(it["type"] == "consent" and it["subject_ref"] == "user_402" for it in tl["items"]))

            # Re-grant -> changes again
            env.request("POST", "/api/governance/consent/grant", {"purpose_id": "marketing_sms"}, headers={"Authorization": f"Bearer {cust_tok}"})
            _, _, v2 = env.request("GET", "/api/governance/dashboard/version", headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertNotEqual(v1["consent"], v2["consent"])

            # Execute erasure -> erasure history gains row
            pw = privacy.config.get_demo_password()
            _, _, plan = env.request("POST", "/api/governance/erasure/plan", {"user_id": "user_402", "mode": "erase"}, headers={"Authorization": f"Bearer {dpo_tok}"})
            env.request("POST", "/api/governance/erasure/execute", {"plan_id": plan["plan_id"], "confirm": "ERASE user_402", "password": pw}, headers={"Authorization": f"Bearer {dpo_tok}"})
            _, _, ers = env.request("GET", "/api/governance/dashboard/erasures", headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(ers["total"], 1)

            # Run attack simulator -> incident count rises
            os.environ["PRIVACY_DEMO_MODE"] = "1"
            env.request("POST", "/api/governance/breach/simulate", headers={"Authorization": f"Bearer {adm_tok}"})
            _, _, s2 = env.request("GET", "/api/governance/dashboard/summary", headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertGreaterEqual(sum(s2["incidents"]["by_status"].values()), 1)

    def test_03_timeline_cursor_pagination_and_filters_and_04_invariant_and_05_audit_tamper(self):
        with TempEnv() as env:
            dpo_tok = env.login("dpo1")
            # Insert identical-timestamp consent events to test deterministic keyset cursor
            for i in range(1, 15):
                privacy.consent.record_change(f"user_{i:03d}", "marketing_email", "grant", "dpo1", "customer", "api", bypass_rate_limit=True)

            seen = []
            cursor = None
            while True:
                url = "/api/governance/dashboard/timeline?limit=5&type=consent"
                if cursor:
                    url += f"&before={cursor}"
                c, _, page = env.request("GET", url, headers={"Authorization": f"Bearer {dpo_tok}"})
                self.assertEqual(c, 200)
                for it in page["items"]:
                    seen.append((it["source"], it["source_id"]))
                if not page["has_more"]:
                    break
                cursor = page["next_cursor"]

            self.assertEqual(len(seen), len(set(seen)), "Duplicate items in keyset pagination")
            self.assertEqual(env.request("GET", "/api/governance/dashboard/timeline?before=not_valid_base64", headers={"Authorization": f"Bearer {dpo_tok}"})[0], 400)

            # 04. Retention invariant violation count = 0 on valid data, 1 when corrupted
            _, _, s0 = env.request("GET", "/api/governance/dashboard/summary", headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(s0["retention"]["invariant_violations"], 0)
            gconn = sqlite3.connect(env.gov_db)
            gconn.execute(
                """
                INSERT INTO retention_schedules
                    (user_id, policy_id, mode, notice_days, last_activity_at, expires_at,
                     notice_sent_at, execute_at, status, contact_masked, created_at, updated_at)
                VALUES ('user_402', 1, 'anonymise', 7, '2026-01-01T00:00:00Z', '2026-07-01T00:00:00Z',
                        '2026-06-30T00:00:00Z', '2026-07-01T00:00:00Z', 'executed', '{}', '2026-06-30T00:00:00Z', '2026-06-30T00:00:00Z')
                """
            )
            gconn.commit()
            gconn.close()
            _, _, s1 = env.request("GET", "/api/governance/dashboard/summary", headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(s1["retention"]["invariant_violations"], 1)

            # 05. Audit panel valid -> tamper -> invalid with first_break
            _, _, au1 = env.request("GET", "/api/governance/dashboard/audit", headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertTrue(au1["valid"])
            gconn = sqlite3.connect(env.gov_db)
            gconn.execute("DROP TRIGGER trg_audit_no_update")
            gconn.execute("UPDATE audit_log SET payload = '{}' WHERE seq = 2")
            gconn.commit()
            gconn.close()
            _, _, au2 = env.request("GET", "/api/governance/dashboard/audit", headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertFalse(au2["valid"])
            self.assertEqual(au2["first_break"], 2)


if __name__ == "__main__":
    unittest.main()
