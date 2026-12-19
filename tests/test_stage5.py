from datetime import datetime, timedelta, timezone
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


def _snapshot_hashes(seed_dir, gov_db):
    out = {"governance.db": _sha256_file(gov_db)}
    p = os.path.join(seed_dir, "shop.db")
    if os.path.exists(p):
        out["shop.db"] = _sha256_file(p)
    for folder in ("data", "logs"):
        root = os.path.join(seed_dir, folder)
        for dp, _, fns in os.walk(root):
            for fn in sorted(fns):
                fp = os.path.join(dp, fn)
                rel = os.path.relpath(fp, seed_dir).replace("\\", "/")
                out[rel] = _sha256_file(fp)
    return out


def _parse_iso(ts):
    if ts.endswith("Z"):
        ts = ts[:-1] + "+00:00"
    dt = datetime.fromisoformat(ts)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


class TempEnv:
    def __init__(self, start_server=True, scheduler_enabled="0", scheduler_interval="30"):
        self.tmpdir = tempfile.mkdtemp(prefix="ps6_stage5_test_")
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
        self.scheduler_enabled = scheduler_enabled
        self.scheduler_interval = scheduler_interval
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
        os.environ["PG_SCHEDULER"] = self.scheduler_enabled
        os.environ["PG_SCHEDULER_INTERVAL"] = self.scheduler_interval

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
        privacy.scheduler.stop()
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
            "PG_SCHEDULER",
            "PG_SCHEDULER_INTERVAL",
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


def _oracle_last_activity(shop_db, user_id):
    conn = sqlite3.connect(shop_db)
    u = conn.execute("SELECT created_at FROM users WHERE id = ?", (user_id,)).fetchone()[0]
    o = conn.execute("SELECT MAX(created_at) FROM orders WHERE user_id = ?", (user_id,)).fetchone()[0] or ""
    t = conn.execute("SELECT MAX(created_at) FROM tickets WHERE user_id = ?", (user_id,)).fetchone()[0] or ""
    conn.close()
    return _parse_iso(max(u, o, t))


def _set_clock_offset(seconds):
    conn = privacy.db.get_connection()
    conn.execute("BEGIN IMMEDIATE")
    privacy.db.set_setting(conn, "clock_offset_seconds", str(seconds), privacy.clock.real_now_iso())
    conn.commit()
    conn.close()


class Stage5RetentionTests(unittest.TestCase):
    def test_01_oracle_last_activity_and_03_nothing_early(self):
        with TempEnv() as env:
            tok = env.login("dpo1")
            rng = random.Random(402)
            sample = ["user_402"] + [f"user_{i:03d}" for i in rng.sample(range(1, 501), 20)]
            for uid in sample:
                code, _, prev = env.request(
                    "GET",
                    f"/api/governance/retention/preview?user_id={uid}",
                    headers={"Authorization": f"Bearer {tok}"},
                )
                self.assertEqual(code, 200)
                oracle_last = _oracle_last_activity(env.shop_db, uid)
                self.assertEqual(_parse_iso(prev["last_activity_at"]), oracle_last)
                self.assertEqual(_parse_iso(prev["expires_at"]), oracle_last + timedelta(days=180))

            # At real clock, no one is in notice window for default pilot policy
            code, _, run = env.request(
                "POST",
                "/api/governance/retention/run",
                {"dry_run": False},
                headers={"Authorization": f"Bearer {tok}"},
            )
            self.assertEqual(code, 200)
            self.assertEqual(len(run["created"]), 0)

    def test_02_policy_append_only_validation_and_impact_ack(self):
        with TempEnv() as env:
            dpo_tok = env.login("dpo1")
            staff_tok = env.login("staff_1")
            cust_tok = env.login("cust_402")

            for tok in (staff_tok, cust_tok):
                c, _, _ = env.request("GET", "/api/governance/retention/policy", headers={"Authorization": f"Bearer {tok}"})
                self.assertEqual(c, 403)

            gconn = sqlite3.connect(env.gov_db)
            with self.assertRaises(sqlite3.DatabaseError):
                gconn.execute("UPDATE retention_policies SET inactivity_days = 10")
            with self.assertRaises(sqlite3.DatabaseError):
                gconn.execute("DELETE FROM retention_policies")
            gconn.close()

            bad_bodies = [
                {"inactivity_days": 0, "notice_days": 7, "action_mode": "anonymise", "scope": {"type": "all"}, "max_per_tick": 5, "enabled": True, "ack_impact": 0},
                {"inactivity_days": 4000, "notice_days": 7, "action_mode": "anonymise", "scope": {"type": "all"}, "max_per_tick": 5, "enabled": True, "ack_impact": 0},
                {"inactivity_days": 180, "notice_days": 0, "action_mode": "anonymise", "scope": {"type": "all"}, "max_per_tick": 5, "enabled": True, "ack_impact": 0},
                {"inactivity_days": 180, "notice_days": 91, "action_mode": "anonymise", "scope": {"type": "all"}, "max_per_tick": 5, "enabled": True, "ack_impact": 0},
                {"inactivity_days": 180, "notice_days": 7, "action_mode": "anonymise", "scope": {"type": "users", "user_ids": ["user_999"]}, "max_per_tick": 5, "enabled": True, "ack_impact": 0},
                {"inactivity_days": 180, "notice_days": 7, "action_mode": "anonymise", "scope": {"type": "users", "user_ids": [f"user_{i:03d}" for i in range(1, 52)]}, "max_per_tick": 5, "enabled": True, "ack_impact": 0},
            ]
            for b in bad_bodies:
                c, _, _ = env.request("POST", "/api/governance/retention/policy", b, headers={"Authorization": f"Bearer {dpo_tok}"})
                self.assertEqual(c, 400)

            # Impact ack mismatch -> 409; matching -> 200
            c, _, resp = env.request(
                "POST",
                "/api/governance/retention/policy",
                {"inactivity_days": 1, "notice_days": 7, "action_mode": "anonymise", "scope": {"type": "users", "user_ids": ["user_402"]}, "max_per_tick": 5, "enabled": True, "ack_impact": 999},
                headers={"Authorization": f"Bearer {dpo_tok}"},
            )
            self.assertEqual(c, 409)
            impact = resp["impact"]
            c2, _, resp2 = env.request(
                "POST",
                "/api/governance/retention/policy",
                {"inactivity_days": 1, "notice_days": 7, "action_mode": "anonymise", "scope": {"type": "users", "user_ids": ["user_402"]}, "max_per_tick": 5, "enabled": True, "ack_impact": impact},
                headers={"Authorization": f"Bearer {dpo_tok}"},
            )
            self.assertEqual(c2, 200)
            self.assertEqual(resp2["current"]["version"], 2)

    def test_04_notice_before_erasure_invariant_and_05_real_data_change(self):
        with TempEnv() as env:
            dpo_tok = env.login("dpo1")
            adm_tok = env.login("admin1")

            _, _, prev = env.request(
                "GET",
                "/api/governance/retention/preview?user_id=user_402",
                headers={"Authorization": f"Bearer {dpo_tok}"},
            )
            adv = prev["advance_days_needed"]
            env.request("POST", "/api/governance/clock", {"advance_days": adv}, headers={"Authorization": f"Bearer {adm_tok}"})

            # Tick 1: creates schedule + notices, NO erasure
            _, _, r1 = env.request("POST", "/api/governance/retention/run", {"dry_run": False}, headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(len(r1["created"]), 1)
            self.assertEqual(len(r1["executed"]), 0)
            sid = r1["created"][0]["schedule_id"]

            # Tick 2 immediately: no duplicate schedule/notice, no erasure
            _, _, r2 = env.request("POST", "/api/governance/retention/run", {"dry_run": False}, headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(len(r2["created"]), 0)
            self.assertEqual(len(r2["executed"]), 0)

            # Advance notice_days - 2 (still before execute_at) -> no erasure
            env.request("POST", "/api/governance/clock", {"advance_days": 5}, headers={"Authorization": f"Bearer {adm_tok}"})
            _, _, r3 = env.request("POST", "/api/governance/retention/run", {"dry_run": False}, headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(len(r3["executed"]), 0)

            # Advance past execute_at -> executes
            env.request("POST", "/api/governance/clock", {"advance_days": 3}, headers={"Authorization": f"Bearer {adm_tok}"})
            _, _, r4 = env.request("POST", "/api/governance/retention/run", {"dry_run": False}, headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(len(r4["executed"]), 1)
            cert_id = r4["executed"][0]["certificate_id"]

            _, _, sched = env.request("GET", f"/api/governance/retention/schedules/{sid}", headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(sched["status"], "executed")
            exp_exec = max(_parse_iso(sched["expires_at"]), _parse_iso(sched["notice_sent_at"]) + timedelta(days=7))
            self.assertEqual(_parse_iso(sched["execute_at"]), exp_exec)

            # Verify real data & certificate
            conn = sqlite3.connect(env.shop_db)
            conn.row_factory = sqlite3.Row
            self.assertEqual(conn.execute("PRAGMA foreign_key_check").fetchall(), [])
            self.assertEqual(conn.execute("SELECT name FROM users WHERE id='user_402'").fetchone()["name"], "Erased user")
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM orders").fetchone()[0], 1037)
            conn.close()

            _, _, cert = env.request("GET", f"/api/governance/erasure/certificates/{cert_id}", headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(cert["body"]["trigger"], "retention")
            self.assertEqual(cert["body"]["requested_by"], "system:retention")
            self.assertTrue(cert["body"]["simulated_clock"])
            self.assertTrue(cert["body"]["verification"]["passed"])

            c_sms, _, d_sms = env.request("POST", "/api/marketing/send/user_402")
            self.assertEqual(c_sms, 403)
            self.assertEqual(d_sms["status"], "erased")

        # Separate test: 3000-day jump in ONE go -> first run only notifies, second after 7 days executes
        with TempEnv() as env2:
            dpo_tok = env2.login("dpo1")
            adm_tok = env2.login("admin1")
            env2.request("POST", "/api/governance/clock", {"advance_days": 3000}, headers={"Authorization": f"Bearer {adm_tok}"})
            _, _, r1 = env2.request("POST", "/api/governance/retention/run", {"dry_run": False}, headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(len(r1["created"]), 1)
            self.assertEqual(len(r1["executed"]), 0)
            env2.request("POST", "/api/governance/clock", {"advance_days": 8}, headers={"Authorization": f"Bearer {adm_tok}"})
            _, _, r2 = env2.request("POST", "/api/governance/retention/run", {"dry_run": False}, headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(len(r2["executed"]), 1)

    def test_06_activity_resumed_and_07_keep_my_account(self):
        with TempEnv() as env:
            dpo_tok = env.login("dpo1")
            adm_tok = env.login("admin1")
            cust_tok = env.login("cust_402")

            env.request("POST", "/api/governance/clock", {"advance_days": 300}, headers={"Authorization": f"Bearer {adm_tok}"})
            _, _, r1 = env.request("POST", "/api/governance/retention/run", {"dry_run": False}, headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(len(r1["created"]), 1)

            # Insert new order -> activity_resumed cancels
            conn = sqlite3.connect(env.shop_db)
            conn.execute(
                "INSERT INTO orders (id, user_id, item, amount, status, ship_address, ship_phone, created_at) VALUES (99999, 'user_402', 'Notebook set', 249, 'delivered', 'addr', '9999912402', ?)",
                (privacy.clock.now_iso(),),
            )
            conn.commit()
            conn.close()

            _, _, r2 = env.request("POST", "/api/governance/retention/run", {"dry_run": False}, headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(r2["cancelled"][0]["reason"], "activity_resumed")

            # Advance again -> reschedule, then customer keeps account
            env.request("POST", "/api/governance/clock", {"advance_days": 180}, headers={"Authorization": f"Bearer {adm_tok}"})
            _, _, r3 = env.request("POST", "/api/governance/retention/run", {"dry_run": False}, headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(len(r3["created"]), 1)

            # DPO and other customer cannot keep
            c_dpo, _, _ = env.request("POST", "/api/governance/retention/keep", {}, headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(c_dpo, 403)
            c_other, _, _ = env.request("POST", "/api/governance/retention/keep", {"user_id": "user_401"}, headers={"Authorization": f"Bearer {cust_tok}"})
            self.assertEqual(c_other, 403)

            c_keep, _, d_keep = env.request("POST", "/api/governance/retention/keep", {}, headers={"Authorization": f"Bearer {cust_tok}"})
            self.assertEqual(c_keep, 200)
            self.assertTrue(d_keep["changed"])
            c_keep2, _, d_keep2 = env.request("POST", "/api/governance/retention/keep", {}, headers={"Authorization": f"Bearer {cust_tok}"})
            self.assertEqual(c_keep2, 200)
            self.assertFalse(d_keep2["changed"])

    def test_08_holds_and_17_suppressed_cancelled(self):
        with TempEnv() as env:
            dpo_tok = env.login("dpo1")
            adm_tok = env.login("admin1")
            cust_tok = env.login("cust_402")

            c_bad, _, _ = env.request("POST", "/api/governance/retention/hold", {"user_id": "user_402", "reason": "no"}, headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(c_bad, 400)
            c_hold, _, _ = env.request("POST", "/api/governance/retention/hold", {"user_id": "user_402", "reason": "Legal dispute hold"}, headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(c_hold, 200)

            env.request("POST", "/api/governance/clock", {"advance_days": 500}, headers={"Authorization": f"Bearer {adm_tok}"})
            _, _, r1 = env.request("POST", "/api/governance/retention/run", {"dry_run": False}, headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(len(r1["created"]), 0)

            # Customer /retention/me hides hold reason
            _, _, me = env.request("GET", "/api/governance/retention/me", headers={"Authorization": f"Bearer {cust_tok}"})
            self.assertTrue(me["held"])
            self.assertNotIn("Legal dispute", json.dumps(me))

            env.request("POST", "/api/governance/retention/release", {"user_id": "user_402", "reason": "Dispute resolved"}, headers={"Authorization": f"Bearer {dpo_tok}"})
            _, _, r2 = env.request("POST", "/api/governance/retention/run", {"dry_run": False}, headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(len(r2["created"]), 1)
            self.assertEqual(len(r2["executed"]), 0)

            # Erase on-demand while schedule active -> next tick cancels 'already_erased'
            pw = privacy.config.get_demo_password()
            _, _, plan = env.request("POST", "/api/governance/erasure/plan", {"user_id": "user_402", "mode": "erase"}, headers={"Authorization": f"Bearer {dpo_tok}"})
            env.request("POST", "/api/governance/erasure/execute", {"plan_id": plan["plan_id"], "confirm": "ERASE user_402", "password": pw}, headers={"Authorization": f"Bearer {dpo_tok}"})
            _, _, r3 = env.request("POST", "/api/governance/retention/run", {"dry_run": False}, headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(r3["cancelled"][0]["reason"], "already_erased")

    def test_09_scope_all_and_max_per_tick_cap(self):
        with TempEnv() as env:
            dpo_tok = env.login("dpo1")
            adm_tok = env.login("admin1")
            env.request("POST", "/api/governance/clock", {"advance_days": 400}, headers={"Authorization": f"Bearer {adm_tok}"})

            _, _, r_imp = env.request(
                "POST",
                "/api/governance/retention/policy",
                {"inactivity_days": 180, "notice_days": 7, "action_mode": "anonymise", "scope": {"type": "all"}, "max_per_tick": 2, "enabled": True, "ack_impact": 0},
                headers={"Authorization": f"Bearer {dpo_tok}"},
            )
            env.request(
                "POST",
                "/api/governance/retention/policy",
                {"inactivity_days": 180, "notice_days": 7, "action_mode": "anonymise", "scope": {"type": "all"}, "max_per_tick": 2, "enabled": True, "ack_impact": r_imp["impact"]},
                headers={"Authorization": f"Bearer {dpo_tok}"},
            )
            _, _, r1 = env.request("POST", "/api/governance/retention/run", {"dry_run": False}, headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(len(r1["created"]), 200)
            env.request("POST", "/api/governance/clock", {"advance_days": 8}, headers={"Authorization": f"Bearer {adm_tok}"})
            _, _, r2 = env.request("POST", "/api/governance/retention/run", {"dry_run": False}, headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(len(r2["executed"]), 2)
            self.assertGreater(r2["skipped_by_cap"], 0)

    def test_10_failure_retry_needs_attention_and_11_crash_recovery(self):
        with TempEnv() as env:
            dpo_tok = env.login("dpo1")
            adm_tok = env.login("admin1")
            env.request("POST", "/api/governance/clock", {"advance_days": 400}, headers={"Authorization": f"Bearer {adm_tok}"})
            _, _, r1 = env.request("POST", "/api/governance/retention/run", {"dry_run": False}, headers={"Authorization": f"Bearer {dpo_tok}"})
            sid = r1["created"][0]["schedule_id"]
            env.request("POST", "/api/governance/clock", {"advance_days": 8}, headers={"Authorization": f"Bearer {adm_tok}"})

            os.environ["PG_TEST_MODE"] = "1"
            os.environ["PG_TEST_FAULT"] = "before_sql_commit"
            _, _, rf1 = env.request("POST", "/api/governance/retention/run", {"dry_run": False}, headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(len(rf1["retried"]), 1)

            # Before next_attempt_at -> skipped
            _, _, rf_skip = env.request("POST", "/api/governance/retention/run", {"dry_run": False}, headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(len(rf_skip["executed"]), 0)
            self.assertEqual(len(rf_skip["retried"]), 0)

            # Advance 2 more failures -> needs_attention
            _set_clock_offset(int(privacy.clock.get_offset_seconds()) + 600)
            env.request("POST", "/api/governance/retention/run", {"dry_run": False}, headers={"Authorization": f"Bearer {dpo_tok}"})
            _set_clock_offset(int(privacy.clock.get_offset_seconds()) + 600)
            _, _, rf3 = env.request("POST", "/api/governance/retention/run", {"dry_run": False}, headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(len(rf3["needs_attention"]), 1)

            os.environ.pop("PG_TEST_FAULT", None)
            c_ret, _, _ = env.request("POST", f"/api/governance/retention/schedules/{sid}/retry", {}, headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(c_ret, 200)
            _, _, r_ok = env.request("POST", "/api/governance/retention/run", {"dry_run": False}, headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(len(r_ok["executed"]), 1)

        # Crash recovery test
        with TempEnv() as env2:
            dpo_tok = env2.login("dpo1")
            adm_tok = env2.login("admin1")
            env2.request("POST", "/api/governance/clock", {"advance_days": 400}, headers={"Authorization": f"Bearer {adm_tok}"})
            _, _, r1 = env2.request("POST", "/api/governance/retention/run", {"dry_run": False}, headers={"Authorization": f"Bearer {dpo_tok}"})
            sid = r1["created"][0]["schedule_id"]
            env2.request("POST", "/api/governance/clock", {"advance_days": 8}, headers={"Authorization": f"Bearer {adm_tok}"})

            old_ts = (privacy.clock.now() - timedelta(minutes=15)).strftime("%Y-%m-%dT%H:%M:%SZ")
            gconn = sqlite3.connect(env2.gov_db)
            gconn.execute("UPDATE retention_schedules SET status = 'executing', updated_at = ? WHERE id = ?", (old_ts, sid))
            gconn.commit()
            gconn.close()

            _, _, r_rec = env2.request("POST", "/api/governance/retention/run", {"dry_run": False}, headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertIn(sid, r_rec["recovered_stuck"])
            self.assertEqual(len(r_rec["executed"]), 1)

    def test_12_dry_run_readonly_and_13_authorisation_boundary(self):
        with TempEnv() as env:
            dpo_tok = env.login("dpo1")
            adm_tok = env.login("admin1")
            env.request("POST", "/api/governance/clock", {"advance_days": 400}, headers={"Authorization": f"Bearer {adm_tok}"})

            before = _snapshot_hashes(env.seed_dir, env.gov_db)
            dry_direct = privacy.retention.tick(dry_run=True, actor="system:retention")
            self.assertEqual(len(dry_direct["created"]), 1)
            self.assertEqual(before, _snapshot_hashes(env.seed_dir, env.gov_db))

            # CLI --dry-run
            res = subprocess.run(
                [sys.executable, "-m", "privacy.scheduler", "--once", "--dry-run"],
                cwd=env.seed_dir,
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("user_402", res.stdout)
            self.assertEqual(before, _snapshot_hashes(env.seed_dir, env.gov_db))

            # HTTP dry-run: shop.db and files byte-identical, no governance rows added
            c, _, dry = env.request("POST", "/api/governance/retention/run", {"dry_run": True}, headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(c, 200)
            self.assertEqual(len(dry["created"]), 1)
            after_files = _snapshot_hashes(env.seed_dir, env.gov_db)
            for k in before:
                if k != "governance.db":
                    self.assertEqual(before[k], after_files[k])

            # HTTP execute rejects authorisation key
            _, _, plan = env.request("POST", "/api/governance/erasure/plan", {"user_id": "user_402", "mode": "anonymise"}, headers={"Authorization": f"Bearer {dpo_tok}"})
            c_bad, _, _ = env.request(
                "POST",
                "/api/governance/erasure/execute",
                {"plan_id": plan["plan_id"], "confirm": "ERASE user_402", "password": "x", "authorisation": 1},
                headers={"Authorization": f"Bearer {dpo_tok}"},
            )
            self.assertEqual(c_bad, 400)

            # Invalid RetentionAuthorisation rejected
            c_auth, _ = privacy.erasure.execute(
                plan_id=plan["plan_id"],
                actor="system:retention",
                actor_role="system",
                caller_user_id=None,
                authorisation=privacy.erasure.RetentionAuthorisation(schedule_id=99999),
            )
            self.assertEqual(c_auth, 403)

    def test_14_notifications_no_pii_and_15_evidence_triggers(self):
        with TempEnv() as env:
            dpo_tok = env.login("dpo1")
            adm_tok = env.login("admin1")
            cust_tok = env.login("cust_402")
            env.request("POST", "/api/governance/retention/hold", {"user_id": "user_401", "reason": "Audit check hold"}, headers={"Authorization": f"Bearer {dpo_tok}"})
            env.request("POST", "/api/governance/retention/keep", {}, headers={"Authorization": f"Bearer {cust_tok}"})
            env.request("POST", "/api/governance/clock", {"advance_days": 400}, headers={"Authorization": f"Bearer {adm_tok}"})
            env.request("POST", "/api/governance/retention/run", {"dry_run": False}, headers={"Authorization": f"Bearer {dpo_tok}"})
            env.request("POST", "/api/governance/clock", {"advance_days": 8}, headers={"Authorization": f"Bearer {adm_tok}"})
            env.request("POST", "/api/governance/retention/run", {"dry_run": False}, headers={"Authorization": f"Bearer {dpo_tok}"})

            _, _, outbox = env.request("GET", "/api/governance/notifications?user_id=user_402", headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertGreaterEqual(outbox["count"], 4)
            for n in outbox["notifications"]:
                self.assertTrue(n["simulated"])
                self.assertEqual(n["status"], "simulated_not_sent")
                self.assertIn("SIMULATED", n["body"])

            gconn = sqlite3.connect(env.gov_db)
            for tbl in ("retention_events", "retention_hold_events", "retention_keep_events", "notifications_outbox"):
                with self.assertRaises(sqlite3.DatabaseError):
                    gconn.execute(f"DELETE FROM {tbl}")
            with self.assertRaises(sqlite3.DatabaseError):
                gconn.execute("UPDATE retention_schedules SET user_id = 'user_999'")
            with self.assertRaises(sqlite3.DatabaseError):
                gconn.execute("DELETE FROM retention_schedules")

            dump = "\n".join(
                " ".join(str(x) for x in row)
                for t in ("retention_schedules", "retention_events", "notifications_outbox")
                for row in gconn.execute(f"SELECT * FROM {t}").fetchall()
            )
            gconn.close()
            self.assertNotIn("Ananya Kulkarni", dump)
            self.assertNotIn("ananya.kulkarni402@example.com", dump.lower())
            self.assertNotIn("9999912402", re.sub(r"\D", "", dump))

            _, _, av = env.request("GET", "/api/governance/audit/verify", headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertTrue(av["valid"])

    def test_16_concurrency_and_19_persistence(self):
        with TempEnv() as env:
            dpo_tok = env.login("dpo1")
            adm_tok = env.login("admin1")
            env.request("POST", "/api/governance/clock", {"advance_days": 400}, headers={"Authorization": f"Bearer {adm_tok}"})

            results = []
            def worker():
                c, _, _ = env.request("POST", "/api/governance/retention/run", {"dry_run": False}, headers={"Authorization": f"Bearer {dpo_tok}"})
                results.append(c)

            t1 = threading.Thread(target=worker)
            t2 = threading.Thread(target=worker)
            t1.start(); t2.start()
            t1.join(); t2.join()
            self.assertTrue(all(c in (200, 409) for c in results))
            self.assertIn(200, results)

            # Restart server -> schedules persist, next tick does not duplicate notices
            env.stop()
            env.start()
            _, _, r2 = env.request("POST", "/api/governance/retention/run", {"dry_run": False}, headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertEqual(len(r2["created"]), 0)

    def test_18_scheduler_thread_and_fault_recovery(self):
        with TempEnv(scheduler_enabled="1", scheduler_interval="1") as env:
            adm_tok = env.login("admin1")
            dpo_tok = env.login("dpo1")
            env.request("POST", "/api/governance/clock", {"advance_days": 400}, headers={"Authorization": f"Bearer {adm_tok}"})

            found = False
            for _ in range(16):
                time.sleep(0.5)
                _, _, scheds = env.request("GET", "/api/governance/retention/schedules?user_id=user_402", headers={"Authorization": f"Bearer {dpo_tok}"})
                if scheds["count"] >= 1:
                    found = True
                    break
            self.assertTrue(found, "Scheduler thread did not create schedule within 8 seconds")

            os.environ["PG_TEST_MODE"] = "1"
            os.environ["PG_TEST_FAULT"] = "scheduler_tick_error"
            time.sleep(1.5)
            _, _, s1 = env.request("GET", "/api/governance/retention/summary", headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertFalse(s1["scheduler"]["last_tick_ok"])

            os.environ.pop("PG_TEST_FAULT", None)
            time.sleep(1.5)
            _, _, s2 = env.request("GET", "/api/governance/retention/summary", headers={"Authorization": f"Bearer {dpo_tok}"})
            self.assertTrue(s2["scheduler"]["last_tick_ok"])
            privacy.scheduler.stop()

    def test_20_access_matrix_21_pages_and_22_no_compliance_claims(self):
        with TempEnv() as env:
            code, hdrs, _ = env.request("GET", "/retention")
            self.assertEqual(code, 200)
            self.assertEqual(hdrs.get("Content-Security-Policy"), "default-src 'self'")
            c2, h2, _ = env.request("GET", "/consent")
            self.assertEqual(c2, 200)
            self.assertEqual(h2.get("Content-Security-Policy"), "default-src 'self'")

            for fn in ("retention.js", "consent.js"):
                with open(os.path.join(ORIG_SEED_APP_DIR, "privacy", "static", fn), "r", encoding="utf-8") as fh:
                    self.assertNotIn("innerHTML", fh.read())

            for p in ("retention.py", "notifications.py", "scheduler.py"):
                with open(os.path.join(ORIG_SEED_APP_DIR, "privacy", p), "r", encoding="utf-8") as fh:
                    self.assertNotIn("compliant", fh.read().lower())

            c_unauth, _, _ = env.request("GET", "/api/governance/retention/summary")
            self.assertEqual(c_unauth, 401)
            staff_tok = env.login("staff_1")
            c_staff, _, _ = env.request("GET", "/api/governance/retention/summary", headers={"Authorization": f"Bearer {staff_tok}"})
            self.assertEqual(c_staff, 403)


if __name__ == "__main__":
    unittest.main()
