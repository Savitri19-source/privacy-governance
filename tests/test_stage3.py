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
import time
import unittest
from http.server import ThreadingHTTPServer

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ORIG_SEED_APP_DIR = os.path.join(REPO_ROOT, "seed_app")

if ORIG_SEED_APP_DIR not in sys.path:
    sys.path.insert(0, ORIG_SEED_APP_DIR)


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


class Stage3DiscoveryLineageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmpdir = tempfile.mkdtemp(prefix="ps6_stage3_test_")
        cls.temp_seed_dir = os.path.join(cls.tmpdir, "seed_app")
        shutil.copytree(
            ORIG_SEED_APP_DIR,
            cls.temp_seed_dir,
            ignore=shutil.ignore_patterns("governance.db", ".audit_key", "__pycache__"),
        )
        subprocess.run([sys.executable, os.path.join(cls.temp_seed_dir, "seed.py")], check=True, stdout=subprocess.DEVNULL)

        cls.temp_shop_db = os.path.join(cls.temp_seed_dir, "shop.db")
        cls.temp_gov_db = os.path.join(cls.tmpdir, "governance.db")
        cls.temp_audit_key = os.path.join(cls.tmpdir, ".audit_key")
        cls.temp_app_log = os.path.join(cls.tmpdir, "server_app.log")
        open(cls.temp_app_log, "w", encoding="utf-8").close()

        os.environ["PG_SEED_APP_DIR"] = cls.temp_seed_dir
        os.environ["PG_SHOP_DB"] = cls.temp_shop_db
        os.environ["PG_GOVERNANCE_DB"] = cls.temp_gov_db
        os.environ["PG_AUDIT_KEY_PATH"] = cls.temp_audit_key
        os.environ["PG_APP_LOG"] = cls.temp_app_log

        import app as seed_app_module
        import privacy

        cls.app_mod = seed_app_module
        cls.privacy = privacy
        cls._orig_db = cls.app_mod.DB
        cls._orig_log = cls.app_mod.log
        cls.app_mod.DB = cls.temp_shop_db

        def temp_log(filename, line):
            with open(cls.temp_app_log, "a", encoding="utf-8") as fh:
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
        for var in (
            "PG_SEED_APP_DIR",
            "PG_SHOP_DB",
            "PG_GOVERNANCE_DB",
            "PG_AUDIT_KEY_PATH",
            "PG_APP_LOG",
        ):
            os.environ.pop(var, None)
        shutil.rmtree(cls.tmpdir, ignore_errors=True)

    def setUp(self):
        self.privacy.auth.clear_rate_limits()
        self.privacy.discovery.clear_rate_limits()

    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        hdrs = dict(headers or {})
        raw = None
        if body is not None:
            raw = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
            hdrs["Content-Length"] = str(len(raw))
        conn.request(method, path, body=raw, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read().decode("utf-8")
        resp_headers = dict(resp.getheaders())
        conn.close()
        try:
            parsed = json.loads(data)
        except json.JSONDecodeError:
            parsed = data
        return resp.status, resp_headers, data, parsed

    def login_as(self, username):
        pw = self.privacy.config.get_demo_password()
        _, _, _, parsed = self.request(
            "POST", "/auth/login", {"username": username, "password": pw}
        )
        return {"Authorization": f"Bearer {parsed['token']}"}

    def oracle_confirmed_count(self, user_id):
        """Independent oracle using plain SQL and plain file scans."""
        conn = sqlite3.connect(self.temp_shop_db)
        conn.row_factory = sqlite3.Row
        u = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        p10 = re.sub(r"\D", "", u["phone"])[-10:]
        email_l = u["email"].lower()

        def norm_p(s):
            d = re.sub(r"\D", "", s or "")
            if len(d) == 12 and d.startswith("91"):
                d = d[2:]
            elif len(d) == 11 and d.startswith("0"):
                d = d[1:]
            return d if len(d) == 10 else None

        count = 1  # users
        count += conn.execute("SELECT COUNT(*) FROM orders WHERE user_id = ?", (user_id,)).fetchone()[0]
        count += conn.execute("SELECT COUNT(*) FROM tickets WHERE user_id = ?", (user_id,)).fetchone()[0]
        for row in conn.execute("SELECT email, phone FROM marketing_list").fetchall():
            if (row["email"] or "").lower() == email_l or norm_p(row["phone"]) == p10:
                count += 1
        conn.close()

        uid_re = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(user_id)}(?![A-Za-z0-9_])")
        for root_name in ("logs", "data"):
            root = os.path.join(self.temp_seed_dir, root_name)
            for dp, _, fns in os.walk(root):
                for fn in fns:
                    fp = os.path.join(dp, fn)
                    if fn.endswith(".json"):
                        data = json.load(open(fp, "r", encoding="utf-8"))
                        items = data if isinstance(data, list) else list(data.items())
                        for item in items:
                            if isinstance(data, dict):
                                k, v = item
                                if k == user_id:
                                    count += 1
                                    continue
                                txt = json.dumps(v)
                            else:
                                txt = json.dumps(item)
                            if uid_re.search(txt) or email_l in txt.lower():
                                count += 1
                            else:
                                # check phone digits
                                for m in re.finditer(r"(?<!\d)(?:(?:\+?91[\s\-]?)|0)?\d{5}[\s\-]?\d{5}(?!\d)", txt):
                                    if norm_p(m.group(0)) == p10:
                                        count += 1
                                        break
                    else:
                        with open(fp, "r", encoding="utf-8") as fh:
                            for line in fh:
                                if uid_re.search(line) or email_l in line.lower():
                                    count += 1
                                else:
                                    for m in re.finditer(r"(?<!\d)(?:(?:\+?91[\s\-]?)|0)?\d{5}[\s\-]?\d{5}(?!\d)", line):
                                        if norm_p(m.group(0)) == p10:
                                            count += 1
                                            break
        return count

    def test_01_phone_normalisation_and_extraction(self):
        id_mod = self.privacy.identity
        for raw in ("9999912402", "+91 99999 12402", "099999-12402", "+91-9999912402"):
            self.assertEqual(id_mod.normalise_phone(raw), "9999912402")
        self.assertIsNone(id_mod.normalise_phone("123456789012"))
        self.assertIsNone(id_mod.normalise_phone("1149"))

        found = id_mod.extract_phones("phone=+91 99999 12402")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0][1], "9999912402")
        self.assertEqual(id_mod.extract_phones("total=1149 order=853 ip=10.1.2.3"), [])
        self.assertEqual(id_mod.extract_phones("num=123456789012"), [])

    def test_02_recall_matches_oracle_for_user_402_and_5_others(self):
        hdr = self.login_as("dpo1")
        rng = random.Random(42)
        sample_users = ["user_402"] + [f"user_{i:03d}" for i in rng.sample(range(1, 501), 5)]
        for uid in sample_users:
            expected = self.oracle_confirmed_count(uid)
            s, _, _, res = self.request(
                "POST", "/api/governance/discovery/run", {"user_id": uid}, headers=hdr
            )
            self.assertEqual(s, 200)
            self.assertEqual(res["run"]["confirmed_records"], expected, msg=f"Mismatch for {uid}")
            layers = {f["layer"] for f in res["findings"] if f["confidence"] == "confirmed"}
            self.assertEqual(layers, {"sqlite", "file"})

    def test_03_precision_no_foreign_rows_in_confirmed(self):
        hdr = self.login_as("dpo1")
        sconn = sqlite3.connect(self.temp_shop_db)
        sconn.row_factory = sqlite3.Row
        rng = random.Random(99)
        sample_ids = ["user_402"] + [f"user_{i:03d}" for i in rng.sample(range(1, 501), 30)]
        try:
            for uid in sample_ids:
                self.privacy.discovery.clear_rate_limits()
                _, _, _, res = self.request(
                    "POST", "/api/governance/discovery/run", {"user_id": uid}, headers=hdr
                )
                for f in res["findings"]:
                    if f["confidence"] != "confirmed":
                        continue
                    if f["layer"] == "sqlite" and f["location"] in ("orders", "tickets"):
                        pk_id = f["locator"]["pk"]["id"]
                        owner = sconn.execute(
                            f"SELECT user_id FROM {f['location']} WHERE id = ?", (pk_id,)
                        ).fetchone()["user_id"]
                        self.assertEqual(owner, uid)
        finally:
            sconn.close()

    def test_04_name_address_collision_stays_possible(self):
        sconn = sqlite3.connect(self.temp_shop_db)
        u402 = sconn.execute("SELECT name, address FROM users WHERE id = 'user_402'").fetchone()
        sconn.execute(
            "INSERT INTO users (id, name, email, phone, dob, city, pincode, address, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ("user_999", u402[0], "other999@example.com", "8888800999", "1990-01-01", "Hubballi", "580020", u402[1], "2025-01-01T00:00:00"),
        )
        sconn.execute(
            "INSERT INTO marketing_list (email, name, phone, segment) VALUES (?, ?, ?, ?)",
            ("other_ml@example.com", u402[0], "8888800888", "offers"),
        )
        sconn.commit()
        sconn.close()

        expected_confirmed = self.oracle_confirmed_count("user_402")
        hdr = self.login_as("dpo1")
        s, _, _, res = self.request(
            "POST", "/api/governance/discovery/run", {"user_id": "user_402"}, headers=hdr
        )
        self.assertEqual(s, 200)
        self.assertEqual(res["run"]["confirmed_records"], expected_confirmed)
        self.assertGreaterEqual(res["run"]["possible_records"], 2)
        possible_locs = {(f["location"], json.dumps(f["locator"])) for f in res["findings"] if f["confidence"] == "possible"}
        self.assertTrue(any(loc == "users" for loc, _ in possible_locs))
        self.assertTrue(any(loc == "marketing_list" for loc, _ in possible_locs))

    def test_05_free_text_and_sensitivity_hint(self):
        hdr = self.login_as("dpo1")
        _, _, _, res = self.request(
            "POST", "/api/governance/discovery/run", {"user_id": "user_402"}, headers=hdr
        )
        ticket_findings = [
            f for f in res["findings"] if f["layer"] == "sqlite" and f["location"] == "tickets"
        ]
        # Verify free_text_pii when email/phone in ticket message, and possible_health_info on "unwell"
        sconn = sqlite3.connect(self.temp_shop_db)
        sconn.row_factory = sqlite3.Row
        t_rows = {
            r["id"]: r["message"]
            for r in sconn.execute("SELECT id, message FROM tickets WHERE user_id = 'user_402'").fetchall()
        }
        sconn.close()

        for tf in ticket_findings:
            tid = tf["locator"]["pk"]["id"]
            msg = t_rows[tid]
            if "ananya.kulkarni402@example.com" in msg.lower():
                self.assertEqual(tf["kind"], "free_text_pii")
                self.assertIn("email", tf["identifiers_found"])
            if "unwell" in msg.lower():
                self.assertEqual(tf["sensitivity_hint"], "possible_health_info")
            else:
                self.assertIsNone(tf["sensitivity_hint"])

    def test_06_readonly_guarantee(self):
        hashes_before = {}
        for dp, _, fns in os.walk(self.temp_seed_dir):
            for fn in fns:
                fp = os.path.join(dp, fn)
                hashes_before[fp] = _sha256_file(fp)

        hdr = self.login_as("dpo1")
        s, _, _, _ = self.request(
            "POST", "/api/governance/discovery/run", {"user_id": "user_402"}, headers=hdr
        )
        self.assertEqual(s, 200)

        for fp, before_h in hashes_before.items():
            self.assertEqual(_sha256_file(fp), before_h, msg=f"Modified {fp}")

        ro_conn = self.privacy.discovery._open_shop_readonly()
        try:
            with self.assertRaises(sqlite3.OperationalError):
                ro_conn.execute("DELETE FROM users WHERE id = 'user_402'")
        finally:
            ro_conn.close()

    def test_07_path_safety_and_static_traversal(self):
        outside_file = os.path.join(self.tmpdir, "secret_outside.txt")
        with open(outside_file, "w", encoding="utf-8") as fh:
            fh.write("user_402 ananya.kulkarni402@example.com\n")
        link_path = os.path.join(self.temp_seed_dir, "data", "outside_link.txt")
        symlink_created = False
        try:
            os.symlink(outside_file, link_path)
            symlink_created = True
        except (OSError, NotImplementedError):
            pass

        if symlink_created:
            hdr = self.login_as("dpo1")
            s, _, _, res = self.request(
                "POST", "/api/governance/discovery/run", {"user_id": "user_402"}, headers=hdr
            )
            self.assertEqual(s, 200)
            self.assertTrue(any("outside_link.txt" in e["location"] for e in res["scan_errors"]))
            self.assertFalse(any("outside_link.txt" in f["location"] for f in res["findings"]))
            os.remove(link_path)

        for bad in ("/static/../app.py", "/static/lineage.html"):
            s_bad, _, _, _ = self.request("GET", bad)
            self.assertEqual(s_bad, 404)

    def test_08_unregistered_shadow_file(self):
        extra = os.path.join(self.temp_seed_dir, "data", "exports", "extra_dump.json")
        with open(extra, "w", encoding="utf-8") as fh:
            json.dump([{"email": "ananya.kulkarni402@example.com", "note": "shadow"}], fh)
        try:
            hdr = self.login_as("dpo1")
            s, _, _, res = self.request(
                "POST", "/api/governance/discovery/run", {"user_id": "user_402"}, headers=hdr
            )
            self.assertEqual(s, 200)
            unreg_findings = [f for f in res["findings"] if f["location"] == "data/exports/extra_dump.json"]
            self.assertEqual(len(unreg_findings), 1)
            self.assertEqual(unreg_findings[0]["status"], "unregistered")

            s_u, _, _, u_res = self.request("GET", "/api/governance/discovery/unregistered", headers=hdr)
            self.assertEqual(s_u, 200)
            self.assertTrue(any(f["location"] == "data/exports/extra_dump.json" for f in u_res["files"]))

            s_l, _, _, l_res = self.request("GET", "/api/governance/lineage/user_402", headers=hdr)
            self.assertEqual(s_l, 200)
            self.assertTrue(any(n["id"] == "data/exports/extra_dump.json" and n["status"] == "unregistered" for n in l_res["nodes"]))
        finally:
            if os.path.exists(extra):
                os.remove(extra)

    def test_09_resilience_corrupt_empty_large_binary_missing(self):
        bad_json = os.path.join(self.temp_seed_dir, "data", "exports", "corrupt.json")
        empty_f = os.path.join(self.temp_seed_dir, "data", "exports", "empty.json")
        bin_f = os.path.join(self.temp_seed_dir, "data", "exports", "blob.bin")
        big_f = os.path.join(self.temp_seed_dir, "data", "exports", "huge.log")

        with open(bad_json, "w", encoding="utf-8") as fh:
            fh.write("{not valid json")
        open(empty_f, "w", encoding="utf-8").close()
        with open(bin_f, "wb") as fh:
            fh.write(b"\x00\x01\x02\x03")
        with open(big_f, "wb") as fh:
            fh.truncate(21 * 1024 * 1024)

        try:
            hdr = self.login_as("dpo1")
            s, _, _, res = self.request(
                "POST", "/api/governance/discovery/run", {"user_id": "user_402"}, headers=hdr
            )
            self.assertEqual(s, 200)
            self.assertEqual(res["run"]["status"], "completed_with_errors")
            err_locs = {e["location"] for e in res["scan_errors"]}
            self.assertIn("data/exports/corrupt.json", err_locs)
            self.assertIn("data/exports/empty.json", err_locs)
            self.assertIn("data/exports/blob.bin", err_locs)
            self.assertIn("data/exports/huge.log", err_locs)
            self.assertGreater(res["run"]["confirmed_records"], 0)
        finally:
            for p in (bad_json, empty_f, bin_f, big_f):
                if os.path.exists(p):
                    os.remove(p)

    def test_10_access_control_validation_and_rate_limit(self):
        # Unauthenticated
        s, _, _, _ = self.request("POST", "/api/governance/discovery/run", {"user_id": "user_402"})
        self.assertEqual(s, 401)

        # Staff denied
        staff_hdr = self.login_as("staff_1")
        s_st, _, _, _ = self.request(
            "POST", "/api/governance/discovery/run", {"user_id": "user_402"}, headers=staff_hdr
        )
        self.assertEqual(s_st, 403)

        # Customer own OK, other 403
        cust_hdr = self.login_as("cust_402")
        s_c1, _, _, _ = self.request(
            "POST", "/api/governance/discovery/run", {"user_id": "user_402"}, headers=cust_hdr
        )
        self.assertEqual(s_c1, 200)
        s_c2, _, _, _ = self.request(
            "POST", "/api/governance/discovery/run", {"user_id": "user_401"}, headers=cust_hdr
        )
        self.assertEqual(s_c2, 403)

        # Validation errors
        dpo_hdr = self.login_as("dpo1")
        s_bad_id, _, _, _ = self.request(
            "POST", "/api/governance/discovery/run", {"user_id": "bad_id"}, headers=dpo_hdr
        )
        self.assertEqual(s_bad_id, 400)
        s_extra, _, _, _ = self.request(
            "POST", "/api/governance/discovery/run", {"user_id": "user_402", "extra": 1}, headers=dpo_hdr
        )
        self.assertEqual(s_extra, 400)
        s_unk, _, _, _ = self.request(
            "POST", "/api/governance/discovery/run", {"user_id": "user_99999"}, headers=dpo_hdr
        )
        self.assertEqual(s_unk, 404)

        # Rate limit: 10 ok, 11th -> 429
        self.privacy.discovery.clear_rate_limits()
        for _ in range(10):
            s_ok, _, _, _ = self.request(
                "POST", "/api/governance/discovery/run", {"user_id": "user_402"}, headers=dpo_hdr
            )
            self.assertEqual(s_ok, 200)
        s_rl, _, _, _ = self.request(
            "POST", "/api/governance/discovery/run", {"user_id": "user_402"}, headers=dpo_hdr
        )
        self.assertEqual(s_rl, 429)

    def test_11_evidence_audit_no_raw_pii_and_result_hash(self):
        hdr = self.login_as("dpo1")
        _, _, raw1, res1 = self.request(
            "POST", "/api/governance/discovery/run", {"user_id": "user_402"}, headers=hdr
        )
        _, _, _, res2 = self.request(
            "POST", "/api/governance/discovery/run", {"user_id": "user_402"}, headers=hdr
        )
        self.assertEqual(res1["run"]["result_hash"], res2["run"]["result_hash"])

        # Audit event & verify
        au = self.privacy.audit.query(limit=1, event_type="data_discovery_run")
        self.assertEqual(au[0]["payload"]["result_hash"], res2["run"]["result_hash"])
        self.assertTrue(self.privacy.audit.verify()["valid"])

        # Append-only triggers on discovery_runs & discovery_findings
        conn = self.privacy.db.get_connection()
        try:
            with self.assertRaises(sqlite3.DatabaseError):
                conn.execute("UPDATE discovery_runs SET status = 'completed' WHERE id = 1")
            with self.assertRaises(sqlite3.DatabaseError):
                conn.execute("DELETE FROM discovery_findings WHERE id = 1")

            # No raw PII in discovery_findings or API response
            dump = json.dumps([dict(r) for r in conn.execute("SELECT * FROM discovery_findings").fetchall()])
            for raw_val in ("9999912402", "99999 12402", "99999-12402", "ananya.kulkarni402@example.com", "Ananya Kulkarni", "12, 4th Cross, Hubballi"):
                self.assertNotIn(raw_val.lower(), dump.lower())
                self.assertNotIn(raw_val.lower(), raw1.lower())
        finally:
            conn.close()

    def test_12_lineage_graph_and_test_13_fingerprints(self):
        hdr = self.login_as("dpo1")
        _, _, _, run1 = self.request(
            "POST", "/api/governance/discovery/run", {"user_id": "user_402"}, headers=hdr
        )
        _, _, _, run2 = self.request(
            "POST", "/api/governance/discovery/run", {"user_id": "user_402"}, headers=hdr
        )
        fp1 = {(f["location"], json.dumps(f["locator"])): f["content_fingerprint"] for f in run1["findings"]}
        fp2 = {(f["location"], json.dumps(f["locator"])): f["content_fingerprint"] for f in run2["findings"]}
        self.assertEqual(fp1, fp2)

        s_l, _, _, graph = self.request("GET", "/api/governance/lineage/user_402", headers=hdr)
        self.assertEqual(s_l, 200)
        nodes = {n["id"]: n for n in graph["nodes"]}
        self.assertEqual(nodes["data/analytics/*.json"]["status"], "declared_not_found")
        self.assertTrue(nodes["governance_evidence"]["retained_as_evidence"])

        edges = {(e["from"], e["to"], e["type"]): e for e in graph["edges"]}
        self.assertEqual(edges[("orders", "users", "foreign_key")]["basis"], "observed")
        self.assertEqual(edges[("users", "data/backups/users_backup_*.json", "backup_copy")]["basis"], "observed")
        self.assertEqual(edges[("orders", "data/exports/orders_export_*.json", "derived_copy")]["basis"], "observed")
        self.assertEqual(edges[("users", "marketing_list", "identity_match")]["basis"], "observed")
        self.assertEqual(edges[("users", "data/analytics/*.json", "derived_copy")]["basis"], "declared")
        self.assertEqual(edges[("users", "data/analytics/*.json", "derived_copy")]["evidence_count"], 0)

        for e in graph["edges"]:
            if e["basis"] == "observed":
                self.assertGreater(e["evidence_count"], 0)
                self.assertGreater(nodes[e["from"]]["record_count"], 0)
                self.assertGreater(nodes[e["to"]]["record_count"], 0)

    def test_14_performance(self):
        hdr = self.login_as("dpo1")
        t0 = time.monotonic()
        s, _, _, _ = self.request(
            "POST", "/api/governance/discovery/run", {"user_id": "user_402"}, headers=hdr
        )
        self.assertEqual(s, 200)
        self.assertLess(time.monotonic() - t0, 3.0)

        big_log = os.path.join(self.temp_seed_dir, "logs", "perf_20k.log")
        with open(big_log, "w", encoding="utf-8") as fh:
            for i in range(20000):
                fh.write(f"2026-11-01 10:00:00 INFO healthcheck seq={i} ok=true\n")
        try:
            t1 = time.monotonic()
            s2, _, _, _ = self.request(
                "POST", "/api/governance/discovery/run", {"user_id": "user_402"}, headers=hdr
            )
            self.assertEqual(s2, 200)
            self.assertLess(time.monotonic() - t1, 5.0)
        finally:
            if os.path.exists(big_log):
                os.remove(big_log)

    def test_15_lineage_page_and_test_16_guidance(self):
        s_p, hdrs, _, _ = self.request("GET", "/lineage")
        self.assertEqual(s_p, 200)
        self.assertIn("default-src 'self'", hdrs.get("Content-Security-Policy", ""))

        js_path = os.path.join(ORIG_SEED_APP_DIR, "privacy", "static", "lineage.js")
        with open(js_path, "r", encoding="utf-8") as fh:
            self.assertNotIn("innerHTML", fh.read())

        hdr = self.login_as("dpo1")
        disclaimer = self.privacy.guidance.DISCLAIMER
        for method, path, body in (
            ("GET", "/api/governance/lineage/schema", None),
            ("GET", "/api/governance/discovery/unregistered", None),
            ("GET", "/api/governance/discovery/runs?user_id=user_402", None),
        ):
            s, _, raw, parsed = self.request(method, path, body=body, headers=hdr)
            self.assertEqual(s, 200)
            self.assertEqual(parsed.get("guidance"), disclaimer)
            cleaned = raw.replace(disclaimer, "")
            self.assertNotIn("compliant", cleaned.lower())
            self.assertNotIn("compliance", cleaned.lower())


if __name__ == "__main__":
    unittest.main()
