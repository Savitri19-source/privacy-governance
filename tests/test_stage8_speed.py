import os
import sys
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ORIG_SEED_APP_DIR = os.path.join(REPO_ROOT, "seed_app")
if ORIG_SEED_APP_DIR not in sys.path:
    sys.path.insert(0, ORIG_SEED_APP_DIR)

import privacy


class Stage8SpeedAndKdfTests(unittest.TestCase):
    def test_01_production_kdf_default_unchanged_and_override_requires_test_flag(self):
        self.assertEqual(privacy.config.PBKDF2_ITERATIONS, 200_000)

        saved_mode = os.environ.pop("PRIVACY_TEST_MODE", None)
        saved_iters = os.environ.pop("PRIVACY_TEST_KDF_ITERATIONS", None)
        try:
            self.assertEqual(privacy.auth._get_kdf_iterations(), 200_000)
            os.environ["PRIVACY_TEST_KDF_ITERATIONS"] = "500"
            # Without PRIVACY_TEST_MODE=1, override MUST be ignored
            self.assertEqual(privacy.auth._get_kdf_iterations(), 200_000)

            os.environ["PRIVACY_TEST_MODE"] = "1"
            self.assertEqual(privacy.auth._get_kdf_iterations(), 500)
        finally:
            os.environ.pop("PRIVACY_TEST_MODE", None)
            os.environ.pop("PRIVACY_TEST_KDF_ITERATIONS", None)
            if saved_mode is not None:
                os.environ["PRIVACY_TEST_MODE"] = saved_mode
            if saved_iters is not None:
                os.environ["PRIVACY_TEST_KDF_ITERATIONS"] = saved_iters

    def test_02_hashes_at_different_iterations_both_verify(self):
        salt = os.urandom(16)
        h_fast = privacy.auth._hash_password("Demo@12345", salt, iterations=1000)
        h_prod = privacy.auth._hash_password("Demo@12345", salt, iterations=200_000)
        self.assertTrue(privacy.auth._verify_stored_password("Demo@12345", salt, h_fast))
        self.assertTrue(privacy.auth._verify_stored_password("Demo@12345", salt, h_prod))
        self.assertFalse(privacy.auth._verify_stored_password("WrongPass!", salt, h_prod))


if __name__ == "__main__":
    unittest.main()
