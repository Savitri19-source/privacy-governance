"""Configuration constants and runtime path helpers for the privacy engine."""

import os
import re

PRIVACY_DIR = os.path.dirname(os.path.abspath(__file__))
SEED_APP_DIR = os.path.dirname(PRIVACY_DIR)
SCHEMA_PATH = os.path.join(PRIVACY_DIR, "schema.sql")

DEFAULT_GOVERNANCE_DB = os.path.join(SEED_APP_DIR, "governance.db")
DEFAULT_SHOP_DB = os.path.join(SEED_APP_DIR, "shop.db")
DEFAULT_AUDIT_KEY_PATH = os.path.join(PRIVACY_DIR, ".audit_key")
DEFAULT_APP_LOG_PATH = os.path.join(SEED_APP_DIR, "logs", "app.log")

PBKDF2_ITERATIONS = 200_000
SALT_BYTES = 16
IDLE_TIMEOUT_SECONDS = 30 * 60
ABSOLUTE_TIMEOUT_SECONDS = 8 * 3600
RATE_LIMIT_MAX_FAILURES = 5
RATE_LIMIT_WINDOW_SECONDS = 60

MAX_JSON_BODY_BYTES = 10 * 1024
AUDIT_LIMIT_MAX = 200
DISCOVERY_MAX_FILE_BYTES = 20 * 1024 * 1024
DISCOVERY_MAX_LINE_CHARS = 10_000
DISCOVERY_RATE_LIMIT_MAX = 10
DISCOVERY_RATE_LIMIT_WINDOW = 60
DISCOVERY_ROOT_NAMES = ("logs", "data")
GENESIS_HASH = "0" * 64
USER_ID_PATTERN = re.compile(r"^user_\d{3,6}$")


def get_seed_app_dir() -> str:
    return os.environ.get("PG_SEED_APP_DIR", SEED_APP_DIR)


def get_discovery_roots() -> list[str]:
    base = get_seed_app_dir()
    return [os.path.join(base, name) for name in DISCOVERY_ROOT_NAMES]


def get_governance_db_path() -> str:
    return os.environ.get("PG_GOVERNANCE_DB", DEFAULT_GOVERNANCE_DB)


def get_shop_db_path() -> str:
    return os.environ.get("PG_SHOP_DB", os.path.join(get_seed_app_dir(), "shop.db"))


def get_audit_key_path() -> str:
    return os.environ.get("PG_AUDIT_KEY_PATH", DEFAULT_AUDIT_KEY_PATH)


def get_app_log_path() -> str:
    return os.environ.get("PG_APP_LOG", DEFAULT_APP_LOG_PATH)


def get_demo_password() -> str:
    # DEMO ONLY: synthetic accounts for hackathon demonstration.
    return os.environ.get("PG_DEMO_PASSWORD", "Demo@12345")


def get_bind_host() -> str:
    return os.environ.get("PG_HOST", "127.0.0.1")
