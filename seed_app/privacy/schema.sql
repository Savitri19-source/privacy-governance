CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS accounts (
    id INTEGER PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('admin', 'dpo', 'staff', 'customer')),
    user_id TEXT NULL,
    pw_salt BLOB NOT NULL,
    pw_hash BLOB NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    account_id INTEGER NOT NULL REFERENCES accounts(id),
    created_at TEXT,
    expires_at TEXT,
    ip TEXT
);

CREATE TABLE IF NOT EXISTS audit_log (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    actor_role TEXT NOT NULL,
    event_type TEXT NOT NULL,
    subject_user_id TEXT NULL,
    payload TEXT NOT NULL,
    simulated INTEGER NOT NULL DEFAULT 0,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL UNIQUE
);

CREATE INDEX IF NOT EXISTS idx_audit_subject ON audit_log(subject_user_id);
CREATE INDEX IF NOT EXISTS idx_audit_event_type ON audit_log(event_type);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts);

CREATE TRIGGER IF NOT EXISTS trg_audit_no_update
BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_no_delete
BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;

CREATE TABLE IF NOT EXISTS consent_purposes (
    purpose_id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    description TEXT NOT NULL,
    basis TEXT NOT NULL CHECK(basis IN ('consent', 'contract', 'legitimate_interest')),
    consent_based INTEGER NOT NULL,
    min_age INTEGER NULL
);

CREATE TABLE IF NOT EXISTS field_registry (
    id INTEGER PRIMARY KEY,
    layer TEXT NOT NULL CHECK(layer IN ('sqlite', 'file')),
    location TEXT NOT NULL,
    field TEXT NOT NULL,
    purpose_id TEXT NOT NULL REFERENCES consent_purposes(purpose_id),
    necessity TEXT NOT NULL CHECK(necessity IN ('required', 'optional')),
    UNIQUE(layer, location, field, purpose_id)
);

CREATE TABLE IF NOT EXISTS consent_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT NOT NULL,
    purpose_id TEXT NOT NULL REFERENCES consent_purposes(purpose_id),
    action TEXT NOT NULL CHECK(action IN ('grant', 'withdraw')),
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    actor_role TEXT NOT NULL,
    channel TEXT NOT NULL CHECK(channel IN ('customer_ui', 'api', 'dpo_on_behalf', 'seed_demo')),
    policy_version TEXT NOT NULL,
    purpose_text_hash TEXT NOT NULL,
    audit_seq INTEGER NOT NULL REFERENCES audit_log(seq)
);

CREATE INDEX IF NOT EXISTS idx_consent_events_user_purpose ON consent_events(user_id, purpose_id);

CREATE TRIGGER IF NOT EXISTS trg_consent_no_update
BEFORE UPDATE ON consent_events
BEGIN
    SELECT RAISE(ABORT, 'consent_events is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_consent_no_delete
BEFORE DELETE ON consent_events
BEGIN
    SELECT RAISE(ABORT, 'consent_events is append-only');
END;

CREATE VIEW IF NOT EXISTS consent_current AS
SELECT
    ce.user_id,
    ce.purpose_id,
    CASE WHEN ce.action = 'grant' THEN 'granted' ELSE 'withdrawn' END AS status,
    ce.ts AS since,
    ce.id AS last_event_id,
    ce.audit_seq,
    ce.policy_version,
    ce.purpose_text_hash
FROM consent_events ce
INNER JOIN (
    SELECT user_id, purpose_id, MAX(id) AS max_id
    FROM consent_events
    GROUP BY user_id, purpose_id
) latest ON ce.id = latest.max_id;

CREATE TABLE IF NOT EXISTS discovery_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT NOT NULL,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    actor_role TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('completed', 'completed_with_errors')),
    locations_scanned INTEGER NOT NULL,
    locations_with_matches INTEGER NOT NULL,
    confirmed_records INTEGER NOT NULL,
    possible_records INTEGER NOT NULL,
    scan_errors TEXT NOT NULL,
    result_hash TEXT NOT NULL,
    audit_seq INTEGER NOT NULL REFERENCES audit_log(seq)
);

CREATE TABLE IF NOT EXISTS discovery_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES discovery_runs(id),
    layer TEXT NOT NULL,
    location TEXT NOT NULL,
    locator TEXT NOT NULL,
    kind TEXT NOT NULL,
    identifiers_found TEXT NOT NULL,
    fields TEXT NOT NULL,
    match_basis TEXT NOT NULL,
    confidence TEXT NOT NULL CHECK(confidence IN ('confirmed', 'possible')),
    masked_sample TEXT NOT NULL,
    purposes TEXT NOT NULL,
    sensitivity_hint TEXT NULL,
    status TEXT NOT NULL,
    content_fingerprint TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_discovery_runs_user ON discovery_runs(user_id);
CREATE INDEX IF NOT EXISTS idx_discovery_findings_run ON discovery_findings(run_id);

CREATE TRIGGER IF NOT EXISTS trg_discovery_runs_no_update
BEFORE UPDATE ON discovery_runs
BEGIN
    SELECT RAISE(ABORT, 'discovery_runs is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_discovery_runs_no_delete
BEFORE DELETE ON discovery_runs
BEGIN
    SELECT RAISE(ABORT, 'discovery_runs is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_discovery_findings_no_update
BEFORE UPDATE ON discovery_findings
BEGIN
    SELECT RAISE(ABORT, 'discovery_findings is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_discovery_findings_no_delete
BEFORE DELETE ON discovery_findings
BEGIN
    SELECT RAISE(ABORT, 'discovery_findings is append-only');
END;
