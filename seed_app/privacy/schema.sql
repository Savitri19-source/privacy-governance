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
    created_at TEXT NOT NULL,
    disabled INTEGER NOT NULL DEFAULT 0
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
    channel TEXT NOT NULL CHECK(channel IN ('customer_ui', 'api', 'dpo_on_behalf', 'seed_demo', 'erasure')),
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

CREATE TABLE IF NOT EXISTS erasure_plans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT NOT NULL,
    mode TEXT NOT NULL CHECK(mode IN ('erase', 'anonymise')),
    trigger TEXT NOT NULL CHECK(trigger IN ('on_demand', 'retention')),
    requested_by TEXT NOT NULL,
    requested_role TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    discovery_run_id INTEGER NOT NULL REFERENCES discovery_runs(id),
    plan_hash TEXT NOT NULL,
    summary TEXT NOT NULL,
    audit_seq INTEGER REFERENCES audit_log(seq)
);

CREATE INDEX IF NOT EXISTS idx_erasure_plans_user ON erasure_plans(user_id);

CREATE TRIGGER IF NOT EXISTS trg_erasure_plans_no_update
BEFORE UPDATE ON erasure_plans
BEGIN
    SELECT RAISE(ABORT, 'erasure_plans is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_erasure_plans_no_delete
BEFORE DELETE ON erasure_plans
BEGIN
    SELECT RAISE(ABORT, 'erasure_plans is append-only');
END;

CREATE TABLE IF NOT EXISTS erasure_plan_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    plan_id INTEGER NOT NULL REFERENCES erasure_plans(id),
    layer TEXT NOT NULL,
    location TEXT NOT NULL,
    locator TEXT NOT NULL,
    category TEXT NOT NULL CHECK(category IN ('deleted', 'anonymised', 'retained', 'inaccessible', 'review')),
    fields TEXT NOT NULL,
    reason TEXT NOT NULL,
    purpose TEXT NOT NULL,
    content_fingerprint TEXT NOT NULL,
    masked_sample TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_erasure_plan_items_plan ON erasure_plan_items(plan_id);

CREATE TRIGGER IF NOT EXISTS trg_erasure_plan_items_no_update
BEFORE UPDATE ON erasure_plan_items
BEGIN
    SELECT RAISE(ABORT, 'erasure_plan_items is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_erasure_plan_items_no_delete
BEFORE DELETE ON erasure_plan_items
BEGIN
    SELECT RAISE(ABORT, 'erasure_plan_items is append-only');
END;

CREATE TABLE IF NOT EXISTS erasure_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    plan_id INTEGER NOT NULL UNIQUE REFERENCES erasure_plans(id),
    user_id TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT NULL,
    status TEXT NOT NULL CHECK(status IN ('running', 'completed', 'completed_with_exceptions', 'partial', 'failed')),
    executed_by TEXT NOT NULL,
    executed_role TEXT NOT NULL,
    collateral_check TEXT NULL,
    integrity_check TEXT NULL,
    verification TEXT NULL,
    certificate_id INTEGER NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_erasure_runs_one_running_per_user
ON erasure_runs(user_id) WHERE status = 'running';

CREATE TRIGGER IF NOT EXISTS trg_erasure_runs_no_delete
BEFORE DELETE ON erasure_runs
BEGIN
    SELECT RAISE(ABORT, 'erasure_runs cannot be deleted');
END;

CREATE TRIGGER IF NOT EXISTS trg_erasure_runs_restricted_update
BEFORE UPDATE ON erasure_runs
BEGIN
    SELECT CASE
        WHEN OLD.status IN ('completed', 'completed_with_exceptions')
            THEN RAISE(ABORT, 'completed erasure_runs cannot be modified')
        WHEN OLD.id != NEW.id
            OR OLD.plan_id != NEW.plan_id
            OR OLD.user_id != NEW.user_id
            OR OLD.started_at != NEW.started_at
            OR OLD.executed_by != NEW.executed_by
            OR OLD.executed_role != NEW.executed_role
            THEN RAISE(ABORT, 'immutable erasure_runs column cannot be modified')
    END;
END;

CREATE TABLE IF NOT EXISTS erasure_steps (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES erasure_runs(id),
    item_id INTEGER NOT NULL REFERENCES erasure_plan_items(id),
    status TEXT NOT NULL CHECK(status IN ('done', 'skipped', 'failed')),
    detail TEXT NOT NULL,
    records_affected INTEGER NOT NULL DEFAULT 0,
    ts TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_erasure_steps_run ON erasure_steps(run_id);

CREATE TRIGGER IF NOT EXISTS trg_erasure_steps_no_update
BEFORE UPDATE ON erasure_steps
BEGIN
    SELECT RAISE(ABORT, 'erasure_steps is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_erasure_steps_no_delete
BEFORE DELETE ON erasure_steps
BEGIN
    SELECT RAISE(ABORT, 'erasure_steps is append-only');
END;

CREATE TABLE IF NOT EXISTS identifier_digests (
    run_id INTEGER NOT NULL REFERENCES erasure_runs(id),
    kind TEXT NOT NULL CHECK(kind IN ('phone', 'email')),
    digest TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_identifier_digests_run ON identifier_digests(run_id);

CREATE TRIGGER IF NOT EXISTS trg_identifier_digests_no_update
BEFORE UPDATE ON identifier_digests
BEGIN
    SELECT RAISE(ABORT, 'identifier_digests is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_identifier_digests_no_delete
BEFORE DELETE ON identifier_digests
BEGIN
    SELECT RAISE(ABORT, 'identifier_digests is append-only');
END;

CREATE TABLE IF NOT EXISTS erasure_certificates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL UNIQUE REFERENCES erasure_runs(id),
    user_id TEXT NOT NULL,
    issued_at TEXT NOT NULL,
    body TEXT NOT NULL,
    body_hash TEXT NOT NULL,
    signature TEXT NOT NULL,
    audit_seq INTEGER NOT NULL REFERENCES audit_log(seq)
);

CREATE TRIGGER IF NOT EXISTS trg_erasure_certificates_no_update
BEFORE UPDATE ON erasure_certificates
BEGIN
    SELECT RAISE(ABORT, 'erasure_certificates is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_erasure_certificates_no_delete
BEFORE DELETE ON erasure_certificates
BEGIN
    SELECT RAISE(ABORT, 'erasure_certificates is append-only');
END;

CREATE TABLE IF NOT EXISTS suppression_list (
    user_id TEXT PRIMARY KEY,
    erased_at TEXT NOT NULL,
    run_id INTEGER NOT NULL REFERENCES erasure_runs(id)
);

CREATE TRIGGER IF NOT EXISTS trg_suppression_list_no_update
BEFORE UPDATE ON suppression_list
BEGIN
    SELECT RAISE(ABORT, 'suppression_list is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_suppression_list_no_delete
BEFORE DELETE ON suppression_list
BEGIN
    SELECT RAISE(ABORT, 'suppression_list is append-only');
END;

CREATE TABLE IF NOT EXISTS retention_policies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    version INTEGER NOT NULL,
    inactivity_days INTEGER NOT NULL CHECK(inactivity_days BETWEEN 1 AND 3650),
    notice_days INTEGER NOT NULL CHECK(notice_days BETWEEN 1 AND 90),
    action_mode TEXT NOT NULL CHECK(action_mode IN ('erase', 'anonymise')),
    scope TEXT NOT NULL,
    max_per_tick INTEGER NOT NULL CHECK(max_per_tick BETWEEN 1 AND 50),
    enabled INTEGER NOT NULL,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    audit_seq INTEGER REFERENCES audit_log(seq),
    UNIQUE(name, version)
);

CREATE TRIGGER IF NOT EXISTS trg_retention_policies_no_update
BEFORE UPDATE ON retention_policies
BEGIN
    SELECT RAISE(ABORT, 'retention_policies is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_retention_policies_no_delete
BEFORE DELETE ON retention_policies
BEGIN
    SELECT RAISE(ABORT, 'retention_policies is append-only');
END;

CREATE TABLE IF NOT EXISTS retention_schedules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT NOT NULL,
    policy_id INTEGER NOT NULL REFERENCES retention_policies(id),
    mode TEXT NOT NULL,
    notice_days INTEGER NOT NULL,
    last_activity_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    notice_sent_at TEXT NOT NULL,
    execute_at TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('notified', 'held', 'executing', 'retry', 'executed', 'cancelled', 'needs_attention')),
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TEXT NULL,
    plan_id INTEGER NULL REFERENCES erasure_plans(id),
    run_id INTEGER NULL REFERENCES erasure_runs(id),
    certificate_id INTEGER NULL,
    contact_masked TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_retention_schedules_one_active
ON retention_schedules(user_id)
WHERE status IN ('notified', 'held', 'executing', 'retry', 'needs_attention');

CREATE TRIGGER IF NOT EXISTS trg_retention_schedules_no_delete
BEFORE DELETE ON retention_schedules
BEGIN
    SELECT RAISE(ABORT, 'retention_schedules cannot be deleted');
END;

CREATE TRIGGER IF NOT EXISTS trg_retention_schedules_immutable_cols
BEFORE UPDATE ON retention_schedules
BEGIN
    SELECT CASE
        WHEN OLD.id != NEW.id
            OR OLD.user_id != NEW.user_id
            OR OLD.policy_id != NEW.policy_id
            OR OLD.mode != NEW.mode
            OR OLD.notice_days != NEW.notice_days
            OR OLD.last_activity_at != NEW.last_activity_at
            OR OLD.expires_at != NEW.expires_at
            OR OLD.notice_sent_at != NEW.notice_sent_at
            OR OLD.created_at != NEW.created_at
            THEN RAISE(ABORT, 'immutable retention_schedules column cannot be modified')
    END;
END;

CREATE TABLE IF NOT EXISTS retention_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    schedule_id INTEGER NULL REFERENCES retention_schedules(id),
    user_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    detail TEXT NOT NULL,
    ts TEXT NOT NULL,
    simulated INTEGER NOT NULL,
    audit_seq INTEGER NOT NULL REFERENCES audit_log(seq)
);

CREATE INDEX IF NOT EXISTS idx_retention_events_sched ON retention_events(schedule_id);
CREATE INDEX IF NOT EXISTS idx_retention_events_user ON retention_events(user_id);

CREATE TRIGGER IF NOT EXISTS trg_retention_events_no_update
BEFORE UPDATE ON retention_events
BEGIN
    SELECT RAISE(ABORT, 'retention_events is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_retention_events_no_delete
BEFORE DELETE ON retention_events
BEGIN
    SELECT RAISE(ABORT, 'retention_events is append-only');
END;

CREATE TABLE IF NOT EXISTS retention_hold_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT NOT NULL,
    action TEXT NOT NULL CHECK(action IN ('place', 'release')),
    reason TEXT NOT NULL,
    actor TEXT NOT NULL,
    actor_role TEXT NOT NULL,
    ts TEXT NOT NULL,
    audit_seq INTEGER NOT NULL REFERENCES audit_log(seq)
);

CREATE INDEX IF NOT EXISTS idx_retention_hold_events_user ON retention_hold_events(user_id);

CREATE TRIGGER IF NOT EXISTS trg_retention_hold_events_no_update
BEFORE UPDATE ON retention_hold_events
BEGIN
    SELECT RAISE(ABORT, 'retention_hold_events is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_retention_hold_events_no_delete
BEFORE DELETE ON retention_hold_events
BEGIN
    SELECT RAISE(ABORT, 'retention_hold_events is append-only');
END;

CREATE VIEW IF NOT EXISTS retention_hold_current AS
SELECT
    he.user_id,
    he.action,
    he.reason,
    he.actor,
    he.actor_role,
    he.ts,
    he.id AS last_event_id,
    he.audit_seq
FROM retention_hold_events he
INNER JOIN (
    SELECT user_id, MAX(id) AS max_id
    FROM retention_hold_events
    GROUP BY user_id
) latest ON he.id = latest.max_id;

CREATE TABLE IF NOT EXISTS retention_keep_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT NOT NULL,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    audit_seq INTEGER NOT NULL REFERENCES audit_log(seq)
);

CREATE INDEX IF NOT EXISTS idx_retention_keep_events_user ON retention_keep_events(user_id);

CREATE TRIGGER IF NOT EXISTS trg_retention_keep_events_no_update
BEFORE UPDATE ON retention_keep_events
BEGIN
    SELECT RAISE(ABORT, 'retention_keep_events is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_retention_keep_events_no_delete
BEFORE DELETE ON retention_keep_events
BEGIN
    SELECT RAISE(ABORT, 'retention_keep_events is append-only');
END;

CREATE TABLE IF NOT EXISTS notifications_outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT NOT NULL,
    schedule_id INTEGER NULL REFERENCES retention_schedules(id),
    kind TEXT NOT NULL CHECK(kind IN ('retention_advance_notice', 'retention_cancelled', 'retention_executed')),
    channel TEXT NOT NULL CHECK(channel IN ('email', 'sms')),
    to_masked TEXT NOT NULL,
    subject TEXT NOT NULL,
    body TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'simulated_not_sent',
    simulated INTEGER NOT NULL DEFAULT 1 CHECK(simulated = 1),
    created_at TEXT NOT NULL,
    audit_seq INTEGER NOT NULL REFERENCES audit_log(seq)
);

CREATE INDEX IF NOT EXISTS idx_notifications_outbox_user ON notifications_outbox(user_id);

CREATE TRIGGER IF NOT EXISTS trg_notifications_outbox_no_update
BEFORE UPDATE ON notifications_outbox
BEGIN
    SELECT RAISE(ABORT, 'notifications_outbox is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_notifications_outbox_no_delete
BEFORE DELETE ON notifications_outbox
BEGIN
    SELECT RAISE(ABORT, 'notifications_outbox is append-only');
END;

CREATE TABLE IF NOT EXISTS access_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    simulated INTEGER NOT NULL DEFAULT 0,
    actor_key TEXT NOT NULL,
    actor_role TEXT NOT NULL,
    ip TEXT NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    query_table TEXT NULL,
    status INTEGER NOT NULL,
    rows_returned INTEGER NOT NULL DEFAULT 0,
    anonymous INTEGER NOT NULL DEFAULT 0,
    outcome TEXT NOT NULL CHECK(outcome IN ('ok', 'denied', 'not_found', 'bad_request', 'error'))
);

CREATE INDEX IF NOT EXISTS idx_access_events_actor_ts ON access_events(actor_key, ts);

CREATE TRIGGER IF NOT EXISTS trg_access_events_no_update
BEFORE UPDATE ON access_events
BEGIN
    SELECT RAISE(ABORT, 'access_events is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_access_events_no_delete
BEFORE DELETE ON access_events
BEGIN
    SELECT RAISE(ABORT, 'access_events is append-only');
END;

CREATE TABLE IF NOT EXISTS access_event_subjects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id INTEGER NOT NULL REFERENCES access_events(id),
    table_name TEXT NOT NULL,
    user_id TEXT NULL,
    confidence TEXT NOT NULL DEFAULT 'confirmed' CHECK(confidence IN ('confirmed', 'possible')),
    fields_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_access_event_subjects_event ON access_event_subjects(event_id);

CREATE TRIGGER IF NOT EXISTS trg_access_event_subjects_no_update
BEFORE UPDATE ON access_event_subjects
BEGIN
    SELECT RAISE(ABORT, 'access_event_subjects is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_access_event_subjects_no_delete
BEFORE DELETE ON access_event_subjects
BEGIN
    SELECT RAISE(ABORT, 'access_event_subjects is append-only');
END;

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    dedupe_key TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL CHECK(status IN ('detected', 'investigating', 'confirmed', 'contained', 'closed', 'false_positive')),
    severity TEXT NOT NULL CHECK(severity IN ('low', 'medium', 'high', 'critical')),
    actor_key TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    rules_json TEXT NOT NULL,
    explanations_json TEXT NOT NULL,
    exposed_people_count INTEGER NOT NULL DEFAULT 0,
    possibly_exposed_count INTEGER NOT NULL DEFAULT 0,
    evidence_digest TEXT NOT NULL,
    simulated INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);

CREATE TRIGGER IF NOT EXISTS trg_incidents_no_delete
BEFORE DELETE ON incidents
BEGIN
    SELECT RAISE(ABORT, 'incidents cannot be deleted');
END;

CREATE TABLE IF NOT EXISTS incident_events (
    incident_id INTEGER NOT NULL REFERENCES incidents(id),
    event_id INTEGER NOT NULL REFERENCES access_events(id),
    PRIMARY KEY (incident_id, event_id)
);

CREATE TABLE IF NOT EXISTS incident_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL REFERENCES incidents(id),
    author TEXT NOT NULL,
    ts TEXT NOT NULL,
    text TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS trg_incident_notes_no_update
BEFORE UPDATE ON incident_notes
BEGIN
    SELECT RAISE(ABORT, 'incident_notes is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_incident_notes_no_delete
BEFORE DELETE ON incident_notes
BEGIN
    SELECT RAISE(ABORT, 'incident_notes is append-only');
END;

CREATE TABLE IF NOT EXISTS incident_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL REFERENCES incidents(id),
    user_id TEXT NOT NULL,
    channel TEXT NOT NULL DEFAULT 'email',
    to_masked TEXT NOT NULL,
    subject TEXT NOT NULL,
    body TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'simulated_not_sent',
    simulated INTEGER NOT NULL DEFAULT 1 CHECK(simulated = 1),
    created_at TEXT NOT NULL,
    audit_seq INTEGER NOT NULL REFERENCES audit_log(seq),
    UNIQUE(incident_id, user_id)
);

CREATE TRIGGER IF NOT EXISTS trg_incident_alerts_no_update
BEFORE UPDATE ON incident_alerts
BEGIN
    SELECT RAISE(ABORT, 'incident_alerts is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_incident_alerts_no_delete
BEFORE DELETE ON incident_alerts
BEGIN
    SELECT RAISE(ABORT, 'incident_alerts is append-only');
END;

CREATE TABLE IF NOT EXISTS baseline_snapshot (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    line_count INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    baseline_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS trg_baseline_snapshot_no_update
BEFORE UPDATE ON baseline_snapshot
BEGIN
    SELECT RAISE(ABORT, 'baseline_snapshot is immutable');
END;

CREATE TRIGGER IF NOT EXISTS trg_baseline_snapshot_no_delete
BEFORE DELETE ON baseline_snapshot
BEGIN
    SELECT RAISE(ABORT, 'baseline_snapshot is immutable');
END;

CREATE INDEX IF NOT EXISTS idx_erasure_runs_status ON erasure_runs(status);
CREATE INDEX IF NOT EXISTS idx_retention_schedules_status ON retention_schedules(status);
CREATE INDEX IF NOT EXISTS idx_notifications_outbox_sched ON notifications_outbox(schedule_id);
CREATE INDEX IF NOT EXISTS idx_incidents_last_seen ON incidents(last_seen);
CREATE INDEX IF NOT EXISTS idx_incident_alerts_user ON incident_alerts(user_id);
