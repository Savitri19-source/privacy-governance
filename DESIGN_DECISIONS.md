# Design Decisions — PS6 Privacy Governance Engine

## 1. Sidecar Hook vs. Rewriting `app.py`
- **Problem:** The seed application (`seed_app/app.py`) has no authentication, consent checks, or audit logging, and organiser rules forbid rewriting it.
- **Options:**
  1. Rewrite `app.py` from scratch with integrated middleware and new route handlers.
  2. Build an external reverse proxy in front of `app.py`.
  3. Inject a minimal sidecar dispatch hook (`privacy.hooks.dispatch(self, method)`) at the top of `do_GET` and `do_POST` while leaving existing route logic intact.
- **Choice:** Option 3 — sidecar dispatch hook.
- **Trade-off:** Keeps `app.py` diff to ~15 lines and preserves exact baseline response shapes in `monitor` mode without duplicating SQL, at the cost of coupling via `handler.out` wrapping to observe row counts.

## 2. Separate `governance.db`
- **Problem:** Governance state (accounts, sessions, settings, tamper-evident audit log) must be persisted without altering `shop.db`'s schema or data.
- **Options:**
  1. Add governance tables directly into `shop.db`.
  2. Store governance tables in a separate SQLite file `seed_app/governance.db`.
- **Choice:** Option 2 — separate `governance.db`.
- **Trade-off:** Preserves `shop.db` cleanly so `seed.py` can rebuild `shop.db` independently, while requiring explicit cross-database coordination when later stages modify both databases.

## 3. `ATTACH` for Atomic Cross-File Transactions
- **Problem:** Later stages (consent-gated erasure and retention) will update `shop.db` and write proof/audit records to `governance.db` atomically.
- **Options:**
  1. Two separate commits across two SQLite connections (risking partial failure).
  2. Use SQLite's `ATTACH DATABASE` with the default rollback journal mode.
- **Choice:** Option 2 — keep default journal mode (do not enable WAL) so `ATTACH` supports atomic cross-file commits.
- **Trade-off:** Slightly lower concurrent write throughput than WAL mode, in exchange for true atomic commits across `shop.db` and `governance.db`.

## 4. HMAC Hash Chain (and Its Limits)
- **Problem:** Audit records must be tamper-evident and append-only.
- **Options:**
  1. Plain relational table with no cryptographic chaining.
  2. External ledger / blockchain service.
  3. SQLite `BEFORE UPDATE`/`BEFORE DELETE` triggers combined with an HMAC-SHA256 hash chain (`prev_hash + "|" + canonical_json`).
- **Choice:** Option 3 — local triggers + HMAC-SHA256 chain.
- **Trade-off:** Detects row modification, reordering, and sequence gaps without external dependencies; however, an attacker with host filesystem access to both `governance.db` and `.audit_key` could drop triggers and recompute the chain (mitigated operationally by publishing the head hash as an external anchor).

## 5. Monitor and Enforce Modes
- **Problem:** Existing judge/organiser scripts expect unauthenticated access to seed endpoints by default, while privacy governance requires RBAC enforcement.
- **Options:**
  1. Enforce auth on all endpoints immediately (breaks baseline compatibility).
  2. Support `monitor` (default: pass-through + audit) and `enforce` (RBAC + deny logging), switchable at runtime via `/api/governance/mode`.
- **Choice:** Option 2 — `monitor` default with runtime switch to `enforce`.
- **Trade-off:** Adds a mode check per request, but guarantees zero-regression baseline behaviour out of the box while enabling full enforcement on demand.

## 6. Demo Clock
- **Problem:** Retention expiry and session/notice workflows spanning months cannot be demonstrated in real time.
- **Options:**
  1. Mock system time only in unit tests.
  2. Provide a persistent `clock_offset_seconds` setting (`privacy.clock.now()`) controllable via `/api/governance/clock` (admin-only, audited with `simulated=1`).
- **Choice:** Option 2 — persistent demo clock with explicit `simulated` flag.
- **Trade-off:** Every module must call `clock.now()` instead of `datetime.utcnow()`, but enables live, repeatable demonstrations of time-dependent governance rules.

## 7. Standard Library Only
- **Problem:** The hackathon environment permits Python 3 standard library only, with no internet or third-party packages.
- **Options:**
  1. Vendor third-party frameworks (Flask, PyJWT, cryptography).
  2. Use only Python 3 stdlib (`http.server`, `sqlite3`, `hashlib`, `hmac`, `secrets`, `json`, `threading`).
- **Choice:** Option 2 — Python 3 standard library only.
- **Trade-off:** Requires implementing HTTP routing, PBKDF2 password hashing, cookie parsing, and rate limiting directly, but guarantees zero-dependency portability and fast startup.

## 8. Append-Only Consent Ledger + View vs. Mutable State Table
- **Problem:** Storing current consent status in a mutable table risks drift between state and audit history.
- **Options:**
  1. Mutable `user_consents` table updated in place.
  2. Append-only `consent_events` ledger with `BEFORE UPDATE`/`BEFORE DELETE` triggers and a `consent_current` SQLite `VIEW` over `MAX(id)` per `(user_id, purpose_id)`.
- **Choice:** Option 2 — single-source-of-truth ledger + view.
- **Trade-off:** Slightly more work on read (index on `(user_id, purpose_id)` keeps it fast), in exchange for zero state drift and full historical auditability.

## 9. Policy Version and Purpose Text Hash in Evidence
- **Problem:** Recording only `purpose_id='marketing_sms'` does not prove what wording or data-field list the user saw when consenting.
- **Options:**
  1. Store only `purpose_id` and timestamp.
  2. Store `policy_version` and `purpose_text_hash` (SHA-256 of label + description + sorted registered fields) on every ledger event.
- **Choice:** Option 2 — embed `policy_version` and `purpose_text_hash`.
- **Trade-off:** Any future wording or field-mapping change produces a distinct hash, making historical consent scope verifiable.

## 10. Opt-In Default
- **Problem:** Existing users in `shop.db` have no consent records initially.
- **Options:**
  1. Treat missing consent rows as implicitly granted (opt-out).
  2. Treat missing consent rows as `never_granted` and deny consent-based actions until explicitly granted (opt-in).
- **Choice:** Option 2 — opt-in default.
- **Trade-off:** Requires running `seed_consent.py` for demo baselines, but prevents silent processing without affirmative consent.

## 11. Contract / Legitimate-Interest Purposes Are Not Toggles
- **Problem:** Users should see all purposes for their data, including non-consent ones (`contract`, `legitimate_interest`), without misleading "off" switches.
- **Options:**
  1. Show toggles for all 8 purposes.
  2. Show non-consent purposes in a separate read-only section and return `409 not_consent_based` on grant/withdraw calls, noting that `basis` is a transparency mapping rather than a legal determination.
- **Choice:** Option 2 — honest read-only display + `409`.
- **Trade-off:** Avoids fake consent theater while guiding users toward erasure requests for non-consent data.

## 12. Asymmetric On-Behalf Rights
- **Problem:** DPOs/admins may need to honour an offline withdrawal request, but should never manufacture consent on someone's behalf.
- **Options:**
  1. Allow DPOs/admins to both grant and withdraw on behalf.
  2. Allow `dpo`/`admin` to withdraw on behalf (`channel='dpo_on_behalf'`), while rejecting on-behalf grants with `403`.
- **Choice:** Option 2 — asymmetric on-behalf rights.
- **Trade-off:** Requires customers to authenticate themselves to grant consent, preventing staff-side consent spoofing.

## 13. Fail-Closed Enforcement & Millisecond Race Trade-Off
- **Problem:** If `governance.db` is unavailable during `POST /api/marketing/send/<id>`, or a withdrawal happens concurrently with an in-flight send, how should the hook behave?
- **Options:**
  1. Fail open (send SMS if governance check errors).
  2. Fail closed (`503 consent_check_unavailable`), checking `consent_current` immediately before invoking the seed handler.
- **Choice:** Option 2 — fail closed immediately before action execution.
- **Trade-off:** Availability of `governance.db` is required for consent-gated actions, and a withdrawal committed in the exact same millisecond as an already-checked request may not be observed (documented in `guidance.LIMITATIONS`).

## 14. Age Rule as a Product Guardrail
- **Problem:** Users under 18 (`users.dob` vs `clock.now()`) should not be enrolled in marketing or analytics consent.
- **Options:**
  1. Rely only on UI age text.
  2. Enforce `min_age` in both `record_change` (403 `age_restricted`) and `consent.check()` (blocks even if a grant row exists).
- **Choice:** Option 2 — server-side age guardrail.
- **Trade-off:** Serves as a technical product guardrail (not a legal determination of age-verification sufficiency).

## 15. Deterministic Rule-Based Matching vs. ML
- **Problem:** Discovery feeds future automated erasure; false positives could destroy another person's records.
- **Options:**
  1. Fuzzy / probabilistic ML entity matching.
  2. Deterministic rule-based matching (exact `user_id`, normalised 10-digit phone, lowercased exact email).
- **Choice:** Option 2 — deterministic rule-based matching only.
- **Trade-off:** Can miss misspelt or nicknamed references (documented in `guidance.LIMITATIONS`), but every match is explainable by a named rule in `match_basis` and prevents destructive false positives.

## 16. Strong vs. Weak Match Tiers
- **Problem:** Names and addresses in `shop.db` are randomly generated and not unique across users.
- **Options:**
  1. Treat name or address matches as confirmed.
  2. Separate STRONG matches (`user_id`, normalised phone, exact email -> `confirmed`) from WEAK matches (name-only or address-only -> `possible`, excluded from confirmed totals and requiring human review).
- **Choice:** Option 2 — two-tier confidence model.
- **Trade-off:** Requires human review for weak matches, but guarantees name/address collisions never inflate confirmed counts or trigger auto-erasure.

## 17. Read-Only `mode=ro` Scanning
- **Problem:** Discovery must never alter application data or logs.
- **Options:**
  1. Open `shop.db` with a normal SQLite connection.
  2. Open `shop.db` with `sqlite3.connect("file:...?mode=ro", uri=True)` and files in read-only mode after `os.path.realpath` root validation.
- **Choice:** Option 2 — OS/SQLite-enforced read-only access.
- **Trade-off:** Requires URI path formatting, in exchange for a hard guarantee that discovery cannot mutate `shop.db`.

## 18. Masked Findings + HMAC Content Fingerprints
- **Problem:** Storing raw matched records in `discovery_findings` would turn `governance.db` into a second unmasked PII store.
- **Options:**
  1. Store raw matched text in `discovery_findings`.
  2. Store masked samples (`mask_text`, max 80 chars) alongside an HMAC-SHA256 `content_fingerprint` of the raw record.
- **Choice:** Option 2 — masked samples + HMAC fingerprints.
- **Trade-off:** Keeps PII out of `governance.db` while letting Stage 4 detect whether a record changed between discovery and erasure.

## 19. Declared vs. Observed Lineage, Shadow-Data Scan, and Evidence Retention
- **Problem:** A static architecture diagram can mislead by showing flows where a specific person has no records (e.g., `user_402` in analytics) or hiding undocumented files.
- **Options:**
  1. Render only static declared edges.
  2. Distinguish `observed` (solid, evidence at both ends) from `declared` (dashed, `evidence_count=0`), surface unregistered files (`status='unregistered'`), and show `governance.db` tables as `retained_as_evidence: true` excluded from subject totals.
- **Choice:** Option 2 — evidence-backed lineage + shadow-data scan + explicit governance evidence lane.
- **Trade-off:** Slightly richer graph schema, in exchange for honest, auditable lineage.

## 20. Files-First, SQL-Last Execution Order & Idempotent Resume
- **Problem:** Erasure spans both flat files (`logs/`, `data/`) and SQLite (`shop.db` + `governance.db`), which cannot share a single filesystem-level transaction.
- **Choice:** Capture the subject's raw identity profile in memory first, transform files one at a time via atomic temp-file write + `fsync` + `os.replace` (checking `st_size`/`st_mtime_ns` under a process lock), and commit all SQLite updates/deletes, consent withdrawals, account disabling, `suppression_list`, and `erasure_sql_committed` audit entry in one `BEGIN IMMEDIATE` cross-DB transaction (`ATTACH DATABASE` with default journal mode).
- **Trade-off:** If a file step fails midway, the run is marked `partial` and can be safely resumed from not-done steps because every step is idempotent; SQLite remains untouched until all file steps succeed.

## 21. Anonymise-In-Place Tombstone vs. Deleting `users` Row
- **Problem:** `orders.user_id` and `tickets.user_id` have `NOT NULL REFERENCES users(id)` foreign keys. Deleting the `users` row would either fail `PRAGMA foreign_keys=ON` or destroy non-personal sales facts.
- **Choice:** Keep the `users` row as a surrogate-key tombstone (`name='Erased user'`, all personal columns `NULL`, `id` and `created_at` kept) in both `erase` and `anonymise` modes.
- **Trade-off:** The surrogate `user_id` remains linked to non-personal order facts, which is documented in `guidance.LIMITATIONS`.

## 22. Declarative Policy Table With Reasons
- **Problem:** Hardcoding erasure rules inside execution loops obscures why a record was deleted, anonymised, or retained.
- **Choice:** Express all SQLite and file rules in a declarative table (`privacy/policy.py`) with a human-readable `reason` string per rule, surfaced in every plan, UI preview, and certificate.

## 23. HMAC Identifier Digests Instead of Stored PII for Later Verification
- **Problem:** Post-erasure verification (and later certificate re-verification) needs to prove that the subject's phone/email do not reappear, without storing raw PII in `governance.db`.
- **Choice:** Store `HMAC-SHA256(audit_key, normalised_phone10)` and `HMAC-SHA256(audit_key, lower_email)` in `identifier_digests` before erasure. `verify.scan_digests` re-extracts identifiers from current DB/files and compares HMAC digests.
- **Trade-off:** Cannot verify name/address residue after the in-memory profile is discarded, only strong phone/email digests.

## 24. Collateral-Damage Hashing
- **Problem:** Erasure must prove it did not corrupt other users' records or non-personal columns of the subject's retained rows.
- **Choice:** Hash all non-planned rows/lines and non-personal columns (`orders.item`, `amount`, `status`, `created_at`) before execution and verify `before == after` for every location afterwards.

## 25. Fail-Safe Handling of Unknown, Unregistered, and Look-Alike Data
- **Problem:** Name-only/address-only matches (`confidence='possible'`) or unregistered/undeclared files could belong to another person or have unknown semantics.
- **Choice:** Never auto-modify them. Route them to `review_items`, mark the run `completed_with_exceptions`, and list them on the certificate as "not erased: needs human review".

## 26. Guardrails Against Unauthorised or Accidental Erasure
- **Problem:** Erasure is irreversible.
- **Choice:** Require short-lived plans (15-minute TTL), exact typed confirmation (`ERASE <user_id>`), password re-entry for every role (including `dpo`/`admin`), and freshness verification via `content_fingerprint` re-check.

## 27. No Pre-Erasure Snapshot
- **Problem:** Keeping a pre-erasure backup or undo snapshot would defeat the purpose of erasure.
- **Choice:** Never store pre-erasure snapshots; demo restoration is handled externally by `scripts/reset_demo.py`.

## 28. Symmetric Certificate Signature Limits & Restore Guard
- **Problem:** Certificates are signed with the server's symmetric HMAC audit key, and restoring an old backup could reintroduce erased users.
- **Choice:** Document in `guidance.LIMITATIONS` that symmetric signatures prove integrity to the operator (not a third party unless the audit head hash is published externally), and provide `privacy/restore_guard.py` (`reapply_suppressed`) while noting it only protects if run after restores.

## 29. Person-Level Inactivity Retention vs. Record-Level Retention
- **Problem:** Supporting arbitrary record-level retention (e.g. pruning old log lines for active users) adds high complexity and risks breaking operational logs.
- **Choice:** Scope Stage 5 to person-level inactivity retention (`last_activity_at` = `MAX(users.created_at, latest order, latest ticket, latest keep event)`), treating naive `shop.db` ISO timestamps as UTC, and delegating execution to the Stage 4 erasure engine with `trigger='retention'`. Record-level retention is documented in `guidance.LIMITATIONS`.

## 30. Notice-Period Invariant (`execute_at = MAX(expires_at, notice_sent_at + notice_days)`)
- **Problem:** If an administrator advances the demo clock by years in a single jump, a naive `expires_at <= now` check would erase users immediately without ever giving them an advance notice window.
- **Choice:** Enforce `execute_at = MAX(expires_at, notice_sent_at + notice_days)` and require a recorded `notice_sent_at` before any scheduled erasure can execute. Even a 3000-day clock jump only triggers the simulated notice on the first tick, and only executes after `notice_days` elapse from `notice_sent_at`.

## 31. In-Process Scheduler + Manual Run + CLI vs. OS Cron
- **Problem:** External cron or third-party schedulers violate the Python standard-library-only constraint and complicate single-command hackathon demos.
- **Choice:** Run a daemon `threading.Thread` inside the app process (controlled by `PG_SCHEDULER` and `PG_SCHEDULER_INTERVAL`) alongside `POST /api/governance/retention/run` and `python -m privacy.scheduler --once`. Document in `guidance.LIMITATIONS` that ticks only run while the app process is alive.

## 32. Demo Clock and `simulated` Flag
- **Problem:** Demonstrating 180-day retention requires advancing time without mutating OS clocks or falsifying real-world timestamps.
- **Choice:** Use `clock.now()` for all retention calculations and flag `retention_events.simulated = 1` and `audit_log.simulated = 1` whenever `clock_offset_seconds != 0`.

## 33. System Actor With Database-Validated `RetentionAuthorisation`
- **Problem:** Scheduled retention runs have no human user present to type `"ERASE user_402"` or re-enter a password, yet Stage 4's `execute()` must not be weakened for HTTP callers.
- **Choice:** Introduce an internal-only `RetentionAuthorisation(schedule_id)` dataclass that cannot be passed via HTTP (HTTP `/erasure/execute` rejects unknown keys). `erasure.execute()` validates `RetentionAuthorisation` directly against `governance.db` (schedule exists, `status='executing'`, `notice_sent_at` recorded, `execute_at <= now`, no active hold, matching `user_id`) and skips only the human phrase/password checks.

## 34. Pilot Cohort Scope, Per-Tick Caps, and Impact Acknowledgement
- **Problem:** Applying a 180-day policy to all 500 synthetic users at once could trigger mass unintended erasures during a demo.
- **Choice:** Default policy v1 scopes only `["user_402"]` with `max_per_tick=5`. Changing the policy requires `ack_impact` matching the server-computed immediate impact (`409 impact_ack_required` otherwise).

## 35. Holds Ledger, Keep-My-Account, Retries, and PII-Free Notices
- **Problem:** Legal/DPO holds must be auditable, customers need an easy way to keep their account, transient failures shouldn't lose progress, and outbox notices must not become a new PII store.
- **Choice:** Store holds in an append-only `retention_hold_events` ledger + `retention_hold_current` view; expose an equally prominent `Keep my account` button next to `Erase my data now` on `/consent`; retry failed executions with `2**attempts` minute backoff escalating to `needs_attention` after 3 attempts; and address simulated notices as `"Hello,"` using masked contacts only.

## Stage 6: Breach Detection
- **Rule-Based + Median/MAD vs. ML:** Deterministic rules (`R1`–`R5`) and robust modified z-score (`0.6745 * (x - median) / max(MAD, MAD_FLOOR)`) over 10-minute buckets provide explainable thresholds, require zero training corpus beyond the 300-line `access.log`, and run in milliseconds on low-end devices.
- **Exposure Derived From Response Body:** `access_event_subjects` records only what a 2xx response actually returned (`user_id` + returned field names), never raw values (`name`, `email`, `phone`, `address`). Client disconnects mid-send are treated conservatively as exposed.
- **Anonymous Reads in MONITOR Mode:** A single anonymous read logs `anonymous=1` without creating an incident; `R5` only escalates severity when `R1`–`R4` also fire, preventing false positives on legacy demo calls.
- **Static Baseline (No Auto-Update):** The baseline is computed solely from the seeded `logs/access.log` and never auto-updated from live or flagged traffic, preventing attackers from poisoning the baseline.
- **Dedupe Window & Human Confirmation:** Incidents dedupe on `(actor_key, rule_family, 10-min bucket)` so repeated requests update `last_seen` and exposure sets rather than spamming alerts. Detection produces `"suspected incident"` (`detected`); simulated alerts require DPO/Admin `confirmed` status.
- **Erasure Interaction & Access Event Retention:** Like `governance.db` audit/consent tables, `access_events`, `incidents`, and `incident_notes` are retained as pseudonymous evidence (`user_id` + field names only); erased subjects appear as `"erased subject - contact data no longer held, cannot be notified"` in alerts/reports. Intended retention for `access_events` is 90 days (purging is deferred to a future stage).
- **Limitations:** Cannot see copies in third-party systems, cannot detect direct file-system reads outside HTTP, cannot tell whether exposed data was misused, and uses a small 300-line synthetic baseline.

## Stage 6b: Baseline Snapshot Fix & Static Hygiene
- **Frozen `baseline_snapshot` in `governance.db`:** Because `seed_app/app.py` appends to `logs/access.log` on every `GET /api/users/<id>` and `GET /api/admin/export`, reading `logs/access.log` dynamically during serving allowed simulated or attack traffic to contaminate the R3 baseline. `privacy.init()` now freezes the baseline once at startup into an immutable `baseline_snapshot` table (storing `line_count` and `sha256`), and `compute_baseline()` reads from that snapshot. `scripts/reset_demo.py` restores `logs/access.log` via `seed.py` before recreating `governance.db`. Residual limitation: if `governance.db` is first initialised after real traffic has already appended to `access.log`, the snapshot will include those lines; mitigated by displaying the snapshotted `line_count` in the `/breach` rules panel.
- **Bugs Found by Testing:** (1) Baseline contamination on live `access.log` (caught by `test_00a_baseline_not_contaminated_by_live_traffic`, fixed via `baseline_snapshot`). (2) Inline `style=` attributes in `consent.html` and `retention.html` nav links (fixed by moving to CSS classes in `consent.css` and `retention.css`).

## Stage 7: Unified Dashboard
- **Aggregation-Only Layer:** `privacy/dashboard.py` is purely read-only over existing `governance.db` tables and `shop.db` counts; it adds no new business logic to consent, erasure, retention, or breach detection.
- **Merged Timeline Without Duplicate Store:** `/api/governance/dashboard/timeline` queries `audit_log`, `consent_events`, `erasure_runs`, `retention_events`, `incidents`, and `incident_alerts` with per-source `LIMIT` and merges them in reverse-chronological order using opaque keyset cursors `(ts, source, id)` rather than `OFFSET` or a duplicate events table. Raw `access_events` are excluded due to volume.
- **Version-Polling Instead of WebSockets:** The UI polls `/api/governance/dashboard/version` every 5 seconds (pausing via Page Visibility API when hidden, backing off on errors) and refetches only when change markers differ.
- **No Compliance Score:** Displaying a percentage or grade creates false legal confidence; instead the dashboard surfaces concrete `attention_items` counts, `guidance.LIMITATIONS`, and `privacy/rationale.py`.
- **Pseudonymous Person View & Customer Self-View:** DPO/Admin person lookup accepts `user_id` only (rejecting names/emails/phones with 400); customers use `/api/governance/dashboard/my-privacy` bound strictly to their session `user_id` (no `user_id` param accepted).
- **Per-Widget Provenance, Shared Nav & Additive Indexes:** Every summary block lists its source tables (`provenance`), one shared `nav.js`/`nav.css` replaces ad-hoc links across all 6 pages with `/dashboard` first, and additive `CREATE INDEX IF NOT EXISTS` statements keep queries fast on low-end devices.
- **Honest Limits:** Live updates have up to ~5s polling delay, merged timeline ordering relies on clock consistency, simulated items are flagged `SIMULATED`, and demo-clock offsets shift timestamps into simulated time.

## Stage 8: Hardening, Edge Cases & Test Speed
- **Threat Model:** Assets are synthetic PII in `shop.db`/`logs/`/`data/`, the HMAC `.audit_key`, and tamper-evident records in `governance.db`. Mitigations cover brute-force throttling, session rotation, CSRF Origin/Host checks, strict CSP, `413` body caps, control-char rejection, parameterised SQL, and correlation-ID error responses.
- **Stdlib `http.server` Limits:** `ThreadingHTTPServer` lacks native TLS and uses thread-per-connection; socket timeouts (`15s`) mitigate stalled clients, but production requires a reverse proxy.
- **MONITOR-Mode Exposure:** Legacy seed endpoints remain callable without login in `monitor` mode by design so baseline observation works; `enforce` mode gates all routes.
- **Test-Speed Override:** `PRIVACY_TEST_MODE=1` + `PRIVACY_TEST_KDF_ITERATIONS` lowers PBKDF2 iterations only in tests (production stays `200,000`), and `tests/_test_helpers.py` caches one seeded template per test run.
- **Bugs Found & Fixed:** (1) `hooks.py` returned `400` instead of `413` on oversized JSON bodies. (2) `auth.py` did not rotate old sessions on new login. (3) `hooks.py` lacked CSRF Origin/Host checks, full strict CSP on API responses, and `correlation_id` on 500s. (4) `db.py` lacked explicit `PRAGMA busy_timeout=5000`.
