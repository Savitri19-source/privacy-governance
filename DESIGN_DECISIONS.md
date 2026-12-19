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
