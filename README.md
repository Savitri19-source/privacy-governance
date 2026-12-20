# PS6: The Consent Paradox — Privacy Governance Engine

A Python 3 standard-library-only privacy governance sidecar (`seed_app/privacy/`) and separate `governance.db` plugged into the untouched `seed_app` (`http.server` + SQLite `shop.db`). **Guidance only — not legal advice; outputs never certify or claim legal compliance, and simulated actions are labelled `SIMULATED`.**

## What It Does
- **Consent Management (`/consent`)**: Purpose-by-purpose opt-in ledger (`consent_events` + `consent_current` view) with live fail-closed enforcement on `POST /api/marketing/send/<id>`.
- **Discovery & Lineage (`/lineage`)**: Read-only (`mode=ro`) personal data scanner across SQLite tables, logs, and JSON files with deterministic strong/weak identity tiers and shadow-data detection.
- **On-Demand Erasure (`/erasure`)**: Dry-run planning, atomic files-first / SQL-last execution (user tombstones preserve foreign keys), post-erasure verification, restore guard, and HMAC-signed certificates.
- **Scheduled Retention (`/retention`)**: Person-level inactivity retention with an in-process daemon scheduler, `SIMULATED` advance notices, legal/DPO holds, and a customer `Keep my account` flow.
- **Breach Detection (`/breach`)**: Access instrumentation, deterministic rules (`R1`–`R5`) with a frozen `baseline_snapshot` median/MAD model, incident workflow, `SIMULATED` alerts, and `"DRAFT - NOT FILED"` regulator reports.
- **Unified Dashboard (`/dashboard`)**: Read-only aggregation view with 5-second `/version` polling, keyset-paginated timeline, audit chain verifier, limitations, and design rationale.

## Architecture (6 Lines)
1. Sidecar package `seed_app/privacy/` intercepts HTTP requests via `privacy.hooks.dispatch` without modifying `app.py` or `seed.py`.
2. Separate `governance.db` (default journal mode) stores append-only ledgers, plans, runs, certificates, schedules, incidents, and audit entries.
3. `MONITOR` mode keeps legacy seed endpoints callable without login while auditing access; `ENFORCE` mode gates all endpoints by RBAC.
4. `audit_log` uses an append-only HMAC-SHA256 hash chain (`.audit_key`) with trigger-enforced immutability.
5. `clock.py` provides a deterministic demo clock (`simulated=1` flagged on all time-shifted records).
6. Vanilla HTML/CSS/JS frontends enforce strict CSP (`default-src 'self'`), `textContent`-only DOM updates, and zero external dependencies.

## How to Run
Run from the project root (`CodeBharat`):
```powershell
python scripts/reset_demo.py
cd seed_app
python app.py
```
Open `http://127.0.0.1:8000/dashboard`. To enable the attack simulator, start the server with `$env:PRIVACY_DEMO_MODE="1"`.

## Demo Accounts (Synthetic Only — Password: `Demo@12345`)
| Username | Role | Access / Visibility |
|---|---|---|
| `admin1` | `admin` | Full governance access, mode switching (`monitor`/`enforce`), demo clock control, simulator |
| `dpo1` | `dpo` | Full governance visibility across `/dashboard`, `/lineage`, `/erasure`, `/retention`, `/breach` |
| `staff_1`..`staff_4` | `staff` | Legacy shop routes (`access.log` baseline actors); denied on governance endpoints (`403`) |
| `staff_9` | `staff` | Unknown to `access.log` baseline (used in breach simulator scenario b) |
| `cust_402` | `customer` | Own consent (`/consent`), own erasure (`/erasure`), own alerts (`/breach`), and `/dashboard#my-privacy` |

## Pages
- `/dashboard` (DPO/Admin unified view; Customers see `#my-privacy`)
- `/consent` (Customer consent toggles + `Data Retention` card)
- `/lineage` (DPO/Admin discovery & lineage graph)
- `/erasure` (On-demand erasure planner, executor & certificate viewer)
- `/retention` (DPO/Admin retention policy, demo clock & scheduler)
- `/breach` (DPO/Admin incident response & Customer simulated alerts)

## Running Tests & Mutation Check
From the project root (`CodeBharat`):
```powershell
python -m unittest discover tests          # ~3.5 minutes (107 tests)
python scripts/mutation_check.py           # verifies 6 targeted mutations are caught
```

## Honest Limitations
- **Guidance only**: Technical governance tooling only; not legal advice and never certifies legal compliance.
- **Simulated notices & alerts**: `SIMULATED` entries are stored in `governance.db` outboxes; no real email or SMS is dispatched.
- **Scope & external copies**: Cannot reach third-party copies, already-delivered exports, offline backups, or direct file-system reads outside HTTP.
- **Stdlib server & audit chain**: `ThreadingHTTPServer` lacks native TLS; anyone with host file access plus `.audit_key` could rebuild the SQLite audit chain (publish the head hash externally as an anchor). See [SECURITY.md](SECURITY.md) and `privacy/guidance.py` for the full register.
