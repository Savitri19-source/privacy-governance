CodeBharat 2026 | PS 6 Seed App (synthetic data only)

Run:   python3 seed.py   (only to rebuild the data; it is already built)
       python3 app.py    (http://localhost:8000)
Needs: Python 3 only. No internet, no extra packages.

WHAT IS HERE
  shop.db          SQLite: users, orders, tickets, marketing_list
  logs/app.log     flat log (names, phones, emails, ticket text)
  logs/access.log  who read what (staff access)
  data/analytics/  monthly event files (JSON)
  data/exports/    an orders export (JSON)
  data/cache/      session cache (JSON)
  data/backups/    full users backup (JSON)

JUDGING USER: user_402 (Ananya Kulkarni)

API (no auth, no consent checks, on purpose)
  GET  /api/users/<id>            GET /api/orders/<id>
  GET  /api/admin/export?table=users|orders|tickets
  POST /api/marketing/send/<id>   sends a marketing SMS (the action to protect)

RULES
  Plug into this app. Do not rewrite it. You may add files, tables and hooks.
  All people here are made up. Phone numbers and emails are not real.
  Note: the same person can appear in different formats in different places.

PRIVACY GOVERNANCE ENGINE (STAGE 1)
  DEMO ONLY (synthetic data & accounts):
  Default seeded accounts (admin1, dpo1, staff_1..4, staff_9, cust_402) use
  PG_DEMO_PASSWORD (default: Demo@12345).
  Governance endpoints: /auth/* and /api/governance/* (default monitor mode).
