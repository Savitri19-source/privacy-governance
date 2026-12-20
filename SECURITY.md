# Security Policy & Controls Summary

This document describes the security controls implemented in the `seed_app/privacy` sidecar for the PS6 "The Consent Paradox" prototype. It is an engineering summary and does not certify legal or production readiness.

## Implemented Controls
- **Authentication & Password Hashing**: PBKDF2-HMAC-SHA256 (`200,000` iterations in production, 16-byte random salt, constant-time comparison via `hmac.compare_digest`). Per-account and per-IP brute-force throttling with dummy KDF on unknown usernames to reduce timing differences.
- **Sessions & Cookies**: 256-bit `secrets.token_urlsafe(32)` tokens stored as SHA-256 hashes in `governance.db`. Sessions rotate on login, expire after 30 minutes idle / 8 hours absolute, and are invalidated on logout or account erasure. Cookies set `HttpOnly; SameSite=Strict; Path=/` (and `Secure` when `X-Forwarded-Proto: https` or `PG_HTTPS=1`; localhost demo runs over HTTP).
- **CSRF & Headers**: Cross-origin `POST` requests to `/api/governance/*` with mismatched `Origin`/`Referer` vs `Host` are rejected (`403`) and audited. All governance pages and API responses set strict `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store`.
- **Input, SQL & Path Safety**: 10 KB JSON body cap (`413` on oversize), control-character rejection, parameterised SQLite queries (`?`), and strict static file allow-list blocking traversal and NUL bytes.
- **Audit & Key Handling**: Append-only HMAC-SHA256 hash-chained `audit_log` with `.audit_key` (`0o600` best-effort on Windows). Unhandled errors return generic JSON `500` with a `correlation_id`.

## Known Limitations
- Python's stdlib `ThreadingHTTPServer` does not provide native TLS or OS-level DoS/slowloris protection beyond socket timeouts; run behind a TLS-terminating reverse proxy in any non-local deployment.
- Legacy seed endpoints remain unauthenticated in `MONITOR` mode by design; switch to `ENFORCE` mode for strict RBAC on legacy routes.

## Running Security Tests
```powershell
python -m unittest discover -s tests -p "test_stage8*.py" -v
```

## Reporting Issues
Report security issues to the project maintainers at `security@example.invalid` (placeholder contact for hackathon demo).
