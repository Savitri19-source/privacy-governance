# 5-Minute Demo Script (`CodeBharat`)

> **Note:** All data is synthetic. Outputs are **guidance only** and simulated notices/alerts are labelled **`SIMULATED`**.

## 1. Reset & Start the Server
From the project root (`CodeBharat`) in PowerShell:
```powershell
python scripts/reset_demo.py
cd seed_app
$env:PRIVACY_DEMO_MODE="1"
python app.py
```
Expected: `Seed app on http://127.0.0.1:8000` (keep this terminal open).

## 2. Sign In as DPO on `/dashboard`
1. Open `http://127.0.0.1:8000/dashboard`.
2. Sign in as `dpo1` / `Demo@12345`.
3. Expected: Consent stacked bars, Erasure history (0 runs), Retention stats, Incidents (0), Unified Privacy Timeline, and Audit Chain Verification appear.

## 3. Live Consent Withdrawal & Enforcement (`cust_402`)
1. Open a private/incognito window at `http://127.0.0.1:8000/consent` and sign in as `cust_402` / `Demo@12345`.
2. Click **Withdraw** on **Marketing SMS**.
3. Switch back to the `dpo1` `/dashboard` tab and wait ~5 seconds (no refresh needed).
   - **Expected**: Consent bar counts update by 1 and the withdrawal appears at the top of the Unified Privacy Timeline.
4. In a new PowerShell terminal (from `CodeBharat`), test live enforcement:
   ```powershell
   curl.exe -X POST http://127.0.0.1:8000/api/marketing/send/user_402
   ```
   - **Expected**: HTTP `403` with `{"error": "consent_required", "status": "withdrawn", ...}` (and no SMS line written to `logs/app.log`).

## 4. Breach Attack Simulator & `/breach`
1. In the PowerShell terminal (from `CodeBharat`):
   ```powershell
   $env:PRIVACY_DEMO_MODE="1"
   python scripts/simulate_attack.py --url http://127.0.0.1:8000 --scenario all
   ```
2. Open `http://127.0.0.1:8000/breach` (signed in as `dpo1`).
   - **Expected**: 3 suspected incidents (`anonymous@127.0.0.1` exporting 500 users, `staff_9` exporting orders, `staff_2` enumerating 150 users; 0 incidents for `staff_1` normal reads).
3. Click **Inspect** on the 500-person `anonymous` incident -> **Mark confirmed** -> **Preview alerts** -> **Send (SIMULATED)** -> **Load draft report** (`"DRAFT - NOT FILED"`).

## 5. Scheduled Retention & Certificate (`/retention`)
1. Open `http://127.0.0.1:8000/retention` (sign in as `admin1` / `Demo@12345` to control the demo clock).
2. Under **1. Demo Time Control**, enter `300` in custom days and click **Advance custom days** (shows `SIMULATED CLOCK`).
3. Under **3. Person Preview & Scheduler Run**, click **Run scheduler now**.
   - **Expected**: Schedule created for `user_402` (`notified`), and 2 `SIMULATED` advance notices appear in **5. Notification Outbox** (no erasure yet).
4. Advance the clock by `8` days (`> notice_days = 7`) and click **Run scheduler now** again.
   - **Expected**: Schedule status becomes `executed`, `user_402` is anonymised, and a certificate link (`Cert #1`, `trigger: "retention"`) appears.

## 6. Audit Verification, Limitations & Rationale (`/dashboard`)
1. Return to `http://127.0.0.1:8000/dashboard` (as `dpo1` or `admin1`).
2. Click **Verify audit chain now** -> **Expected**: `Status: VALID` with the head hash and anchor note.
3. Expand **What This Tool Cannot Cover** and **Why This Design** (`details`/`summary`) at the bottom.

---

## If Something Goes Wrong
- **Port 8000 is busy**: Find and stop the process using port 8000 (`Get-NetTCPConnection -LocalPort 8000`), or stop the old terminal with `Ctrl+C`.
- **Demo data is dirty / user already erased**: Stop the server (`Ctrl+C`), run `python scripts/reset_demo.py` from `CodeBharat`, then restart `python app.py` from `seed_app/`.
- **Simulator returns 403 `demo_mode_disabled`**: Ensure `$env:PRIVACY_DEMO_MODE="1"` is set in the **server** terminal before starting `python app.py`.
