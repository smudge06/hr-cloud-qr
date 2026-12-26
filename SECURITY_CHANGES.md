# STITCHUPS HR Cloud QR v1.2 — security and attendance corrections

## Login throttling change
- Removed the global account-only lockout bucket. Someone attacking an employee ID from unrelated connections cannot lock that account for everyone.
- IP-wide progressive delay begins after 20 failures from the same source IP and is capped at 30 seconds; there is no long IP-wide hard lockout, which matters when employees share one office public IP.
- Retained account+source-IP throttling as a progressive delay after 5 failed attempts: 2, 4, 8, 16, then 30 seconds (capped). This slows repeated guessing from one connection without a long account-wide lockout.
- A successful login clears the buckets for that account+IP and that IP.
- The login error remains generic.

## Admin username
- On a fresh database, admin bootstrap now requires an explicit `ADMIN_USERNAME` and `ADMIN_PASSWORD`.
- `ADMIN_USERNAME=admin` is rejected. Choose a unique admin ID before first deployment.
- If a database already has an admin account from an earlier version, changing the environment variable alone does not rename that existing account. Do not assume it did; use the existing account until a dedicated admin-account change workflow is added, or perform a carefully backed-up database update.

## Attendance corrections
- Admin can correct an existing day's check-in and check-out in the date-wise report.
- Admin can add a missed attendance record manually if no record exists for that employee/date.
- A reason is mandatory (minimum 5 characters).
- Each correction/manual entry creates an `AttendanceAudit` record with old values, new values, reason, admin ID, admin IP and timestamp.
- Audit rows are displayed in the report for that work date.
- Existing attendance rows are not deleted by these correction actions.

## Database compatibility
- `db.create_all()` creates the new `attendance_audit` table automatically on an existing database.
- No existing attendance table columns are changed.
- Existing `login_attempt` rows from v1.1 are harmless; the old account-only bucket is no longer consulted.

## Still required before production
- Run end-to-end tests against the actual PostgreSQL provider and cloud proxy/IP configuration.
- Confirm that `request.remote_addr` reflects the real visitor IP behind the chosen host/proxy. The `ProxyFix` hop count must match the provider's trusted proxy topology.
- Add database backups, a secure admin password, HTTPS and a persistent database plan.
- This is not a complete payroll system; leave, holidays, overtime, late deductions, payroll calculations, exports and formal approval workflows remain future work.
