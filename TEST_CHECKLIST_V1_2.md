# STITCHUPS HR v1.2 — test checklist before real attendance

Use dummy employee accounts and a test date. Do not test against payroll records.

## Login abuse protection
1. Try 5 wrong PINs for one employee from one browser/network.
2. Confirm the next attempt is briefly delayed, not locked for 15 minutes.
3. Wait for the short delay, then log in with the correct PIN.
4. Repeat wrong attempts for the same employee from a second network/IP.
5. Confirm the second network does not trigger a global account lock affecting the first network.
6. Confirm high-volume attempts from one IP cause only progressive short delays, capped at 30 seconds.
7. Confirm a valid login clears that source's failure counters.

## Admin username
1. On a fresh test database, start without ADMIN_USERNAME and ADMIN_PASSWORD; no admin should be silently created.
2. Set a unique ADMIN_USERNAME (not `admin`) and strong ADMIN_PASSWORD; restart and confirm the admin account is created.
3. Confirm `ADMIN_USERNAME=admin` is rejected on fresh bootstrap.
4. If migrating a v1.1 database, confirm the existing admin account remains unchanged; environment variables do not rename an existing account.

## Attendance corrections and audit
1. Create a dummy employee and record check-in/check-out.
2. Open Reports, select that date and use Correct record to change a time with a reason.
3. Confirm the updated time appears and the audit history shows old values, new values, reason, admin ID and time.
4. Try a reason shorter than 5 characters; it must be rejected.
5. Try check-out earlier than check-in; it must be rejected.
6. Use Add missed attendance for a date with no record; confirm it creates a row and audit entry.
7. Try adding a duplicate employee/date record; it must be rejected and direct you to use Correct instead.

## QR and office network
1. With office Wi-Fi, log in and scan the live QR; confirm attendance works.
2. Try from mobile data; attendance must be rejected.
3. Confirm the QR expires and refreshed QR works.
4. Confirm a disabled employee with an old session cannot record attendance.

## Deployment checks
- Confirm HTTPS is active.
- Confirm the cloud server sees the real visitor public IP through the trusted proxy configuration.
- Confirm OFFICE_ALLOWED_IPS matches the office's current public IP.
- Confirm PostgreSQL persistence and backups before staff use it.
