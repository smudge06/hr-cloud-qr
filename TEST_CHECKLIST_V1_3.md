# STITCHUPS HR v1.3 — attendance date/time validation tests

Use a test database and dummy employee records.

## Manual attendance and correction
1. Try an attendance date tomorrow: reject.
2. Try check-in tomorrow on a valid attendance date: reject.
3. Try check-out tomorrow: reject.
4. Try check-out 30 days after check-in: reject.
5. Try check-out on the next calendar date: reject (day-shift policy).
6. Try check-out earlier than or equal to check-in: reject.
7. Try a valid past or current-day check-in with no check-out: accept.
8. Try a valid same-day check-out later than check-in and not in the future: accept.
9. Confirm rejected requests do not alter attendance rows or create audit rows.
10. Confirm successful manual entries/corrections still create audit records with reason and admin identity.

## Compatibility note
This build assumes day shifts only. Overnight shifts require a separate rule using the employee shift configuration and must be implemented before overnight attendance is entered.
