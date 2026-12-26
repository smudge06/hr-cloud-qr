STITCHUPS HR CLOUD QR - STARTER IMPLEMENTATION
================================================

WHAT THIS BUILDS
- Cloud-ready Flask web app with PostgreSQL support.
- Admin login and employee login using employee code + PIN.
- Admin can create five (or more) employees and set individual shifts.
- Office laptop displays a rotating QR code (60-second validity).
- Employee scans the QR using the phone camera; it opens the web app.
- Attendance confirmation is accepted only when the request comes from an approved office public IP.
- First valid scan of the day records CHECK IN; a later confirmed scan records CHECK OUT.
- A minimum 5-minute interval is enforced between check-in and check-out to stop accidental immediate check-outs.
- The confirmation screen clearly states whether the action is CHECK IN or CHECK OUT.
- Each employee account can use a particular QR token only once; an old QR expires.
- Employee attendance history and daily admin report.
- Active employee status is checked on every protected employee request and again before saving attendance.
- Login attempts use progressive per-employee+IP and per-IP delays; no global employee-account lockout is used.
- Login redirects are restricted to local paths; external redirect URLs are rejected.
- New employee PINs must be 6 to 8 numeric digits. Admin can reset an employee PIN from the employee list.

IMPORTANT NETWORK FACT
A cloud website cannot reliably read the Wi-Fi SSID from a phone browser.
This implementation enforces the office network by checking the public IP address
seen by the cloud server. Employees must use office Wi-Fi with internet access.
Mobile data and home Wi-Fi should be rejected if their public IP is not allowlisted.

OFFICE IP SETUP
1. Connect the office laptop to the STITCHUPS office Wi-Fi.
2. Search "what is my IP" in a browser and note the public IP address.
3. Add that exact public IP to OFFICE_ALLOWED_IPS in your cloud host settings.
4. Do the same test on an employee phone while connected to office Wi-Fi.
5. The phone and laptop should normally show the same public IP.
6. Turn mobile data off during attendance testing.
7. If the ISP changes the office public IP, update OFFICE_ALLOWED_IPS.
   Ask your ISP about a static public IP if the address changes frequently.

DEPLOYMENT OUTLINE
This project includes render.yaml as a deployment blueprint.
1. Create a private GitHub repository and upload the contents of this folder.
2. Create a PostgreSQL database and a Python web service on a cloud host.
3. Configure environment variables:
   SECRET_KEY       = a long random secret
   DATABASE_URL     = PostgreSQL connection string
   OFFICE_ALLOWED_IPS = office public IP (comma-separated if multiple)
   ADMIN_USERNAME   = your own unique admin ID (do not use admin)
   ADMIN_PASSWORD   = a strong unique password
   APP_TIMEZONE     = Asia/Kolkata
   COOKIE_SECURE    = true
   CHECKOUT_MIN_INTERVAL_SECONDS = 300
   LOGIN_WINDOW_MINUTES = 15
   LOGIN_ACCOUNT_IP_LIMIT = 5
   LOGIN_IP_LIMIT = 20
4. Deploy. The app creates its database tables automatically.
5. Open the app URL and log in using the admin credentials.
6. Go to Employees and add the five employees with unique codes and PINs.
7. Open Display on the office laptop. Keep this page open.
8. Employees connect to office Wi-Fi, log in on their phones, and scan the live QR.
9. Test check-in and check-out with one dummy employee before using real payroll.

LOCAL TEST (Windows)
1. Install Python 3.11 or newer.
2. Extract this ZIP.
3. Open Command Prompt in the extracted folder.
4. Run:
   py -m venv .venv
   .venv\Scripts\activate
   pip install -r requirements.txt
5. Set a local SECRET_KEY and ADMIN_PASSWORD environment variable.
6. For local HTTP testing, set COOKIE_SECURE=false. Set OFFICE_ALLOWED_IPS to 127.0.0.1
   for same-computer tests. Phone testing on a local network requires additional network
   configuration; cloud HTTPS deployment is the intended setup.
7. Run: py app.py
8. Visit http://127.0.0.1:5000

SECURITY FIXES IN THIS VERSION
- Accidental immediate check-out: blocked for the first 5 minutes after check-in; the confirmation page labels the exact action.
- Disabled accounts: active status is rechecked on protected employee pages and before attendance is written.
- PIN guessing: persistent database-backed login throttling (5 failed attempts per employee/IP, 10 per employee across IPs, and 30 per IP per 15-minute window); new employee PINs require 6-8 digits.
- Open redirect: post-login redirect accepts only local relative paths.

CURRENT LIMITATIONS / PRODUCTION CHECKLIST
- This is a starter, not a certified attendance or payroll system.
- Admin attendance corrections, leave management, salary calculation, holiday rules,
  CSV/Excel export, audit log, MFA and admin login-password reset are not implemented yet.
- The office public IP check is only as stable as your ISP/router configuration.
- A shared office Wi-Fi password can be shared; a dynamic QR is still needed.
- Login throttling is persisted in PostgreSQL. If running multiple instances, use the same database for all instances.
- Existing employee accounts with 4-digit PINs should have their PINs reset by admin to 6-8 digits before launch. The employee list now includes a Reset PIN form.
- The 5-minute check-out interval reduces accidental rapid check-outs; it does not replace an explicit employee confirmation.
- QR codes can be photographed and relayed in real time. For stronger presence proof,
  add a short-range office kiosk confirmation, GPS as a secondary signal, or managed
  device controls. GPS alone is not reliable proof indoors.
- Configure database backups and HTTPS. Never use the default SECRET_KEY or weak admin PIN.
- Do not put secrets in GitHub.
- If your hosting platform does not provide persistent PostgreSQL, do not use SQLite
  for production because ephemeral cloud disks can lose data on redeploy.


V1.2 SECURITY AND ATTENDANCE CORRECTIONS
----------------------------------------
- Global account-only lockout removed: attacks from unrelated IP addresses cannot
  lock one employee account for everyone.
- Account+IP progressive delay begins after 5 failures (2, 4, 8, 16, then 30 seconds).
- IP-wide progressive delay begins after 20 failed attempts from that IP; it is capped
  at 30 seconds and is not a long hard lockout for everyone sharing the same office IP.
- Admin can correct an existing attendance row or add a missed attendance record.
- Every admin correction/manual entry requires a reason and is written to an audit log
  containing old/new values, admin account, timestamp and IP.
- Admin bootstrap now requires explicit ADMIN_USERNAME and ADMIN_PASSWORD. Do not use
  the username "admin". Choose a unique admin ID before the first deployment.

IMPORTANT EXISTING DATABASE NOTE
- v1.2 adds an attendance_audit table automatically; it does not replace attendance data.
- If you previously deployed v1.1 and its database already has an admin user, changing
  ADMIN_USERNAME in hosting settings will NOT rename that existing account. Keep using
  the existing admin ID unless you arrange a backed-up database update.
- Existing login_attempt records are retained; old account-only buckets are ignored.


V1.3 ATTENDANCE DATE/TIME VALIDATION
------------------------------------
Both admin manual attendance entries and admin corrections are validated on the server.
- Future attendance dates are rejected.
- Future check-in and check-out times are rejected.
- Check-in must be on the selected attendance date.
- For the current day-shift model, check-out must be on the same date and later than check-in.
- Invalid submissions do not update attendance or create audit entries.
Overnight shifts are not supported by this rule set; add explicit overnight-shift support before using overnight schedules.
