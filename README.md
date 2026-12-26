STITCHUPS HR Cloud QR

Cloud-Based Employee Attendance Management System

A Flask-powered HR automation application designed to simplify employee attendance tracking using dynamic QR codes, employee authentication and office-network IP verification.

Version: 1.3
Organization: StitchUps Clothing | HoverUp Group
Developer: Mohammed Hafid K

---

Overview

STITCHUPS HR Cloud QR is a cloud-ready employee attendance management system developed to digitize and streamline workplace attendance operations.

The application uses rotating QR codes, employee login authentication and public IP verification to restrict attendance confirmation to approved office networks.

It provides administrators with employee management, attendance reports and controlled attendance correction functionality.

Key Features

- Dynamic QR Attendance: Rotating QR codes with 60-second validity.
- Employee Authentication: Individual employee codes and PIN-based login.
- Office Network Verification: Public IP allowlisting to restrict attendance confirmation.
- Automated Check-in / Check-out: Records attendance based on the employee's daily attendance status.
- Attendance History: Employee-wise attendance tracking.
- Admin Dashboard: Employee management and daily attendance reports.
- Attendance Corrections: Admin can manually add or correct attendance with mandatory reasons.
- Audit Logging: Records administrative attendance changes.
- Login Protection: Progressive login throttling against repeated PIN guessing.
- Date & Time Validation: Rejects future attendance dates and invalid check-in/check-out times.
- Cloud Database: PostgreSQL integration for persistent storage.

Technology Stack

Component| Technology
Backend| Python
Web Framework| Flask
Database| PostgreSQL
ORM| Flask-SQLAlchemy
QR Generation| qrcode
Frontend| HTML, CSS, Jinja2
Server| Gunicorn
Deployment Configuration| Render Blueprint
Security| Session authentication, IP verification, login throttling

System Workflow

1. Administrator creates employee accounts and assigns individual PINs.
2. Office laptop displays a dynamically rotating QR code.
3. Employee connects to the approved office Wi-Fi.
4. Employee logs into the application using their employee credentials.
5. Employee scans the active QR code.
6. The server verifies the QR token, employee status and office public IP.
7. Attendance is recorded as check-in or check-out.
8. Administrators can review daily reports and make audited corrections.

Security Implementation

- Time-limited QR tokens.
- Single-use QR token per employee.
- Approved public IP verification.
- Employee account status validation.
- Progressive login attempt throttling.
- Secure session configuration.
- Restricted post-login redirects.
- Server-side attendance date and time validation.
- Mandatory reasons for manual attendance modifications.

Project Structure

STITCHUPS_HR_Cloud_QR/
│
├── app.py
├── requirements.txt
├── render.yaml
├── VERSION.txt
├── README.md
├── SECURITY_CHANGES.md
├── .env.example
├── .gitignore
│
├── templates/
│   ├── base.html
│   ├── dashboard.html
│   ├── employees.html
│   ├── employee.html
│   ├── login.html
│   ├── display.html
│   ├── scan.html
│   ├── report.html
│   ├── success.html
│   └── blocked.html
│
└── static/

Installation

1. Clone the repository

git clone https://github.com/YOUR_USERNAME/stitchups-hr-cloud-qr.git

cd stitchups-hr-cloud-qr

2. Create a virtual environment

python -m venv .venv

3. Activate the environment

Windows:

.venv\Scripts\activate

4. Install dependencies

pip install -r requirements.txt

5. Configure environment variables

Refer to ".env.example".

Configure the required environment variables:

- SECRET_KEY
- DATABASE_URL
- OFFICE_ALLOWED_IPS
- ADMIN_USERNAME
- ADMIN_PASSWORD
- APP_TIMEZONE

Never commit actual credentials or secrets.

6. Run the application

python app.py

Open:

"http://127.0.0.1:5000"

Current Limitations

This is a starter HR attendance application, not a complete payroll platform.

Features not currently implemented include:

- Leave management.
- Payroll calculation.
- Overtime management.
- Holiday management.
- CSV/Excel report exports.
- Multi-factor authentication.
- Dedicated admin password reset workflow.

Production deployment requires PostgreSQL configuration, HTTPS, database backups and end-to-end security testing.

Future Enhancements

- Advanced HR analytics dashboard.
- Monthly attendance insights.
- Employee performance reporting.
- Automated attendance summaries.
- Exportable attendance reports.
- Leave and payroll integration.

Developer

Mohammed Hafid K

B.Sc. Data Science Student | Python Developer | Business Operations & Digital Automation

Developed for StitchUps Clothing under HoverUp Group.

Focus: Building practical software solutions that automate business operations and improve organizational efficiency.