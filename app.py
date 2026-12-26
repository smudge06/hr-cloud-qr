import os, secrets, io, hashlib
from datetime import datetime, timedelta, date
from zoneinfo import ZoneInfo
from urllib.parse import urlparse

from flask import Flask, render_template, request, redirect, url_for, flash, session, send_file, abort
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
import qrcode

TZ = ZoneInfo(os.getenv("APP_TIMEZONE", "Asia/Kolkata"))
app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "CHANGE-ME-before-deployment-" + secrets.token_hex(16))
db_url = os.environ.get("DATABASE_URL", "sqlite:///stitchups_hr.db")
if db_url.startswith("postgres://"):
    db_url = db_url.replace("postgres://", "postgresql+psycopg://", 1)
elif db_url.startswith("postgresql://"):
    db_url = db_url.replace("postgresql://", "postgresql+psycopg://", 1)
app.config["SQLALCHEMY_DATABASE_URI"] = db_url
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
# Free databases sleep when idle: test each pooled connection before using it.
app.config["SQLALCHEMY_ENGINE_OPTIONS"] = {"pool_pre_ping": True}
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.getenv("COOKIE_SECURE", "true").lower() == "true"
db = SQLAlchemy(app)
# For a deployment behind one trusted reverse proxy (for example, Render).
# Do not expose this app directly while trusting arbitrary forwarded headers.
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
serializer = URLSafeTimedSerializer(app.config["SECRET_KEY"], salt="stitchups-office-qr-v1")

def now_local():
    return datetime.now(TZ).replace(tzinfo=None)

def client_ip():
    # ProxyFix sets remote_addr from the trusted hosting proxy's forwarded header.
    return request.remote_addr or ""

def allowed_office_ips():
    return {x.strip() for x in os.getenv("OFFICE_ALLOWED_IPS", "").split(",") if x.strip()}

def office_network_ok():
    allowed = allowed_office_ips()
    return bool(allowed) and client_ip() in allowed

CHECKOUT_MIN_INTERVAL_SECONDS = int(os.getenv("CHECKOUT_MIN_INTERVAL_SECONDS", "300"))
LOGIN_WINDOW_MINUTES = int(os.getenv("LOGIN_WINDOW_MINUTES", "15"))
LOGIN_ACCOUNT_IP_LIMIT = int(os.getenv("LOGIN_ACCOUNT_IP_LIMIT", "5"))
LOGIN_ACCOUNT_IP_LIMIT = int(os.getenv("LOGIN_ACCOUNT_IP_LIMIT", "5"))
LOGIN_IP_LIMIT = int(os.getenv("LOGIN_IP_LIMIT", "20"))


def require_login(role=None):
    """Require a live, active account on every protected request."""
    user_id = session.get("user_id")
    if not user_id:
        return redirect(url_for("login", next=request.url))
    user = db.session.get(User, user_id)
    if not user or not user.active:
        session.clear()
        flash("This account is inactive. Please contact the STITCHUPS administrator.")
        return redirect(url_for("login"))
    if role and user.role != role:
        abort(403)
    # Do not trust a stale role/name stored in the browser session.
    session["role"] = user.role
    session["name"] = user.name
    return None


def safe_next_url(target, fallback):
    """Accept only same-site absolute paths; reject external/protocol-relative URLs."""
    if not target or any(ord(ch) < 32 for ch in target) or "\\" in target:
        return fallback
    parsed = urlparse(target)
    if parsed.scheme or parsed.netloc or not target.startswith("/") or target.startswith("//"):
        return fallback
    if parsed.path.startswith("/\\"):
        return fallback
    return target


def _login_bucket_hash(label):
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def login_bucket_keys(code, ip):
    # No global account bucket: an attacker must not be able to lock a victim
    # out merely by attacking the account from unrelated connections.
    normalized_code = (code or "").strip().casefold()[:80]
    normalized_ip = (ip or "unknown")[:100]
    return {
        "account_ip": _login_bucket_hash(f"account-ip:{normalized_code}:{normalized_ip}"),
        "ip": _login_bucket_hash(f"ip:{normalized_ip}"),
    }


def login_throttle_state(code, ip, now=None):
    now = now or now_local()
    keys = login_bucket_keys(code, ip)
    rows = {r.bucket_hash: r for r in LoginAttempt.query.filter(
        LoginAttempt.bucket_hash.in_(list(keys.values()))).all()}
    account_row = rows.get(keys["account_ip"])
    ip_row = rows.get(keys["ip"])
    # Account+IP uses a short progressive delay, not a hard account lockout.
    if account_row and account_row.locked_until and account_row.locked_until > now:
        return True, max(1, int((account_row.locked_until - now).total_seconds()))
    # Only the source IP is temporarily blocked after a high volume of failures.
    if ip_row and ip_row.locked_until and ip_row.locked_until > now:
        return True, max(1, int((ip_row.locked_until - now).total_seconds()))
    return False, 0


def record_login_failure(code, ip, now=None):
    now = now or now_local()
    keys = login_bucket_keys(code, ip)
    window_start = now - timedelta(minutes=LOGIN_WINDOW_MINUTES)
    for kind, bucket_hash in keys.items():
        row = LoginAttempt.query.filter_by(bucket_hash=bucket_hash).first()
        if row is None:
            row = LoginAttempt(bucket_hash=bucket_hash, window_started=now, attempts=0)
            db.session.add(row)
        if row.window_started < window_start:
            row.window_started = now
            row.attempts = 0
            row.locked_until = None
        row.attempts += 1
        if kind == "account_ip" and row.attempts >= LOGIN_ACCOUNT_IP_LIMIT:
            # Progressive per-source/account backoff: 2, 4, 8... capped at 30 seconds.
            delay = min(30, 2 ** min(row.attempts - LOGIN_ACCOUNT_IP_LIMIT + 1, 5))
            row.locked_until = now + timedelta(seconds=delay)
        elif kind == "ip" and row.attempts >= LOGIN_IP_LIMIT:
            # IP-wide progressive delay, never a long hard lockout that blocks
            # every employee behind a shared office/NAT address.
            delay = min(30, 2 ** min(row.attempts - LOGIN_IP_LIMIT + 1, 5))
            row.locked_until = now + timedelta(seconds=delay)
    db.session.commit()


def clear_login_failures(code, ip):
    keys = login_bucket_keys(code, ip)
    LoginAttempt.query.filter(LoginAttempt.bucket_hash.in_(list(keys.values()))).delete(synchronize_session=False)
    db.session.commit()


def parse_local_datetime(value):
    value = (value or "").strip()
    if not value:
        return None
    # datetime-local form field format; stored as local naive time, matching app convention.
    return datetime.strptime(value, "%Y-%m-%dT%H:%M")


def validate_attendance_times(work_date, check_in, check_out, current_time=None):
    """Validate day-shift attendance against the current India-local time."""
    current_time = current_time or now_local()
    if work_date > current_time.date():
        return "Attendance date cannot be in the future."
    if not check_in:
        return "Check-in time is required for an attendance record."
    if check_in.date() != work_date:
        return "Check-in date must match the selected attendance date."
    if check_in > current_time:
        return "Check-in time cannot be in the future."
    if check_out:
        if check_out > current_time:
            return "Check-out time cannot be in the future."
        if check_out.date() != work_date:
            return "For day shifts, check-out must be on the same date as check-in."
        if check_out <= check_in:
            return "Check-out must be later than check-in."
    return None


def fmt_attendance(row):
    if not row:
        return "No record"
    cin = row.check_in.strftime("%Y-%m-%d %H:%M") if row.check_in else "—"
    cout = row.check_out.strftime("%Y-%m-%d %H:%M") if row.check_out else "—"
    return f"IN: {cin}; OUT: {cout}"

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    code = db.Column(db.String(40), unique=True, nullable=False)
    name = db.Column(db.String(100), nullable=False)
    pin_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="employee")
    department = db.Column(db.String(80), default="")
    shift_start = db.Column(db.String(5), default="09:00")
    shift_end = db.Column(db.String(5), default="18:00")
    weekly_off = db.Column(db.String(15), default="Sunday")
    active = db.Column(db.Boolean, default=True)

class Attendance(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    employee_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    work_date = db.Column(db.Date, nullable=False)
    check_in = db.Column(db.DateTime)
    check_out = db.Column(db.DateTime)
    last_ip = db.Column(db.String(64), default="")
    employee = db.relationship("User")
    __table_args__ = (db.UniqueConstraint("employee_id", "work_date", name="uq_employee_day"),)

class QRNonce(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    nonce_hash = db.Column(db.String(64), unique=True, nullable=False)
    created_at = db.Column(db.DateTime, nullable=False)
    expires_at = db.Column(db.DateTime, nullable=False)

class QRUse(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    employee_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    nonce_hash = db.Column(db.String(64), nullable=False)
    __table_args__ = (db.UniqueConstraint("employee_id", "nonce_hash", name="uq_employee_qr_use"),)


class LoginAttempt(db.Model):
    """Persistent login throttling, shared across cloud workers/restarts."""
    id = db.Column(db.Integer, primary_key=True)
    bucket_hash = db.Column(db.String(64), unique=True, nullable=False, index=True)
    window_started = db.Column(db.DateTime, nullable=False)
    attempts = db.Column(db.Integer, nullable=False, default=0)
    locked_until = db.Column(db.DateTime)


class AttendanceAudit(db.Model):
    """Immutable record of admin attendance changes and manual entries."""
    id = db.Column(db.Integer, primary_key=True)
    attendance_id = db.Column(db.Integer, db.ForeignKey("attendance.id"), nullable=True)
    employee_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    work_date = db.Column(db.Date, nullable=False)
    action = db.Column(db.String(30), nullable=False)
    old_values = db.Column(db.Text, nullable=False, default="")
    new_values = db.Column(db.Text, nullable=False, default="")
    reason = db.Column(db.String(500), nullable=False)
    admin_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    admin_ip = db.Column(db.String(64), default="")
    created_at = db.Column(db.DateTime, nullable=False, default=now_local)
    employee = db.relationship("User", foreign_keys=[employee_id])
    admin = db.relationship("User", foreign_keys=[admin_id])

def init_db():
    with app.app_context():
        db.create_all()
        admin_code = os.getenv("ADMIN_USERNAME", "").strip()
        admin_password = os.getenv("ADMIN_PASSWORD", "")
        if admin_password and (not admin_code or admin_code.casefold() == "admin"):
            raise RuntimeError("Set ADMIN_USERNAME to a unique, non-default value before creating the admin account.")
        if admin_password and not User.query.filter_by(code=admin_code).first():
            db.session.add(User(code=admin_code, name="STITCHUPS Admin",
                                pin_hash=generate_password_hash(admin_password),
                                role="admin", active=True))
            db.session.commit()

@app.context_processor
def inject_csrf():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return {"csrf_token": session["csrf_token"]}

@app.before_request
def csrf_protect():
    if request.method == "POST":
        sent = request.form.get("csrf_token", "")
        expected = session.get("csrf_token", "")
        if not sent or not expected or not secrets.compare_digest(sent, expected):
            abort(400, description="Invalid form token. Refresh and try again.")

@app.before_request
def initialize():
    if not getattr(app, "_db_initialized", False):
        init_db()
        app._db_initialized = True

@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Cache-Control"] = "no-store"
    return response

@app.route("/")
def home():
    if session.get("user_id"):
        if session.get("role") == "admin":
            return redirect(url_for("dashboard"))
        return redirect(url_for("employee_home"))
    return redirect(url_for("login"))

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        code = request.form.get("code", "").strip()
        pin = request.form.get("pin", "")
        ip = client_ip()
        throttled, wait_seconds = login_throttle_state(code, ip)
        if throttled:
            flash(f"Too many attempts from this connection. Please wait about {wait_seconds} seconds and try again.")
            return render_template("login.html"), 429
        user = User.query.filter(db.func.upper(User.code) == code.upper(), User.active.is_(True)).first()
        if user and check_password_hash(user.pin_hash, pin):
            clear_login_failures(code, ip)
            session.clear()
            session["user_id"] = user.id
            session["role"] = user.role
            session["name"] = user.name
            fallback = url_for("dashboard" if user.role == "admin" else "employee_home")
            nxt = safe_next_url(request.args.get("next", ""), fallback)
            return redirect(nxt)
        record_login_failure(code, ip)
        flash("Incorrect employee ID or PIN.")
    return render_template("login.html")

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/dashboard")
def dashboard():
    gate = require_login("admin")
    if gate: return gate
    today = now_local().date()
    users = User.query.filter_by(role="employee", active=True).order_by(User.name).all()
    rows = Attendance.query.filter_by(work_date=today).all()
    present_ids = {r.employee_id for r in rows if r.check_in}
    return render_template("dashboard.html", users=users, rows=rows, present=len(present_ids), today=today,
                           office_ok=office_network_ok(), current_ip=client_ip(),
                           office_ips=sorted(allowed_office_ips()))

@app.route("/employees", methods=["GET", "POST"])
def employees():
    gate = require_login("admin")
    if gate: return gate
    if request.method == "POST":
        code = request.form.get("code", "").strip().upper()
        name = request.form.get("name", "").strip()
        pin = request.form.get("pin", "").strip()
        if not code or not name or not (pin.isdigit() and 6 <= len(pin) <= 8):
            flash("Enter employee code, name and a numeric PIN of 6 to 8 digits.")
        elif User.query.filter_by(code=code).first():
            flash("That employee code already exists.")
        else:
            db.session.add(User(code=code, name=name, pin_hash=generate_password_hash(pin),
                                role="employee", department=request.form.get("department","").strip(),
                                shift_start=request.form.get("shift_start","09:00"),
                                shift_end=request.form.get("shift_end","18:00"),
                                weekly_off=request.form.get("weekly_off","Sunday")))
            db.session.commit()
            flash("Employee added.")
            return redirect(url_for("employees"))
    people = User.query.filter_by(role="employee").order_by(User.name).all()
    return render_template("employees.html", people=people)

@app.route("/employees/<int:user_id>/pin", methods=["POST"])
def reset_employee_pin(user_id):
    gate = require_login("admin")
    if gate: return gate
    user = User.query.filter_by(id=user_id, role="employee").first_or_404()
    new_pin = request.form.get("new_pin", "").strip()
    if not (new_pin.isdigit() and 6 <= len(new_pin) <= 8):
        flash("PIN must contain 6 to 8 digits.")
    else:
        user.pin_hash = generate_password_hash(new_pin)
        db.session.commit()
        flash(f"PIN updated for {user.name}.")
    return redirect(url_for("employees"))


@app.route("/employees/<int:user_id>/toggle", methods=["POST"])
def toggle_employee(user_id):
    gate = require_login("admin")
    if gate: return gate
    user = User.query.filter_by(id=user_id, role="employee").first_or_404()
    user.active = not user.active
    db.session.commit()
    return redirect(url_for("employees"))

@app.route("/display")
def display():
    gate = require_login("admin")
    if gate: return gate
    return render_template("display.html", office_ok=office_network_ok(), current_ip=client_ip())

@app.route("/qr.png")
def qr_png():
    gate = require_login("admin")
    if gate: return gate
    # Each QR is valid for 60 seconds. Each employee may use the same live QR once.
    nonce = secrets.token_urlsafe(24)
    created = now_local()
    expires = created + timedelta(seconds=60)
    nonce_hash = hashlib.sha256(nonce.encode()).hexdigest()
    db.session.add(QRNonce(nonce_hash=nonce_hash, created_at=created, expires_at=expires))
    db.session.commit()
    token = serializer.dumps({"nonce": nonce})
    scan_url = request.url_root.rstrip("/") + url_for("scan") + "?token=" + token
    img = qrcode.make(scan_url)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    buf.seek(0)
    response = send_file(buf, mimetype="image/png")
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
    return response

@app.route("/scan")
def scan():
    gate = require_login("employee")
    if gate: return gate
    token = request.args.get("token", "")
    if not office_network_ok():
        return render_template("blocked.html", reason="Your phone is not using the approved STITCHUPS office internet connection.",
                               current_ip=client_ip())
    try:
        payload = serializer.loads(token, max_age=60)
        nonce = payload["nonce"]
    except (BadSignature, SignatureExpired, KeyError):
        return render_template("blocked.html", reason="This QR code has expired. Scan the latest QR displayed in the office.",
                               current_ip=client_ip())
    nonce_hash = hashlib.sha256(nonce.encode()).hexdigest()
    record = QRNonce.query.filter_by(nonce_hash=nonce_hash).first()
    if not record or record.expires_at < now_local():
        return render_template("blocked.html", reason="This QR code is no longer valid. Scan the latest QR.",
                               current_ip=client_ip())
    today = now_local().date()
    attendance = Attendance.query.filter_by(employee_id=session["user_id"], work_date=today).first()
    if attendance and attendance.check_out:
        return render_template("blocked.html", reason="You have already checked in and checked out today. Contact the administrator if a correction is needed.", current_ip=client_ip())
    action = "CHECK IN" if not attendance or not attendance.check_in else "CHECK OUT"
    if action == "CHECK OUT":
        elapsed = (now_local() - attendance.check_in).total_seconds()
        remaining = int(CHECKOUT_MIN_INTERVAL_SECONDS - elapsed)
        if remaining > 0:
            return render_template("checkout_wait.html", remaining_minutes=max(1, (remaining + 59) // 60),
                                   check_in=attendance.check_in.strftime("%I:%M %p"))
    return render_template("scan.html", token=token, office_ok=True, name=session.get("name"), action=action)

@app.route("/attendance/confirm", methods=["POST"])
def confirm_attendance():
    gate = require_login("employee")
    if gate: return gate
    if not office_network_ok():
        return render_template("blocked.html", reason="Attendance was not recorded because you are not on the approved office internet connection.",
                               current_ip=client_ip())
    token = request.form.get("token", "")
    try:
        payload = serializer.loads(token, max_age=60)
        nonce = payload["nonce"]
    except (BadSignature, SignatureExpired, KeyError):
        return render_template("blocked.html", reason="QR expired. Return to the office display and scan the refreshed QR.",
                               current_ip=client_ip())
    nonce_hash = hashlib.sha256(nonce.encode()).hexdigest()
    qrrow = QRNonce.query.filter_by(nonce_hash=nonce_hash).first()
    if not qrrow or qrrow.expires_at < now_local():
        return render_template("blocked.html", reason="QR expired. Scan the current office QR again.", current_ip=client_ip())
    user_id = session["user_id"]
    # Re-check the account status immediately before changing attendance.
    user = db.session.get(User, user_id)
    if not user or not user.active or user.role != "employee":
        session.clear()
        flash("This account is inactive. Please contact the STITCHUPS administrator.")
        return redirect(url_for("login"))
    if QRUse.query.filter_by(employee_id=user_id, nonce_hash=nonce_hash).first():
        return render_template("blocked.html", reason="This QR has already been used by your account. Scan the refreshed office QR.", current_ip=client_ip())
    attendance_now = now_local()
    today = attendance_now.date()
    row = Attendance.query.filter_by(employee_id=user_id, work_date=today).first()
    if row and row.check_out is not None:
        return render_template("blocked.html", reason="You have already checked out today. Contact the administrator if a correction is needed.", current_ip=client_ip())
    if row and row.check_in:
        elapsed = (attendance_now - row.check_in).total_seconds()
        if elapsed < CHECKOUT_MIN_INTERVAL_SECONDS:
            remaining = int(CHECKOUT_MIN_INTERVAL_SECONDS - elapsed)
            return render_template("checkout_wait.html", remaining_minutes=max(1, (remaining + 59) // 60),
                                   check_in=row.check_in.strftime("%I:%M %p"))
        row.check_out = attendance_now
        row.last_ip = client_ip()
        action = "CHECK OUT"
    else:
        row = Attendance(employee_id=user_id, work_date=today, check_in=attendance_now, last_ip=client_ip())
        db.session.add(row)
        action = "CHECK IN"
    db.session.add(QRUse(employee_id=user_id, nonce_hash=nonce_hash))
    db.session.commit()
    return render_template("success.html", action=action, at=now_local().strftime("%I:%M %p"))

@app.route("/me")
def employee_home():
    gate = require_login("employee")
    if gate: return gate
    user = db.session.get(User, session["user_id"])
    if not user or not user.active:
        session.clear()
        flash("This account is inactive. Please contact the STITCHUPS administrator.")
        return redirect(url_for("login"))
    records = Attendance.query.filter_by(employee_id=user.id).order_by(Attendance.work_date.desc()).limit(30).all()
    return render_template("employee.html", user=user, records=records, today=now_local().date())

@app.route("/admin/attendance")
def attendance_report():
    gate = require_login("admin")
    if gate: return gate
    selected = request.args.get("date", now_local().date().isoformat())
    try: day = date.fromisoformat(selected)
    except ValueError: day = now_local().date()
    rows = Attendance.query.filter_by(work_date=day).order_by(Attendance.check_in).all()
    people = User.query.filter_by(role="employee", active=True).order_by(User.name).all()
    audits = AttendanceAudit.query.filter_by(work_date=day).order_by(AttendanceAudit.created_at.desc()).all()
    return render_template("report.html", rows=rows, day=day, people=people, audits=audits)


@app.route("/admin/attendance/<int:attendance_id>/correct", methods=["POST"])
def correct_attendance(attendance_id):
    gate = require_login("admin")
    if gate: return gate
    row = Attendance.query.get_or_404(attendance_id)
    reason = request.form.get("reason", "").strip()
    if len(reason) < 5:
        flash("Please enter a correction reason (at least 5 characters).")
        return redirect(url_for("attendance_report", date=row.work_date.isoformat()))
    try:
        new_in = parse_local_datetime(request.form.get("check_in"))
        new_out = parse_local_datetime(request.form.get("check_out"))
    except ValueError:
        flash("Invalid date/time format. Please try again.")
        return redirect(url_for("attendance_report", date=row.work_date.isoformat()))
    validation_error = validate_attendance_times(row.work_date, new_in, new_out)
    if validation_error:
        flash(validation_error)
        return redirect(url_for("attendance_report", date=row.work_date.isoformat()))
    old_values = fmt_attendance(row)
    row.check_in, row.check_out = new_in, new_out
    row.last_ip = client_ip()
    db.session.add(AttendanceAudit(attendance_id=row.id, employee_id=row.employee_id,
        work_date=row.work_date, action="CORRECTED", old_values=old_values,
        new_values=fmt_attendance(row), reason=reason, admin_id=session["user_id"], admin_ip=client_ip()))
    db.session.commit()
    flash("Attendance corrected and audit entry saved.")
    return redirect(url_for("attendance_report", date=row.work_date.isoformat()))


@app.route("/admin/attendance/manual", methods=["POST"])
def manual_attendance():
    gate = require_login("admin")
    if gate: return gate
    reason = request.form.get("reason", "").strip()
    try:
        employee_id = int(request.form.get("employee_id", ""))
        work_date = date.fromisoformat(request.form.get("work_date", ""))
        check_in = parse_local_datetime(request.form.get("check_in"))
        check_out = parse_local_datetime(request.form.get("check_out"))
    except (ValueError, TypeError):
        flash("Please enter valid employee, date and times.")
        return redirect(url_for("attendance_report"))
    employee = User.query.filter_by(id=employee_id, role="employee").first()
    if not employee:
        flash("Please select a valid employee.")
        return redirect(url_for("attendance_report", date=work_date.isoformat()))
    if len(reason) < 5:
        flash("Please enter a correction reason (at least 5 characters).")
        return redirect(url_for("attendance_report", date=work_date.isoformat()))
    validation_error = validate_attendance_times(work_date, check_in, check_out)
    if validation_error:
        flash(validation_error)
        return redirect(url_for("attendance_report", date=work_date.isoformat()))
    if Attendance.query.filter_by(employee_id=employee_id, work_date=work_date).first():
        flash("An attendance record already exists for this employee and date. Use Correct instead.")
        return redirect(url_for("attendance_report", date=work_date.isoformat()))
    row = Attendance(employee_id=employee_id, work_date=work_date, check_in=check_in,
                     check_out=check_out, last_ip=client_ip())
    db.session.add(row)
    db.session.flush()
    db.session.add(AttendanceAudit(attendance_id=row.id, employee_id=employee_id,
        work_date=work_date, action="MANUAL_ENTRY", old_values="No record",
        new_values=fmt_attendance(row), reason=reason, admin_id=session["user_id"], admin_ip=client_ip()))
    db.session.commit()
    flash("Manual attendance entry saved with an audit record.")
    return redirect(url_for("attendance_report", date=work_date.isoformat()))

@app.route("/health")
def health():
    return {"status": "ok", "app": "STITCHUPS HR Cloud QR"}

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "5000")), debug=False)
