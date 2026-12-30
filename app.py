import os, secrets, uuid
from datetime import datetime, timezone
from functools import wraps

from flask import Flask, request, redirect, url_for, render_template, session, flash, jsonify, abort
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "")
if not app.config["SECRET_KEY"]:
    raise RuntimeError("Set a long random SECRET_KEY in Render environment variables.")

db_url = os.environ.get("DATABASE_URL", "sqlite:///lakshya_control.db")
if db_url.startswith("postgres://"):
    db_url = db_url.replace("postgres://", "postgresql://", 1)
app.config["SQLALCHEMY_DATABASE_URI"] = db_url
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "true").lower() == "true",
    PERMANENT_SESSION_LIFETIME=60 * 60 * 8,
)
db = SQLAlchemy(app)
limiter = Limiter(get_remote_address, app=app, default_limits=["300 per hour"])

class Setting(db.Model):
    key = db.Column(db.String(80), primary_key=True)
    value = db.Column(db.Text, nullable=False, default="")

class Account(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="admin")
    active = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

class Device(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    install_id = db.Column(db.String(80), unique=True, nullable=False)
    device_token_hash = db.Column(db.String(255), nullable=False)
    app_version = db.Column(db.String(40), default="unknown")
    blocked = db.Column(db.Boolean, default=False, nullable=False)
    last_seen = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

class Audit(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    actor = db.Column(db.String(80), nullable=False)
    action = db.Column(db.String(160), nullable=False)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

def get_setting(key, default=""):
    item = db.session.get(Setting, key)
    return item.value if item else default

def set_setting(key, value):
    item = db.session.get(Setting, key)
    if item is None:
        item = Setting(key=key, value=value)
        db.session.add(item)
    else:
        item.value = value

def audit(actor, action):
    db.session.add(Audit(actor=actor, action=action))

def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(32)
    return session["_csrf"]

@app.context_processor
def inject_csrf():
    return {"csrf_token": csrf_token}

def verify_csrf():
    supplied = request.form.get("_csrf") or request.headers.get("X-CSRF-Token")
    if not supplied or not secrets.compare_digest(supplied, session.get("_csrf", "")):
        abort(400, "Invalid security token. Refresh the page and try again.")

def login_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if "account_id" not in session:
            return redirect(url_for("login"))
        account = db.session.get(Account, session["account_id"])
        if not account or not account.active:
            session.clear()
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapped

def current_account():
    return db.session.get(Account, session["account_id"]) if "account_id" in session else None

def owner_required(fn):
    @wraps(fn)
    @login_required
    def wrapped(*args, **kwargs):
        if current_account().role != "owner":
            abort(403)
        return fn(*args, **kwargs)
    return wrapped

@app.before_request
def ensure_database():
    if not getattr(app, "_db_ready", False):
        db.create_all()
        if Account.query.filter_by(role="owner").first() is None:
            username = os.environ.get("OWNER_USERNAME", "").strip()
            password = os.environ.get("OWNER_PASSWORD", "")
            if not username or len(password) < 14:
                raise RuntimeError("Set OWNER_USERNAME and OWNER_PASSWORD (14+ characters) in Render.")
            db.session.add(Account(username=username, password_hash=generate_password_hash(password), role="owner"))
            db.session.commit()
        if db.session.get(Setting, "maintenance") is None:
            set_setting("maintenance", "false")
            set_setting("maintenance_message", "App is under maintenance. Contact admin for more details.")
            set_setting("minimum_version", "1.0.0")
            db.session.commit()
        app._db_ready = True

@app.get("/")
def home():
    if "account_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))

@app.route("/login", methods=["GET", "POST"])
@limiter.limit("8 per minute", methods=["POST"])
def login():
    if request.method == "POST":
        verify_csrf()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        account = Account.query.filter_by(username=username).first()
        if account and account.active and check_password_hash(account.password_hash, password):
            session.clear()
            session["account_id"] = account.id
            session.permanent = True
            audit(username, "Successful login")
            db.session.commit()
            return redirect(url_for("dashboard"))
        flash("Login failed. Check username and password.")
    return render_template("login.html")

@app.post("/logout")
@login_required
def logout():
    verify_csrf()
    audit(current_account().username, "Logged out")
    db.session.commit()
    session.clear()
    return redirect(url_for("login"))

@app.get("/dashboard")
@login_required
def dashboard():
    devices = Device.query.order_by(Device.last_seen.desc()).limit(200).all()
    accounts = Account.query.order_by(Account.created_at.desc()).all()
    logs = Audit.query.order_by(Audit.created_at.desc()).limit(20).all()
    return render_template("dashboard.html", devices=devices, accounts=accounts, logs=logs,
        maintenance=get_setting("maintenance", "false") == "true",
        message=get_setting("maintenance_message"),
        minimum_version=get_setting("minimum_version"),
        me=current_account())

@app.post("/settings")
@owner_required
def update_settings():
    verify_csrf()
    set_setting("maintenance", "true" if request.form.get("maintenance") == "on" else "false")
    set_setting("maintenance_message", request.form.get("message", "").strip()[:240] or "App is under maintenance. Contact admin for more details.")
    set_setting("minimum_version", request.form.get("minimum_version", "1.0.0").strip()[:40])
    audit(current_account().username, "Updated global app settings")
    db.session.commit()
    flash("Settings saved.")
    return redirect(url_for("dashboard"))

@app.post("/devices/<int:device_id>/toggle")
@owner_required
def toggle_device(device_id):
    verify_csrf()
    device = db.session.get(Device, device_id) or abort(404)
    device.blocked = not device.blocked
    audit(current_account().username, f'{"Blocked" if device.blocked else "Unblocked"} device {device.install_id}')
    db.session.commit()
    return redirect(url_for("dashboard"))

@app.post("/admins")
@owner_required
def create_admin():
    verify_csrf()
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    if len(username) < 3 or len(password) < 14:
        flash("Username must be 3+ characters and password 14+ characters.")
    elif Account.query.filter_by(username=username).first():
        flash("That username already exists.")
    else:
        db.session.add(Account(username=username, password_hash=generate_password_hash(password), role="admin"))
        audit(current_account().username, f"Created admin account {username}")
        db.session.commit()
        flash("Admin account created.")
    return redirect(url_for("dashboard"))

@app.post("/admins/<int:account_id>/toggle")
@owner_required
def toggle_admin(account_id):
    verify_csrf()
    account = db.session.get(Account, account_id) or abort(404)
    if account.role == "owner":
        abort(403)
    account.active = not account.active
    audit(current_account().username, f'{"Disabled" if not account.active else "Enabled"} admin {account.username}')
    db.session.commit()
    return redirect(url_for("dashboard"))

# Public app API: no admin credentials or server secrets are embedded in the APK.
@app.post("/api/v1/register")
@limiter.limit("10 per minute")
def api_register():
    data = request.get_json(silent=True) or {}
    install_id = str(data.get("install_id", "")).strip()
    version = str(data.get("app_version", "unknown"))[:40]
    if not install_id or len(install_id) > 80:
        return jsonify(error="invalid_install_id"), 400
    device = Device.query.filter_by(install_id=install_id).first()
    if device:
        device.app_version = version
        device.last_seen = datetime.now(timezone.utc)
        db.session.commit()
        return jsonify(status="registered"), 200
    raw_token = secrets.token_urlsafe(32)
    db.session.add(Device(install_id=install_id, device_token_hash=generate_password_hash(raw_token), app_version=version))
    db.session.commit()
    return jsonify(status="registered", device_token=raw_token), 201

@app.get("/api/v1/status")
@limiter.limit("120 per minute")
def api_status():
    token = request.headers.get("X-Device-Token", "")
    install_id = request.args.get("install_id", "").strip()
    device = Device.query.filter_by(install_id=install_id).first()
    if not device or not token or not check_password_hash(device.device_token_hash, token):
        return jsonify(error="device_not_registered"), 401
    device.last_seen = datetime.now(timezone.utc)
    db.session.commit()
    if device.blocked:
        return jsonify(mode="blocked", message="Access disabled. Contact admin for more details."), 403
    if get_setting("maintenance", "false") == "true":
        return jsonify(mode="maintenance", message=get_setting("maintenance_message")), 503
    return jsonify(mode="active", minimum_version=get_setting("minimum_version", "1.0.0")), 200

@app.get("/health")
def health():
    return jsonify(status="ok", service="LAKSHYA Control Center")

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
