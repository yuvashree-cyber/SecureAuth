"""
Secure Login System - Flask Application
A production-grade authentication system with 2FA, rate limiting, and CSRF protection.
"""

import os
import io
import re
import base64
import sqlite3
import qrcode
from datetime import datetime, timedelta
from functools import wraps

from flask import (
    Flask, render_template, request, redirect, url_for,
    session, flash, jsonify, g
)
from flask_login import (
    LoginManager, UserMixin, login_user, logout_user,
    login_required, current_user
)
from flask_wtf import FlaskForm
from flask_wtf.csrf import CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from wtforms import StringField, PasswordField, BooleanField, EmailField
from wtforms.validators import DataRequired, Email, Length, EqualTo, ValidationError
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
import pyotp

# ─────────────────────────────────────────────
# App Configuration
# ─────────────────────────────────────────────
app = Flask(__name__)
app.config['SECRET_KEY'] = os.urandom(32)
app.config['WTF_CSRF_ENABLED'] = True
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=2)
app.config['DATABASE'] = os.path.join(app.root_path, 'users.db')

# Extensions
csrf = CSRFProtect(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'
login_manager.login_message = 'Please sign in to access this page.'
login_manager.login_message_category = 'info'

limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"],
    storage_uri="memory://"
)

ph = PasswordHasher(time_cost=2, memory_cost=65536, parallelism=2)

# ─────────────────────────────────────────────
# Database
# ─────────────────────────────────────────────
def get_db():
    """Return a database connection, creating one per request if needed."""
    db = getattr(g, '_database', None)
    if db is None:
        db = g._database = sqlite3.connect(app.config['DATABASE'])
        db.row_factory = sqlite3.Row
    return db

@app.teardown_appcontext
def close_db(exception):
    db = getattr(g, '_database', None)
    if db is not None:
        db.close()

def init_db():
    """Create tables if they don't exist."""
    with app.app_context():
        db = get_db()
        db.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                username    TEXT    NOT NULL UNIQUE,
                email       TEXT    NOT NULL UNIQUE,
                password    TEXT    NOT NULL,
                totp_secret TEXT,
                totp_enabled INTEGER NOT NULL DEFAULT 0,
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                locked_until    TEXT,
                created_at  TEXT    NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS login_log (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id    INTEGER,
                ip_address TEXT,
                success    INTEGER,
                timestamp  TEXT NOT NULL DEFAULT (datetime('now'))
            );
        """)
        db.commit()

# ─────────────────────────────────────────────
# User Model
# ─────────────────────────────────────────────
class User(UserMixin):
    def __init__(self, row):
        self.id           = row['id']
        self.username     = row['username']
        self.email        = row['email']
        self.password     = row['password']
        self.totp_secret  = row['totp_secret']
        self.totp_enabled = bool(row['totp_enabled'])
        self.created_at   = row['created_at']

@login_manager.user_loader
def load_user(user_id):
    db = get_db()
    row = db.execute('SELECT * FROM users WHERE id = ?', (user_id,)).fetchone()
    return User(row) if row else None

# ─────────────────────────────────────────────
# Password Validation
# ─────────────────────────────────────────────
def validate_password_strength(password):
    """Returns (is_valid, list_of_errors)."""
    errors = []
    if len(password) < 8:
        errors.append("At least 8 characters")
    if not re.search(r'[A-Z]', password):
        errors.append("At least one uppercase letter")
    if not re.search(r'[a-z]', password):
        errors.append("At least one lowercase letter")
    if not re.search(r'\d', password):
        errors.append("At least one number")
    if not re.search(r'[!@#$%^&*(),.?":{}|<>_\-+=\[\]\\\/`~;\']', password):
        errors.append("At least one special character")
    return len(errors) == 0, errors

# ─────────────────────────────────────────────
# WTForms
# ─────────────────────────────────────────────
class RegistrationForm(FlaskForm):
    username = StringField('Username', validators=[
        DataRequired(), Length(min=3, max=32)
    ])
    email    = EmailField('Email', validators=[DataRequired(), Email()])
    password = PasswordField('Password', validators=[DataRequired()])
    confirm  = PasswordField('Confirm Password', validators=[
        DataRequired(), EqualTo('password', message='Passwords must match.')
    ])

class LoginForm(FlaskForm):
    email    = EmailField('Email', validators=[DataRequired(), Email()])
    password = PasswordField('Password', validators=[DataRequired()])
    remember = BooleanField('Keep me signed in')

class OTPForm(FlaskForm):
    otp_code = StringField('Verification Code', validators=[
        DataRequired(), Length(min=6, max=6)
    ])

class EnableTOTPForm(FlaskForm):
    otp_code = StringField('Verification Code', validators=[
        DataRequired(), Length(min=6, max=6)
    ])

# ─────────────────────────────────────────────
# Account lockout helpers
# ─────────────────────────────────────────────
MAX_ATTEMPTS = 5
LOCKOUT_MINUTES = 15

def is_account_locked(user_row):
    if user_row['locked_until']:
        locked_until = datetime.fromisoformat(user_row['locked_until'])
        if datetime.utcnow() < locked_until:
            remaining = int((locked_until - datetime.utcnow()).total_seconds() / 60) + 1
            return True, remaining
        else:
            # Lockout expired — reset
            get_db().execute(
                'UPDATE users SET failed_attempts=0, locked_until=NULL WHERE id=?',
                (user_row['id'],)
            )
            get_db().commit()
    return False, 0

def record_failed_attempt(user_id):
    db = get_db()
    row = db.execute('SELECT failed_attempts FROM users WHERE id=?', (user_id,)).fetchone()
    attempts = row['failed_attempts'] + 1
    locked_until = None
    if attempts >= MAX_ATTEMPTS:
        locked_until = (datetime.utcnow() + timedelta(minutes=LOCKOUT_MINUTES)).isoformat()
    db.execute(
        'UPDATE users SET failed_attempts=?, locked_until=? WHERE id=?',
        (attempts, locked_until, user_id)
    )
    db.commit()

def reset_failed_attempts(user_id):
    db = get_db()
    db.execute('UPDATE users SET failed_attempts=0, locked_until=NULL WHERE id=?', (user_id,))
    db.commit()

# ─────────────────────────────────────────────
# Routes — Auth
# ─────────────────────────────────────────────
@app.route('/')
def index():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

@app.route('/register', methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    form = RegistrationForm()
    if form.validate_on_submit():
        username = form.username.data.strip()
        email    = form.email.data.strip().lower()
        password = form.password.data

        # Strong password check
        valid, pw_errors = validate_password_strength(password)
        if not valid:
            return render_template('register.html', form=form, pw_errors=pw_errors)

        db = get_db()
        print("REGISTER ROUTE WORKING")
        # Duplicate checks (parameterised — no SQL injection possible)
        if db.execute('SELECT id FROM users WHERE email=?', (email,)).fetchone():
            flash('An account with that email already exists.', 'error')
            return render_template('register.html', form=form)
        if db.execute('SELECT id FROM users WHERE username=?', (username,)).fetchone():
            flash('That username is already taken.', 'error')
            return render_template('register.html', form=form)

        hashed = ph.hash(password)
        db.execute(
            'INSERT INTO users (username, email, password) VALUES (?,?,?)',
            (username, email, hashed)
        )
        db.commit()
        flash('Account created! You can now sign in.', 'success')
        return redirect(url_for('login'))

    return render_template('register.html', form=form)


@app.route('/login', methods=['GET', 'POST'])
@limiter.limit("20 per minute")
def login():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    form = LoginForm()
    if form.validate_on_submit():
        email    = form.email.data.strip().lower()
        password = form.password.data
        db = get_db()
        row = db.execute('SELECT * FROM users WHERE email=?', (email,)).fetchone()

        if not row:
            flash('Invalid email or password.', 'error')
            return render_template('login.html', form=form)

        # Lockout check
        locked, minutes = is_account_locked(row)
        if locked:
            flash(f'Account temporarily locked. Try again in {minutes} minute(s).', 'error')
            return render_template('login.html', form=form)

        # Verify password
        try:
            ph.verify(row['password'], password)
        except VerifyMismatchError:
            record_failed_attempt(row['id'])
            remaining = MAX_ATTEMPTS - (row['failed_attempts'] + 1)
            if remaining > 0:
                flash(f'Invalid email or password. {remaining} attempt(s) remaining.', 'error')
            else:
                flash(f'Account locked for {LOCKOUT_MINUTES} minutes due to too many failed attempts.', 'error')
            return render_template('login.html', form=form)

        reset_failed_attempts(row['id'])

        # If 2FA is enabled, store pending user in session and redirect to OTP page
        if row['totp_enabled']:
            session['2fa_pending_user_id'] = row['id']
            session['2fa_remember'] = form.remember.data
            return redirect(url_for('verify_2fa'))

        # Full login
        user = User(row)
        login_user(user, remember=form.remember.data)
        next_page = request.args.get('next')
        return redirect(next_page or url_for('dashboard'))

    return render_template('login.html', form=form)


@app.route('/verify-2fa', methods=['GET', 'POST'])
def verify_2fa():
    user_id = session.get('2fa_pending_user_id')
    if not user_id:
        return redirect(url_for('login'))

    form = OTPForm()
    if form.validate_on_submit():
        db = get_db()
        row = db.execute('SELECT * FROM users WHERE id=?', (user_id,)).fetchone()
        if not row or not row['totp_secret']:
            flash('Session error. Please sign in again.', 'error')
            session.pop('2fa_pending_user_id', None)
            return redirect(url_for('login'))

        totp = pyotp.TOTP(row['totp_secret'])
        if totp.verify(form.otp_code.data, valid_window=1):
            remember = session.pop('2fa_remember', False)
            session.pop('2fa_pending_user_id', None)
            user = User(row)
            login_user(user, remember=remember)
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid verification code. Please try again.', 'error')

    return render_template('verify_2fa.html', form=form)


@app.route('/logout')
@login_required
def logout():
    logout_user()
    session.clear()
    flash('You have been signed out.', 'info')
    return redirect(url_for('login'))


# ─────────────────────────────────────────────
# Routes — Dashboard
# ─────────────────────────────────────────────
@app.route('/dashboard')
@login_required
def dashboard():
    db = get_db()
    # Last 5 login events for this user
    logs = db.execute(
        'SELECT * FROM login_log WHERE user_id=? ORDER BY timestamp DESC LIMIT 5',
        (current_user.id,)
    ).fetchall()
    return render_template('dashboard.html', user=current_user, logs=logs)


# ─────────────────────────────────────────────
# Routes — 2FA Management
# ─────────────────────────────────────────────
@app.route('/setup-2fa', methods=['GET', 'POST'])
@login_required
def setup_2fa():
    form = EnableTOTPForm()
    db   = get_db()

    # Generate or retrieve a pending secret
    if 'totp_setup_secret' not in session:
        session['totp_setup_secret'] = pyotp.random_base32()

    secret = session['totp_setup_secret']
    totp   = pyotp.TOTP(secret)
    uri    = totp.provisioning_uri(name=current_user.email, issuer_name="SecureAuth")

    # Build QR code as base64 PNG
    qr = qrcode.make(uri)
    buf = io.BytesIO()
    qr.save(buf, format='PNG')
    qr_b64 = base64.b64encode(buf.getvalue()).decode()

    if form.validate_on_submit():
        if totp.verify(form.otp_code.data, valid_window=1):
            db.execute(
                'UPDATE users SET totp_secret=?, totp_enabled=1 WHERE id=?',
                (secret, current_user.id)
            )
            db.commit()
            session.pop('totp_setup_secret', None)
            flash('Two-factor authentication has been enabled.', 'success')
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid code. Please scan the QR code again and try.', 'error')

    return render_template('setup_2fa.html', form=form, qr_b64=qr_b64, secret=secret)


@app.route('/disable-2fa', methods=['POST'])
@login_required
def disable_2fa():
    db = get_db()
    db.execute('UPDATE users SET totp_secret=NULL, totp_enabled=0 WHERE id=?', (current_user.id,))
    db.commit()
    flash('Two-factor authentication has been disabled.', 'info')
    return redirect(url_for('dashboard'))


# ─────────────────────────────────────────────
# Error handlers
# ─────────────────────────────────────────────
@app.errorhandler(404)
def not_found(e):
    return render_template('error.html', code=404, message="Page not found."), 404

@app.errorhandler(429)
def too_many(e):
    return render_template('error.html', code=429, message="Too many requests. Please slow down."), 429

@app.errorhandler(500)
def server_error(e):
    return render_template('error.html', code=500, message="Internal server error."), 500

@app.route('/check-email')
def check_email():
    email = request.args.get('email', '').strip().lower()

    db = get_db()

    user = db.execute(
        'SELECT id FROM users WHERE LOWER(email)=?',
        (email,)
    ).fetchone()

    return jsonify({'exists': bool(user)})

# ─────────────────────────────────────────────
# Entry point
# ─────────────────────────────────────────────
if __name__ == '__main__':
    init_db()
    app.run(debug=True, port=5000)
