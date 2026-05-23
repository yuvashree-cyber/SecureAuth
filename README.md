# SecureAuth — Flask Secure Login System

A production-grade authentication system built with Python Flask, featuring Argon2 password hashing, Two-Factor Authentication, CSRF protection, brute-force defense, and a clean modern UI.

---

## Features

- **User Registration & Login** — Validated forms with duplicate detection and strong password enforcement
- **Argon2id Password Hashing** — Industry-leading hashing algorithm; passwords are never stored in plain text
- **Two-Factor Authentication (2FA)** — TOTP-based 2FA via QR code, compatible with Google Authenticator and Authy
- **CSRF Protection** — All POST forms are protected via Flask-WTF tokens
- **Brute-Force Defense** — Accounts lock for 15 minutes after 5 consecutive failed login attempts
- **Rate Limiting** — Login endpoint capped at 20 requests/minute via Flask-Limiter
- **Secure Session Management** — HttpOnly cookies, SameSite=Lax, 2-hour session lifetime
- **SQL Injection Protection** — All database queries use parameterised statements
- **Modern Responsive UI** — DM Sans typography, split-panel auth layout, password strength meter

---

## Project Structure

```
secure_login/
├── app.py                  # Flask app — routes, models, config, DB
├── requirements.txt        # Python dependencies
├── users.db                # SQLite database (auto-created on first run)
├── templates/
│   ├── base.html           # Root HTML template
│   ├── auth_base.html      # Split-panel auth layout (login/register)
│   ├── login.html          # Sign-in page
│   ├── register.html       # Registration page with strength meter
│   ├── verify_2fa.html     # TOTP verification page
│   ├── dashboard.html      # User dashboard
│   ├── setup_2fa.html      # 2FA QR code setup
│   └── error.html          # 404 / 500 error pages
└── static/
    ├── css/
    │   └── style.css       # All styles — layout, components, responsive
    └── js/
        └── main.js         # Password strength meter, OTP input, toggles
```

---

## Getting Started

### 1. Clone or unzip the project

```bash
unzip secure_login.zip
cd secure_login
```

### 2. Create a virtual environment (recommended)

```bash
python -m venv venv

# macOS / Linux
source venv/bin/activate

# Windows
venv\Scripts\activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Run the app

```bash
python app.py
```

The app starts at **http://localhost:5000**. The SQLite database (`users.db`) is created automatically on first run.

---

## Usage Guide

### Registration
1. Visit `http://localhost:5000/register`
2. Enter a unique username, email, and a strong password
3. Password must meet all 5 requirements: 8+ characters, uppercase, lowercase, number, special character
4. On success, you're redirected to the login page

### Login
1. Visit `http://localhost:5000/login`
2. Enter your email and password
3. After 5 failed attempts, your account is locked for 15 minutes
4. If 2FA is enabled, you'll be prompted for your authenticator code next

### Two-Factor Authentication
1. Log in and visit the **Dashboard**
2. Click **Enable 2FA**
3. Scan the QR code with Google Authenticator, Authy, or any TOTP app
4. Enter the 6-digit code to confirm setup
5. All future logins will require this code

### Dashboard
- View account details and security status
- Enable or disable 2FA
- Sign out securely

---

## Security Overview

| Layer | Implementation |
|---|---|
| Password storage | Argon2id — `time_cost=2`, `memory_cost=65536`, `parallelism=2` |
| CSRF protection | Flask-WTF — token validated on every POST request |
| Brute-force guard | 5 failed attempts → 15-minute account lockout |
| Rate limiting | 20 login requests per minute per IP (Flask-Limiter) |
| Session cookies | `HttpOnly=True`, `SameSite=Lax`, 2-hour lifetime |
| SQL injection | Parameterised queries throughout — no string interpolation |
| 2FA | TOTP (RFC 6238) via `pyotp` — 30-second rotating codes |
| Input validation | Server-side via Flask-WTF + WTForms validators |

---

## Dependencies

| Package | Purpose |
|---|---|
| `Flask` | Web framework |
| `Flask-Login` | Session management and `@login_required` |
| `Flask-WTF` | CSRF protection and form handling |
| `Flask-Limiter` | Rate limiting |
| `argon2-cffi` | Argon2id password hashing |
| `pyotp` | TOTP two-factor authentication |
| `qrcode` + `Pillow` | QR code generation for 2FA setup |
| `WTForms` | Form validation |
| `email-validator` | Email format validation |

---

## Configuration

Key settings in `app.py`:

```python
app.config['SECRET_KEY'] = os.urandom(32)          # Random on each start; set a fixed value in production
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=2)
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'

MAX_ATTEMPTS   = 5    # Failed logins before lockout
LOCKOUT_MINUTES = 15  # Lockout duration
```

> **Production note:** Replace `os.urandom(32)` with a fixed secret key stored in an environment variable so sessions survive restarts.

---

## Screenshots

| Page | Description |
|---|---|
| `/register` | Split-panel layout with live password strength meter |
| `/login` | Clean sign-in form with show/hide password toggle |
| `/verify-2fa` | Minimalist OTP entry screen |
| `/dashboard` | Security status cards with 2FA management |
| `/setup-2fa` | Step-by-step QR code setup with manual fallback |

---

## License

MIT — free to use, modify, and distribute.
