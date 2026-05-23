/* ─────────────────────────────────────────
   SecureAuth — Main JS
───────────────────────────────────────── */

// ── Password toggle visibility ──────────
document.querySelectorAll('.password-toggle').forEach(btn => {
  btn.addEventListener('click', () => {
    const input = btn.previousElementSibling || btn.parentElement.querySelector('input');
    const isHidden = input.type === 'password';
    input.type = isHidden ? 'text' : 'password';
    btn.querySelector('.eye-open').style.display  = isHidden ? 'none' : 'block';
    btn.querySelector('.eye-closed').style.display = isHidden ? 'block' : 'none';
  });
});

// ── Password strength meter ──────────────
const pwInput = document.getElementById('password');
const bars    = document.querySelectorAll('.pw-bar');
const reqs    = {
  length:  { el: document.getElementById('req-length'),  re: /.{8,}/ },
  upper:   { el: document.getElementById('req-upper'),   re: /[A-Z]/ },
  lower:   { el: document.getElementById('req-lower'),   re: /[a-z]/ },
  number:  { el: document.getElementById('req-number'),  re: /\d/ },
  special: { el: document.getElementById('req-special'), re: /[!@#$%^&*(),.?":{}|<>_\-+=\[\]\\\/`~;']/ },
};

if (pwInput) {
  pwInput.addEventListener('input', () => {
    const val = pwInput.value;
    let score = 0;

    Object.values(reqs).forEach(({ el, re }) => {
      if (!el) return;
      const met = re.test(val);
      el.classList.toggle('met', met);
      el.querySelector('.pw-req-icon').textContent = met ? '✓' : '';
      if (met) score++;
    });

    // Update bars
    bars.forEach((bar, i) => {
      bar.className = 'pw-bar';
      if (score >= 2 && i === 0) bar.classList.add('active-weak');
      if (score >= 3 && i <= 1) bar.classList.add('active-fair');
      if (score >= 5 && i <= 2) bar.classList.add('active-strong');
      if (score >= 2 && score < 3 && i > 0) bar.className = 'pw-bar';
      if (score >= 3 && score < 5 && i > 1) bar.className = 'pw-bar';
    });
  });
}

// ── OTP input — digits only, auto-advance ─
const otpInput = document.getElementById('otp_code');
if (otpInput) {
  otpInput.addEventListener('input', () => {
    otpInput.value = otpInput.value.replace(/\D/g, '').slice(0, 6);
  });
  otpInput.addEventListener('paste', e => {
    e.preventDefault();
    const text = (e.clipboardData || window.clipboardData).getData('text');
    otpInput.value = text.replace(/\D/g, '').slice(0, 6);
  });
}

// ── Auto-dismiss alerts after 5s ──────────
document.querySelectorAll('.alert').forEach(alert => {
  setTimeout(() => {
    alert.style.transition = 'opacity .4s, transform .4s';
    alert.style.opacity = '0';
    alert.style.transform = 'translateY(-6px)';
    setTimeout(() => alert.remove(), 400);
  }, 5000);
});

// ── Disable-2FA confirmation ───────────────
const disableForm = document.getElementById('disable-2fa-form');
if (disableForm) {
  disableForm.addEventListener('submit', e => {
    if (!confirm('Are you sure you want to disable two-factor authentication? This will make your account less secure.')) {
      e.preventDefault();
    }
  });
}

const emailInput = document.getElementById('email');

if (emailInput) {
  emailInput.addEventListener('input', async () => {
    const email = emailInput.value.trim();

    if (email.length < 3) return;

    const res = await fetch(`/check-email?email=${encodeURIComponent(email)}`);
    const data = await res.json();

    let msg = document.getElementById('email-msg');

    if (!msg) {
      msg = document.createElement('div');
      msg.id = 'email-msg';
      msg.style.fontSize = '13px';
      msg.style.marginTop = '5px';
      emailInput.parentNode.appendChild(msg);
    }

    if (data.exists) {
      msg.textContent = "Email already exists ❌";
      msg.style.color = "red";
    } else {
      msg.textContent = "Email available ✅";
      msg.style.color = "green";
    }
  });
}