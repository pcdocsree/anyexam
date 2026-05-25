<?php
// ============================================================
//  anyexam.live — auth.php  (Login + Register)
// ============================================================
require_once 'db.php';

session_start_safe();

// if already logged in, go to dashboard
if (user_is_logged_in()) {
    header('Location: dashboard.php');
    exit;
}

$error   = '';
$success = '';
$tab     = 'login'; // default tab

// ── handle POST ────────────────────────────────────────────
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = $_POST['action'] ?? '';

    if ($action === 'login') {
        $tab    = 'login';
        $email  = trim($_POST['email'] ?? '');
        $pass   = $_POST['password'] ?? '';
        $result = user_login($email, $pass);

        if ($result['ok']) {
            header('Location: dashboard.php');
            exit;
        }
        $error = $result['error'];
    }

    if ($action === 'register') {
        $tab     = 'register';
        $name    = trim($_POST['name'] ?? '');
        $email   = trim($_POST['email'] ?? '');
        $mobile  = trim($_POST['mobile'] ?? '');
        $pass    = $_POST['password'] ?? '';
        $confirm = $_POST['confirm_password'] ?? '';
        $terms   = isset($_POST['terms']);

        if (!$terms) {
            $error = 'Please accept the Terms of Service.';
        } elseif ($pass !== $confirm) {
            $error = 'Passwords do not match.';
        } else {
            $result = user_register($name, $email, $mobile, $pass);
            if ($result['ok']) {
                $success = 'Account created for ' . htmlspecialchars($result['user']['name']) . '! You can now log in.';
                $tab     = 'login';
            } else {
                $error = $result['error'];
            }
        }
    }
}

// set tab from GET hash fallback
if (isset($_GET['tab']) && in_array($_GET['tab'], ['login', 'register'])) {
    $tab = $_GET['tab'];
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>anyexam · Login / Register</title>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Inter:opsz,wght@14..32,400;14..32,500;14..32,600;14..32,700&display=swap" rel="stylesheet">
  <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.0.0-beta3/css/all.min.css">
  <style>
    * { margin: 0; padding: 0; box-sizing: border-box; }
    html, body { height: 100%; }
    body {
      font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
      background-color: #f1f5f9;
      color: #1e293b;
      line-height: 1.5;
      min-height: 100vh;
      display: flex;
      flex-direction: column;
    }
    .page-wrapper { flex: 1; display: flex; align-items: center; justify-content: center; padding: 2rem 1rem; }
    .auth-card {
      background: white; border-radius: 20px; border: 1px solid #e2e8f0;
      box-shadow: 0 4px 24px rgba(0,0,0,0.06); width: 100%; max-width: 440px;
      padding: 2.5rem 2.5rem 2rem;
    }
    .card-logo { font-weight: 600; font-size: 1.4rem; color: #0f172a; letter-spacing: -0.3px; text-align: center; margin-bottom: 1.75rem; display: block; text-decoration: none; }
    .card-logo span { color: #2563eb; }
    .tabs { display: flex; background: #f1f5f9; border-radius: 10px; padding: 4px; margin-bottom: 2rem; }
    .tab-btn { flex: 1; padding: 0.6rem 1rem; border: none; background: transparent; border-radius: 7px; font-family: inherit; font-size: 0.95rem; font-weight: 500; color: #64748b; cursor: pointer; transition: all 0.18s ease; }
    .tab-btn.active { background: white; color: #0f172a; box-shadow: 0 1px 4px rgba(0,0,0,0.08); }
    .form-panel { display: none; }
    .form-panel.active { display: block; }
    .form-heading { font-size: 1.35rem; font-weight: 700; color: #0f172a; margin-bottom: 0.3rem; }
    .form-sub { font-size: 0.875rem; color: #64748b; margin-bottom: 1.5rem; }
    .field { margin-bottom: 1rem; }
    label { display: block; font-size: 0.875rem; font-weight: 500; color: #374151; margin-bottom: 0.4rem; }
    .input-wrap { position: relative; }
    .input-wrap i.field-icon { position: absolute; left: 0.9rem; top: 50%; transform: translateY(-50%); color: #94a3b8; font-size: 0.875rem; pointer-events: none; }
    input[type="text"], input[type="email"], input[type="password"], input[type="tel"] {
      width: 100%; padding: 0.7rem 1rem 0.7rem 2.5rem; border: 1px solid #e2e8f0; border-radius: 9px;
      font-family: inherit; font-size: 0.95rem; color: #1e293b; background: #f8fafc;
      transition: border-color 0.15s, box-shadow 0.15s; outline: none;
    }
    input:focus { border-color: #2563eb; background: white; box-shadow: 0 0 0 3px rgba(37,99,235,0.1); }
    input::placeholder { color: #94a3b8; }
    .toggle-pw { position: absolute; right: 0.9rem; top: 50%; transform: translateY(-50%); background: none; border: none; cursor: pointer; color: #94a3b8; font-size: 0.85rem; padding: 0; }
    .toggle-pw:hover { color: #475569; }
    .forgot { text-align: right; margin-top: -0.4rem; margin-bottom: 1rem; }
    .forgot a { font-size: 0.83rem; color: #2563eb; text-decoration: none; }
    .forgot a:hover { text-decoration: underline; }
    .terms { display: flex; align-items: flex-start; gap: 0.6rem; margin-bottom: 1.25rem; font-size: 0.85rem; color: #64748b; }
    .terms input[type="checkbox"] { width: 15px; height: 15px; margin-top: 2px; accent-color: #2563eb; flex-shrink: 0; }
    .terms label { font-weight: 400; color: #64748b; cursor: pointer; margin-bottom: 0; }
    .terms a { color: #2563eb; text-decoration: none; }
    .btn-submit { width: 100%; padding: 0.8rem; background: #0f172a; color: white; border: none; border-radius: 9999px; font-family: inherit; font-size: 1rem; font-weight: 600; cursor: pointer; transition: background 0.15s; display: flex; align-items: center; justify-content: center; gap: 0.5rem; }
    .btn-submit:hover { background: #1e293b; }
    .switch-link { text-align: center; margin-top: 1.4rem; font-size: 0.875rem; color: #64748b; }
    .switch-link a { color: #2563eb; font-weight: 500; text-decoration: none; cursor: pointer; }
    .switch-link a:hover { text-decoration: underline; }
    .msg { padding: 0.65rem 0.9rem; border-radius: 8px; font-size: 0.875rem; margin-bottom: 1rem; display: flex; gap: 0.5rem; align-items: center; }
    .msg.error { background: #fef2f2; color: #dc2626; border: 1px solid #fecaca; }
    .msg.success { background: #f0fdf4; color: #16a34a; border: 1px solid #bbf7d0; }
    footer { flex-shrink: 0; background-color: #f8fafc; border-top: 1px solid #e2e8f0; padding: 1.25rem 1.5rem; text-align: center; color: #64748b; font-size: 0.875rem; }
    @media (max-width: 480px) {
      .auth-card { padding: 2rem 1.5rem 1.5rem; border-radius: 16px; }
      .form-heading { font-size: 1.2rem; }
    }
  </style>
</head>
<body>

<div class="page-wrapper">
  <div class="auth-card">

    <a href="index.php" class="card-logo">Any<span>exam</span>.live</a>

    <!-- tabs -->
    <div class="tabs">
      <button class="tab-btn <?= $tab === 'login'    ? 'active' : '' ?>" onclick="switchTab('login')">Login</button>
      <button class="tab-btn <?= $tab === 'register' ? 'active' : '' ?>" onclick="switchTab('register')">Register</button>
    </div>

    <!-- ── LOGIN ── -->
    <div class="form-panel <?= $tab === 'login' ? 'active' : '' ?>" id="panel-login">
      <h2 class="form-heading">Welcome back</h2>
      <p class="form-sub">Sign in to continue to your account.</p>

      <?php if ($tab === 'login' && $error): ?>
        <div class="msg error"><i class="fas fa-exclamation-circle"></i> <?= htmlspecialchars($error) ?></div>
      <?php endif; ?>
      <?php if ($success): ?>
        <div class="msg success"><i class="fas fa-check-circle"></i> <?= htmlspecialchars($success) ?></div>
      <?php endif; ?>

      <form method="POST" action="auth.php">
        <input type="hidden" name="action" value="login">

        <div class="field">
          <label for="login-email">Email address</label>
          <div class="input-wrap">
            <i class="fas fa-envelope field-icon"></i>
            <input type="email" id="login-email" name="email" placeholder="you@example.com"
                   value="<?= htmlspecialchars($_POST['email'] ?? '') ?>" autocomplete="email" required>
          </div>
        </div>

        <div class="field">
          <label for="login-password">Password</label>
          <div class="input-wrap">
            <i class="fas fa-lock field-icon"></i>
            <input type="password" id="login-password" name="password" placeholder="Enter your password" autocomplete="current-password" required>
            <button class="toggle-pw" type="button" onclick="togglePw('login-password', this)" tabindex="-1"><i class="fas fa-eye"></i></button>
          </div>
        </div>

        <div class="forgot"><a href="forgot.php">Forgot password?</a></div>

        <button type="submit" class="btn-submit"><i class="fas fa-sign-in-alt"></i> Login</button>
      </form>

      <div class="switch-link">Don't have an account? <a onclick="switchTab('register')">Register</a></div>
    </div>

    <!-- ── REGISTER ── -->
    <div class="form-panel <?= $tab === 'register' ? 'active' : '' ?>" id="panel-register">
      <h2 class="form-heading">Create account</h2>
      <p class="form-sub">Join thousands of students on anyexam.</p>

      <?php if ($tab === 'register' && $error): ?>
        <div class="msg error"><i class="fas fa-exclamation-circle"></i> <?= htmlspecialchars($error) ?></div>
      <?php endif; ?>

      <form method="POST" action="auth.php?tab=register">
        <input type="hidden" name="action" value="register">

        <div class="field">
          <label for="reg-name">Full name</label>
          <div class="input-wrap">
            <i class="fas fa-user field-icon"></i>
            <input type="text" id="reg-name" name="name" placeholder="John Doe"
                   value="<?= htmlspecialchars($_POST['name'] ?? '') ?>" autocomplete="name" required>
          </div>
        </div>

        <div class="field">
          <label for="reg-email">Email address</label>
          <div class="input-wrap">
            <i class="fas fa-envelope field-icon"></i>
            <input type="email" id="reg-email" name="email" placeholder="you@example.com"
                   value="<?= htmlspecialchars($_POST['email'] ?? '') ?>" autocomplete="email" required>
          </div>
        </div>

        <div class="field">
          <label for="reg-mobile">Mobile number</label>
          <div class="input-wrap">
            <i class="fas fa-mobile-alt field-icon"></i>
            <input type="tel" id="reg-mobile" name="mobile" placeholder="+91 00000 00000"
                   value="<?= htmlspecialchars($_POST['mobile'] ?? '') ?>" autocomplete="tel" required>
          </div>
        </div>

        <div class="field">
          <label for="reg-password">Password</label>
          <div class="input-wrap">
            <i class="fas fa-lock field-icon"></i>
            <input type="password" id="reg-password" name="password" placeholder="Min. 8 characters" autocomplete="new-password" required>
            <button class="toggle-pw" type="button" onclick="togglePw('reg-password', this)" tabindex="-1"><i class="fas fa-eye"></i></button>
          </div>
        </div>

        <div class="field">
          <label for="reg-confirm">Confirm password</label>
          <div class="input-wrap">
            <i class="fas fa-lock field-icon"></i>
            <input type="password" id="reg-confirm" name="confirm_password" placeholder="Repeat password" autocomplete="new-password" required>
            <button class="toggle-pw" type="button" onclick="togglePw('reg-confirm', this)" tabindex="-1"><i class="fas fa-eye"></i></button>
          </div>
        </div>

        <div class="terms">
          <input type="checkbox" id="terms-check" name="terms" <?= isset($_POST['terms']) ? 'checked' : '' ?>>
          <label for="terms-check">I agree to the <a href="terms.php">Terms of Service</a> and <a href="privacy.php">Privacy Policy</a></label>
        </div>

        <button type="submit" class="btn-submit"><i class="fas fa-user-plus"></i> Create Account</button>
      </form>

      <div class="switch-link">Already have an account? <a onclick="switchTab('login')">Login</a></div>
    </div>

  </div>
</div>

<footer>© 2026 anyexam.live. All rights reserved.</footer>

<script>
  function switchTab(tab) {
    document.getElementById('panel-login').classList.toggle('active', tab === 'login');
    document.getElementById('panel-register').classList.toggle('active', tab === 'register');
    document.querySelectorAll('.tab-btn').forEach((btn, i) => {
      btn.classList.toggle('active', (i === 0 && tab === 'login') || (i === 1 && tab === 'register'));
    });
  }

  function togglePw(inputId, btn) {
    const inp  = document.getElementById(inputId);
    const icon = btn.querySelector('i');
    if (inp.type === 'password') { inp.type = 'text'; icon.className = 'fas fa-eye-slash'; }
    else { inp.type = 'password'; icon.className = 'fas fa-eye'; }
  }

  // open tab from URL hash: auth.php#register
  const hash = window.location.hash.replace('#', '');
  if (hash === 'login' || hash === 'register') switchTab(hash);
</script>
</body>
</html>