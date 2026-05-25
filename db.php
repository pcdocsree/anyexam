<?php
// ============================================================
//  anyexam.live — Flat-file Database (JSON)
//  db.php  |  include in any PHP file: require_once 'db.php';
// ============================================================

define('DB_DIR',      __DIR__ . '/data/');
define('USERS_FILE',  DB_DIR . 'users.json');
define('SESSION_FILE',DB_DIR . 'sessions.json');
define('RESULTS_FILE',DB_DIR . 'results.json');
define('EXAMS_FILE',  DB_DIR . 'exams.json');

// ── bootstrap: create data dir & files if missing ──────────
if (!is_dir(DB_DIR)) mkdir(DB_DIR, 0755, true);
foreach ([USERS_FILE, SESSION_FILE, RESULTS_FILE, EXAMS_FILE] as $f) {
    if (!file_exists($f)) file_put_contents($f, '[]');
}

// ============================================================
//  Core flat-file read / write
// ============================================================
function db_read(string $file): array {
    $raw = file_get_contents($file);
    return json_decode($raw, true) ?: [];
}

function db_write(string $file, array $data): void {
    file_put_contents($file, json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE));
}

function db_uid(string $prefix = 'id'): string {
    return $prefix . '_' . time() . '_' . bin2hex(random_bytes(4));
}

function db_now(): string {
    return date('Y-m-d H:i:s');
}

// ============================================================
//  Generic query helpers
// ============================================================

/** SELECT all rows, optionally filtered by a callable */
function db_select(string $file, callable $where = null): array {
    $rows = db_read($file);
    return $where ? array_values(array_filter($rows, $where)) : $rows;
}

/** SELECT first matching row or null */
function db_find(string $file, callable $where): ?array {
    foreach (db_read($file) as $row) {
        if ($where($row)) return $row;
    }
    return null;
}

/** INSERT a row, returns the new row */
function db_insert(string $file, array $data): array {
    $rows = db_read($file);
    $row  = array_merge(['id' => db_uid()], $data);
    $rows[] = $row;
    db_write($file, $rows);
    return $row;
}

/** UPDATE rows matching callable, apply patch array. Returns count updated */
function db_update(string $file, callable $where, array $patch): int {
    $rows  = db_read($file);
    $count = 0;
    foreach ($rows as &$row) {
        if ($where($row)) {
            $row = array_merge($row, $patch);
            $count++;
        }
    }
    db_write($file, $rows);
    return $count;
}

/** DELETE rows matching callable. Returns count deleted */
function db_delete(string $file, callable $where): int {
    $rows    = db_read($file);
    $kept    = array_values(array_filter($rows, fn($r) => !$where($r)));
    $deleted = count($rows) - count($kept);
    db_write($file, $kept);
    return $deleted;
}

/** COUNT rows, optionally filtered */
function db_count(string $file, callable $where = null): int {
    return count(db_select($file, $where));
}

// ============================================================
//  Password helpers  (password_hash / password_verify)
// ============================================================
function hash_password(string $plain): string {
    return password_hash($plain, PASSWORD_BCRYPT, ['cost' => 10]);
}

function verify_password(string $plain, string $hash): bool {
    return password_verify($plain, $hash);
}

// ============================================================
//  USER API
// ============================================================

/**
 * Register a new user
 * @return array { ok: bool, user?: array, error?: string }
 */
function user_register(string $name, string $email, string $mobile, string $password): array {
    $email = strtolower(trim($email));

    if (empty($name) || empty($email) || empty($mobile) || empty($password))
        return ['ok' => false, 'error' => 'All fields are required.'];

    if (!filter_var($email, FILTER_VALIDATE_EMAIL))
        return ['ok' => false, 'error' => 'Invalid email address.'];

    if (strlen($password) < 8)
        return ['ok' => false, 'error' => 'Password must be at least 8 characters.'];

    if (!preg_match('/^[0-9+\s\-]{7,15}$/', $mobile))
        return ['ok' => false, 'error' => 'Invalid mobile number.'];

    if (db_find(USERS_FILE, fn($r) => $r['email'] === $email))
        return ['ok' => false, 'error' => 'An account with this email already exists.'];

    $user = db_insert(USERS_FILE, [
        'name'          => trim($name),
        'email'         => $email,
        'mobile'        => trim($mobile),
        'password_hash' => hash_password($password),
        'created_at'    => db_now(),
        'last_login'    => null,
        'is_active'     => true
    ]);

    return ['ok' => true, 'user' => user_sanitize($user)];
}

/**
 * Login a user
 * @return array { ok: bool, user?: array, token?: string, error?: string }
 */
function user_login(string $email, string $password): array {
    $email = strtolower(trim($email));

    $user = db_find(USERS_FILE, fn($r) => $r['email'] === $email);

    if (!$user)
        return ['ok' => false, 'error' => 'No account found with this email.'];

    if (!$user['is_active'])
        return ['ok' => false, 'error' => 'This account has been deactivated.'];

    if (!verify_password($password, $user['password_hash']))
        return ['ok' => false, 'error' => 'Incorrect password.'];

    // update last_login
    db_update(USERS_FILE, fn($r) => $r['id'] === $user['id'], ['last_login' => db_now()]);

    // create session token (expires in 7 days)
    $token = bin2hex(random_bytes(32));
    db_insert(SESSION_FILE, [
        'user_id'    => $user['id'],
        'token'      => $token,
        'created_at' => db_now(),
        'expires_at' => date('Y-m-d H:i:s', strtotime('+7 days'))
    ]);

    // store in PHP session
    session_start_safe();
    $_SESSION['ae_token']   = $token;
    $_SESSION['ae_user_id'] = $user['id'];

    return ['ok' => true, 'user' => user_sanitize($user), 'token' => $token];
}

/**
 * Logout current session
 */
function user_logout(): void {
    session_start_safe();
    if (!empty($_SESSION['ae_token'])) {
        $token = $_SESSION['ae_token'];
        db_delete(SESSION_FILE, fn($r) => $r['token'] === $token);
    }
    $_SESSION = [];
    session_destroy();
}

/**
 * Get currently logged-in user from session
 */
function user_current(): ?array {
    session_start_safe();
    if (empty($_SESSION['ae_token'])) return null;

    $token   = $_SESSION['ae_token'];
    $session = db_find(SESSION_FILE,
        fn($r) => $r['token'] === $token && strtotime($r['expires_at']) > time()
    );
    if (!$session) return null;

    $user = db_find(USERS_FILE, fn($r) => $r['id'] === $session['user_id']);
    return $user ? user_sanitize($user) : null;
}

function user_is_logged_in(): bool {
    return user_current() !== null;
}

/** Require login — redirect to auth.php if not */
function require_login(string $redirect = 'auth.php'): array {
    $user = user_current();
    if (!$user) {
        header("Location: $redirect");
        exit;
    }
    return $user;
}

/** Get all users (admin use) */
function user_all(): array {
    return array_map('user_sanitize', db_read(USERS_FILE));
}

/** Get user by ID */
function user_get(string $id): ?array {
    $u = db_find(USERS_FILE, fn($r) => $r['id'] === $id);
    return $u ? user_sanitize($u) : null;
}

/** Update profile (name, mobile) */
function user_update(string $id, array $patch): array {
    $allowed = ['name', 'mobile'];
    $safe    = array_intersect_key($patch, array_flip($allowed));
    $count   = db_update(USERS_FILE, fn($r) => $r['id'] === $id, $safe);
    return ['ok' => $count > 0];
}

/** Change password */
function user_change_password(string $id, string $old_password, string $new_password): array {
    $user = db_find(USERS_FILE, fn($r) => $r['id'] === $id);
    if (!$user) return ['ok' => false, 'error' => 'User not found.'];
    if (!verify_password($old_password, $user['password_hash']))
        return ['ok' => false, 'error' => 'Current password is incorrect.'];
    if (strlen($new_password) < 8)
        return ['ok' => false, 'error' => 'New password must be at least 8 characters.'];
    db_update(USERS_FILE, fn($r) => $r['id'] === $id, ['password_hash' => hash_password($new_password)]);
    return ['ok' => true];
}

/** Strip password_hash before returning */
function user_sanitize(array $user): array {
    unset($user['password_hash']);
    return $user;
}

// ============================================================
//  RESULTS API
// ============================================================

function result_save(string $user_id, string $exam_id, int $score, int $total, int $time_secs): array {
    return db_insert(RESULTS_FILE, [
        'user_id'         => $user_id,
        'exam_id'         => $exam_id,
        'score'           => $score,
        'total'           => $total,
        'percentage'      => $total > 0 ? round(($score / $total) * 100) : 0,
        'time_taken_secs' => $time_secs,
        'attempted_at'    => db_now()
    ]);
}

function result_for_user(string $user_id): array {
    $rows = db_select(RESULTS_FILE, fn($r) => $r['user_id'] === $user_id);
    usort($rows, fn($a, $b) => strcmp($b['attempted_at'], $a['attempted_at']));
    return $rows;
}

function result_best(string $user_id, string $exam_id): ?array {
    $rows = db_select(RESULTS_FILE, fn($r) => $r['user_id'] === $user_id && $r['exam_id'] === $exam_id);
    if (!$rows) return null;
    return array_reduce($rows, fn($best, $r) => (!$best || $r['percentage'] > $best['percentage']) ? $r : $best);
}

function result_leaderboard(string $exam_id, int $limit = 10): array {
    $rows = db_select(RESULTS_FILE, fn($r) => $r['exam_id'] === $exam_id);
    $best = [];
    foreach ($rows as $r) {
        if (!isset($best[$r['user_id']]) || $r['percentage'] > $best[$r['user_id']]['percentage'])
            $best[$r['user_id']] = $r;
    }
    usort($best, fn($a, $b) => $b['percentage'] - $a['percentage']);
    return array_slice($best, 0, $limit);
}

// ============================================================
//  DB ADMIN UTILS
// ============================================================

function db_stats(): array {
    return [
        'users'    => db_count(USERS_FILE),
        'sessions' => db_count(SESSION_FILE),
        'results'  => db_count(RESULTS_FILE),
        'exams'    => db_count(EXAMS_FILE),
    ];
}

function db_export(): string {
    return json_encode([
        'users'    => db_read(USERS_FILE),
        'sessions' => db_read(SESSION_FILE),
        'results'  => db_read(RESULTS_FILE),
        'exams'    => db_read(EXAMS_FILE),
    ], JSON_PRETTY_PRINT);
}

function db_clear(string $table): void {
    $map = ['users' => USERS_FILE, 'sessions' => SESSION_FILE, 'results' => RESULTS_FILE, 'exams' => EXAMS_FILE];
    if (isset($map[$table])) db_write($map[$table], []);
}

// ============================================================
//  Session helper (start only if not already started)
// ============================================================
function session_start_safe(): void {
    if (session_status() === PHP_SESSION_NONE) session_start();
}

// ── clean up expired sessions (run occasionally) ───────────
function db_purge_expired_sessions(): int {
    return db_delete(SESSION_FILE, fn($r) => strtotime($r['expires_at']) < time());
}