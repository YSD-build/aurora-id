<?php
declare(strict_types=1);

final class UserError extends RuntimeException {
    public string $errorCode;
    public function __construct(string $code, string $message) { parent::__construct($message); $this->errorCode = $code; }
}

function normalize_email(?string $email): string { return strtolower(trim((string)$email)); }
function is_valid_email(string $email): bool {
    return strlen($email) > 3 && strlen($email) <= 254 && (bool)preg_match('/^[^\s@]+@[^\s@]+\.[^\s@]+$/', $email);
}
function validate_name(string $name): ?string {
    $value = trim($name);
    if ($value === '') return '请输入姓名';
    if (mb_strlen($value) > 80) return '姓名不能超过 80 个字符';
    return null;
}
function is_admin($user): bool { return !empty($user) && ($user['role'] ?? '') === 'admin' && empty($user['disabled']); }
function find_user_by_email(Store $store, string $email): ?array {
    $normalized = normalize_email($email);
    return $store->findOne('users', fn($u) => $u['email'] === $normalized);
}
function create_user(Store $store, array $input): array {
    $email = normalize_email($input['email'] ?? '');
    if (!is_valid_email($email)) throw new UserError('invalid_email', '请输入有效的邮箱地址');
    $nameError = validate_name((string)($input['name'] ?? ''));
    if ($nameError) throw new UserError('invalid_name', $nameError);
    $passwordError = check_password_policy((string)($input['password'] ?? ''));
    if ($passwordError) throw new UserError('weak_password', $passwordError);
    if (find_user_by_email($store, $email)) throw new UserError('email_taken', '该邮箱已注册，请直接登录');
    return $store->insert('users', [
        'email' => $email,
        'emailVerified' => $input['emailVerified'] ?? true,
        'name' => trim((string)$input['name']),
        'picture' => null,
        'passwordHash' => hash_password((string)$input['password']),
        'disabled' => false,
        'role' => ($input['role'] ?? '') === 'admin' ? 'admin' : 'user',
        'mfa' => null,
    ]);
}
function verify_user_credentials(Store $store, string $email, string $password): ?array {
    $user = find_user_by_email($store, $email);
    if (!$user || empty($user['passwordHash']) || !empty($user['disabled'])) { burn_password_check($password); return null; }
    return verify_password($password, (string)$user['passwordHash']) ? $user : null;
}

/* ------------------------------ 会话 ------------------------------ */

const SESSION_COOKIE = 'aurora_session';
const CSRF_COOKIE = 'aurora_csrf';
const MFA_COOKIE = 'aurora_mfa';
const MFA_PENDING_TTL_SECONDS = 300;

function session_ua_hash(?string $ua): ?string {
    $text = substr((string)$ua, 0, 300);
    if ($text === '') return null;
    return substr(hash('sha256', $text), 0, 32);
}
function normalize_amr($amr): array {
    $list = is_array($amr) ? $amr : [];
    $out = [];
    foreach ($list as $item) { $v = trim((string)$item); if ($v !== '' && !in_array($v, $out, true)) $out[] = $v; }
    return array_slice($out, 0, 4);
}
function create_session(Store $store, string $userId, array $options = []): array {
    $sessionId = random_token(32);
    $ttl = $options['ttlSeconds'] ?? 30 * 24 * 3600;
    $now = time();
    $session = $store->insert('sessions', [
        'id' => $sessionId,
        'userId' => $userId,
        'expiresAt' => now_iso($now + $ttl),
        'authTime' => now_iso($now),
        'amr' => normalize_amr(!empty($options['amr']) ? $options['amr'] : ['pwd']),
        'userAgent' => substr((string)($options['userAgent'] ?? ''), 0, 300),
        'uaHash' => session_ua_hash($options['userAgent'] ?? ''),
        'ip' => $options['ip'] ?? null,
        'flash' => null,
    ]);
    return ['sessionId' => $sessionId, 'session' => $session];
}
function find_session(Store $store, ?string $sessionId): ?array {
    if (!$sessionId) return null;
    $session = $store->get('sessions', $sessionId);
    if (!$session) return null;
    if (strtotime($session['expiresAt']) <= time()) { $store->remove('sessions', $sessionId); return null; }
    return $session;
}
function destroy_session(Store $store, string $sessionId): bool { return $store->remove('sessions', $sessionId); }
function destroy_user_sessions(Store $store, string $userId): int { return $store->removeWhere('sessions', fn($s) => $s['userId'] === $userId); }
function set_session_cookie(Context $ctx, string $sessionId, array $config): void {
    $ctx->setCookie(SESSION_COOKIE, $sessionId, ['maxAge' => $config['security']['session_ttl'], 'httpOnly' => true, 'sameSite' => 'Lax', 'secure' => !empty($config['security']['cookie_secure']), 'path' => '/']);
}
function clear_session_cookie(Context $ctx, array $config): void {
    $ctx->clearCookie(SESSION_COOKIE, ['httpOnly' => true, 'sameSite' => 'Lax', 'secure' => !empty($config['security']['cookie_secure']), 'path' => '/']);
}
function set_mfa_cookie(Context $ctx, string $pendingId, array $config): void {
    $ctx->setCookie(MFA_COOKIE, $pendingId, ['maxAge' => MFA_PENDING_TTL_SECONDS, 'httpOnly' => true, 'sameSite' => 'Lax', 'secure' => !empty($config['security']['cookie_secure']), 'path' => '/']);
}
function clear_mfa_cookie(Context $ctx, array $config): void {
    $ctx->clearCookie(MFA_COOKIE, ['httpOnly' => true, 'sameSite' => 'Lax', 'secure' => !empty($config['security']['cookie_secure']), 'path' => '/']);
}
function set_flash(Store $store, ?string $sessionId, array $flash): void {
    if (!$sessionId) return;
    if ($store->get('sessions', $sessionId)) $store->update('sessions', $sessionId, ['flash' => array_merge($flash, ['at' => (int)(microtime(true) * 1000)])]);
}
function peek_flash(Store $store, ?string $sessionId): ?array {
    if (!$sessionId) return null;
    $session = $store->get('sessions', $sessionId);
    if (!$session || empty($session['flash'])) return null;
    if ((int)(microtime(true) * 1000) - (int)($session['flash']['at'] ?? 0) > 5 * 60 * 1000) return null;
    return $session['flash'];
}
function take_flash(Store $store, ?string $sessionId): ?array {
    $flash = peek_flash($store, $sessionId);
    if ($flash && $sessionId) $store->update('sessions', $sessionId, ['flash' => null]);
    return $flash;
}
function clear_flash(Store $store, ?string $sessionId): void {
    if ($sessionId && $store->get('sessions', $sessionId)) $store->update('sessions', $sessionId, ['flash' => null]);
}
function sanitize_continue($value, string $fallback = '/account'): string {
    $text = trim((string)$value);
    if (!str_starts_with($text, '/') || str_starts_with($text, '//') || str_starts_with($text, '/\\')) return $fallback;
    if (str_contains($text, "\r") || str_contains($text, "\n") || strlen($text) > 2048) return $fallback;
    return $text;
}
function extract_client_id_from_continue(string $continuePath): ?string {
    $parts = parse_url($continuePath);
    $path = $parts['path'] ?? '';
    if ($path !== '/oauth2/auth' && $path !== '/oauth2/v2/auth') return null;
    $q = [];
    parse_str($parts['query'] ?? '', $q);
    return isset($q['client_id']) ? (string)$q['client_id'] : null;
}

/* ------------------------------ CSRF ------------------------------ */

function ensure_csrf_token(Context $ctx, array $config): string {
    $token = $ctx->cookie(CSRF_COOKIE);
    if (!$token || strlen($token) < 16) {
        $token = random_token(24);
        $ctx->setCookie(CSRF_COOKIE, $token, ['httpOnly' => true, 'sameSite' => 'Lax', 'secure' => !empty($config['security']['cookie_secure']), 'path' => '/', 'maxAge' => 7 * 24 * 3600]);
    }
    return $token;
}
function verify_csrf(Context $ctx, $submitted): void {
    $cookieToken = $ctx->cookie(CSRF_COOKIE);
    $value = is_array($submitted) ? ($submitted[0] ?? '') : $submitted;
    if (!$cookieToken || !$value || !timing_safe_equal($cookieToken, (string)$value)) {
        throw new HttpError(403, '表单已过期或校验失败，请刷新页面后重试', ['code' => 'csrf_failed']);
    }
}

/* ------------------------------ 系统设置 ------------------------------ */

function default_settings(): array {
    return ['requireMfa' => false, 'loginCaptchaMode' => null, 'systemVerifierType' => null, 'systemVerifierDifficulty' => null];
}
function get_settings(Store $store): array {
    $record = $store->get('settings', 'system');
    return array_merge(default_settings(), $record ?? []);
}
function update_settings(Store $store, array $patch): array {
    $current = get_settings($store);
    $next = $current;
    if (array_key_exists('requireMfa', $patch)) $next['requireMfa'] = (bool)$patch['requireMfa'];
    if (array_key_exists('loginCaptchaMode', $patch)) $next['loginCaptchaMode'] = in_array($patch['loginCaptchaMode'], ['always', 'after_failures', 'off'], true) ? $patch['loginCaptchaMode'] : null;
    if (array_key_exists('systemVerifierType', $patch)) $next['systemVerifierType'] = in_array($patch['systemVerifierType'], ['slider', 'click', 'rotate', 'math', 'icon'], true) ? $patch['systemVerifierType'] : null;
    if (array_key_exists('systemVerifierDifficulty', $patch)) {
        $v = $patch['systemVerifierDifficulty'];
        $next['systemVerifierDifficulty'] = ($v === null || $v === '') ? null : (is_numeric($v) ? max(1, min(5, (int)$v)) : null);
    }
    $clean = ['requireMfa' => (bool)($next['requireMfa'] ?? false), 'loginCaptchaMode' => $next['loginCaptchaMode'] ?? null, 'systemVerifierType' => $next['systemVerifierType'] ?? null, 'systemVerifierDifficulty' => $next['systemVerifierDifficulty'] ?? null];
    if ($store->get('settings', 'system')) $store->update('settings', 'system', $clean);
    else $store->insert('settings', array_merge(['id' => 'system'], $clean));
    return array_merge($next, $clean);
}

/* ------------------------------ 审计 ------------------------------ */

function audit_labels(): array {
    return [
        'user.registered' => '注册账户', 'user.login' => '登录成功', 'user.login_failed' => '登录失败', 'user.logout' => '退出登录',
        'oauth.authorize_allowed' => '授权应用', 'oauth.authorize_denied' => '拒绝授权', 'oauth.token_issued' => '签发令牌',
        'oauth.refresh' => '刷新令牌', 'oauth.revoke' => '撤销令牌', 'oauth.refresh_reuse_detected' => '检测到刷新令牌重放',
        'client.created' => '创建应用', 'client.updated' => '更新应用', 'client.secret_reset' => '重置应用密钥', 'client.deleted' => '删除应用',
        'account.consent_revoked' => '撤销应用授权', 'account.email_verify_sent' => '发送邮箱验证邮件', 'account.email_verified' => '邮箱验证成功',
        'account.password_reset_sent' => '发送重置密码邮件', 'account.password_reset' => '重置密码', 'account.session_revoked' => '撤销会话',
        'account.sessions_revoked_all' => '退出所有其他设备', 'client.registered_dynamically' => '动态注册应用', 'client.claimed' => '认领动态注册应用',
        'client.claim_failed' => '认领应用失败', 'admin.user_disabled' => '管理员禁用用户', 'admin.user_enabled' => '管理员启用用户',
        'admin.user_forced_logout' => '管理员强制下线', 'admin.granted' => '授予管理员', 'admin.audit_exported' => '导出审计日志',
        'admin.settings_updated' => '修改系统设置', 'user.new_device' => '新设备登录', 'user.register_captcha_failed' => '注册验证码失败',
        'admin.revoked' => '撤销管理员', 'admin.client_disabled' => '管理员禁用客户端', 'admin.client_enabled' => '管理员启用客户端',
        'logout.backchannel_sent' => '发送 Back-Channel 登出通知', 'logout.backchannel_failed' => 'Back-Channel 登出通知失败',
        'oauth.introspect' => '令牌自省', 'oauth.client_credentials' => '客户端凭证授权', 'oauth.key_rotated' => '签名密钥轮换',
        'captcha.verifier_created' => '创建验证码验证器', 'captcha.verifier_updated' => '更新验证码验证器', 'captcha.key_rotated' => '轮换验证码密钥',
        'captcha.verifier_deleted' => '删除验证码验证器', 'account.mfa_setup_started' => '开始设置二次验证', 'account.mfa_enabled' => '启用二次验证',
        'account.mfa_disabled' => '关闭二次验证', 'account.mfa_recovery_regenerated' => '重新生成恢复码', 'user.mfa_challenge' => '要求两步验证',
        'user.mfa_verified' => '两步验证通过', 'user.mfa_failed' => '两步验证失败', 'user.account_deleted' => '删除账户',
        'user.passkey_registered' => '注册通行密钥', 'user.passkey_removed' => '移除通行密钥',
    ];
}
function record_audit(Store $store, array $entry): array {
    $record = $store->insert('auditLogs', [
        'type' => $entry['type'],
        'userId' => $entry['userId'] ?? null,
        'clientId' => $entry['clientId'] ?? null,
        'ip' => $entry['ip'] ?? null,
        'uaHash' => $entry['uaHash'] ?? null,
        'detail' => isset($entry['detail']) ? mb_substr((string)$entry['detail'], 0, 1000) : null,
        'at' => now_iso(),
    ]);
    // 只保留最近 2000 条
    $logs = $store->all('auditLogs');
    if (count($logs) > 2000) {
        usort($logs, fn($a, $b) => strcmp((string)($a['createdAt'] ?? ''), (string)($b['createdAt'] ?? '')));
        foreach (array_slice($logs, 0, count($logs) - 2000) as $old) $store->remove('auditLogs', $old['id']);
    }
    return $record;
}
function list_audits(Store $store, array $filter = []): array {
    $items = $store->all('auditLogs');
    $items = array_filter($items, function ($item) use ($filter) {
        if (!empty($filter['userId']) && ($item['userId'] ?? null) !== $filter['userId']) return false;
        if (!empty($filter['clientId']) && ($item['clientId'] ?? null) !== $filter['clientId']) return false;
        if (!empty($filter['types']) && !in_array($item['type'], $filter['types'], true)) return false;
        return true;
    });
    usort($items, fn($a, $b) => strcmp((string)($b['at'] ?? $b['createdAt'] ?? ''), (string)($a['at'] ?? $a['createdAt'] ?? '')));
    return array_slice(array_values($items), 0, $filter['limit'] ?? 20);
}

/* ------------------------------ 一次性令牌 ------------------------------ */

const EMAIL_VERIFY_TTL_SECONDS = 30 * 60;
const PASSWORD_RESET_TTL_SECONDS = 15 * 60;
function issue_one_time_token(Store $store, string $collection, array $input): array {
    $token = random_token(32);
    $record = $store->insert($collection, [
        'tokenHash' => sha256_base64url($token),
        'userId' => $input['userId'],
        'email' => $input['email'] ?? null,
        'scopes' => $input['scopes'] ?? null,
        'expiresAt' => now_iso(time() + (int)$input['ttlSeconds']),
        'usedAt' => null,
    ]);
    return ['token' => $token, 'record' => $record];
}
function consume_one_time_token(Store $store, string $collection, ?string $token): ?array {
    if (!$token) return null;
    $hash = sha256_base64url($token);
    $record = $store->findOne($collection, fn($item) => timing_safe_equal((string)$item['tokenHash'], $hash));
    if (!$record || !empty($record['usedAt']) || strtotime($record['expiresAt']) <= time()) return null;
    $store->update($collection, $record['id'], ['usedAt' => now_iso()]);
    return $record;
}
function invalidate_one_time_tokens(Store $store, string $collection, string $userId): int {
    return $store->removeWhere($collection, fn($item) => ($item['userId'] ?? null) === $userId && empty($item['usedAt']));
}

/* ------------------------------ 登录失败计数 ------------------------------ */

function login_window_ms(array $config): int { return (int)$config['security']['login_window'] * 1000; }
function login_failure_id(string $scope): string { return 'lf_' . urlencode($scope); }
function read_login_failure(Store $store, array $config, string $scope): ?array {
    $record = $store->get('rateLimits', login_failure_id($scope));
    if (!$record) return null;
    if ((int)(microtime(true) * 1000) - (int)($record['start'] ?? 0) > login_window_ms($config)) {
        $store->remove('rateLimits', $record['id']);
        return null;
    }
    return $record;
}
function bump_login_failure(Store $store, string $scope): array {
    $now = (int)(microtime(true) * 1000);
    $id = login_failure_id($scope);
    $record = $store->get('rateLimits', $id);
    $start = $record['start'] ?? $now;
    $count = (int)($record['count'] ?? 0) + 1;
    if ($record) return $store->update('rateLimits', $id, ['start' => $start, 'count' => $count]);
    return $store->insert('rateLimits', ['id' => $id, 'key' => $scope, 'start' => $start, 'count' => $count]);
}
function account_scope(string $ip, string $email): string { return $ip . '|' . normalize_email($email); }
function is_login_limited(Store $store, array $config, string $ip): bool {
    $entry = read_login_failure($store, $config, 'ip|' . $ip);
    return $entry !== null && (int)$entry['count'] >= (int)$config['security']['login_max_failures'];
}
function note_login_failure(Store $store, array $config, string $ip, string $email = ''): void {
    bump_login_failure($store, 'ip|' . $ip);
    if ($email !== '') bump_login_failure($store, account_scope($ip, $email));
}
function clear_login_failures(Store $store, string $ip, string $email = ''): void {
    $store->removeWhere('rateLimits', fn($r) => in_array($r['id'], [login_failure_id('ip|' . $ip), login_failure_id(account_scope($ip, $email))], true));
}
function login_captcha_mode_now(Store $store, array $config): string {
    $mode = get_settings($store)['loginCaptchaMode'] ?? null;
    return $mode ?: ($config['security']['login_captcha_mode'] ?? 'always');
}
function captcha_required_for(Store $store, array $config, string $ip, string $email = ''): bool {
    $mode = login_captcha_mode_now($store, $config);
    if ($mode === 'off') return false;
    if ($mode === 'always') return true;
    $after = (int)$config['security']['login_captcha_after'];
    if ($after <= 0) return false;
    $scope = $email !== '' ? account_scope($ip, $email) : 'ip|' . $ip;
    $entry = read_login_failure($store, $config, $scope);
    return $entry !== null && (int)$entry['count'] >= $after;
}
