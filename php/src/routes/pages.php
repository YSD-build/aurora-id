<?php
declare(strict_types=1);

/** 公共页面与认证流程：首页、登录、两步验证登录、注册、找回/重置密码、邮箱验证、登出、语言切换。 */
function register_page_routes(App $app, array $deps): void {
    $config = $deps['config']; $store = $deps['store']; $secretBox = $deps['secretBox']; $keys = $deps['keys'];

    $app->get('/', function (Context $ctx) use ($config, $store) {
        $endpoints = [
            ['label' => '发现文档', 'url' => $config['app']['issuer'] . '/.well-known/openid-configuration'],
            ['label' => '授权端点', 'url' => $config['app']['issuer'] . '/oauth2/auth'],
            ['label' => '令牌端点', 'url' => $config['app']['issuer'] . '/oauth2/token'],
            ['label' => 'UserInfo', 'url' => $config['app']['issuer'] . '/oauth2/userinfo'],
            ['label' => 'JWKS', 'url' => $config['app']['issuer'] . '/oauth2/jwks'],
        ];
        render_page($ctx, 'home', [
            'title' => '一个账户，畅享所有应用',
            'endpoints' => $endpoints,
            'stats' => ['users' => $store->count('users'), 'apps' => $store->count('clients')],
        ]);
    });

    $app->get('/healthz', function (Context $ctx) use ($config) {
        $ctx->json(['status' => 'ok', 'service' => 'aurora-id-php', 'issuer' => $config['app']['issuer'], 'time' => now_iso()]);
    });
    $app->get('/favicon.ico', function (Context $ctx) { $ctx->redirect('/assets/favicon.svg', 302); });

    /* ---------------- 登录 ---------------- */

    $recordLoginAudit = function (Context $ctx, array $user) use ($store) {
        $ua = (string)($ctx->header('user-agent') ?? '');
        $uaHash = session_ua_hash($ua);
        $previous = $store->find('auditLogs', fn($i) => ($i['userId'] ?? null) === $user['id'] && ($i['type'] ?? '') === 'user.login');
        $known = false;
        foreach ($previous as $item) if (($item['ip'] ?? null) === $ctx->ip && ($item['uaHash'] ?? null) === $uaHash) { $known = true; break; }
        record_audit($store, ['type' => 'user.login', 'userId' => $user['id'], 'ip' => $ctx->ip, 'uaHash' => $uaHash]);
        if (count($previous) > 0 && !$known) {
            record_audit($store, ['type' => 'user.new_device', 'userId' => $user['id'], 'ip' => $ctx->ip, 'detail' => substr($ua, 0, 120)]);
            try {
                send_mail([
                    'to' => $user['email'], 'subject' => 'Aurora ID 新设备登录提醒',
                    'text' => '你的 Aurora ID 账户（' . $user['email'] . '）刚刚在一个新设备上登录。\n\n时间：' . now_iso() . '\nIP：' . $ctx->ip . '\n设备：' . substr($ua, 0, 200) . '\n\n如果不是你本人，请立即修改密码并撤销该会话。',
                ]);
            } catch (Throwable $e) { /* 忽略 */ }
        }
    };

    $app->get('/login', function (Context $ctx) use ($config, $store) {
        $reauth = $ctx->query('reauth') === '1';
        $continuePath = sanitize_continue($ctx->query('continue'), '/account');
        $hint = (string)($ctx->query('login_hint') ?? '');
        if (!empty($ctx->state['user']) && !$reauth) { $ctx->redirect($continuePath, 302); return; }
        $clientId = extract_client_id_from_continue($continuePath);
        $client = $clientId ? find_client_by_client_id($store, $clientId) : null;
        $notice = $ctx->query('registered') === '1' ? '账户已创建，请登录。' : ($ctx->query('mfa_failed') === '1' ? '两步验证失败次数过多，请重新登录。' : null);
        render_page($ctx, 'login', [
            'title' => '登录',
            'email' => $hint !== '' ? $hint : (string)($ctx->state['user']['email'] ?? ''),
            'error' => null, 'notice' => $notice, 'continue' => $continuePath,
            'appName' => $client['name'] ?? null,
            'registerUrl' => '/register?continue=' . rawurlencode($continuePath),
            'hideHeader' => true,
            'captchaRequired' => captcha_required_for($store, $config, $ctx->ip, $hint),
            'captchaHintAlways' => login_captcha_mode_now($store, $config) === 'always',
        ]);
    });

    $app->post('/login', function (Context $ctx) use ($config, $store, $recordLoginAudit) {
        $body = $ctx->body();
        verify_csrf($ctx, $body['_csrf'] ?? null);
        $continuePath = sanitize_continue($body['continue'] ?? '/account');
        $email = trim((string)($body['email'] ?? ''));
        $password = (string)($body['password'] ?? '');
        $clientId = extract_client_id_from_continue($continuePath);
        $client = $clientId ? find_client_by_client_id($store, $clientId) : null;
        $renderLogin = function (string $error, int $status = 200) use ($ctx, $config, $store, $email, $continuePath, $client) {
            render_page($ctx, 'login', [
                'title' => '登录', 'email' => $email, 'error' => $error, 'notice' => null, 'continue' => $continuePath,
                'appName' => $client['name'] ?? null,
                'registerUrl' => '/register?continue=' . rawurlencode($continuePath),
                'hideHeader' => true,
                'captchaRequired' => captcha_required_for($store, $config, $ctx->ip, $email),
                'captchaHintAlways' => login_captcha_mode_now($store, $config) === 'always',
            ], ['status' => $status]);
        };
        if (is_login_limited($store, $config, $ctx->ip)) {
            record_audit($store, ['type' => 'user.login_failed', 'ip' => $ctx->ip, 'detail' => 'rate_limited:' . mb_substr($email, 0, 80)]);
            $renderLogin('尝试次数过多，请稍后再试（' . (int)ceil($config['security']['login_window'] / 60) . ' 分钟内最多失败 ' . $config['security']['login_max_failures'] . ' 次）', 429);
            return;
        }
        if (captcha_required_for($store, $config, $ctx->ip, $email)) {
            $captchaOk = verify_system_captcha_for_login($store, [
                'id' => (string)($body['captcha_id'] ?? ''), 'answer' => $body['captcha_answer'] ?? null, 'ip' => $ctx->ip,
            ]);
            if (!$captchaOk) {
                note_login_failure($store, $config, $ctx->ip);
                record_audit($store, ['type' => 'user.login_failed', 'ip' => $ctx->ip, 'detail' => 'captcha_failed:' . mb_substr($email, 0, 80)]);
                $renderLogin('请先完成下方的安全验证，再继续登录。');
                return;
            }
        }
        if ($email === '' || $password === '') { $renderLogin('请输入邮箱和密码'); return; }
        $user = verify_user_credentials($store, $email, $password);
        if (!$user) {
            note_login_failure($store, $config, $ctx->ip, $email);
            record_audit($store, ['type' => 'user.login_failed', 'ip' => $ctx->ip, 'detail' => mb_substr($email, 0, 120)]);
            $renderLogin('邮箱或密码不正确，请重试');
            return;
        }
        clear_login_failures($store, $ctx->ip, $email);
        if (!empty($user['mfa']['enabled'])) {
            $store->removeWhere('mfaLogins', fn($i) => ($i['userId'] ?? null) === $user['id']);
            $pending = $store->insert('mfaLogins', [
                'id' => 'mfal_' . random_token(24), 'userId' => $user['id'], 'continue' => $continuePath, 'attempts' => 0,
                'ip' => $ctx->ip, 'userAgent' => substr((string)$ctx->header('user-agent'), 0, 300),
                'expiresAt' => now_iso(time() + MFA_PENDING_TTL_SECONDS),
            ]);
            set_mfa_cookie($ctx, $pending['id'], $config);
            record_audit($store, ['type' => 'user.mfa_challenge', 'userId' => $user['id'], 'ip' => $ctx->ip]);
            $ctx->redirect('/login/mfa', 303);
            return;
        }
        if (!empty($ctx->state['sessionId'])) destroy_session($store, $ctx->state['sessionId']);
        $created = create_session($store, $user['id'], ['ttlSeconds' => $config['security']['session_ttl'], 'userAgent' => $ctx->header('user-agent'), 'ip' => $ctx->ip]);
        set_session_cookie($ctx, $created['sessionId'], $config);
        $recordLoginAudit($ctx, $user);
        $ctx->redirect($continuePath, 303);
    });

    /* ---------------- 主站登录验证码 ---------------- */

    $app->get('/login/captcha/challenge', function (Context $ctx) use ($store) {
        try { $challenge = issue_system_captcha($store, ['ip' => $ctx->ip]); $ctx->set('Cache-Control', 'no-store'); $ctx->json($challenge, 200); }
        catch (Throwable $e) { $ctx->set('Cache-Control', 'no-store'); $ctx->json(['error' => $e->getCode() ?: 'captcha_error', 'error_description' => $e->getMessage()], 400); }
    });
    $app->post('/login/captcha/verify', function (Context $ctx) use ($store) {
        $body = $ctx->body();
        $id = (string)($body['id'] ?? '');
        $ok = verify_system_captcha($store, ['id' => $id, 'answer' => $body['answer'] ?? null, 'ip' => $ctx->ip]);
        $targetX = null;
        if ($ok) { $record = $store->get('captchaChallenges', $id); if ($record) $targetX = $record['x'] ?? null; }
        $ctx->set('Cache-Control', 'no-store');
        $ctx->json($ok ? ['ok' => true, 'targetX' => $targetX] : ['ok' => false], 200);
    });

    /* ---------------- 两步验证登录 ---------------- */

    $findPending = function (?string $pendingId) use ($store): ?array {
        if (!$pendingId) return null;
        $record = $store->get('mfaLogins', $pendingId);
        if (!$record) return null;
        if (strtotime((string)$record['expiresAt']) <= time()) { $store->remove('mfaLogins', $pendingId); return null; }
        return $record;
    };

    $app->get('/login/mfa', function (Context $ctx) use ($store, $config, $findPending) {
        $pending = $findPending($ctx->cookie(MFA_COOKIE));
        if (!$pending) { $ctx->redirect('/login', 302); return; }
        $user = $store->get('users', $pending['userId']);
        if (!$user || empty($user['mfa']['enabled'])) { clear_mfa_cookie($ctx, $config); $ctx->redirect('/login', 302); return; }
        render_page($ctx, 'mfa-login', ['title' => '两步验证', 'email' => $user['email'], 'error' => null, 'hideHeader' => true]);
    });

    $app->post('/login/mfa', function (Context $ctx) use ($config, $store, $secretBox, $findPending, $recordLoginAudit) {
        $body = $ctx->body();
        verify_csrf($ctx, $body['_csrf'] ?? null);
        $pending = $findPending($ctx->cookie(MFA_COOKIE));
        if (!$pending) { $ctx->redirect('/login', 302); return; }
        $user = $store->get('users', $pending['userId']);
        if (!$user || empty($user['mfa']['enabled'])) { clear_mfa_cookie($ctx, $config); $ctx->redirect('/login', 302); return; }
        $render = function (string $error, int $status = 200) use ($ctx, $user) {
            render_page($ctx, 'mfa-login', ['title' => '两步验证', 'email' => $user['email'], 'error' => $error, 'hideHeader' => true], ['status' => $status]);
        };
        if (is_login_limited($store, $config, $ctx->ip)) {
            record_audit($store, ['type' => 'user.mfa_failed', 'userId' => $user['id'], 'ip' => $ctx->ip, 'detail' => 'rate_limited']);
            $render('尝试次数过多，请稍后再试（' . (int)ceil($config['security']['login_window'] / 60) . ' 分钟内最多失败 ' . $config['security']['login_max_failures'] . ' 次）', 429);
            return;
        }
        $code = trim((string)($body['code'] ?? ''));
        $verified = false; $usedRecovery = false;
        $normalized = preg_replace('/\s+/', '', $code);
        if (preg_match('/^\d{6}$/', $normalized)) {
            $verified = verify_totp($secretBox->decrypt($user['mfa']['secret']), $normalized);
        } elseif ($code !== '') {
            $updated = consume_recovery_code($user['mfa'], $code);
            if ($updated) { $verified = true; $usedRecovery = true; $store->update('users', $user['id'], ['mfa' => $updated]); }
        }
        if (!$verified) {
            note_login_failure($store, $config, $ctx->ip, $user['email']);
            $attempts = (int)($pending['attempts'] ?? 0) + 1;
            $store->update('mfaLogins', $pending['id'], ['attempts' => $attempts]);
            record_audit($store, ['type' => 'user.mfa_failed', 'userId' => $user['id'], 'ip' => $ctx->ip]);
            if ($attempts >= 5) {
                $store->remove('mfaLogins', $pending['id']); clear_mfa_cookie($ctx, $config);
                $ctx->redirect('/login?mfa_failed=1', 303);
                return;
            }
            $render('验证码不正确，请重试。', 400);
            return;
        }
        $store->remove('mfaLogins', $pending['id']);
        clear_mfa_cookie($ctx, $config);
        clear_login_failures($store, $ctx->ip, $user['email']);
        if (!empty($ctx->state['sessionId'])) destroy_session($store, $ctx->state['sessionId']);
        $created = create_session($store, $user['id'], [
            'ttlSeconds' => $config['security']['session_ttl'], 'userAgent' => $ctx->header('user-agent'), 'ip' => $ctx->ip,
            'amr' => ['pwd', $usedRecovery ? 'recovery-code' : 'otp'],
        ]);
        set_session_cookie($ctx, $created['sessionId'], $config);
        record_audit($store, ['type' => 'user.mfa_verified', 'userId' => $user['id'], 'ip' => $ctx->ip, 'detail' => $usedRecovery ? 'recovery_code' : 'totp']);
        $recordLoginAudit($ctx, $user);
        $ctx->redirect(sanitize_continue($pending['continue'] ?? '/account', '/account'), 303);
    });

    $app->post('/login/mfa/cancel', function (Context $ctx) use ($store, $config) {
        $body = $ctx->body();
        verify_csrf($ctx, $body['_csrf'] ?? null);
        $pendingId = $ctx->cookie(MFA_COOKIE);
        if ($pendingId) $store->remove('mfaLogins', $pendingId);
        clear_mfa_cookie($ctx, $config);
        $ctx->redirect('/login', 303);
    });

    /* ---------------- 注册 ---------------- */

    $app->get('/register', function (Context $ctx) use ($store) {
        $continuePath = sanitize_continue($ctx->query('continue'), '/account');
        if (!empty($ctx->state['user'])) { $ctx->redirect($continuePath, 302); return; }
        render_page($ctx, 'register', [
            'title' => '创建账户', 'name' => '', 'email' => '', 'error' => null, 'notice' => null, 'continue' => $continuePath,
            'loginUrl' => '/login?continue=' . rawurlencode($continuePath), 'captchaRequired' => true, 'hideHeader' => true,
        ]);
    });

    $app->post('/register', function (Context $ctx) use ($config, $store) {
        $body = $ctx->body();
        verify_csrf($ctx, $body['_csrf'] ?? null);
        $continuePath = sanitize_continue($body['continue'] ?? '/account');
        $name = trim((string)($body['name'] ?? ''));
        $email = trim((string)($body['email'] ?? ''));
        $password = (string)($body['password'] ?? '');
        $password2 = (string)($body['password2'] ?? '');
        $render = function (string $error) use ($ctx, $config, $store, $name, $email, $continuePath) {
            render_page($ctx, 'register', [
                'title' => '创建账户', 'name' => $name, 'email' => $email, 'error' => $error, 'notice' => null, 'continue' => $continuePath,
                'loginUrl' => '/login?continue=' . rawurlencode($continuePath), 'captchaRequired' => true, 'hideHeader' => true,
            ]);
        };
        if ($name === '') { $render('请输入姓名'); return; }
        if ($email === '') { $render('请输入邮箱地址'); return; }
        if ($password !== $password2) { $render('两次输入的密码不一致'); return; }
        $captchaOk = verify_system_captcha_for_login($store, ['id' => (string)($body['captcha_id'] ?? ''), 'answer' => $body['captcha_answer'] ?? null, 'ip' => $ctx->ip]);
        if (!$captchaOk) {
            record_audit($store, ['type' => 'user.register_captcha_failed', 'ip' => $ctx->ip, 'detail' => mb_substr($email, 0, 120)]);
            $render('请先完成下方的安全验证，再继续注册。');
            return;
        }
        try { $user = create_user($store, ['name' => $name, 'email' => $email, 'password' => $password]); }
        catch (UserError $e) { $render($e->getMessage()); return; }
        if (!empty($ctx->state['sessionId'])) destroy_session($store, $ctx->state['sessionId']);
        $created = create_session($store, $user['id'], ['ttlSeconds' => $config['security']['session_ttl'], 'userAgent' => $ctx->header('user-agent'), 'ip' => $ctx->ip]);
        set_session_cookie($ctx, $created['sessionId'], $config);
        record_audit($store, ['type' => 'user.registered', 'userId' => $user['id'], 'ip' => $ctx->ip]);
        record_audit($store, ['type' => 'user.login', 'userId' => $user['id'], 'ip' => $ctx->ip]);
        $ctx->redirect($continuePath, 303);
    });

    /* ---------------- 找回/重置密码 ---------------- */

    $app->get('/forgot-password', function (Context $ctx) {
        render_page($ctx, 'forgot-password', ['title' => '找回密码', 'email' => '', 'error' => null, 'notice' => null]);
    });
    $app->post('/forgot-password', function (Context $ctx) use ($config, $store) {
        $body = $ctx->body();
        verify_csrf($ctx, $body['_csrf'] ?? null);
        $email = normalize_email($body['email'] ?? '');
        $user = find_user_by_email($store, $email);
        if ($user) {
            invalidate_one_time_tokens($store, 'resetTokens', $user['id']);
            $issued = issue_one_time_token($store, 'resetTokens', ['userId' => $user['id'], 'email' => $user['email'], 'ttlSeconds' => PASSWORD_RESET_TTL_SECONDS]);
            $url = $config['app']['issuer'] . '/reset-password?token=' . rawurlencode($issued['token']);
            send_mail(['to' => $user['email'], 'subject' => '重置你的 Aurora ID 密码', 'text' => '请在 15 分钟内打开以下链接重置密码：' . $url]);
            record_audit($store, ['type' => 'account.password_reset_sent', 'userId' => $user['id'], 'ip' => $ctx->ip]);
        }
        render_page($ctx, 'forgot-password', ['title' => '找回密码', 'email' => '', 'error' => null, 'notice' => '如果该邮箱已注册，我们已发送一封重置密码邮件，请查收（15 分钟内有效）。']);
    });
    $app->get('/reset-password', function (Context $ctx) {
        render_page($ctx, 'reset-password', ['title' => '重置密码', 'token' => (string)($ctx->query('token') ?? ''), 'error' => null]);
    });
    $app->post('/reset-password', function (Context $ctx) use ($store) {
        $body = $ctx->body();
        verify_csrf($ctx, $body['_csrf'] ?? null);
        $record = consume_one_time_token($store, 'resetTokens', (string)($body['token'] ?? ''));
        if (!$record) { render_page($ctx, 'reset-password', ['title' => '重置密码', 'token' => '', 'error' => '重置链接无效或已过期，请重新申请。'], ['status' => 400]); return; }
        $password = (string)($body['password'] ?? ''); $password2 = (string)($body['password2'] ?? '');
        if ($password !== $password2) { render_page($ctx, 'reset-password', ['title' => '重置密码', 'token' => '', 'error' => '两次输入的密码不一致，请重新申请重置链接。'], ['status' => 400]); return; }
        $policyError = check_password_policy($password);
        if ($policyError) { render_page($ctx, 'reset-password', ['title' => '重置密码', 'token' => '', 'error' => $policyError . '，请重新申请重置链接。'], ['status' => 400]); return; }
        $user = $store->get('users', $record['userId']);
        if (!$user) { render_page($ctx, 'reset-password', ['title' => '重置密码', 'token' => '', 'error' => '账户不存在。'], ['status' => 400]); return; }
        $store->update('users', $user['id'], ['passwordHash' => hash_password($password)]);
        $store->removeWhere('sessions', fn($s) => ($s['userId'] ?? null) === $user['id']);
        record_audit($store, ['type' => 'account.password_reset', 'userId' => $user['id'], 'ip' => $ctx->ip]);
        $ctx->redirect('/login?registered=1', 303);
    });

    /* ---------------- 邮箱验证 ---------------- */

    $app->post('/account/email/verify-send', function (Context $ctx) use ($config, $store) {
        $body = $ctx->body();
        verify_csrf($ctx, $body['_csrf'] ?? null);
        $user = $ctx->state['user'] ?? null;
        if (!$user) { $ctx->redirect('/login', 302); return; }
        if (!empty($user['emailVerified'])) { $ctx->redirect('/account', 303); return; }
        $issued = issue_one_time_token($store, 'emailTokens', ['userId' => $user['id'], 'email' => $user['email'], 'ttlSeconds' => EMAIL_VERIFY_TTL_SECONDS]);
        $url = $config['app']['issuer'] . '/verify-email?token=' . rawurlencode($issued['token']);
        send_mail(['to' => $user['email'], 'subject' => '验证你的 Aurora ID 邮箱', 'text' => '请在 30 分钟内打开以下链接完成验证：' . $url]);
        record_audit($store, ['type' => 'account.email_verify_sent', 'userId' => $user['id'], 'ip' => $ctx->ip]);
        $ctx->redirect('/account', 303);
    });
    $app->get('/verify-email', function (Context $ctx) use ($store) {
        $record = consume_one_time_token($store, 'emailTokens', $ctx->query('token'));
        if (!$record) { render_page($ctx, 'error', ['title' => '验证失败', 'status' => 400, 'message' => '验证链接无效或已过期，请重新发送。', 'code' => 'invalid_token'], ['status' => 400]); return; }
        $user = $store->get('users', $record['userId']);
        if (!$user) { render_page($ctx, 'error', ['title' => '验证失败', 'status' => 400, 'message' => '账户不存在。', 'code' => 'invalid_token'], ['status' => 400]); return; }
        $store->update('users', $user['id'], ['emailVerified' => true]);
        record_audit($store, ['type' => 'account.email_verified', 'userId' => $user['id'], 'ip' => $ctx->ip]);
        render_page($ctx, 'logged-out', ['title' => '邮箱验证成功', 'message' => '你的邮箱已验证成功，现在可以正常使用了。', 'hideHeader' => true]);
    });

    /* ---------------- 退出登录 ---------------- */

    $app->get('/logout', function (Context $ctx) use ($config, $store, $keys) {
        $params = read_query_single($ctx, ['id_token_hint', 'post_logout_redirect_uri', 'client_id', 'state']);
        $p = $params['error'] ? [] : $params['values'];
        $user = $ctx->state['user'] ?? null;
        if (!empty($ctx->state['sessionId'])) destroy_session($store, $ctx->state['sessionId']);
        clear_session_cookie($ctx, $config);
        if ($user) record_audit($store, ['type' => 'user.logout', 'userId' => $user['id'], 'ip' => $ctx->ip]);
        $client = !empty($p['client_id']) ? find_client_by_client_id($store, $p['client_id']) : null;
        if (!empty($p['id_token_hint'])) {
            try {
                $payload = Jwt::verify($p['id_token_hint'], $keys['publicKey']);
                if (($payload['iss'] ?? '') === $config['app']['issuer'] && is_string($payload['aud'] ?? null)) {
                    $audClient = find_client_by_client_id($store, $payload['aud']);
                    if ($audClient) $client = $audClient;
                }
            } catch (Throwable $e) { /* 忽略 */ }
        }
        $target = null;
        if (!empty($p['post_logout_redirect_uri']) && $client && in_array($p['post_logout_redirect_uri'], (array)($client['postLogoutRedirectUris'] ?? []), true)) {
            $target = $p['post_logout_redirect_uri'];
        }
        if ($target) { redirect_with_params($ctx, $target, ['state' => $p['state'] ?? null]); return; }
        render_page($ctx, 'logged-out', ['title' => '已退出登录', 'hideHeader' => true, 'frontchannelLogout' => []]);
    });

    $app->post('/logout', function (Context $ctx) use ($config, $store) {
        $body = $ctx->body();
        verify_csrf($ctx, $body['_csrf'] ?? null);
        $user = $ctx->state['user'] ?? null;
        if (!empty($ctx->state['sessionId'])) destroy_session($store, $ctx->state['sessionId']);
        clear_session_cookie($ctx, $config);
        if ($user) record_audit($store, ['type' => 'user.logout', 'userId' => $user['id'], 'ip' => $ctx->ip]);
        $next = array_key_exists('next', $body) ? sanitize_continue($body['next'], '/logged-out') : '/logged-out';
        $ctx->redirect($next, 303);
    });

    $app->get('/logged-out', function (Context $ctx) {
        render_page($ctx, 'logged-out', ['title' => '已退出登录', 'hideHeader' => true]);
    });

    /* ---------------- 语言切换 ---------------- */

    $app->post('/lang', function (Context $ctx) use ($config) {
        $body = $ctx->body();
        $next = sanitize_continue($body['next'] ?? '/', '/');
        $lang = ($body['lang'] ?? '') === 'en' ? 'en' : 'zh';
        $ctx->setCookie('aurora_lang', $lang, ['maxAge' => 365 * 86400, 'httpOnly' => true, 'sameSite' => 'Lax', 'secure' => !empty($config['security']['cookie_secure']), 'path' => '/']);
        $ctx->redirect($next, 303);
    });
}
