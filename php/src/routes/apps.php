<?php
declare(strict_types=1);

function describe_user_agent(?string $value): string {
    $text = (string)$value;
    if ($text === '') return '未知浏览器 · 未知系统';
    $browser = preg_match('/Edg\//', $text) ? 'Edge' : (preg_match('/OPR\//', $text) ? 'Opera' : (preg_match('/Chrome\//', $text) ? 'Chrome' : (preg_match('/Firefox\//', $text) ? 'Firefox' : (preg_match('/Safari\//', $text) ? 'Safari' : (preg_match('/curl\//', $text) ? 'curl' : '其他浏览器')))));
    $os = preg_match('/Windows NT/', $text) ? 'Windows' : (preg_match('/Mac OS X/', $text) ? 'macOS' : (preg_match('/Android/', $text) ? 'Android' : (preg_match('/iPhone|iPad|iPod/', $text) ? 'iOS' : (preg_match('/Linux/', $text) ? 'Linux' : '其他系统'))));
    return $browser . ' · ' . $os;
}

/** 控制台、账户中心、两步验证与 OAuth 应用管理。 */
function register_apps_routes(App $app, array $deps): void {
    $config = $deps['config']; $store = $deps['store']; $secretBox = $deps['secretBox'];

    $loginRedirect = function (Context $ctx, string $target = '/apps') { $ctx->redirect('/login?continue=' . rawurlencode($target), 302); };

    /* ---------------- 控制台概览 ---------------- */

    $app->get('/console', function (Context $ctx) use ($config, $store, $loginRedirect) {
        $user = $ctx->state['user'] ?? null;
        if (!$user) { $loginRedirect($ctx, '/console'); return; }
        $clients = $store->find('clients', fn($c) => ($c['ownerUserId'] ?? null) === $user['id']);
        $consents = $store->find('consents', fn($c) => ($c['userId'] ?? null) === $user['id']);
        $sessions = array_filter($store->find('sessions', fn($s) => ($s['userId'] ?? null) === $user['id']), fn($s) => strtotime((string)$s['expiresAt']) > time());
        $labels = audit_labels();
        $activities = array_map(fn($item) => [
            'typeLabel' => $labels[$item['type']] ?? $item['type'], 'atText' => format_datetime($item['at'] ?? $item['createdAt']), 'detail' => $item['detail'] ?? '',
        ], list_audits($store, ['userId' => $user['id'], 'limit' => 5]));
        $session = $ctx->state['session'] ?? null;
        render_page($ctx, 'console-overview', [
            'title' => '控制台概览', 'userName' => $user['name'], 'userEmail' => $user['email'],
            'createdAtText' => format_datetime($user['createdAt']), 'loginAtText' => format_datetime($session['authTime'] ?? $session['createdAt'] ?? null),
            'stats' => [
                ['label' => '我的应用', 'value' => count($clients), 'href' => '/apps', 'tone' => 'blue'],
                ['label' => '已授权应用', 'value' => count($consents), 'href' => '/account', 'tone' => 'purple'],
                ['label' => '活动会话', 'value' => count($sessions), 'href' => '/activity', 'tone' => 'green'],
            ],
            'activities' => $activities,
            'endpoints' => [
                ['label' => '发现文档', 'url' => $config['app']['issuer'] . '/.well-known/openid-configuration'],
                ['label' => '授权端点', 'url' => $config['app']['issuer'] . '/oauth2/auth'],
                ['label' => '令牌端点', 'url' => $config['app']['issuer'] . '/oauth2/token'],
                ['label' => 'JWKS', 'url' => $config['app']['issuer'] . '/oauth2/jwks'],
            ],
        ]);
    });

    /* ---------------- 安全活动 ---------------- */

    $app->get('/activity', function (Context $ctx) use ($store, $loginRedirect) {
        $user = $ctx->state['user'] ?? null;
        if (!$user) { $loginRedirect($ctx, '/activity'); return; }
        $labels = audit_labels();
        $activities = array_map(fn($item) => [
            'typeLabel' => $labels[$item['type']] ?? $item['type'], 'atText' => format_datetime($item['at'] ?? $item['createdAt']),
            'detail' => $item['detail'] ?? '', 'clientId' => $item['clientId'] ?? '', 'ip' => $item['ip'] ?? '',
        ], list_audits($store, ['userId' => $user['id'], 'limit' => 50]));
        $sessions = [];
        foreach ($store->find('sessions', fn($s) => ($s['userId'] ?? null) === $user['id']) as $s) {
            $sessions[] = [
                'id' => substr($s['id'], 0, 8) . '…', 'fullId' => $s['id'], 'createdAtText' => format_datetime($s['createdAt']),
                'expiresAtText' => format_datetime($s['expiresAt']), 'ip' => $s['ip'] ?? '', 'deviceText' => describe_user_agent($s['userAgent'] ?? ''),
                'current' => $s['id'] === ($ctx->state['sessionId'] ?? null), 'revokeAction' => '/account/sessions/' . rawurlencode($s['id']) . '/revoke',
            ];
        }
        render_page($ctx, 'activity', ['title' => '安全活动', 'activities' => $activities, 'sessions' => $sessions]);
    });

    /* ---------------- 账户中心 ---------------- */

    $app->get('/account', function (Context $ctx) use ($store, $loginRedirect) {
        $user = $ctx->state['user'] ?? null;
        if (!$user) { $loginRedirect($ctx, '/account'); return; }
        $consents = [];
        foreach (list_consents($store, $user['id']) as $consent) {
            $client = find_client_by_client_id($store, $consent['clientId'] ?? '');
            if (!$client) continue;
            $scopeText = implode('、', array_map(fn($item) => $item['title'], describe_scopes((array)($consent['scopes'] ?? [])))) ?: '基础身份';
            $consents[] = [
                'clientId' => $consent['clientId'], 'clientName' => $client['name'], 'clientDescription' => $client['description'] ?? '',
                'scopesText' => $scopeText, 'grantedAtText' => format_datetime($consent['grantedAt'] ?? $consent['createdAt']),
                'revokeAction' => '/account/consents/' . rawurlencode($consent['clientId']) . '/revoke',
            ];
        }
        usort($consents, fn($a, $b) => strcmp($b['grantedAtText'], $a['grantedAtText']));
        $labels = audit_labels();
        $activities = array_map(fn($item) => [
            'typeLabel' => $labels[$item['type']] ?? $item['type'], 'atText' => format_datetime($item['at'] ?? $item['createdAt']), 'detail' => $item['detail'] ?? '',
        ], list_audits($store, ['userId' => $user['id'], 'limit' => 10]));
        $deleteError = $ctx->query('delete_error') === 'password' ? '密码不正确，账户未删除。' : ($ctx->query('delete_error') === 'confirm' ? '请输入 DELETE 以确认删除。' : null);
        render_page($ctx, 'account', [
            'title' => '账户中心', 'createdAtText' => format_datetime($user['createdAt']), 'consents' => $consents,
            'activities' => $activities, 'notice' => null, 'mfaEnabled' => !empty($user['mfa']['enabled']), 'deleteError' => $deleteError,
        ]);
    });

    $app->get('/account/export', function (Context $ctx) use ($store, $loginRedirect) {
        $user = $ctx->state['user'] ?? null;
        if (!$user) { $loginRedirect($ctx, '/account'); return; }
        $consents = array_map(fn($c) => ['clientId' => $c['clientId'], 'scopes' => $c['scopes'] ?? [], 'grantedAt' => $c['grantedAt'] ?? $c['createdAt']], list_consents($store, $user['id']));
        $clients = array_map(fn($c) => ['clientId' => $c['clientId'], 'name' => $c['name'], 'createdAt' => $c['createdAt']], $store->find('clients', fn($c) => ($c['ownerUserId'] ?? null) === $user['id']));
        $verifiers = array_map(fn($v) => ['keyId' => $v['keyId'], 'name' => $v['name'], 'type' => $v['settings']['type'] ?? 'slider', 'createdAt' => $v['createdAt']], list_verifiers($store, $user['id']));
        $sessions = array_map(fn($s) => ['id' => substr($s['id'], 0, 8) . '…', 'createdAt' => $s['createdAt'], 'expiresAt' => $s['expiresAt'], 'ip' => $s['ip'] ?? null, 'amr' => $s['amr'] ?? null], $store->find('sessions', fn($s) => ($s['userId'] ?? null) === $user['id']));
        $audits = array_map(fn($i) => ['at' => $i['at'] ?? $i['createdAt'], 'type' => $i['type'], 'clientId' => $i['clientId'] ?? null, 'ip' => $i['ip'] ?? null, 'detail' => $i['detail'] ?? null], list_audits($store, ['userId' => $user['id'], 'limit' => 1000]));
        $data = [
            'exportedAt' => now_iso(),
            'user' => [
                'id' => $user['id'], 'name' => $user['name'], 'email' => $user['email'], 'role' => $user['role'] ?? 'user',
                'createdAt' => $user['createdAt'], 'emailVerified' => (bool)($user['emailVerified'] ?? false), 'disabled' => (bool)($user['disabled'] ?? false),
                'mfaEnabled' => !empty($user['mfa']['enabled']), 'recoveryCodesRemaining' => unused_recovery_code_count($user['mfa'] ?? []),
            ],
            'sessions' => $sessions, 'consents' => $consents, 'clients' => $clients, 'captchaVerifiers' => $verifiers, 'audits' => $audits,
        ];
        $ctx->set('Content-Type', 'application/json; charset=utf-8');
        $ctx->set('Content-Disposition', 'attachment; filename="aurora-account-export.json"');
        $ctx->text(json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), 200);
    });

    $app->post('/account/delete', function (Context $ctx) use ($config, $store, $loginRedirect) {
        $user = $ctx->state['user'] ?? null;
        if (!$user) { $loginRedirect($ctx, '/account'); return; }
        $body = $ctx->body(); verify_csrf($ctx, $body['_csrf'] ?? null);
        $verified = verify_user_credentials($store, $user['email'], (string)($body['password'] ?? ''));
        if (!$verified) { $ctx->redirect('/account?delete_error=password', 303); return; }
        if (trim((string)($body['confirm'] ?? '')) !== 'DELETE') { $ctx->redirect('/account?delete_error=confirm', 303); return; }
        $clients = $store->find('clients', fn($c) => ($c['ownerUserId'] ?? null) === $user['id']);
        foreach ($clients as $client) {
            $store->removeWhere('consents', fn($c) => ($c['clientId'] ?? null) === $client['clientId']);
            $store->removeWhere('refreshTokens', fn($t) => ($t['clientId'] ?? null) === $client['clientId']);
            $store->removeWhere('authCodes', fn($c) => ($c['clientId'] ?? null) === $client['clientId']);
            $store->removeWhere('authRequests', fn($r) => ($r['clientId'] ?? null) === $client['clientId']);
            $store->remove('clients', $client['id']);
        }
        $store->removeWhere('sessions', fn($s) => ($s['userId'] ?? null) === $user['id']);
        $store->removeWhere('consents', fn($c) => ($c['userId'] ?? null) === $user['id']);
        $store->removeWhere('refreshTokens', fn($t) => ($t['userId'] ?? null) === $user['id']);
        $store->removeWhere('authCodes', fn($c) => ($c['userId'] ?? null) === $user['id']);
        $store->removeWhere('authRequests', fn($r) => ($r['userId'] ?? null) === $user['id']);
        $store->removeWhere('emailTokens', fn($t) => ($t['userId'] ?? null) === $user['id']);
        $store->removeWhere('resetTokens', fn($t) => ($t['userId'] ?? null) === $user['id']);
        $store->removeWhere('mfaSetups', fn($m) => ($m['userId'] ?? null) === $user['id']);
        $store->removeWhere('mfaLogins', fn($m) => ($m['userId'] ?? null) === $user['id']);
        $store->removeWhere('captchaVerifiers', fn($v) => ($v['ownerUserId'] ?? null) === $user['id']);
        $store->remove('users', $user['id']);
        record_audit($store, ['type' => 'user.account_deleted', 'userId' => null, 'ip' => $ctx->ip, 'detail' => $user['email'] . ' clients=' . count($clients)]);
        clear_session_cookie($ctx, $config);
        $ctx->redirect('/logged-out', 303);
    });

    $app->post('/account/consents/:clientId/revoke', function (Context $ctx) use ($store, $loginRedirect) {
        $body = $ctx->body(); verify_csrf($ctx, $body['_csrf'] ?? null);
        $user = $ctx->state['user'] ?? null;
        if (!$user) { $loginRedirect($ctx, '/account'); return; }
        $clientId = $ctx->params['clientId'];
        revoke_consent($store, $user['id'], $clientId);
        revoke_grants_for_user_client($store, $user['id'], $clientId, 'user_revoked');
        $store->removeWhere('authRequests', fn($i) => ($i['userId'] ?? null) === $user['id'] && ($i['clientId'] ?? null) === $clientId);
        record_audit($store, ['type' => 'account.consent_revoked', 'userId' => $user['id'], 'clientId' => $clientId, 'ip' => $ctx->ip]);
        $ctx->redirect('/account', 303);
    });

    $app->post('/account/sessions/:id/revoke', function (Context $ctx) use ($store, $loginRedirect) {
        $body = $ctx->body(); verify_csrf($ctx, $body['_csrf'] ?? null);
        $user = $ctx->state['user'] ?? null;
        if (!$user) { $loginRedirect($ctx, '/account'); return; }
        $session = $store->get('sessions', $ctx->params['id']);
        if (!$session || ($session['userId'] ?? null) !== $user['id']) throw new HttpError(404, '会话不存在', ['code' => 'session_not_found']);
        destroy_session($store, $ctx->params['id']);
        record_audit($store, ['type' => 'account.session_revoked', 'userId' => $user['id'], 'ip' => $ctx->ip]);
        $ctx->redirect('/activity', 303);
    });
    $app->post('/account/sessions/revoke-all', function (Context $ctx) use ($store, $loginRedirect) {
        $body = $ctx->body(); verify_csrf($ctx, $body['_csrf'] ?? null);
        $user = $ctx->state['user'] ?? null;
        if (!$user) { $loginRedirect($ctx, '/account'); return; }
        $currentId = $ctx->state['sessionId'] ?? '';
        $count = $store->removeWhere('sessions', fn($s) => ($s['userId'] ?? null) === $user['id'] && $s['id'] !== $currentId);
        record_audit($store, ['type' => 'account.sessions_revoked_all', 'userId' => $user['id'], 'detail' => '撤销 ' . $count . ' 个其他会话', 'ip' => $ctx->ip]);
        $ctx->redirect('/activity', 303);
    });

    $app->get('/account/audit', function (Context $ctx) use ($store) {
        $user = $ctx->state['user'] ?? null;
        if (!$user) { $ctx->redirect('/login?continue=' . rawurlencode('/account/audit'), 302); return; }
        $limit = min(200, max(1, (int)($ctx->query('limit') ?? 50))); $offset = max(0, (int)($ctx->query('offset') ?? 0));
        $all = list_audits($store, ['userId' => $user['id'], 'limit' => $offset + $limit]);
        $items = array_map(fn($i) => ['at' => $i['at'] ?? $i['createdAt'], 'type' => $i['type'], 'clientId' => $i['clientId'] ?? null, 'ip' => $i['ip'] ?? null, 'detail' => $i['detail'] ?? null], array_slice($all, $offset, $limit));
        $ctx->json(['items' => $items, 'total' => count($all), 'limit' => $limit, 'offset' => $offset]);
    });
    $app->get('/account/audit/export', function (Context $ctx) use ($store) {
        $user = $ctx->state['user'] ?? null;
        if (!$user) { $ctx->redirect('/login?continue=' . rawurlencode('/account/audit'), 302); return; }
        if (($ctx->query('format') ?? 'csv') !== 'csv') { $ctx->text('不支持的格式', 400); return; }
        $all = list_audits($store, ['userId' => $user['id'], 'limit' => 5000]);
        $cell = fn($v) => preg_match('/[",\r\n]/', (string)$v) ? '"' . str_replace('"', '""', (string)$v) . '"' : (string)$v;
        $rows = ['time,type,clientId,ip,detail'];
        foreach ($all as $i) $rows[] = implode(',', array_map($cell, [$i['at'] ?? $i['createdAt'], $i['type'], $i['clientId'] ?? '', $i['ip'] ?? '', $i['detail'] ?? '']));
        $ctx->set('Content-Type', 'text/csv; charset=utf-8');
        $ctx->set('Content-Disposition', 'attachment; filename="aurora-audit.csv"');
        $ctx->text("\xEF\xBB\xBF" . implode("\r\n", $rows) . "\r\n", 200);
    });

    /* ---------------- 两步验证管理 ---------------- */

    $renderMfa = function (Context $ctx, array $data = [], int $status = 200) use ($store) {
        $user = $ctx->state['user'];
        $mfa = !empty($user['mfa']['enabled']) ? $user['mfa'] : null;
        $left = $mfa ? unused_recovery_code_count($mfa) : 0;
        $passkeys = array_map(fn($c) => ['id' => $c['id'], 'name' => $c['name'] ?? '通行密钥', 'createdAtText' => format_datetime($c['createdAt']), 'lastUsedText' => !empty($c['lastUsedAt']) ? format_datetime($c['lastUsedAt']) : ''], $store->find('webauthnCredentials', fn($c) => ($c['userId'] ?? null) === $user['id']));
        render_page($ctx, 'mfa', [
            'title' => '二次验证', 'enabled' => (bool)$mfa, 'enabledAtText' => $mfa && !empty($mfa['enabledAt']) ? format_datetime($mfa['enabledAt']) : null,
            'recoveryLeft' => $left, 'recoveryEmpty' => $mfa && $left === 0, 'recoveryLow' => $mfa && $left > 0 && $left <= 2,
            'passkeys' => $passkeys, 'hasPasskeys' => count($passkeys) > 0, 'error' => $data['error'] ?? null, 'notice' => $data['notice'] ?? null,
        ], ['status' => $status]);
    };
    $renderSetup = function (Context $ctx, array $setup, ?string $error = null, int $status = 200) use ($secretBox, $store) {
        $user = $ctx->state['user'];
        $secret = $secretBox->decrypt($setup['secret']);
        $uri = otpauth_uri($secret, $user['email']);
        render_page($ctx, 'mfa-setup', [
            'title' => '设置二次验证', 'secret' => $secret, 'secretFormatted' => format_totp_secret($secret), 'otpauthUri' => $uri,
            'qrDataUrl' => qr_data_url($uri), 'setupId' => $setup['id'], 'email' => $user['email'], 'error' => $error,
        ], ['status' => $status]);
    };

    $app->get('/account/mfa', function (Context $ctx) use ($store, $loginRedirect, $renderMfa) {
        $user = $ctx->state['user'] ?? null;
        if (!$user) { $loginRedirect($ctx, '/account/mfa'); return; }
        $notice = $ctx->query('enabled') === '1' ? '二次验证已开启。' : ($ctx->query('disabled') === '1' ? '二次验证已关闭。' : null);
        $renderMfa($ctx, ['notice' => $notice]);
    });
    $app->post('/account/mfa/setup', function (Context $ctx) use ($store, $secretBox, $loginRedirect) {
        $body = $ctx->body(); verify_csrf($ctx, $body['_csrf'] ?? null);
        $user = $ctx->state['user'] ?? null;
        if (!$user) { $loginRedirect($ctx, '/account/mfa'); return; }
        if (!empty($user['mfa']['enabled'])) { $ctx->redirect('/account/mfa', 303); return; }
        $store->removeWhere('mfaSetups', fn($i) => ($i['userId'] ?? null) === $user['id']);
        $setup = $store->insert('mfaSetups', ['id' => 'mfas_' . random_token(16), 'userId' => $user['id'], 'secret' => $secretBox->encrypt(generate_totp_secret()), 'expiresAt' => now_iso(time() + 600)]);
        record_audit($store, ['type' => 'account.mfa_setup_started', 'userId' => $user['id'], 'ip' => $ctx->ip]);
        $ctx->redirect('/account/mfa/setup?setup=' . rawurlencode($setup['id']), 303);
    });
    $app->get('/account/mfa/setup', function (Context $ctx) use ($store, $loginRedirect, $renderSetup) {
        $user = $ctx->state['user'] ?? null;
        if (!$user) { $loginRedirect($ctx, '/account/mfa/setup'); return; }
        if (!empty($user['mfa']['enabled'])) { $ctx->redirect('/account/mfa', 303); return; }
        $setup = $store->findOne('mfaSetups', fn($i) => ($i['userId'] ?? null) === $user['id'] && strtotime((string)$i['expiresAt']) > time());
        if (!$setup) { $ctx->redirect('/account/mfa', 303); return; }
        $renderSetup($ctx, $setup);
    });
    $app->post('/account/mfa/enable', function (Context $ctx) use ($store, $secretBox, $loginRedirect, $renderMfa, $renderSetup) {
        $body = $ctx->body(); verify_csrf($ctx, $body['_csrf'] ?? null);
        $user = $ctx->state['user'] ?? null;
        if (!$user) { $loginRedirect($ctx, '/account/mfa'); return; }
        if (!empty($user['mfa']['enabled'])) { $ctx->redirect('/account/mfa', 303); return; }
        $setup = $store->get('mfaSetups', (string)($body['setup_id'] ?? ''));
        if (!$setup || ($setup['userId'] ?? null) !== $user['id'] || strtotime((string)$setup['expiresAt']) <= time()) { $renderMfa($ctx, ['error' => '设置会话已过期，请重新开始设置。'], 400); return; }
        if (!verify_totp($secretBox->decrypt($setup['secret']), (string)($body['code'] ?? ''))) { $renderSetup($ctx, $setup, '验证码不正确，请检查验证器应用的时间与密钥后重试。', 400); return; }
        $recoveryCodes = generate_recovery_codes(8);
        $store->update('users', $user['id'], ['mfa' => ['enabled' => true, 'secret' => $setup['secret'], 'recoveryCodes' => build_recovery_codes($recoveryCodes), 'enabledAt' => now_iso()]]);
        $store->remove('mfaSetups', $setup['id']);
        record_audit($store, ['type' => 'account.mfa_enabled', 'userId' => $user['id'], 'ip' => $ctx->ip]);
        render_page($ctx, 'mfa-recovery', ['title' => '保存恢复码', 'codes' => $recoveryCodes, 'notice' => '二次验证已开启。请立即保存以下恢复码（仅显示一次）。', 'enabled' => true]);
    });
    $app->post('/account/mfa/disable', function (Context $ctx) use ($store, $loginRedirect, $renderMfa) {
        $body = $ctx->body(); verify_csrf($ctx, $body['_csrf'] ?? null);
        $user = $ctx->state['user'] ?? null;
        if (!$user) { $loginRedirect($ctx, '/account/mfa'); return; }
        if (empty($user['mfa']['enabled'])) { $ctx->redirect('/account/mfa', 303); return; }
        $password = (string)($body['password'] ?? '');
        if (!($password !== '' && verify_user_credentials($store, $user['email'], $password))) { $renderMfa($ctx, ['error' => '密码不正确，无法关闭二次验证。'], 400); return; }
        $store->update('users', $user['id'], ['mfa' => null]);
        $store->removeWhere('mfaSetups', fn($i) => ($i['userId'] ?? null) === $user['id']);
        record_audit($store, ['type' => 'account.mfa_disabled', 'userId' => $user['id'], 'ip' => $ctx->ip]);
        $ctx->redirect('/account/mfa?disabled=1', 303);
    });
    $app->post('/account/mfa/recovery-codes', function (Context $ctx) use ($store, $loginRedirect, $renderMfa) {
        $body = $ctx->body(); verify_csrf($ctx, $body['_csrf'] ?? null);
        $user = $ctx->state['user'] ?? null;
        if (!$user) { $loginRedirect($ctx, '/account/mfa'); return; }
        if (empty($user['mfa']['enabled'])) { $ctx->redirect('/account/mfa', 303); return; }
        $password = (string)($body['password'] ?? '');
        if (!($password !== '' && verify_user_credentials($store, $user['email'], $password))) { $renderMfa($ctx, ['error' => '密码不正确，无法重新生成恢复码。'], 400); return; }
        $recoveryCodes = generate_recovery_codes(8);
        $store->update('users', $user['id'], ['mfa' => array_merge($user['mfa'], ['recoveryCodes' => build_recovery_codes($recoveryCodes)])]);
        record_audit($store, ['type' => 'account.mfa_recovery_regenerated', 'userId' => $user['id'], 'ip' => $ctx->ip]);
        render_page($ctx, 'mfa-recovery', ['title' => '新的恢复码', 'codes' => $recoveryCodes, 'notice' => '旧的恢复码已全部失效，请保存以下新的恢复码（仅显示一次）。', 'enabled' => true]);
    });

    /* ---------------- 开发者应用 ---------------- */

    $requireOwnedClient = function (Context $ctx, string $id) use ($store, $loginRedirect) {
        $user = $ctx->state['user'] ?? null;
        if (!$user) { $loginRedirect($ctx, '/apps'); return null; }
        $client = find_client_by_id($store, $id);
        if (!$client || ($client['ownerUserId'] ?? null) !== $user['id'] || !empty($client['disabled'])) throw new HttpError(404, '应用不存在', ['code' => 'app_not_found']);
        return $client;
    };
    $detailVm = function (array $client): array {
        return [
            'id' => $client['id'], 'clientId' => $client['clientId'], 'name' => $client['name'], 'description' => $client['description'] ?? '',
            'homepageUrl' => $client['homepageUrl'] ?? '', 'redirectUris' => $client['redirectUris'] ?? [], 'postLogoutRedirectUris' => $client['postLogoutRedirectUris'] ?? [],
            'backchannelLogoutUri' => $client['backchannelLogoutUri'] ?? '', 'frontchannelLogoutUri' => $client['frontchannelLogoutUri'] ?? '',
            'createdAtText' => format_datetime($client['createdAt']), 'updatedAtText' => format_datetime($client['updatedAt'] ?? $client['createdAt']),
        ];
    };
    $readForm = fn(array $body) => [
        'name' => (string)($body['name'] ?? ''), 'description' => (string)($body['description'] ?? ''), 'homepageUrl' => (string)($body['homepageUrl'] ?? ''),
        'redirectUris' => (string)($body['redirectUris'] ?? ''), 'postLogoutRedirectUris' => (string)($body['postLogoutRedirectUris'] ?? ''),
        'backchannelLogoutUri' => trim((string)($body['backchannelLogoutUri'] ?? '')), 'frontchannelLogoutUri' => trim((string)($body['frontchannelLogoutUri'] ?? '')),
    ];
    $formVm = fn(array $values) => [
        'id' => null, 'clientId' => '', 'name' => $values['name'], 'description' => $values['description'], 'homepageUrl' => $values['homepageUrl'],
        'redirectUrisText' => $values['redirectUris'], 'postLogoutRedirectUrisText' => $values['postLogoutRedirectUris'],
        'backchannelLogoutUri' => $values['backchannelLogoutUri'] ?? '', 'frontchannelLogoutUri' => $values['frontchannelLogoutUri'] ?? '',
    ];

    $app->get('/apps', function (Context $ctx) use ($store, $loginRedirect) {
        $user = $ctx->state['user'] ?? null;
        if (!$user) { $loginRedirect($ctx, '/apps'); return; }
        $clients = $store->find('clients', fn($c) => ($c['ownerUserId'] ?? null) === $user['id']);
        usort($clients, fn($a, $b) => strcmp((string)($b['createdAt'] ?? ''), (string)($a['createdAt'] ?? '')));
        $apps = array_map(fn($c) => [
            'id' => $c['id'], 'clientId' => $c['clientId'], 'name' => $c['name'], 'description' => $c['description'] ?? '',
            'redirectUris' => $c['redirectUris'] ?? [], 'createdAtText' => format_datetime($c['createdAt']), 'detailUrl' => '/apps/' . $c['id'], 'fromDcr' => ($c['source'] ?? '') === 'dcr',
        ], $clients);
        render_page($ctx, 'apps', [
            'title' => '我的应用', 'apps' => $apps,
            'notice' => $ctx->query('claim') === 'ok' ? '已认领该动态注册应用，现在可以管理它了。' : null,
            'claimHint' => '通过 RFC 7591 动态注册（/oauth2/register）创建的应用初始不属于任何账户，需用创建时返回的 client_id 与 client_secret 在此认领后才能管理。',
        ]);
    });

    $app->get('/apps/claim', function (Context $ctx) use ($loginRedirect) {
        if (empty($ctx->state['user'])) { $loginRedirect($ctx, '/apps/claim'); return; }
        render_page($ctx, 'app-claim', ['title' => '认领动态注册应用', 'clientId' => '', 'error' => null]);
    });
    $app->post('/apps/claim', function (Context $ctx) use ($store, $loginRedirect) {
        $body = $ctx->body(); verify_csrf($ctx, $body['_csrf'] ?? null);
        $user = $ctx->state['user'] ?? null;
        if (!$user) { $loginRedirect($ctx, '/apps/claim'); return; }
        $clientId = trim((string)($body['client_id'] ?? '')); $clientSecret = (string)($body['client_secret'] ?? '');
        $renderClaim = fn(string $error, int $status = 200) => render_page($ctx, 'app-claim', ['title' => '认领动态注册应用', 'clientId' => $clientId, 'error' => $error], ['status' => $status]);
        $client = $clientId ? find_client_by_client_id($store, $clientId) : null;
        if (!$client || !empty($client['disabled']) || !empty($client['ownerUserId'])) {
            record_audit($store, ['type' => 'client.claim_failed', 'userId' => $user['id'], 'ip' => $ctx->ip, 'detail' => mb_substr($clientId, 0, 80)]);
            $renderClaim('client_id 或 client_secret 不正确，或该应用已被认领。', 400); return;
        }
        if (empty($client['clientSecretHash']) || !timing_safe_equal(hash_client_secret($clientSecret), (string)$client['clientSecretHash'])) {
            record_audit($store, ['type' => 'client.claim_failed', 'userId' => $user['id'], 'ip' => $ctx->ip, 'detail' => mb_substr($clientId, 0, 80)]);
            $renderClaim('client_id 或 client_secret 不正确，或该应用已被认领。', 400); return;
        }
        $store->update('clients', $client['id'], ['ownerUserId' => $user['id'], 'claimedAt' => now_iso()]);
        record_audit($store, ['type' => 'client.claimed', 'userId' => $user['id'], 'clientId' => $client['clientId'], 'ip' => $ctx->ip]);
        $ctx->redirect('/apps?claim=ok', 303);
    });

    $app->get('/apps/new', function (Context $ctx) use ($loginRedirect) {
        if (empty($ctx->state['user'])) { $loginRedirect($ctx, '/apps/new'); return; }
        render_page($ctx, 'app-form', ['title' => '创建应用', 'app' => null, 'error' => null, 'isEdit' => false, 'formAction' => '/apps', 'cancelUrl' => '/apps']);
    });
    $app->post('/apps', function (Context $ctx) use ($store, $loginRedirect, $readForm, $formVm) {
        $body = $ctx->body(); verify_csrf($ctx, $body['_csrf'] ?? null);
        $user = $ctx->state['user'] ?? null;
        if (!$user) { $loginRedirect($ctx, '/apps/new'); return; }
        $values = $readForm($body);
        $result = validate_client_input($values);
        if ($result['error']) {
            render_page($ctx, 'app-form', ['title' => '创建应用', 'app' => $formVm($values), 'error' => $result['error'], 'isEdit' => false, 'formAction' => '/apps', 'cancelUrl' => '/apps'], ['status' => 400]);
            return;
        }
        $created = create_client($store, array_merge($result['values'], ['ownerUserId' => $user['id'], 'scopes' => ['openid', 'email', 'profile', 'offline_access']]));
        $client = $created['client'];
        set_flash($store, $ctx->state['sessionId'] ?? null, ['type' => 'secret', 'clientId' => $client['clientId'], 'clientSecret' => $created['clientSecret'], 'message' => '应用已创建。请立即保存客户端密钥。']);
        record_audit($store, ['type' => 'client.created', 'userId' => $user['id'], 'clientId' => $client['clientId'], 'ip' => $ctx->ip, 'detail' => $client['name']]);
        $ctx->redirect('/apps/' . $client['id'], 303);
    });
    $app->get('/apps/:id', function (Context $ctx) use ($config, $store, $requireOwnedClient, $detailVm) {
        $client = $requireOwnedClient($ctx, $ctx->params['id']);
        if (!$client) return;
        $flash = peek_flash($store, $ctx->state['sessionId'] ?? null);
        $secret = null; $notice = null;
        if ($flash && ($flash['clientId'] ?? null) === $client['clientId'] && !empty($flash['clientSecret'])) {
            $secret = $flash['clientSecret']; $notice = $flash['message'] ?? null;
            clear_flash($store, $ctx->state['sessionId'] ?? null);
        }
        $params = http_build_query([
            'response_type' => 'code', 'client_id' => $client['clientId'], 'redirect_uri' => $client['redirectUris'][0] ?? '',
            'scope' => 'openid email profile', 'state' => 'demo-state',
        ], '', '&', PHP_QUERY_RFC3986);
        render_page($ctx, 'app-detail', [
            'title' => $client['name'], 'app' => $detailVm($client), 'secret' => $secret, 'notice' => $notice, 'error' => null,
            'authorizeUrl' => $config['app']['issuer'] . '/oauth2/auth?' . $params,
            'discoveryUrl' => $config['app']['issuer'] . '/.well-known/openid-configuration',
            'editUrl' => '/apps/' . $client['id'] . '/edit', 'resetAction' => '/apps/' . $client['id'] . '/secret', 'deleteAction' => '/apps/' . $client['id'] . '/delete',
        ]);
    });
    $app->get('/apps/:id/edit', function (Context $ctx) use ($requireOwnedClient) {
        $client = $requireOwnedClient($ctx, $ctx->params['id']);
        if (!$client) return;
        render_page($ctx, 'app-form', [
            'title' => '编辑应用',
            'app' => [
                'id' => $client['id'], 'clientId' => $client['clientId'], 'name' => $client['name'], 'description' => $client['description'] ?? '',
                'homepageUrl' => $client['homepageUrl'] ?? '', 'redirectUrisText' => implode("\n", (array)($client['redirectUris'] ?? [])),
                'postLogoutRedirectUrisText' => implode("\n", (array)($client['postLogoutRedirectUris'] ?? [])),
                'backchannelLogoutUri' => $client['backchannelLogoutUri'] ?? '', 'frontchannelLogoutUri' => $client['frontchannelLogoutUri'] ?? '',
            ],
            'error' => null, 'isEdit' => true, 'formAction' => '/apps/' . $client['id'], 'cancelUrl' => '/apps/' . $client['id'],
        ]);
    });
    $app->post('/apps/:id', function (Context $ctx) use ($store, $requireOwnedClient, $readForm, $formVm) {
        $body = $ctx->body(); verify_csrf($ctx, $body['_csrf'] ?? null);
        $client = $requireOwnedClient($ctx, $ctx->params['id']);
        if (!$client) return;
        $values = $readForm($body);
        $result = validate_client_input($values);
        if ($result['error']) {
            $app = array_merge($formVm($values), ['id' => $client['id'], 'clientId' => $client['clientId']]);
            render_page($ctx, 'app-form', ['title' => '编辑应用', 'app' => $app, 'error' => $result['error'], 'isEdit' => true, 'formAction' => '/apps/' . $client['id'], 'cancelUrl' => '/apps/' . $client['id']], ['status' => 400]);
            return;
        }
        $store->update('clients', $client['id'], $result['values']);
        record_audit($store, ['type' => 'client.updated', 'userId' => $ctx->state['user']['id'], 'clientId' => $client['clientId'], 'ip' => $ctx->ip, 'detail' => $result['values']['name']]);
        $ctx->redirect('/apps/' . $client['id'], 303);
    });
    $app->post('/apps/:id/secret', function (Context $ctx) use ($store, $requireOwnedClient) {
        $body = $ctx->body(); verify_csrf($ctx, $body['_csrf'] ?? null);
        $client = $requireOwnedClient($ctx, $ctx->params['id']);
        if (!$client) return;
        if (!empty($client['isPublic'])) throw new HttpError(400, '公共客户端没有客户端密钥', ['code' => 'public_client']);
        $newSecret = generate_client_secret();
        $store->update('clients', $client['id'], ['clientSecretHash' => hash_client_secret($newSecret), 'secretIssuedAt' => now_iso()]);
        set_flash($store, $ctx->state['sessionId'] ?? null, ['type' => 'secret', 'clientId' => $client['clientId'], 'clientSecret' => $newSecret, 'message' => '客户端密钥已重置，旧密钥已失效。']);
        record_audit($store, ['type' => 'client.secret_reset', 'userId' => $ctx->state['user']['id'], 'clientId' => $client['clientId'], 'ip' => $ctx->ip]);
        $ctx->redirect('/apps/' . $client['id'], 303);
    });
    $app->post('/apps/:id/delete', function (Context $ctx) use ($store, $requireOwnedClient) {
        $body = $ctx->body(); verify_csrf($ctx, $body['_csrf'] ?? null);
        $client = $requireOwnedClient($ctx, $ctx->params['id']);
        if (!$client) return;
        revoke_grants_for_client($store, $client['clientId'], 'client_deleted');
        revoke_consents_for_client($store, $client['clientId']);
        $store->removeWhere('authCodes', fn($i) => ($i['clientId'] ?? null) === $client['clientId']);
        $store->removeWhere('authRequests', fn($i) => ($i['clientId'] ?? null) === $client['clientId']);
        $store->remove('clients', $client['id']);
        record_audit($store, ['type' => 'client.deleted', 'userId' => $ctx->state['user']['id'], 'clientId' => $client['clientId'], 'ip' => $ctx->ip, 'detail' => $client['name']]);
        $ctx->redirect('/apps', 303);
    });
}
