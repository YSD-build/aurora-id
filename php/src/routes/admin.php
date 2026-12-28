<?php
declare(strict_types=1);

function register_admin_routes(App $app, array $deps): void {
    $config = $deps['config']; $store = $deps['store'];

    $requireAdmin = function (Context $ctx) {
        $user = $ctx->state['user'] ?? null;
        if (!$user) { $ctx->redirect('/login?continue=' . rawurlencode($ctx->path), 302); return null; }
        if (!is_admin($user)) throw new HttpError(403, '需要管理员权限才能访问管理后台', ['code' => 'forbidden']);
        return $user;
    };
    $labels = audit_labels();
    $typeLabels = ['slider' => '滑块拼图', 'click' => '文字点选', 'rotate' => '旋转验证', 'math' => '算术验证', 'icon' => '图标点选'];

    $lastLoginMap = function () use ($store): array {
        $map = [];
        foreach ($store->find('auditLogs', fn($i) => ($i['type'] ?? '') === 'user.login' && !empty($i['userId'])) as $log) {
            $at = strtotime((string)($log['at'] ?? $log['createdAt'] ?? ''));
            if ($at === false) continue;
            if (!isset($map[$log['userId']]) || $at > $map[$log['userId']]) $map[$log['userId']] = $at;
        }
        return $map;
    };

    $app->post('/admin/theme', function (Context $ctx) use ($config, $requireAdmin) {
        if (!$requireAdmin($ctx)) return;
        $body = $ctx->body(); verify_csrf($ctx, $body['_csrf'] ?? null);
        $theme = ($body['theme'] ?? '') === 'vivid' ? 'vivid' : 'classic';
        $ctx->setCookie('aurora_admin_theme', $theme, ['maxAge' => 365 * 86400, 'httpOnly' => true, 'sameSite' => 'Lax', 'secure' => !empty($config['security']['cookie_secure']), 'path' => '/admin']);
        $ctx->redirect(sanitize_continue($body['next'] ?? '/admin', '/admin'), 303);
    });

    /* ---------------- 概览 ---------------- */

    $app->get('/admin', function (Context $ctx) use ($store, $requireAdmin, $labels, $lastLoginMap) {
        if (!$requireAdmin($ctx)) return;
        $users = $store->all('users'); $clients = $store->all('clients'); $sessions = $store->all('sessions');
        $now = time(); $weekAgo = $now - 7 * 86400;
        $lastLogin = $lastLoginMap();
        $audits = $store->all('auditLogs');
        $logins7d = 0; $failed7d = 0;
        foreach ($audits as $a) {
            $at = strtotime((string)($a['at'] ?? $a['createdAt'] ?? ''));
            if ($at === false || $at < $weekAgo) continue;
            if (($a['type'] ?? '') === 'user.login') $logins7d++;
            if (($a['type'] ?? '') === 'user.login_failed') $failed7d++;
        }
        $recentAdmin = []; $recentFailed = []; $recentLogins = [];
        $sortedAll = $audits;
        usort($sortedAll, fn($a, $b) => strcmp((string)($b['at'] ?? $b['createdAt'] ?? ''), (string)($a['at'] ?? $a['createdAt'] ?? '')));
        $userEmails = [];
        foreach ($users as $u) $userEmails[$u['id']] = $u['email'];
        foreach ($sortedAll as $item) {
            $type = (string)($item['type'] ?? '');
            if (str_starts_with($type, 'admin.') && count($recentAdmin) < 8) {
                $recentAdmin[] = ['typeLabel' => $labels[$type] ?? $type, 'atText' => format_datetime($item['at'] ?? $item['createdAt']), 'detail' => $item['detail'] ?? '', 'ip' => $item['ip'] ?? ''];
            }
            if ($type === 'user.login_failed' && count($recentFailed) < 6) {
                $recentFailed[] = ['atText' => format_datetime($item['at'] ?? $item['createdAt']), 'detail' => $item['detail'] ?? '', 'ip' => $item['ip'] ?? ''];
            }
            if ($type === 'user.login' && count($recentLogins) < 6) {
                $recentLogins[] = ['atText' => format_datetime($item['at'] ?? $item['createdAt']), 'email' => $userEmails[$item['userId']] ?? '—', 'ip' => $item['ip'] ?? ''];
            }
        }
        $mfaUsers = count(array_filter($users, fn($u) => !empty($u['mfa']['enabled'])));
        $dcr = array_filter($clients, fn($c) => ($c['source'] ?? '') === 'dcr');
        render_page($ctx, 'admin-overview', [
            'title' => '系统概览',
            'statUsers' => count($users), 'statUsersEnabled' => count(array_filter($users, fn($u) => empty($u['disabled']))), 'statUsersDisabled' => count(array_filter($users, fn($u) => !empty($u['disabled']))),
            'statClients' => count($clients), 'statSessions' => count(array_filter($sessions, fn($s) => strtotime((string)$s['expiresAt']) > $now)),
            'statMfaUsers' => $mfaUsers, 'statLogins7d' => $logins7d, 'statFailed7d' => $failed7d,
            'recentAdmin' => $recentAdmin, 'hasRecentAdmin' => count($recentAdmin) > 0,
            'recentFailed' => $recentFailed, 'hasRecentFailed' => count($recentFailed) > 0,
            'recentLogins' => $recentLogins, 'hasRecentLogins' => count($recentLogins) > 0,
            'unclaimedDcr' => count(array_filter($dcr, fn($c) => empty($c['ownerUserId']))), 'lastLoginCount' => count($lastLogin),
        ], ['layout' => 'layout-admin']);
    });

    /* ---------------- 用户管理 ---------------- */

    $app->get('/admin/users', function (Context $ctx) use ($store, $requireAdmin, $lastLoginMap) {
        $admin = $requireAdmin($ctx); if (!$admin) return;
        $query = strtolower(trim((string)($ctx->query('q') ?? '')));
        $page = max(1, (int)($ctx->query('page') ?? 1)); $pageSize = 20;
        $sessionCount = [];
        foreach ($store->all('sessions') as $s) $sessionCount[$s['userId']] = ($sessionCount[$s['userId']] ?? 0) + 1;
        $lastLogin = $lastLoginMap();
        $rows = $store->all('users');
        usort($rows, fn($a, $b) => strcmp((string)($b['createdAt'] ?? ''), (string)($a['createdAt'] ?? '')));
        if ($query !== '') $rows = array_values(array_filter($rows, fn($u) => str_contains(strtolower((string)$u['email']), $query) || str_contains(strtolower((string)$u['name']), $query)));
        $total = count($rows); $pageCount = max(1, (int)ceil($total / $pageSize)); $current = min($page, $pageCount);
        $items = array_map(fn($u) => [
            'id' => $u['id'], 'email' => $u['email'], 'name' => $u['name'], 'isAdmin' => ($u['role'] ?? '') === 'admin',
            'disabled' => !empty($u['disabled']), 'mfaEnabled' => !empty($u['mfa']['enabled']), 'emailVerified' => !empty($u['emailVerified']),
            'sessions' => $sessionCount[$u['id']] ?? 0, 'createdAtText' => format_datetime($u['createdAt']),
            'lastLoginText' => isset($lastLogin[$u['id']]) ? format_datetime($lastLogin[$u['id']]) : '从未',
            'isSelf' => $u['id'] === $admin['id'], 'detailUrl' => '/admin/users/' . $u['id'],
            'disableAction' => '/admin/users/' . $u['id'] . '/disable', 'enableAction' => '/admin/users/' . $u['id'] . '/enable',
            'logoutAction' => '/admin/users/' . $u['id'] . '/logout', 'roleAction' => '/admin/users/' . $u['id'] . '/role',
        ], array_slice($rows, ($current - 1) * $pageSize, $pageSize));
        render_page($ctx, 'admin-users', [
            'title' => '用户管理', 'items' => $items, 'total' => $total, 'query' => $query, 'page' => $current, 'pageCount' => $pageCount,
            'hasPrev' => $current > 1, 'hasNext' => $current < $pageCount,
            'prevUrl' => '/admin/users?page=' . ($current - 1) . ($query !== '' ? '&q=' . rawurlencode($query) : ''),
            'nextUrl' => '/admin/users?page=' . ($current + 1) . ($query !== '' ? '&q=' . rawurlencode($query) : ''),
        ], ['layout' => 'layout-admin']);
    });

    $app->get('/admin/users/:id', function (Context $ctx) use ($store, $requireAdmin, $labels) {
        $admin = $requireAdmin($ctx); if (!$admin) return;
        $u = $store->get('users', $ctx->params['id']);
        if (!$u) throw new HttpError(404, '用户不存在', ['code' => 'not_found']);
        $audits = array_map(fn($i) => ['typeLabel' => $labels[$i['type']] ?? $i['type'], 'atText' => format_datetime($i['at'] ?? $i['createdAt']), 'detail' => $i['detail'] ?? '', 'clientId' => $i['clientId'] ?? '', 'ip' => $i['ip'] ?? ''], list_audits($store, ['userId' => $u['id'], 'limit' => 20]));
        $sessions = array_map(fn($s) => ['id' => substr($s['id'], 0, 8) . '…', 'createdAtText' => format_datetime($s['createdAt']), 'expiresAtText' => format_datetime($s['expiresAt']), 'amr' => implode(' + ', (array)($s['amr'] ?? [])) ?: 'pwd', 'ip' => $s['ip'] ?? ''], $store->find('sessions', fn($s) => ($s['userId'] ?? null) === $u['id']));
        $clients = array_map(fn($c) => ['id' => $c['id'], 'name' => $c['name'], 'clientId' => $c['clientId']], $store->find('clients', fn($c) => ($c['ownerUserId'] ?? null) === $u['id']));
        render_page($ctx, 'admin-user', [
            'title' => '用户详情',
            'target' => ['id' => $u['id'], 'email' => $u['email'], 'name' => $u['name'], 'isAdmin' => ($u['role'] ?? '') === 'admin', 'disabled' => !empty($u['disabled']), 'mfaEnabled' => !empty($u['mfa']['enabled']), 'emailVerified' => !empty($u['emailVerified']), 'createdAtText' => format_datetime($u['createdAt'])],
            'isSelf' => $u['id'] === $admin['id'], 'audits' => $audits, 'hasAudits' => count($audits) > 0, 'sessions' => $sessions, 'hasSessions' => count($sessions) > 0,
            'clients' => $clients, 'hasClients' => count($clients) > 0,
            'disableAction' => '/admin/users/' . $u['id'] . '/disable', 'enableAction' => '/admin/users/' . $u['id'] . '/enable',
            'logoutAction' => '/admin/users/' . $u['id'] . '/logout', 'roleAction' => '/admin/users/' . $u['id'] . '/role', 'backUrl' => '/admin/users',
        ], ['layout' => 'layout-admin']);
    });

    $loadTarget = function (Context $ctx) use ($store): array {
        $u = $store->get('users', $ctx->params['id']);
        if (!$u) throw new HttpError(404, '用户不存在', ['code' => 'not_found']);
        return $u;
    };

    $app->post('/admin/users/:id/disable', function (Context $ctx) use ($store, $requireAdmin, $loadTarget) {
        $admin = $requireAdmin($ctx); if (!$admin) return;
        $body = $ctx->body(); verify_csrf($ctx, $body['_csrf'] ?? null);
        $target = $loadTarget($ctx);
        if ($target['id'] === $admin['id']) throw new HttpError(400, '不能禁用你自己的账户', ['code' => 'bad_request']);
        $store->update('users', $target['id'], ['disabled' => true]);
        destroy_user_sessions($store, $target['id']);
        record_audit($store, ['type' => 'admin.user_disabled', 'userId' => $admin['id'], 'ip' => $ctx->ip, 'detail' => $target['email']]);
        $ctx->redirect('/admin/users', 303);
    });
    $app->post('/admin/users/:id/enable', function (Context $ctx) use ($store, $requireAdmin, $loadTarget) {
        $admin = $requireAdmin($ctx); if (!$admin) return;
        $body = $ctx->body(); verify_csrf($ctx, $body['_csrf'] ?? null);
        $target = $loadTarget($ctx);
        $store->update('users', $target['id'], ['disabled' => false]);
        record_audit($store, ['type' => 'admin.user_enabled', 'userId' => $admin['id'], 'ip' => $ctx->ip, 'detail' => $target['email']]);
        $ctx->redirect('/admin/users', 303);
    });
    $app->post('/admin/users/:id/logout', function (Context $ctx) use ($store, $requireAdmin, $loadTarget) {
        $admin = $requireAdmin($ctx); if (!$admin) return;
        $body = $ctx->body(); verify_csrf($ctx, $body['_csrf'] ?? null);
        $target = $loadTarget($ctx);
        $count = destroy_user_sessions($store, $target['id']);
        record_audit($store, ['type' => 'admin.user_forced_logout', 'userId' => $admin['id'], 'ip' => $ctx->ip, 'detail' => $target['email'] . ' · ' . $count . ' 个会话']);
        $ctx->redirect('/admin/users', 303);
    });
    $app->post('/admin/users/:id/role', function (Context $ctx) use ($store, $requireAdmin, $loadTarget) {
        $admin = $requireAdmin($ctx); if (!$admin) return;
        $body = $ctx->body(); verify_csrf($ctx, $body['_csrf'] ?? null);
        $target = $loadTarget($ctx);
        if ($target['id'] === $admin['id']) throw new HttpError(400, '不能修改你自己的角色（避免误锁管理后台）', ['code' => 'bad_request']);
        $nextRole = ($target['role'] ?? 'user') === 'admin' ? 'user' : 'admin';
        $store->update('users', $target['id'], ['role' => $nextRole]);
        record_audit($store, ['type' => $nextRole === 'admin' ? 'admin.granted' : 'admin.revoked', 'userId' => $admin['id'], 'ip' => $ctx->ip, 'detail' => $target['email']]);
        $ctx->redirect('/admin/users', 303);
    });

    /* ---------------- 客户端管理 ---------------- */

    $app->get('/admin/clients', function (Context $ctx) use ($store, $requireAdmin) {
        $admin = $requireAdmin($ctx); if (!$admin) return;
        $page = max(1, (int)($ctx->query('page') ?? 1)); $pageSize = 20;
        $users = [];
        foreach ($store->all('users') as $u) $users[$u['id']] = $u;
        $rows = $store->all('clients');
        usort($rows, fn($a, $b) => strcmp((string)($b['createdAt'] ?? ''), (string)($a['createdAt'] ?? '')));
        $total = count($rows); $pageCount = max(1, (int)ceil($total / $pageSize)); $current = min($page, $pageCount);
        $items = array_map(function ($c) use ($users) {
            $owner = !empty($c['ownerUserId']) ? ($users[$c['ownerUserId']] ?? null) : null;
            return [
                'id' => $c['id'], 'clientId' => $c['clientId'], 'name' => $c['name'],
                'ownerText' => $owner ? $owner['email'] : (($c['source'] ?? '') === 'dcr' ? '未认领（动态注册）' : '无归属'),
                'isDcr' => ($c['source'] ?? '') === 'dcr', 'disabled' => !empty($c['disabled']), 'isPublic' => !empty($c['isPublic']),
                'redirectCount' => count((array)($c['redirectUris'] ?? [])), 'createdAtText' => format_datetime($c['createdAt']), 'registeredIp' => $c['registeredIp'] ?? '',
                'disableAction' => '/admin/clients/' . $c['id'] . '/disable', 'enableAction' => '/admin/clients/' . $c['id'] . '/enable',
            ];
        }, array_slice($rows, ($current - 1) * $pageSize, $pageSize));
        render_page($ctx, 'admin-clients', [
            'title' => '客户端管理', 'items' => $items, 'total' => $total, 'page' => $current, 'pageCount' => $pageCount,
            'hasPrev' => $current > 1, 'hasNext' => $current < $pageCount,
            'prevUrl' => '/admin/clients?page=' . ($current - 1), 'nextUrl' => '/admin/clients?page=' . ($current + 1),
        ], ['layout' => 'layout-admin']);
    });
    $app->post('/admin/clients/:id/disable', function (Context $ctx) use ($store, $requireAdmin) {
        $admin = $requireAdmin($ctx); if (!$admin) return;
        $body = $ctx->body(); verify_csrf($ctx, $body['_csrf'] ?? null);
        $client = $store->get('clients', $ctx->params['id']);
        if (!$client) throw new HttpError(404, '客户端不存在', ['code' => 'not_found']);
        $store->update('clients', $client['id'], ['disabled' => true]);
        record_audit($store, ['type' => 'admin.client_disabled', 'userId' => $admin['id'], 'clientId' => $client['clientId'], 'ip' => $ctx->ip]);
        $ctx->redirect('/admin/clients', 303);
    });
    $app->post('/admin/clients/:id/enable', function (Context $ctx) use ($store, $requireAdmin) {
        $admin = $requireAdmin($ctx); if (!$admin) return;
        $body = $ctx->body(); verify_csrf($ctx, $body['_csrf'] ?? null);
        $client = $store->get('clients', $ctx->params['id']);
        if (!$client) throw new HttpError(404, '客户端不存在', ['code' => 'not_found']);
        $store->update('clients', $client['id'], ['disabled' => false]);
        record_audit($store, ['type' => 'admin.client_enabled', 'userId' => $admin['id'], 'clientId' => $client['clientId'], 'ip' => $ctx->ip]);
        $ctx->redirect('/admin/clients', 303);
    });

    /* ---------------- 审计日志 ---------------- */

    $filterAudits = function (Context $ctx) use ($store): array {
        $filters = [
            'userId' => trim((string)($ctx->query('user_id') ?? '')),
            'clientId' => trim((string)($ctx->query('client_id') ?? '')),
            'type' => trim((string)($ctx->query('type') ?? '')),
            'email' => trim((string)($ctx->query('email') ?? '')),
        ];
        $rows = $store->all('auditLogs');
        usort($rows, fn($a, $b) => strcmp((string)($b['at'] ?? $b['createdAt'] ?? ''), (string)($a['at'] ?? $a['createdAt'] ?? '')));
        if ($filters['userId'] !== '') $rows = array_values(array_filter($rows, fn($i) => ($i['userId'] ?? null) === $filters['userId']));
        if ($filters['clientId'] !== '') $rows = array_values(array_filter($rows, fn($i) => ($i['clientId'] ?? null) === $filters['clientId']));
        if ($filters['type'] !== '') $rows = array_values(array_filter($rows, fn($i) => ($i['type'] ?? null) === $filters['type']));
        if ($filters['email'] !== '') {
            $user = find_user_by_email($store, $filters['email']);
            $rows = array_values(array_filter($rows, fn($i) => $user ? ($i['userId'] ?? null) === $user['id'] : false));
        }
        return ['filters' => $filters, 'rows' => $rows];
    };

    $app->get('/admin/audit/export', function (Context $ctx) use ($store, $requireAdmin, $filterAudits) {
        $admin = $requireAdmin($ctx); if (!$admin) return;
        ['rows' => $rows] = $filterAudits($ctx);
        $users = [];
        foreach ($store->all('users') as $u) $users[$u['id']] = $u;
        $cell = fn($v) => preg_match('/[",\r\n]/', (string)$v) ? '"' . str_replace('"', '""', (string)$v) . '"' : (string)$v;
        $lines = ['time,type,userId,userEmail,clientId,ip,detail'];
        foreach ($rows as $item) {
            $lines[] = implode(',', array_map($cell, [$item['at'] ?? $item['createdAt'], $item['type'], $item['userId'] ?? '', !empty($item['userId']) ? ($users[$item['userId']]['email'] ?? '') : '', $item['clientId'] ?? '', $item['ip'] ?? '', $item['detail'] ?? '']));
        }
        record_audit($store, ['type' => 'admin.audit_exported', 'userId' => $admin['id'], 'ip' => $ctx->ip, 'detail' => 'rows=' . count($rows)]);
        $ctx->set('Content-Type', 'text/csv; charset=utf-8');
        $ctx->set('Content-Disposition', 'attachment; filename="aurora-admin-audit.csv"');
        $ctx->text("\xEF\xBB\xBF" . implode("\r\n", $lines) . "\r\n", 200);
    });

    $app->get('/admin/audit', function (Context $ctx) use ($store, $requireAdmin, $filterAudits, $labels) {
        $admin = $requireAdmin($ctx); if (!$admin) return;
        ['filters' => $filters, 'rows' => $rows] = $filterAudits($ctx);
        $page = max(1, (int)($ctx->query('page') ?? 1)); $pageSize = 30;
        $total = count($rows); $pageCount = max(1, (int)ceil($total / $pageSize)); $current = min($page, $pageCount);
        $users = [];
        foreach ($store->all('users') as $u) $users[$u['id']] = $u;
        $items = array_map(fn($item) => [
            'atText' => format_datetime($item['at'] ?? $item['createdAt']), 'type' => $item['type'], 'typeLabel' => $labels[$item['type']] ?? $item['type'],
            'userText' => !empty($item['userId']) ? ($users[$item['userId']]['email'] ?? substr($item['userId'], 0, 8)) : '—',
            'clientId' => $item['clientId'] ?? '', 'ip' => $item['ip'] ?? '', 'detail' => $item['detail'] ?? '',
        ], array_slice($rows, ($current - 1) * $pageSize, $pageSize));
        $typeOptions = [];
        foreach ($labels as $value => $label) $typeOptions[] = ['value' => $value, 'label' => $label, 'selected' => $value === $filters['type']];
        usort($typeOptions, fn($a, $b) => strcmp($a['value'], $b['value']));
        $buildUrl = function (int $nextPage) use ($filters): string {
            $params = [];
            if ($filters['userId'] !== '') $params['user_id'] = $filters['userId'];
            if ($filters['clientId'] !== '') $params['client_id'] = $filters['clientId'];
            if ($filters['type'] !== '') $params['type'] = $filters['type'];
            if ($filters['email'] !== '') $params['email'] = $filters['email'];
            $params['page'] = $nextPage;
            return '/admin/audit?' . http_build_query($params, '', '&', PHP_QUERY_RFC3986);
        };
        $exportParams = [];
        if ($filters['userId'] !== '') $exportParams['user_id'] = $filters['userId'];
        if ($filters['clientId'] !== '') $exportParams['client_id'] = $filters['clientId'];
        if ($filters['type'] !== '') $exportParams['type'] = $filters['type'];
        if ($filters['email'] !== '') $exportParams['email'] = $filters['email'];
        render_page($ctx, 'admin-audit', [
            'title' => '审计日志', 'items' => $items, 'total' => $total, 'filters' => $filters, 'typeOptions' => $typeOptions,
            'page' => $current, 'pageCount' => $pageCount, 'hasPrev' => $current > 1, 'hasNext' => $current < $pageCount,
            'prevUrl' => $buildUrl($current - 1), 'nextUrl' => $buildUrl($current + 1),
            'exportUrl' => '/admin/audit/export?' . http_build_query($exportParams, '', '&', PHP_QUERY_RFC3986),
        ], ['layout' => 'layout-admin']);
    });

    /* ---------------- 系统设置 ---------------- */

    $app->get('/admin/settings', function (Context $ctx) use ($config, $store, $requireAdmin, $typeLabels) {
        $admin = $requireAdmin($ctx); if (!$admin) return;
        $settings = get_settings($store);
        $captchaMode = $settings['loginCaptchaMode'] ?? ($config['security']['login_captcha_mode'] ?? 'always');
        $modeLabels = ['always' => '始终要求', 'after_failures' => '连续失败后要求', 'off' => '关闭'];
        $selectedType = $settings['systemVerifierType'] ?? 'slider';
        $typeOptions = [];
        foreach ($typeLabels as $value => $label) $typeOptions[] = ['value' => $value, 'label' => $label, 'selected' => $value === $selectedType];
        $difficulty = (int)($settings['systemVerifierDifficulty'] ?? 2);
        $difficultyOptions = [];
        for ($i = 1; $i <= 5; $i++) $difficultyOptions[] = ['value' => $i, 'selected' => $i === $difficulty];
        render_page($ctx, 'admin-settings', [
            'title' => '系统设置', 'requireMfa' => !empty($settings['requireMfa']),
            'adminEmails' => implode(', ', (array)($config['security']['admin_emails'] ?? [])),
            'loginCaptchaAfter' => $config['security']['login_captcha_after'] ?? 3,
            'loginCaptchaMode' => $captchaMode, 'loginCaptchaModeLabel' => $modeLabels[$captchaMode] ?? $captchaMode,
            'loginCaptchaModeAlways' => $captchaMode === 'always', 'loginCaptchaModeAfter' => $captchaMode === 'after_failures', 'loginCaptchaModeOff' => $captchaMode === 'off',
            'captchaModeFromConfig' => $settings['loginCaptchaMode'] === null,
            'systemVerifierType' => $selectedType, 'systemVerifierTypeLabel' => $typeLabels[$selectedType] ?? '滑块拼图', 'typeOptions' => $typeOptions,
            'systemVerifierDifficulty' => $difficulty, 'difficultyOptions' => $difficultyOptions,
            'systemVerifierCreated' => (bool)$store->findOne('captchaVerifiers', fn($v) => ($v['keyId'] ?? null) === SYSTEM_VERIFIER_KEY_ID),
            'sessionBindUa' => ($config['security']['session_bind_ua'] ?? true) ? '已开启' : '已关闭', 'storage' => 'mysql',
            'mailerMode' => '本地日志（data/mail.log）', 'saved' => $ctx->query('saved') === '1',
        ], ['layout' => 'layout-admin']);
    });

    $app->post('/admin/settings', function (Context $ctx) use ($store, $requireAdmin) {
        $admin = $requireAdmin($ctx); if (!$admin) return;
        $body = $ctx->body(); verify_csrf($ctx, $body['_csrf'] ?? null);
        $section = (string)($body['section'] ?? 'mfa');
        if ($section === 'captcha') {
            $settings = update_settings($store, [
                'loginCaptchaMode' => (string)($body['loginCaptchaMode'] ?? 'always'),
                'systemVerifierType' => (string)($body['systemVerifierType'] ?? 'slider'),
                'systemVerifierDifficulty' => (int)($body['systemVerifierDifficulty'] ?? 2),
            ]);
            $verifier = $store->findOne('captchaVerifiers', fn($v) => ($v['keyId'] ?? null) === SYSTEM_VERIFIER_KEY_ID);
            if ($verifier) $store->update('captchaVerifiers', $verifier['id'], ['settings' => array_merge((array)$verifier['settings'], ['type' => $settings['systemVerifierType'] ?? 'slider', 'difficulty' => $settings['systemVerifierDifficulty'] ?? 2])]);
            $detail = 'loginCaptchaMode=' . ($settings['loginCaptchaMode'] ?? 'config') . ',type=' . ($settings['systemVerifierType'] ?? 'slider') . ',difficulty=' . ($settings['systemVerifierDifficulty'] ?? 2);
        } else {
            $requireMfa = in_array($body['requireMfa'] ?? '', ['1', 'on', 'true'], true);
            update_settings($store, ['requireMfa' => $requireMfa]);
            $detail = 'requireMfa=' . ($requireMfa ? 'true' : 'false');
        }
        record_audit($store, ['type' => 'admin.settings_updated', 'userId' => $admin['id'], 'ip' => $ctx->ip, 'detail' => $detail]);
        $ctx->redirect('/admin/settings?saved=1', 303);
    });
}
