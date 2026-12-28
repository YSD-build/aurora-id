<?php
declare(strict_types=1);

function register_captcha_routes(App $app, array $deps): void {
    $config = $deps['config']; $store = $deps['store'];
    $loginRedirect = function (Context $ctx) { $ctx->redirect('/login?continue=' . rawurlencode($ctx->path), 302); };

    $applyCors = function (Context $ctx, string $origin) {
        if ($origin === '') return;
        $ctx->set('Access-Control-Allow-Origin', $origin);
        $ctx->set('Vary', 'Origin');
        $ctx->set('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
        $ctx->set('Access-Control-Allow-Headers', 'Content-Type');
        $ctx->set('Access-Control-Max-Age', '600');
    };
    $originAllowedForVerifier = fn(?array $verifier, string $origin) => $verifier !== null && $origin !== '' && in_array($origin, (array)($verifier['settings']['allowedOrigins'] ?? []), true);
    $anyOriginAllowed = function (string $origin) use ($config, $store): bool {
        if ($origin === '') return false;
        if (in_array($origin, (array)($config['security']['cors_origins'] ?? []), true)) return true;
        return (bool)$store->findOne('captchaVerifiers', fn($v) => in_array($origin, (array)($v['settings']['allowedOrigins'] ?? []), true));
    };

    $preflight = function (Context $ctx) use ($anyOriginAllowed, $applyCors) {
        $origin = (string)($ctx->header('origin') ?? '');
        if ($anyOriginAllowed($origin)) $applyCors($ctx, $origin);
        $ctx->set('Allow', 'GET, POST, OPTIONS');
        $ctx->emptyResponse(204);
    };
    $app->options('/captcha/challenge', $preflight);
    $app->options('/captcha/verify', $preflight);

    $app->get('/captcha/challenge', function (Context $ctx) use ($store, $applyCors, $originAllowedForVerifier) {
        $origin = (string)($ctx->header('origin') ?? '');
        $keyId = (string)($ctx->query('keyId') ?? '');
        $verifier = find_verifier_by_key_id($store, $keyId);
        if ($originAllowedForVerifier($verifier, $origin)) $applyCors($ctx, $origin);
        try {
            $challenge = issue_captcha($store, [
                'keyId' => $keyId, 'keySecret' => (string)($ctx->query('keySecret') ?? ''),
                'clientId' => (string)($ctx->query('clientId') ?? ''), 'ip' => $ctx->ip, 'origin' => $origin,
            ]);
            $ctx->set('Cache-Control', 'no-store');
            $ctx->json($challenge, 200);
        } catch (Throwable $e) {
            $ctx->set('Cache-Control', 'no-store');
            $code = 'captcha_error';
            if ($e->getMessage() === '验证器凭证无效') $code = 'invalid_key';
            elseif ($e->getMessage() === '验证器已停用') $code = 'disabled';
            elseif ($e->getMessage() === '验证器绑定的客户端不匹配') $code = 'client_mismatch';
            elseif ($e->getMessage() === 'IP 已被禁止访问') $code = 'ip_blacklisted';
            $ctx->json(['error' => $code, 'error_description' => $e->getMessage()], 400);
        }
    });


    $app->post('/captcha/verify', function (Context $ctx) use ($config, $store, $applyCors, $originAllowedForVerifier) {
        $body = $ctx->body();
        $origin = (string)($ctx->header('origin') ?? '');
        $keyId = (string)($body['keyId'] ?? '');
        $verifier = find_verifier_by_key_id($store, $keyId);
        if ($originAllowedForVerifier($verifier, $origin)) $applyCors($ctx, $origin);
        $verifyFn = ($body['purpose'] ?? '') === 'login' ? 'verify_captcha_for_login' : 'verify_captcha';
        $captchaId = (string)($body['id'] ?? '');
        $ok = $verifyFn($store, [
            'keyId' => $keyId, 'keySecret' => (string)($body['keySecret'] ?? ''), 'id' => $captchaId,
            'answer' => $body['answer'] ?? null, 'ip' => $ctx->ip, 'origin' => $origin,
        ]);
        $targetX = null;
        if ($ok) {
            $record = $store->get('captchaChallenges', $captchaId);
            if ($record && ($record['type'] ?? 'slider') === 'slider') $targetX = $record['x'] ?? null;
        }
        $ctx->set('Cache-Control', 'no-store');
        $ctx->json($ok ? ['ok' => true, 'targetX' => $targetX] : ['ok' => false], 200);
    });

    /* ---------------- 控制台：验证码验证器管理 ---------------- */

    $typeLabels = ['slider' => '滑块拼图', 'click' => '文字点选', 'rotate' => '旋转验证', 'math' => '算术验证', 'icon' => '图标点选'];
    $typeOptions = function (string $selected) use ($typeLabels): array {
        $out = [];
        foreach ($typeLabels as $value => $label) $out[] = ['value' => $value, 'label' => $label, 'selected' => $value === $selected];
        return $out;
    };
    $viewModel = function (array $v) use ($store, $typeLabels): array {
        $client = $store->get('clients', $v['clientId'] ?? '') ?? $store->findOne('clients', fn($c) => ($c['clientId'] ?? null) === ($v['clientId'] ?? null));
        $settings = (array)($v['settings'] ?? []);
        return [
            'id' => $v['id'], 'keyId' => $v['keyId'], 'name' => $v['name'], 'clientName' => $client['name'] ?? ($v['clientId'] ?? ''),
            'clientId' => $v['clientId'], 'imageUrl' => $v['imageUrl'] ?? '', 'imageUrlText' => $v['imageUrl'] ?? '',
            'settingsText' => json_encode($settings, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
            'typeLabel' => $typeLabels[$settings['type'] ?? 'slider'] ?? '滑块拼图',
            'allowedOriginsText' => implode("\n", (array)($settings['allowedOrigins'] ?? [])),
            'allowedOriginsSummary' => implode(', ', (array)($settings['allowedOrigins'] ?? [])),
            'tolerance' => $settings['tolerance'] ?? 8, 'ttlSeconds' => $settings['ttlSeconds'] ?? 300, 'difficulty' => $settings['difficulty'] ?? 3,
            'whitelistText' => implode("\n", (array)($settings['whitelistIPs'] ?? [])), 'blacklistText' => implode("\n", (array)($settings['blacklistIPs'] ?? [])),
            'enabled' => ($settings['enabled'] ?? true) !== false, 'createdAtText' => $v['createdAt'] ?? '',
            'editUrl' => '/captcha/verifiers/' . $v['id'], 'usageUrl' => '/captcha/verifiers/' . $v['id'] . '/usage',
            'rotateAction' => '/captcha/verifiers/' . $v['id'] . '/rotate', 'deleteAction' => '/captcha/verifiers/' . $v['id'] . '/delete',
            'usage' => usage_summary($store, $v['id']),
        ];
    };
    $renderVerifiers = function (Context $ctx, ?array $secret = null) use ($store, $viewModel): void {
        $user = $ctx->state['user'];
        $items = array_map($viewModel, list_verifiers($store, $user['id']));
        render_page($ctx, 'verifiers', [
            'title' => '验证码验证器', 'items' => $items, 'summary' => merge_summaries(array_column($items, 'usage')),
            'verifierCount' => count($items), 'canCreate' => check_verifier_quota($store, $user['id']), 'maxVerifiers' => MAX_VERIFIERS_PER_USER,
            'clients' => array_map(fn($c) => ['id' => $c['id'], 'clientId' => $c['clientId'], 'name' => $c['name']], $store->find('clients', fn($c) => ($c['ownerUserId'] ?? null) === $user['id'])),
            'secret' => $secret,
        ]);
    };

    $app->get('/captcha/verifiers', function (Context $ctx) use ($loginRedirect, $renderVerifiers) {
        if (empty($ctx->state['user'])) { $loginRedirect($ctx); return; }
        $renderVerifiers($ctx);
    });
    $app->get('/captcha/verifiers/new', function (Context $ctx) use ($store, $loginRedirect, $typeOptions) {
        $user = $ctx->state['user'] ?? null;
        if (!$user) { $loginRedirect($ctx); return; }
        if (!check_verifier_quota($store, $user['id'])) throw new HttpError(400, '验证器数量已达上限（每账户最多 ' . MAX_VERIFIERS_PER_USER . ' 个）', ['code' => 'quota_exceeded']);
        $clients = array_values(array_filter($store->find('clients', fn($c) => ($c['ownerUserId'] ?? null) === $user['id']), fn($c) => !$store->findOne('captchaVerifiers', fn($v) => ($v['clientId'] ?? null) === $c['clientId'])));
        render_page($ctx, 'verifier-form', [
            'title' => '创建验证器', 'isEdit' => false, 'formAction' => '/captcha/verifiers',
            'verifier' => ['name' => '', 'clientId' => '', 'imageUrl' => '', 'settingsText' => '', 'allowedOriginsText' => ''],
            'typeOptions' => $typeOptions('slider'), 'clients' => array_map(fn($c) => ['clientId' => $c['clientId'], 'name' => $c['name']], $clients), 'error' => null,
        ]);
    });
    $app->post('/captcha/verifiers', function (Context $ctx) use ($store, $loginRedirect, $renderVerifiers, $typeOptions) {
        $body = $ctx->body(); verify_csrf($ctx, $body['_csrf'] ?? null);
        $user = $ctx->state['user'] ?? null;
        if (!$user) { $loginRedirect($ctx); return; }
        try {
            $client = $store->findOne('clients', fn($c) => ($c['clientId'] ?? null) === (string)($body['clientId'] ?? '') && ($c['ownerUserId'] ?? null) === $user['id']);
            if (!$client) throw new RuntimeException('请选择你自己的客户端');
            $settings = [];
            if (trim((string)($body['settingsText'] ?? '')) !== '') $settings = json_decode((string)$body['settingsText'], true) ?: [];
            if (!empty($body['type'])) $settings['type'] = (string)$body['type'];
            if (array_key_exists('allowedOrigins', $body)) $settings['allowedOrigins'] = (string)$body['allowedOrigins'];
            $created = create_verifier($store, ['ownerUserId' => $user['id'], 'clientId' => $client['clientId'], 'name' => (string)($body['name'] ?? ''), 'imageUrl' => (string)($body['imageUrl'] ?? ''), 'settings' => $settings]);
            record_audit($store, ['type' => 'captcha.verifier_created', 'userId' => $user['id'], 'clientId' => $client['clientId'], 'ip' => $ctx->ip]);
            $renderVerifiers($ctx, ['keyId' => $created['verifier']['keyId'], 'keySecret' => $created['keySecret']]);
        } catch (Throwable $e) {
            $clients = array_map(fn($c) => ['clientId' => $c['clientId'], 'name' => $c['name']], $store->find('clients', fn($c) => ($c['ownerUserId'] ?? null) === $user['id']));
            render_page($ctx, 'verifier-form', [
                'title' => '创建验证器', 'isEdit' => false, 'formAction' => '/captcha/verifiers',
                'verifier' => ['name' => (string)($body['name'] ?? ''), 'clientId' => (string)($body['clientId'] ?? ''), 'imageUrl' => (string)($body['imageUrl'] ?? ''), 'settingsText' => (string)($body['settingsText'] ?? ''), 'allowedOriginsText' => (string)($body['allowedOrigins'] ?? '')],
                'typeOptions' => $typeOptions((string)($body['type'] ?? 'slider')), 'clients' => $clients, 'error' => $e->getMessage(),
            ], ['status' => 400]);
        }
    });
    $app->get('/captcha/verifiers/:id/usage', function (Context $ctx) use ($store, $loginRedirect) {
        $user = $ctx->state['user'] ?? null;
        if (!$user) { $loginRedirect($ctx); return; }
        $v = $store->get('captchaVerifiers', $ctx->params['id']);
        if (!$v || ($v['ownerUserId'] ?? null) !== $user['id']) throw new HttpError(404, '验证器不存在', ['code' => 'not_found']);
        $client = $store->get('clients', $v['clientId'] ?? '') ?? $store->findOne('clients', fn($c) => ($c['clientId'] ?? null) === ($v['clientId'] ?? null));
        $summary = usage_summary($store, $v['id']);
        $chart = build_chart_model($summary);
        $labels = usage_type_labels();
        $usages = array_map(fn($i) => [
            'atText' => format_datetime($i['at'] ?? ''), 'typeLabel' => $labels[$i['type']] ?? $i['type'],
            'badgeClass' => $i['type'] === 'pass' ? 'badge-success' : ($i['type'] === 'fail' ? 'badge-danger' : ($i['type'] === 'bypass' ? 'badge-muted' : 'badge-info')),
            'ip' => $i['ip'] ?: '—', 'challengeId' => !empty($i['challengeId']) ? substr($i['challengeId'], 0, 12) . '…' : '—',
        ], recent_usages($store, $v['id'], 50));
        render_page($ctx, 'verifier-usage', [
            'title' => $v['name'] . ' · 用量',
            'verifier' => ['id' => $v['id'], 'name' => $v['name'], 'keyId' => $v['keyId'], 'clientName' => $client['name'] ?? ($v['clientId'] ?? ''), 'clientId' => $v['clientId'], 'enabled' => ($v['settings']['enabled'] ?? true) !== false, 'editUrl' => '/captcha/verifiers/' . $v['id']],
            'summary' => $summary, 'chartWidth' => $chart['width'], 'chartHeight' => $chart['height'], 'chartBaseY' => $chart['baseY'], 'chartDays' => $chart['days'],
            'hasChart' => ($summary['totalIssues'] + $summary['totalPass'] + $summary['totalFail'] + $summary['totalBypass']) > 0, 'usages' => $usages, 'hasUsages' => count($usages) > 0,
        ]);
    });
    $app->get('/captcha/verifiers/:id', function (Context $ctx) use ($store, $loginRedirect, $viewModel, $typeOptions) {
        $user = $ctx->state['user'] ?? null;
        if (!$user) { $loginRedirect($ctx); return; }
        $v = $store->get('captchaVerifiers', $ctx->params['id']);
        if (!$v || ($v['ownerUserId'] ?? null) !== $user['id']) throw new HttpError(404, '验证器不存在', ['code' => 'not_found']);
        $vm = $viewModel($v);
        render_page($ctx, 'verifier-form', [
            'title' => '编辑验证器', 'isEdit' => true, 'formAction' => '/captcha/verifiers/' . $v['id'],
            'verifier' => ['name' => $v['name'], 'clientId' => $v['clientId'], 'imageUrl' => $v['imageUrl'] ?? '', 'settingsText' => json_encode((array)($v['settings'] ?? []), JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), 'allowedOriginsText' => implode("\n", (array)($v['settings']['allowedOrigins'] ?? []))],
            'typeOptions' => $typeOptions($v['settings']['type'] ?? 'slider'), 'clients' => [['clientId' => $v['clientId'], 'name' => $vm['clientName']]], 'keyId' => $v['keyId'], 'error' => null,
        ]);
    });
    $app->post('/captcha/verifiers/:id', function (Context $ctx) use ($store, $loginRedirect, $viewModel, $typeOptions) {
        $body = $ctx->body(); verify_csrf($ctx, $body['_csrf'] ?? null);
        $user = $ctx->state['user'] ?? null;
        if (!$user) { $loginRedirect($ctx); return; }
        $v = $store->get('captchaVerifiers', $ctx->params['id']);
        if (!$v || ($v['ownerUserId'] ?? null) !== $user['id']) throw new HttpError(404, '验证器不存在', ['code' => 'not_found']);
        try {
            $settings = [];
            if (trim((string)($body['settingsText'] ?? '')) !== '') $settings = json_decode((string)$body['settingsText'], true) ?: [];
            if (!empty($body['type'])) $settings['type'] = (string)$body['type'];
            if (array_key_exists('allowedOrigins', $body)) $settings['allowedOrigins'] = (string)$body['allowedOrigins'];
            update_verifier($store, $v, ['name' => (string)($body['name'] ?? ''), 'imageUrl' => (string)($body['imageUrl'] ?? ''), 'settings' => $settings]);
            record_audit($store, ['type' => 'captcha.verifier_updated', 'userId' => $user['id'], 'clientId' => $v['clientId'], 'ip' => $ctx->ip]);
            $ctx->redirect('/captcha/verifiers', 303);
        } catch (Throwable $e) {
            $vm = $viewModel($v);
            render_page($ctx, 'verifier-form', [
                'title' => '编辑验证器', 'isEdit' => true, 'formAction' => '/captcha/verifiers/' . $v['id'],
                'verifier' => ['name' => (string)($body['name'] ?? ''), 'clientId' => $v['clientId'], 'imageUrl' => (string)($body['imageUrl'] ?? ''), 'settingsText' => (string)($body['settingsText'] ?? ''), 'allowedOriginsText' => (string)($body['allowedOrigins'] ?? '')],
                'typeOptions' => $typeOptions((string)($body['type'] ?? 'slider')), 'clients' => [['clientId' => $v['clientId'], 'name' => $vm['clientName']]], 'keyId' => $v['keyId'], 'error' => $e->getMessage(),
            ], ['status' => 400]);
        }
    });
    $app->post('/captcha/verifiers/:id/rotate', function (Context $ctx) use ($store, $loginRedirect, $renderVerifiers) {
        $body = $ctx->body(); verify_csrf($ctx, $body['_csrf'] ?? null);
        $user = $ctx->state['user'] ?? null;
        if (!$user) { $loginRedirect($ctx); return; }
        $v = $store->get('captchaVerifiers', $ctx->params['id']);
        if (!$v || ($v['ownerUserId'] ?? null) !== $user['id']) throw new HttpError(404, '验证器不存在', ['code' => 'not_found']);
        $keySecret = rotate_key_secret($store, $v);
        record_audit($store, ['type' => 'captcha.key_rotated', 'userId' => $user['id'], 'clientId' => $v['clientId'], 'ip' => $ctx->ip]);
        $renderVerifiers($ctx, ['keyId' => $v['keyId'], 'keySecret' => $keySecret, 'rotate' => true]);
    });
    $app->post('/captcha/verifiers/:id/delete', function (Context $ctx) use ($store, $loginRedirect) {
        $body = $ctx->body(); verify_csrf($ctx, $body['_csrf'] ?? null);
        $user = $ctx->state['user'] ?? null;
        if (!$user) { $loginRedirect($ctx); return; }
        $v = $store->get('captchaVerifiers', $ctx->params['id']);
        if (!$v || ($v['ownerUserId'] ?? null) !== $user['id']) throw new HttpError(404, '验证器不存在', ['code' => 'not_found']);
        $store->remove('captchaVerifiers', $v['id']);
        record_audit($store, ['type' => 'captcha.verifier_deleted', 'userId' => $user['id'], 'clientId' => $v['clientId'], 'ip' => $ctx->ip]);
        $ctx->redirect('/captcha/verifiers', 303);
    });

    /* ---------------- 公开开放 API 文档页 ---------------- */

    $app->get('/captcha-api', function (Context $ctx) use ($config) {
        $issuer = $config['app']['issuer'];
        $serverSample = "// 第三方应用后端（Node.js 原生 fetch，零依赖）\nconst ISSUER = '" . $issuer . "';\nconst keyId = 'cvk_...';\nconst keySecret = '...'; // 只保存在服务端，绝不写入前端\n\n// 1) 代理签发挑战\napp.get('/captcha/challenge', async (req, res) => {\n  const url = ISSUER + '/captcha/challenge?keyId=' + encodeURIComponent(keyId)\n    + '&keySecret=' + encodeURIComponent(keySecret) + '&clientId=你的客户端ID';\n  const upstream = await fetch(url);\n  res.status(upstream.status).json(await upstream.json());\n});\n\n// 2) 代理预校验\napp.post('/captcha/verify', async (req, res) => {\n  const upstream = await fetch(ISSUER + '/captcha/verify', {\n    method: 'POST', headers: { 'Content-Type': 'application/json' },\n    body: JSON.stringify({ keyId, keySecret, id: req.body.id, answer: req.body.answer }),\n  });\n  res.status(upstream.status).json(await upstream.json());\n});\n\n// 3) 登录/注册提交时：带 purpose:'login' 做一次性消费\nconst result = await fetch(ISSUER + '/captcha/verify', {\n  method: 'POST', headers: { 'Content-Type': 'application/json' },\n  body: JSON.stringify({ keyId, keySecret, id, answer, purpose: 'login' }),\n}).then(r => r.json());\nif (!result.ok) return res.status(400).send('安全验证未通过');";
        $browserSample = "<!-- 1. 引入组件与样式 -->\n<link rel=\"stylesheet\" href=\"" . $issuer . "/assets/captcha.css\">\n<script src=\"" . $issuer . "/assets/captcha.js\" defer></script>\n\n<!-- 2. 在表单中放入组件：data-key-id 填验证器 Key ID，不要写 keySecret -->\n<form method=\"post\" action=\"/login\">\n  <div class=\"captcha-box\" data-captcha=\"1\" data-endpoint=\"" . $issuer . "/captcha\"\n       data-key-id=\"cvk_...\" data-client-id=\"你的客户端ID\" data-state=\"idle\"></div>\n  <input type=\"hidden\" name=\"captcha_id\" id=\"captcha-id\" value=\"\">\n  <input type=\"hidden\" name=\"captcha_answer\" id=\"captcha-answer\" value=\"\">\n  <button type=\"submit\">登录</button>\n</form>\n\n<!-- 3. 在验证器编辑页把本页面 Origin 加入「允许的浏览器来源」 -->";
        render_page($ctx, 'captcha-api', [
            'title' => '验证码 API', 'issuer' => $issuer,
            'toc' => [
                ['id' => 'start', 'label' => '快速开始'], ['id' => 'endpoints', 'label' => '端点'], ['id' => 'types', 'label' => '5 种题型'],
                ['id' => 'modes', 'label' => '两种接入模式'], ['id' => 'component', 'label' => '前端组件'], ['id' => 'samples', 'label' => '代码示例'],
                ['id' => 'errors', 'label' => '错误与返回'], ['id' => 'limits', 'label' => '限制与安全'],
            ],
            'flowSteps' => [
                ['n' => '1', 'title' => '注册 / 登录 Aurora ID', 'desc' => '使用已有的 Aurora ID 账户；没有账户可在首页免费注册。'],
                ['n' => '2', 'title' => '准备一个应用（客户端）', 'desc' => '在控制台「我的应用」创建 OAuth 客户端。'],
                ['n' => '3', 'title' => '创建验证器', 'desc' => '控制台 →「验证码验证器」→ 创建验证器：选择题型（5 种）、难度、允许的浏览器来源（仅浏览器直连模式需要）。保存 keyId 与 keySecret（secret 只显示一次）。'],
                ['n' => '4', 'title' => '接入', 'desc' => '模式 A：后端持有 keySecret，代理 challenge / verify；模式 B：组件设置 data-key-id 与 data-endpoint，配置允许来源后由浏览器直连预校验。'],
                ['n' => '5', 'title' => '提交时二次校验并观察用量', 'desc' => '登录 / 注册提交时用 keySecret 调一次 purpose:"login" 的 verify 消费挑战；在验证器「用量」页查看签发、通过、失败与成功率。'],
            ],
            'endpoints' => [
                ['method' => 'GET', 'path' => '/captcha/challenge', 'desc' => '签发挑战；返回 { id, type, ... }（字段随题型不同）', 'auth' => '服务端：keyId + keySecret；浏览器直连：keyId + Origin 白名单'],
                ['method' => 'POST', 'path' => '/captcha/verify', 'desc' => '校验答案；JSON { keyId, keySecret?, id, answer, purpose? }，返回 { ok, targetX? }', 'auth' => '同上'],
                ['method' => 'OPTIONS', 'path' => '/captcha/challenge, /captcha/verify', 'desc' => 'CORS 预检：Origin 属于任意验证器白名单（或全局 CORS 白名单）时返回 204 + CORS 头', 'auth' => 'Origin 白名单'],
                ['method' => 'GET', 'path' => '/assets/captcha.js, /assets/captcha.css', 'desc' => '公开的前端组件与样式（可在任意站点引入）', 'auth' => '公开'],
            ],
            'types' => [
                ['key' => 'slider', 'name' => '滑块拼图', 'interact' => '拖动拼块到缺口', 'response' => 'mode（image / legacy）、holeImage / pieceImage、pieceY、puzzleX / puzzleY（legacy）', 'answer' => 'x 坐标（数字）'],
                ['key' => 'click', 'name' => '文字点选', 'interact' => '按提示顺序点击目标字符', 'response' => 'chars（字符 + 位置 + 颜色/字号/旋转）、sequence（目标顺序索引）、charWidth / charHeight', 'answer' => '坐标数组 [[x,y], …]（按提示顺序）'],
                ['key' => 'icon', 'name' => '图标点选', 'interact' => '按提示顺序点击目标图标', 'response' => 'icons（图标 + 位置 + 颜色/大小/旋转）、sequence、charWidth / charHeight', 'answer' => '坐标数组 [[x,y], …]（按提示顺序）'],
                ['key' => 'rotate', 'name' => '旋转验证', 'interact' => '拖动滑块把图片转正', 'response' => 'imageUrl、angle（初始旋转角度 45–315）、tolerance（默认 10 度）', 'answer' => '顺时针旋转角度（度）；angle + answer ≈ 0 (mod 360)'],
                ['key' => 'math', 'name' => '算术验证', 'interact' => '输入算式结果', 'response' => 'question（如 12 + 7）；答案只保存在服务端，不下发', 'answer' => '数字结果'],
            ],
            'modes' => [
                ['title' => '模式 A：服务端调用（推荐）', 'points' => [
                    ['strong' => '密钥不出后端', 'text' => 'keyId 与 keySecret 只保存于你的服务端；浏览器只与你的 /captcha/challenge、/captcha/verify 代理交互。'],
                    ['strong' => '完全支持所有题型', 'text' => '响应原样转发给 Aurora 的前端组件即可；组件不接触任何凭证。'],
                    ['strong' => '服务端二次校验', 'text' => '登录 / 注册提交时用 purpose:"login" 调一次 verify，确保挑战被一次性消费，防止重放与绕过。'],
                ]],
                ['title' => '模式 B：浏览器直连（免自建挑战代理）', 'points' => [
                    ['strong' => '只暴露 keyId', 'text' => '在组件上设置 data-endpoint 与 data-key-id（不带 keySecret）；浏览器会以 Origin 头请求 Aurora ID。'],
                    ['strong' => '先配置允许的来源', 'text' => '在验证器编辑页「允许的浏览器来源（Origin）」填写你的站点地址（如 https://app.example.com）。服务端据此返回 CORS 头，并在 OPTIONS 预检中放行；不在白名单的 Origin 会被拒绝。'],
                    ['strong' => '登录仍需服务端密钥', 'text' => '浏览器直连只做预校验；登录 / 注册提交时仍需你的服务端用 keySecret 调 purpose:"login" 验证（否则挑战不会被消费）。'],
                ]],
            ],
            'samples' => [
                ['id' => 'server', 'title' => '服务端接入：代理 challenge / verify 与登录二次校验', 'code' => $serverSample],
                ['id' => 'browser', 'title' => '浏览器直连：组件 + data-key-id（先配置允许的来源）', 'code' => $browserSample],
            ],
            'errors' => [
                ['name' => 'ok: false', 'desc' => '验证失败（答案错误 / 超出容差 / 挑战过期或已使用 / 已消费）；HTTP 200，响应 { ok: false }'],
                ['name' => 'invalid_key', 'desc' => '验证器凭证无效（keyId 不存在或 keySecret 错误），或浏览器直连时 Origin 不在 allowedOrigins 白名单。HTTP 400'],
                ['name' => 'disabled', 'desc' => '验证器已停用。HTTP 400'],
                ['name' => 'client_mismatch', 'desc' => '请求带了 clientId 但与验证器绑定的客户端不一致。HTTP 400'],
                ['name' => 'ip_blacklisted', 'desc' => '请求 IP 在验证器黑名单中，直接拒绝。HTTP 400'],
                ['name' => 'bypass: true', 'desc' => '请求 IP 在验证器白名单中，免验证放行（challenge 返回 { bypass: true }）'],
                ['name' => '429', 'desc' => '验证码接口按 IP 限流（默认 120 次 / 分钟），超限返回 429'],
            ],
            'security' => [
                ['strong' => 'keySecret 只放服务端', 'text' => '不要把 keySecret 写入前端 HTML / JS。浏览器直连模式只使用 keyId；如需轮换密钥，在验证器页面点击「轮换密钥」。'],
                ['strong' => '使用 HTTPS 与精确 Origin', 'text' => '允许来源只填协议 + 主机 + 端口（不要带路径）；生产环境请使用 https。'],
                ['strong' => 'IP 白名单 / 黑名单', 'text' => '验证器设置支持 whitelistIPs（命中免验证）与 blacklistIPs（直接拒绝）。'],
                ['strong' => '一次性与二次校验', 'text' => '预校验不消费挑战；登录 / 注册提交时带 purpose:"login" 才消费。重复提交同一挑战会失败。'],
                ['strong' => 'CSP 与 connect-src', 'text' => '浏览器直连会向 Aurora ID 发起跨域 fetch；如果你的站点启用了 Content-Security-Policy，请在 connect-src 中加入 ' . $issuer . '。'],
            ],
        ]);
    });
}
