<?php
declare(strict_types=1);

function register_docs_routes(App $app, array $deps): void {
    $config = $deps['config']; $store = $deps['store'];

    $app->get('/docs', function (Context $ctx) use ($config) {
        if (empty($ctx->state['user'])) { $ctx->redirect('/login?continue=' . rawurlencode('/docs'), 302); return; }
        $issuer = $config['app']['issuer'];
        $samples = [
            ['id' => 'pkce', 'title' => '1. 生成 PKCE 与一次性参数', 'desc' => '授权请求发起前生成；code_verifier 必须由服务端保存，state 与 nonce 也要绑定到当前浏览器会话。', 'code' => "const crypto = require('node:crypto');\nconst b64url = (buf) => buf.toString('base64url');\nconst codeVerifier = b64url(crypto.randomBytes(32));\nconst codeChallenge = b64url(crypto.createHash('sha256').update(codeVerifier, 'ascii').digest());\nconst state = b64url(crypto.randomBytes(24));\nconst nonce = b64url(crypto.randomBytes(16));\n// 将 state / nonce / codeVerifier 存入服务端会话"],
            ['id' => 'authorize', 'title' => '2. 构造授权 URL 并跳转', 'desc' => '把浏览器 302 到授权端点。redirect_uri 必须与控制台登记的值完全一致。', 'code' => "const url = new URL('" . $issuer . "/oauth2/auth');\nurl.searchParams.set('response_type', 'code');\nurl.searchParams.set('client_id', 'your-client-id');\nurl.searchParams.set('redirect_uri', 'https://your-app.example/callback');\nurl.searchParams.set('scope', 'openid email profile');\nurl.searchParams.set('state', state);\nurl.searchParams.set('nonce', nonce);\nurl.searchParams.set('code_challenge', codeChallenge);\nurl.searchParams.set('code_challenge_method', 'S256');\nres.redirect(url.toString());"],
            ['id' => 'token', 'title' => '3. 回调后用 code 换取令牌', 'desc' => 'code 一次性、5 分钟有效；携带 code_verifier 与客户端认证信息。', 'code' => "const token = await fetch('" . $issuer . "/oauth2/token', {\n  method: 'POST',\n  headers: { 'Content-Type': 'application/x-www-form-urlencoded', Authorization: 'Basic ' + Buffer.from(clientId + ':' + clientSecret).toString('base64') },\n  body: new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri, code_verifier: codeVerifier }),\n}).then(r => r.json());"],
            ['id' => 'userinfo', 'title' => '4. 校验 ID Token 并获取用户资料', 'desc' => '拉取 JWKS 验签 ID Token（RS256），再调用 userinfo 或直接读取 ID Token 声明。', 'code' => "const jwks = await fetch('" . $issuer . "/oauth2/jwks').then(r => r.json());\n// 用 jwks 中 kid 对应的公钥验证 RS256 签名，并校验 iss / aud / exp / nonce\nconst userinfo = await fetch('" . $issuer . "/oauth2/userinfo', { headers: { Authorization: 'Bearer ' + token.access_token } }).then(r => r.json());"],
        ];
        render_page($ctx, 'docs', [
            'title' => '开发者文档', 'issuer' => $issuer, 'repoUrl' => $config['app']['repo_url'], 'samples' => $samples,
            'toc' => [
                ['id' => 'flow', 'label' => '接入流程'], ['id' => 'endpoints', 'label' => '端点详解'], ['id' => 'examples', 'label' => '代码示例'],
                ['id' => 'tokens', 'label' => '令牌与声明'], ['id' => 'captcha', 'label' => '验证码服务'], ['id' => 'errors', 'label' => '错误码'], ['id' => 'pitfalls', 'label' => '常见坑'],
            ],
            'flowSteps' => [
                ['n' => '1', 'title' => '注册应用', 'desc' => '在「我的应用」创建客户端，登记回调地址与退出后跳转地址，拿到 client_id 与 client_secret。'],
                ['n' => '2', 'title' => '生成 PKCE', 'desc' => '服务端生成 code_verifier / state / nonce，保存到当前会话。'],
                ['n' => '3', 'title' => '跳转授权', 'desc' => '浏览器 302 到 /oauth2/auth；未登录先登录，首次授权显示同意页。'],
                ['n' => '4', 'title' => '接收回调', 'desc' => '校验 state 与 error，取出一次性授权码。'],
                ['n' => '5', 'title' => '换取令牌', 'desc' => '服务端 POST /oauth2/token，用 code + code_verifier + 客户端认证换取令牌。'],
                ['n' => '6', 'title' => '验证并建立会话', 'desc' => '验签 ID Token，调用 userinfo，合并用户资料，RP 建立自己的会话。'],
            ],
            'endpointGroups' => [
                ['title' => '授权端点', 'method' => 'GET', 'path' => '/oauth2/auth', 'desc' => '发起授权码流程。支持 response_type=code，仅 S256 PKCE。', 'params' => [
                    ['name' => 'response_type', 'required' => '是', 'desc' => '固定为 code'],
                    ['name' => 'client_id', 'required' => '是', 'desc' => '应用的 Client ID'],
                    ['name' => 'redirect_uri', 'required' => '是', 'desc' => '必须与控制台登记值完全一致'],
                    ['name' => 'scope', 'required' => null, 'desc' => '空格分隔；默认 openid email profile'],
                    ['name' => 'state', 'required' => '是', 'desc' => '一次性随机值，原样回传，防 CSRF'],
                    ['name' => 'nonce', 'required' => '是', 'desc' => '随机值，写入 ID Token，防重放'],
                    ['name' => 'code_challenge', 'required' => '是', 'desc' => 'S256(code_verifier)'],
                    ['name' => 'code_challenge_method', 'required' => '是', 'desc' => '固定 S256'],
                    ['name' => 'prompt', 'required' => null, 'desc' => 'none / login / consent / select_account'],
                    ['name' => 'login_hint', 'required' => null, 'desc' => '预填登录邮箱'],
                ]],
                ['title' => '令牌端点', 'method' => 'POST', 'path' => '/oauth2/token', 'desc' => 'Content-Type 必须为 application/x-www-form-urlencoded；客户端认证支持 client_secret_basic / client_secret_post。', 'params' => [
                    ['name' => 'grant_type', 'required' => '是', 'desc' => 'authorization_code、refresh_token 或 client_credentials'],
                    ['name' => 'code', 'required' => '授权码模式', 'desc' => '一次性授权码，5 分钟有效'],
                    ['name' => 'redirect_uri', 'required' => '授权码模式', 'desc' => '必须与授权请求一致'],
                    ['name' => 'code_verifier', 'required' => '授权码模式', 'desc' => '原始 PKCE verifier'],
                    ['name' => 'refresh_token', 'required' => '刷新模式', 'desc' => '有效的刷新令牌'],
                    ['name' => 'scope', 'required' => null, 'desc' => '刷新时可缩小 scope，不能扩大'],
                ]],
                ['title' => 'UserInfo 端点', 'method' => 'GET / POST', 'path' => '/oauth2/userinfo', 'desc' => 'Bearer access_token 获取用户声明。', 'params' => []],
                ['title' => '令牌自省', 'method' => 'POST', 'path' => '/oauth2/introspect', 'desc' => 'RFC 7662：查询 access_token / refresh_token 是否有效。', 'params' => [['name' => 'token', 'required' => '是', 'desc' => '要查询的令牌']]],
                ['title' => '令牌撤销', 'method' => 'POST', 'path' => '/oauth2/revoke', 'desc' => 'RFC 7009：撤销 refresh_token（整个授权家族）或 access_token。', 'params' => [['name' => 'token', 'required' => '是', 'desc' => '要撤销的令牌']]],
                ['title' => '动态注册', 'method' => 'POST', 'path' => '/oauth2/register', 'desc' => 'RFC 7591：以 JSON 注册客户端；之后可在 /apps/claim 认领。', 'params' => [['name' => 'redirect_uris', 'required' => '是', 'desc' => '回调地址数组']]],
                ['title' => '登出', 'method' => 'GET / POST', 'path' => '/logout', 'desc' => 'OIDC RP-Initiated Logout。GET 支持 id_token_hint、post_logout_redirect_uri、state。', 'params' => []],
            ],
            'tokenFields' => [
                ['name' => 'access_token', 'desc' => 'RS256 签名的访问令牌（JWT）'], ['name' => 'token_type', 'desc' => '固定 Bearer'], ['name' => 'expires_in', 'desc' => '访问令牌有效期（秒）'],
                ['name' => 'scope', 'desc' => '实际授予的 scope'], ['name' => 'id_token', 'desc' => 'OpenID Connect ID Token（RS256）'], ['name' => 'refresh_token', 'desc' => '包含 offline_access 时签发'],
            ],
            'claims' => [
                ['name' => 'sub', 'desc' => '用户唯一标识'], ['name' => 'iss', 'desc' => '签发者（Issuer）'], ['name' => 'aud', 'desc' => '客户端 ID'], ['name' => 'exp / iat / auth_time', 'desc' => '过期 / 签发 / 认证时间'],
                ['name' => 'nonce', 'desc' => '授权请求中的 nonce'], ['name' => 'amr / acr', 'desc' => '认证方法与上下文（pwd / otp）'], ['name' => 'email / email_verified', 'desc' => '需 email scope'], ['name' => 'name / picture', 'desc' => '需 profile scope'],
            ],
            'scopes' => SCOPE_DEFINITIONS,
            'prompts' => [
                ['name' => 'none', 'desc' => '不显示交互；未登录返回 login_required，未同意返回 consent_required'],
                ['name' => 'login', 'desc' => '强制重新输入账号密码'], ['name' => 'consent', 'desc' => '强制显示同意页'], ['name' => 'select_account', 'desc' => '切换账户'],
            ],
            'captchaFlowSteps' => [
                ['n' => '1', 'title' => '创建验证器', 'desc' => '在控制台「验证码验证器」创建验证器并绑定一个客户端；保存 keyId 与 keySecret（secret 只显示一次）。'],
                ['n' => '2', 'title' => '获取挑战', 'desc' => '服务端调用 GET /captcha/challenge，按题型返回参数，交给前端组件（不要暴露 keySecret）。'],
                ['n' => '3', 'title' => '用户完成验证', 'desc' => '按题型交互，前端把 id 与 answer 提交到 POST /captcha/verify 做预校验；成功后才返回 targetX。'],
                ['n' => '4', 'title' => '登录时二次校验', 'desc' => '表单提交时服务端再次调用 POST /captcha/verify 并带 purpose:"login" 一次性消费挑战。'],
                ['n' => '5', 'title' => '查看用量', 'desc' => '在验证器的「用量」页查看通过率、7 天趋势与最近记录。'],
            ],
            'captchaEndpoints' => [
                ['method' => 'GET', 'path' => '/captcha/challenge', 'desc' => '签发挑战：keyId、keySecret、clientId 作为查询参数；返回 id、type（slider / click / icon / rotate / math）与对应题型参数', 'auth' => '验证器 keyId + keySecret'],
                ['method' => 'POST', 'path' => '/captcha/verify', 'desc' => '校验答案：JSON { keyId, keySecret, id, answer, purpose? }；返回 { ok, targetX? }', 'auth' => '验证器 keyId + keySecret'],
            ],
            'captchaSample' => "const ISSUER = '" . $issuer . "';\nconst keyId = 'cvk_...';\nconst keySecret = '...';\n// 服务端代理：GET /captcha/challenge 转发到 ISSUER + '/captcha/challenge'（带 keyId/keySecret/clientId），并把响应交给前端组件；\n// 登录提交时带 purpose: 'login' 调 ISSUER + '/captcha/verify' 做一次性校验。",
            'captchaErrors' => [
                ['name' => 'invalid_key', 'desc' => '验证器凭证无效（HTTP 400）'], ['name' => 'disabled', 'desc' => '验证器已停用'], ['name' => 'client_mismatch', 'desc' => '验证器绑定的客户端不匹配'],
                ['name' => 'ip_blacklisted', 'desc' => 'IP 在黑名单中，直接拒绝'], ['name' => 'bypass', 'desc' => 'IP 在白名单中，返回 { bypass: true } 免验证'],
                ['name' => 'ok: false', 'desc' => 'verify 失败（答案错误 / 超出容差 / 挑战过期或已使用）'], ['name' => 'targetX', 'desc' => '仅 verify 成功时返回的滑块缺口 X 坐标'],
            ],
            'errorCodes' => [
                ['name' => 'invalid_request', 'desc' => '缺少或重复参数、参数格式错误', 'where' => '授权 / 令牌端点'],
                ['name' => 'invalid_client', 'desc' => '客户端认证失败', 'where' => '令牌 / 自省 / 撤销端点'],
                ['name' => 'invalid_grant', 'desc' => '授权码或刷新令牌无效、过期或已使用', 'where' => '令牌端点'],
                ['name' => 'invalid_scope', 'desc' => 'scope 为空或超出应用允许范围', 'where' => '授权 / 令牌端点'],
                ['name' => 'unsupported_response_type', 'desc' => 'response_type 不是 code', 'where' => '授权端点'],
                ['name' => 'unsupported_grant_type', 'desc' => '不支持的 grant_type', 'where' => '令牌端点'],
                ['name' => 'access_denied', 'desc' => '用户在同意页拒绝授权', 'where' => '授权回调'],
                ['name' => 'login_required / consent_required / interaction_required', 'desc' => 'prompt=none 时无法静默完成', 'where' => '授权回调'],
                ['name' => 'unmet_authentication_requirements', 'desc' => '当前会话不满足 acr_values 要求（如要求 MFA）', 'where' => '授权回调'],
            ],
            'pitfalls' => [
                ['title' => 'redirect_uri 必须逐字匹配', 'desc' => '包括协议、主机、端口、路径与末尾斜杠；不要带 # 片段。'],
                ['title' => '授权码一次性、5 分钟过期', 'desc' => '换取令牌后授权码立即失效；重复使用返回 invalid_grant。公共客户端必须使用 PKCE。'],
                ['title' => 'refresh_token 轮换与重放检测', 'desc' => '每次刷新都会签发新的 refresh_token；已轮换的旧令牌再次使用会撤销整个授权家族。'],
                ['title' => 'ID Token 验签', 'desc' => '从 /oauth2/jwks 获取公钥，按 kid 选择，校验 RS256 签名与 iss / aud / exp / nonce。'],
                ['title' => 'keySecret 不要进前端', 'desc' => '验证码 keySecret 只保存在服务端；浏览器直连模式只使用 keyId 并配置允许的 Origin。'],
            ],
        ]);
    });
}

function register_misc_routes(App $app, array $deps): void {
    $config = $deps['config']; $store = $deps['store'];
    $startedAt = time();

    $app->get('/metrics', function (Context $ctx) use ($config, $store, $startedAt) {
        $token = (string)($config['security']['metrics_token'] ?? '');
        if ($token !== '') {
            $header = (string)($ctx->header('authorization') ?? '');
            $bearer = str_starts_with(strtolower($header), 'bearer ') ? trim(substr($header, 7)) : '';
            $provided = $bearer !== '' ? $bearer : (string)($ctx->query('token') ?? '');
            if (!timing_safe_equal($provided, $token)) { $ctx->set('WWW-Authenticate', 'Bearer'); $ctx->text('Unauthorized', 401); return; }
        }
        $now = time();
        $users = $store->all('users'); $clients = $store->all('clients'); $sessions = $store->all('sessions'); $audits = $store->all('auditLogs'); $usages = $store->all('captchaUsages');
        $lines = [];
        $metric = function (string $name, string $help, string $type, array $samples) use (&$lines) {
            $lines[] = '# HELP ' . $name . ' ' . $help; $lines[] = '# TYPE ' . $name . ' ' . $type; foreach ($samples as $s) $lines[] = $s;
        };
        $metric('aurora_uptime_seconds', 'Process uptime in seconds', 'gauge', ['aurora_uptime_seconds ' . ($now - $startedAt)]);
        $metric('aurora_users_total', 'Total number of users', 'gauge', ['aurora_users_total ' . count($users)]);
        $metric('aurora_users_disabled_total', 'Number of disabled users', 'gauge', ['aurora_users_disabled_total ' . count(array_filter($users, fn($u) => !empty($u['disabled'])))]);
        $metric('aurora_mfa_users_total', 'Number of users with MFA enabled', 'gauge', ['aurora_mfa_users_total ' . count(array_filter($users, fn($u) => !empty($u['mfa']['enabled'])))]);
        $metric('aurora_clients_total', 'Total number of OAuth clients', 'gauge', ['aurora_clients_total ' . count($clients)]);
        $metric('aurora_sessions_active', 'Active login sessions', 'gauge', ['aurora_sessions_active ' . count(array_filter($sessions, fn($s) => strtotime((string)$s['expiresAt']) > $now))]);
        $auditCounts = [];
        foreach ($audits as $a) $auditCounts[$a['type']] = ($auditCounts[$a['type']] ?? 0) + 1;
        $samples = $auditCounts ? array_map(fn($t, $c) => 'aurora_audit_events_total{type="' . $t . '"} ' . $c, array_keys($auditCounts), array_values($auditCounts)) : ['aurora_audit_events_total{type="none"} 0'];
        $metric('aurora_audit_events_total', 'Audit events by type', 'counter', $samples);
        $usageCounts = [];
        foreach ($usages as $u) $usageCounts[$u['type']] = ($usageCounts[$u['type']] ?? 0) + 1;
        $samples = $usageCounts ? array_map(fn($t, $c) => 'aurora_captcha_usage_total{type="' . $t . '"} ' . $c, array_keys($usageCounts), array_values($usageCounts)) : ['aurora_captcha_usage_total{type="none"} 0'];
        $metric('aurora_captcha_usage_total', 'Captcha usage by type (issue/pass/fail/bypass)', 'counter', $samples);
        $ctx->set('Content-Type', 'text/plain; version=0.0.4; charset=utf-8');
        $ctx->text(implode("\n", $lines) . "\n", 200);
    });

    $app->get('/openapi.json', function (Context $ctx) use ($config) {
        $issuer = $config['app']['issuer'];
        $doc = [
            'openapi' => '3.0.3', 'info' => ['title' => 'Aurora ID (PHP + MySQL)', 'version' => '1.15.0'],
            'servers' => [['url' => $issuer]],
            'paths' => [
                '/.well-known/openid-configuration' => ['get' => ['summary' => 'OIDC 发现文档', 'responses' => ['200' => ['description' => 'ok']]]],
                '/oauth2/jwks' => ['get' => ['summary' => '公钥集合', 'responses' => ['200' => ['description' => 'ok']]]],
                '/oauth2/auth' => ['get' => ['summary' => '授权端点（授权码 + PKCE）', 'responses' => ['302' => ['description' => 'redirect']]]],
                '/oauth2/token' => ['post' => ['summary' => '令牌端点（authorization_code / refresh_token / client_credentials）', 'responses' => ['200' => ['description' => 'tokens']]]],
                '/oauth2/userinfo' => ['get' => ['summary' => '用户信息（Bearer）', 'responses' => ['200' => ['description' => 'claims']]]],
                '/oauth2/introspect' => ['post' => ['summary' => '令牌自省（RFC 7662）', 'responses' => ['200' => ['description' => 'active']]]],
                '/oauth2/revoke' => ['post' => ['summary' => '令牌撤销（RFC 7009）', 'responses' => ['200' => ['description' => 'ok']]]],
                '/oauth2/register' => ['post' => ['summary' => '动态客户端注册（RFC 7591）', 'responses' => ['201' => ['description' => 'created']]]],
                '/captcha/challenge' => [
                    'get' => ['summary' => '签发验证码挑战（slider / click / icon / rotate / math）', 'responses' => ['200' => ['description' => 'challenge'], '400' => ['description' => 'invalid_key / disabled / client_mismatch / ip_blacklisted'], '429' => ['description' => 'rate limited']]],
                    'options' => ['summary' => 'CORS 预检', 'responses' => ['204' => ['description' => 'ok']]],
                ],
                '/captcha/verify' => [
                    'post' => ['summary' => '校验验证码答案', 'responses' => ['200' => ['description' => '{ ok, targetX? }']]],
                    'options' => ['summary' => 'CORS 预检', 'responses' => ['204' => ['description' => 'ok']]],
                ],
                '/healthz' => ['get' => ['summary' => '健康检查', 'responses' => ['200' => ['description' => 'ok']]]],
            ],
        ];
        $ctx->set('Cache-Control', 'no-store');
        $ctx->json($doc, 200);
    });
}
