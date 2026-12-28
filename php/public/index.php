<?php
declare(strict_types=1);

// PHP 内置服务器：静态资源直接由内置服务器返回
if (PHP_SAPI === 'cli-server') {
    $uriPath = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH);
    $file = __DIR__ . $uriPath;
    if ($uriPath !== '/' && is_file($file)) return false;
}

require_once dirname(__DIR__) . '/src/bootstrap.php';
require_once dirname(__DIR__) . '/src/QR.php';

$config = aurora_config();
$pdo = Store::connect($config['db']);
$store = new Store($pdo);

$keyring = new KeyRing($config['paths']['data']);
$keys = $keyring->currentSigningKey();
$secretBox = new SecretBox(load_or_create_mfa_key($config['paths']['data'], $config['security']['mfa_key']));
$engine = new TemplateEngine($config['paths']['views']);
$deps = ['config' => $config, 'store' => $store, 'keys' => $keys, 'keyring' => $keyring, 'secretBox' => $secretBox, 'engine' => $engine, 'server' => $_SERVER];

$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$requestUri = $_SERVER['REQUEST_URI'] ?? '/';
$queryString = (string)($_SERVER['QUERY_STRING'] ?? '');
parse_str($queryString, $query);
$cookies = $_COOKIE;
$rawBody = file_get_contents('php://input') ?: '';
$ctx = new Context($method, $requestUri, $query, $queryString, $cookies, $rawBody, $config, $deps, $engine);
// 解析请求体（JSON 或 urlencoded）
$contentType = strtolower((string)($ctx->header('content-type') ?? ''));
if ($rawBody !== '' && in_array($method, ['POST', 'PUT', 'PATCH'], true)) {
    if (str_starts_with($contentType, 'application/json')) {
        $decoded = json_decode($rawBody, true);
        $ctx->body = is_array($decoded) ? $decoded : [];
    } elseif ($contentType === '' || str_starts_with($contentType, 'application/x-www-form-urlencoded')) {
        $ctx->body = $_POST ?: [];
        if (!$ctx->body) parse_str($rawBody, $ctx->body);
    } else {
        $ctx->body = $_POST ?: [];
    }
}

$app = new App();

// 全局 CORS（可选白名单）
$app->use(function (Context $ctx, callable $next) use ($config) {
    $origin = (string)($ctx->header('origin') ?? '');
    if ($origin !== '' && in_array($origin, (array)($config['security']['cors_origins'] ?? []), true)) {
        $ctx->set('Access-Control-Allow-Origin', $origin);
        $ctx->set('Vary', 'Origin');
        $ctx->set('Access-Control-Allow-Credentials', 'true');
        $ctx->set('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
        $ctx->set('Access-Control-Allow-Headers', 'Authorization, Content-Type');
        if ($ctx->method === 'OPTIONS') { $ctx->emptyResponse(204); return; }
    }
    $next();
});

// 会话解析、强制 MFA、CSRF、公共模板变量
$app->use(function (Context $ctx, callable $next) use ($config, $store) {
    $sid = $ctx->cookie(SESSION_COOKIE);
    if ($sid) {
        $session = find_session($store, $sid);
        if ($session && !empty($session['uaHash']) && ($config['security']['session_bind_ua'] ?? true) !== false) {
            if (session_ua_hash($ctx->header('user-agent')) !== $session['uaHash']) {
                destroy_session($store, $sid);
                $session = null;
            }
        }
        if ($session) {
            $user = $store->get('users', $session['userId']);
            if ($user && empty($user['disabled'])) {
                $ctx->state['session'] = $session;
                $ctx->state['sessionId'] = $sid;
                $ctx->state['user'] = $user;
            } else {
                destroy_session($store, $sid);
                clear_session_cookie($ctx, $config);
            }
        } else {
            clear_session_cookie($ctx, $config);
        }
    }

    $user = $ctx->state['user'] ?? null;
    if ($user && empty($user['mfa']['enabled'])) {
        $settings = get_settings($store);
        if (!empty($settings['requireMfa'])) {
            $allowed = $ctx->path === '/account/mfa' || str_starts_with($ctx->path, '/account/mfa/') || $ctx->path === '/logout' || $ctx->path === '/lang'
                || $ctx->path === '/login' || str_starts_with($ctx->path, '/login/') || $ctx->path === '/favicon.ico' || str_starts_with($ctx->path, '/assets/');
            if (!$allowed) { $ctx->redirect('/account/mfa?force=1', 302); return; }
        }
    }

    $csrfToken = ensure_csrf_token($ctx, $config);
    $adminTheme = $ctx->cookie('aurora_admin_theme') === 'vivid' ? 'vivid' : 'classic';
    $lang = normalize_locale($ctx->cookie('aurora_lang'));
    $t = i18n_dictionary($lang);
    $ctx->locals = [
        'brand' => $config['app']['name'], 'issuer' => $config['app']['issuer'], 'csrfToken' => $csrfToken,
        'lang' => $lang, 'langIsEn' => $lang === 'en', 'langIsZh' => $lang !== 'en', 't' => $t,
        'adminTheme' => $adminTheme, 'adminThemeIsVivid' => $adminTheme === 'vivid', 'adminThemeIsClassic' => $adminTheme !== 'vivid',
        'user' => current_user_view($user), 'currentPath' => $ctx->path, 'year' => (int)date('Y'),
        'author' => $config['app']['author'], 'repoUrl' => $config['app']['repo_url'],
    ];
    $next();
});

$app->errorHandler = function (Context $ctx, Throwable $e) use ($config) {
    $status = $e instanceof HttpError ? $e->status : 500;
    $message = $e instanceof HttpError ? $e->getMessage() : (($config['app']['debug'] ?? false) ? $e->getMessage() : '服务器内部错误');
    $code = $e instanceof HttpError ? $e->errorCode : 'server_error';
    if (($e instanceof HttpError) && !empty($e->headers)) foreach ($e->headers as $k => $v) $ctx->set($k, $v);
    $wantsJson = str_starts_with($ctx->path, '/api/') || str_starts_with($ctx->path, '/oauth2/') || str_starts_with($ctx->path, '/.well-known/') || $ctx->path === '/healthz' || $ctx->path === '/captcha/verify' || $ctx->path === '/captcha/challenge';
    $accept = (string)($ctx->header('accept') ?? '');
    if (!$wantsJson && str_contains($accept, 'application/json') && !str_contains($accept, 'text/html')) $wantsJson = true;
    if ($ctx->path === '/oauth2/token' || $ctx->path === '/oauth2/introspect' || $ctx->path === '/oauth2/revoke') {
        $ctx->json(['error' => $code === 'csrf_failed' ? 'invalid_request' : $code, 'error_description' => $message], $status === 500 ? 500 : $status);
        return;
    }
    if ($wantsJson) { $ctx->json(['error' => $code, 'error_description' => $message], $status); return; }
    try {
        $ctx->locals['user'] = current_user_view($ctx->state['user'] ?? null);
        render_page($ctx, 'error', ['title' => $status === 404 ? '页面不存在' : '请求未能完成', 'status' => $status, 'message' => $message, 'code' => $code], ['status' => $status]);
    } catch (Throwable $inner) {
        $ctx->html('<h1>Error ' . $status . '</h1><p>' . htmlspecialchars($message, ENT_QUOTES, 'UTF-8') . '</p>', $status);
    }
};

require_once dirname(__DIR__) . '/src/routes/pages.php';
require_once dirname(__DIR__) . '/src/routes/apps.php';
require_once dirname(__DIR__) . '/src/routes/oauth.php';
require_once dirname(__DIR__) . '/src/routes/captcha.php';
require_once dirname(__DIR__) . '/src/routes/admin.php';
require_once dirname(__DIR__) . '/src/routes/misc.php';

register_page_routes($app, $deps);
register_apps_routes($app, $deps);
register_oauth_routes($app, $deps);
register_captcha_routes($app, $deps);
register_admin_routes($app, $deps);
register_docs_routes($app, $deps);
register_misc_routes($app, $deps);

$app->handle($ctx);
$ctx->send();
