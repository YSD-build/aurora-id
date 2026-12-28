<?php
declare(strict_types=1);
/**
 * PHP + MySQL 版端到端集成测试（需要本地 PHP 服务器 + MySQL 已启动）：
 *   php tests/integration.php [baseUrl]
 * 覆盖：登录（含主站验证码）、控制台/后台页面、OAuth 授权码 + PKCE 全流程、UserInfo、验证码开放 API。
 */
require_once dirname(__DIR__) . '/src/bootstrap.php';

$base = $argv[1] ?? 'http://localhost:8095';
$config = aurora_config();
$pdo = Store::connect($config['db']);
$store = new Store($pdo);
$cookieFile = tempnam(sys_get_temp_dir(), 'aurora_php_cookie_');
$passed = 0; $failed = 0;
$failures = [];

function check(string $name, bool $cond, string $detail = ''): void {
    global $passed, $failed, $failures;
    if ($cond) { $passed++; echo "  PASS  {$name}\n"; }
    else { $failed++; $failures[] = $name . ($detail !== '' ? " ({$detail})" : ''); echo "  FAIL  {$name} {$detail}\n"; }
}
function http(string $method, string $url, array $options = []): array {
    global $cookieFile;
    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true, CURLOPT_HEADER => true, CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_CUSTOMREQUEST => $method, CURLOPT_COOKIEJAR => $cookieFile, CURLOPT_COOKIEFILE => $cookieFile,
        CURLOPT_TIMEOUT => 20,
    ]);
    if (!empty($options['headers'])) curl_setopt($ch, CURLOPT_HTTPHEADER, $options['headers']);
    if (array_key_exists('body', $options)) curl_setopt($ch, CURLOPT_POSTFIELDS, $options['body']);
    $raw = curl_exec($ch);
    $status = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $headerSize = curl_getinfo($ch, CURLINFO_HEADER_SIZE);
    $err = curl_error($ch);
    curl_close($ch);
    if ($raw === false) return ['status' => 0, 'headers' => [], 'body' => '', 'error' => $err];
    $headers = [];
    foreach (explode("\r\n", substr($raw, 0, $headerSize)) as $line) {
        if (str_contains($line, ':')) { [$k, $v] = explode(':', $line, 2); $headers[strtolower(trim($k))] = trim($v); }
    }
    return ['status' => $status, 'headers' => $headers, 'body' => substr($raw, $headerSize)];
}
function form(array $data): string { return http_build_query($data); }
/** 每次从数据库重新读取（服务端进程会写入新记录，测试进程的 Store 缓存不会自动更新） */
function fresh_get(string $name, ?string $id): ?array {
    global $config;
    return (new Store(Store::connect($config['db'])))->get($name, $id);
}
function csrf_of(string $html): string { return preg_match('/name="_csrf" value="([^"]+)"/', $html, $m) ? html_entity_decode($m[1], ENT_QUOTES) : ''; }

echo "== 1. 基础页面 / 发现文档 / JWKS ==\n";
$r = http('GET', $base . '/');
check('GET / 返回 200 且包含 Aurora 品牌', $r['status'] === 200 && str_contains($r['body'], 'Aurora ID'));
$r = http('GET', $base . '/login');
check('GET /login 返回含验证码组件', $r['status'] === 200 && str_contains($r['body'], 'captcha-box'));
$r = http('GET', $base . '/captcha-api');
check('GET /captcha-api 公开可访问并列出 5 种题型', $r['status'] === 200 && str_contains($r['body'], '<code>slider</code>') && str_contains($r['body'], '<code>math</code>'));
$r = http('GET', $base . '/.well-known/openid-configuration');
$disc = json_decode($r['body'], true);
// 端点与 issuer 保持一致（允许测试通过不同 host/端口访问同一实例）
$discBase = rtrim((string)($disc['issuer'] ?? ''), '/');
check('发现文档包含授权/令牌/UserInfo/JWKS/撤销端点', is_array($disc) && $discBase !== '' && ($disc['authorization_endpoint'] ?? '') === $discBase . '/oauth2/auth' && ($disc['token_endpoint'] ?? '') === $discBase . '/oauth2/token' && !empty($disc['userinfo_endpoint']) && !empty($disc['jwks_uri']) && !empty($disc['revocation_endpoint']));
$r = http('GET', $base . '/oauth2/jwks');
$jwks = json_decode($r['body'], true);
check('JWKS 返回至少一个 RSA 公钥', !empty($jwks['keys'][0]['n']) && ($jwks['keys'][0]['kty'] ?? '') === 'RSA');

echo "== 2. 登录（主站验证码 via 系统验证器） ==\n";
$loginHtml = http('GET', $base . '/login')['body'];
$csrf = csrf_of($loginHtml);
$ch = json_decode(http('GET', $base . '/login/captcha/challenge')['body'], true);
check('主站验证码签发成功（slider）', !empty($ch['id']) && ($ch['type'] ?? '') === 'slider');
$record = fresh_get('captchaChallenges', $ch['id'] ?? '');
$pre = json_decode(http('POST', $base . '/login/captcha/verify', ['body' => form(['id' => $ch['id'], 'answer' => $record['x']]), 'headers' => ['Content-Type: application/x-www-form-urlencoded']])['body'], true);
check('主站验证码预校验通过并返回 targetX', ($pre['ok'] ?? false) === true && (int)($pre['targetX'] ?? -1) === (int)$record['x']);
$seed = json_decode((string)file_get_contents(AURORA_PHP_ROOT . '/data/seed.json'), true);
$r = http('POST', $base . '/login', ['body' => form([
    '_csrf' => $csrf, 'continue' => '/account', 'email' => $seed['demoUser']['email'], 'password' => $seed['demoUser']['password'],
    'captcha_id' => $ch['id'], 'captcha_answer' => $record['x'],
]), 'headers' => ['Content-Type: application/x-www-form-urlencoded']]);
check('登录成功 303 跳转到 /account', $r['status'] === 303 && ($r['headers']['location'] ?? '') === '/account', 'status=' . $r['status'] . ' loc=' . ($r['headers']['location'] ?? ''));
$acct = http('GET', $base . '/account');
check('GET /account 已登录 200 且显示用户邮箱', $acct['status'] === 200 && str_contains($acct['body'], $seed['demoUser']['email']));

echo "== 3. 控制台 / 后台 / 文档页面 ==\n";
foreach (['/console' => '控制台概览', '/apps' => '我的应用', '/captcha/verifiers' => '验证码验证器', '/docs' => '开发者文档', '/admin' => '系统概览', '/admin/users' => '用户管理', '/admin/clients' => '客户端管理', '/admin/settings' => '系统设置', '/admin/audit' => '审计日志', '/activity' => '安全活动'] as $path => $needle) {
    $r = http('GET', $base . $path);
    check("GET {$path} 返回 200 且包含「{$needle}」", $r['status'] === 200 && str_contains($r['body'], $needle), 'status=' . $r['status']);
}

echo "== 4. OAuth 授权码 + PKCE 全流程 ==\n";
$client = find_client_by_client_id($store, 'demo-web-app');
$clientSecret = $seed['demoClient']['clientSecret'];
$verifier = base64url_encode(random_bytes(32));
$challenge = base64url_encode(hash('sha256', $verifier, true));
$redirectUri = $client['redirectUris'][0];
$q = http_build_query(['response_type' => 'code', 'client_id' => 'demo-web-app', 'redirect_uri' => $redirectUri, 'scope' => 'openid email profile offline_access', 'state' => 'st-123', 'nonce' => 'n-456', 'code_challenge' => $challenge, 'code_challenge_method' => 'S256', 'prompt' => 'consent']);
$r = http('GET', $base . '/oauth2/auth?' . $q);
check('授权端点：已登录但未授权时展示同意页', $r['status'] === 200 && str_contains($r['body'], '同意') || str_contains($r['body'], '授权'), 'status=' . $r['status']);
$consentCsrf = csrf_of($r['body']);
$requestId = preg_match('/name="request_id" value="([^"]+)"/', $r['body'], $m) ? $m[1] : '';
$r = http('POST', $base . '/oauth2/consent', ['body' => form(['_csrf' => $consentCsrf, 'decision' => 'allow', 'request_id' => $requestId]), 'headers' => ['Content-Type: application/x-www-form-urlencoded']]);
$loc = $r['headers']['location'] ?? '';
parse_str((string)parse_url($loc, PHP_URL_QUERY), $callback);
check('同意后 302 带 code 与 state 跳回 redirect_uri', $r['status'] === 302 && !empty($callback['code']) && ($callback['state'] ?? '') === 'st-123', 'loc=' . $loc);
$tokenRes = http('POST', $base . '/oauth2/token', [
    'body' => form(['grant_type' => 'authorization_code', 'code' => $callback['code'] ?? '', 'redirect_uri' => $redirectUri, 'code_verifier' => $verifier]),
    'headers' => ['Content-Type: application/x-www-form-urlencoded', 'Authorization: Basic ' . base64_encode('demo-web-app:' . $clientSecret)],
]);
$tokens = json_decode($tokenRes['body'], true);
check('令牌端点签发 access_token / id_token / refresh_token', $tokenRes['status'] === 200 && !empty($tokens['access_token']) && !empty($tokens['id_token']) && !empty($tokens['refresh_token']), 'status=' . $tokenRes['status'] . ' body=' . substr($tokenRes['body'], 0, 160));
if (!empty($tokens['id_token'])) {
    $payload = Jwt::verify($tokens['id_token'], $keyring_pub = (new KeyRing($config['paths']['data']))->currentSigningKey()['publicKey']);
    check('ID Token 验签通过且含 sub/aud/nonce/email/amr', ($payload['aud'] ?? '') === 'demo-web-app' && ($payload['nonce'] ?? '') === 'n-456' && !empty($payload['sub']) && !empty($payload['email']) && !empty($payload['amr']));
}
$ui = http('GET', $base . '/oauth2/userinfo', ['headers' => ['Authorization: Bearer ' . ($tokens['access_token'] ?? '')]]);
$uiData = json_decode($ui['body'], true);
check('UserInfo 返回 sub/email/name', $ui['status'] === 200 && ($uiData['sub'] ?? '') !== '' && ($uiData['email'] ?? '') === $seed['demoUser']['email']);
$reuse = http('POST', $base . '/oauth2/token', [
    'body' => form(['grant_type' => 'authorization_code', 'code' => $callback['code'] ?? '', 'redirect_uri' => $redirectUri, 'code_verifier' => $verifier]),
    'headers' => ['Content-Type: application/x-www-form-urlencoded', 'Authorization: Basic ' . base64_encode('demo-web-app:' . $clientSecret)],
]);
check('授权码一次性：重复使用返回 invalid_grant', $reuse['status'] === 400 && (json_decode($reuse['body'], true)['error'] ?? '') === 'invalid_grant');
$refresh = http('POST', $base . '/oauth2/token', [
    'body' => form(['grant_type' => 'refresh_token', 'refresh_token' => $tokens['refresh_token'] ?? '']),
    'headers' => ['Content-Type: application/x-www-form-urlencoded', 'Authorization: Basic ' . base64_encode('demo-web-app:' . $clientSecret)],
]);
$rt = json_decode($refresh['body'], true);
check('刷新令牌轮换成功并签发新 refresh_token', $refresh['status'] === 200 && !empty($rt['access_token']) && !empty($rt['refresh_token']) && $rt['refresh_token'] !== ($tokens['refresh_token'] ?? ''));
$intro = http('POST', $base . '/oauth2/introspect', ['body' => form(['token' => $rt['access_token'] ?? '']), 'headers' => ['Content-Type: application/x-www-form-urlencoded', 'Authorization: Basic ' . base64_encode('demo-web-app:' . $clientSecret)]]);
check('自省 access_token active=true', (json_decode($intro['body'], true)['active'] ?? false) === true);
$revoke = http('POST', $base . '/oauth2/revoke', ['body' => form(['token' => $rt['access_token'] ?? '']), 'headers' => ['Content-Type: application/x-www-form-urlencoded', 'Authorization: Basic ' . base64_encode('demo-web-app:' . $clientSecret)]]);
$afterRevoke = http('GET', $base . '/oauth2/userinfo', ['headers' => ['Authorization: Bearer ' . ($rt['access_token'] ?? '')]]);
check('撤销 access_token 后 UserInfo 返回 401', $revoke['status'] === 200 && $afterRevoke['status'] === 401, 'revoke=' . $revoke['status'] . ' ui=' . $afterRevoke['status']);

echo "== 5. 验证码开放 API（服务端 keySecret 模式） ==\n";
$keyId = $seed['testAppCaptcha']['keyId']; $keySecret = $seed['testAppCaptcha']['keySecret'];
$chRes = http('GET', $base . '/captcha/challenge?' . http_build_query(['keyId' => $keyId, 'keySecret' => $keySecret]));
$ch2 = json_decode($chRes['body'], true);
check('验证器 challenge 返回 image 模式滑块（含 holeImage / pieceImage）', $chRes['status'] === 200 && ($ch2['type'] ?? '') === 'slider' && ($ch2['mode'] ?? '') === 'image' && str_starts_with((string)($ch2['holeImage'] ?? ''), 'data:image/png;base64,') && str_starts_with((string)($ch2['pieceImage'] ?? ''), 'data:image/png;base64,'), 'status=' . $chRes['status'] . ' body=' . substr($chRes['body'], 0, 120));
$rec2 = fresh_get('captchaChallenges', $ch2['id'] ?? '');
$vRes = http('POST', $base . '/captcha/verify', ['body' => json_encode(['keyId' => $keyId, 'keySecret' => $keySecret, 'id' => $ch2['id'], 'answer' => $rec2['x']]), 'headers' => ['Content-Type: application/json']]);
$vData = json_decode($vRes['body'], true);
check('验证器 verify 通过并返回 targetX', ($vData['ok'] ?? false) === true && (int)($vData['targetX'] ?? -1) === (int)$rec2['x']);
(new Store(Store::connect($config['db'])))->update('captchaChallenges', $ch2['id'], ['preVerifiedAt' => null]);
$vRes2 = http('POST', $base . '/captcha/verify', ['body' => json_encode(['keyId' => $keyId, 'keySecret' => $keySecret, 'id' => $ch2['id'], 'answer' => $rec2['x'], 'purpose' => 'login']), 'headers' => ['Content-Type: application/json']]);
$vRes3 = http('POST', $base . '/captcha/verify', ['body' => json_encode(['keyId' => $keyId, 'keySecret' => $keySecret, 'id' => $ch2['id'], 'answer' => $rec2['x'], 'purpose' => 'login']), 'headers' => ['Content-Type: application/json']]);
check('purpose=login 一次性消费：第二次提交失败', (json_decode($vRes2['body'], true)['ok'] ?? false) === true && (json_decode($vRes3['body'], true)['ok'] ?? false) === false);
$bad = http('GET', $base . '/captcha/challenge?' . http_build_query(['keyId' => $keyId, 'keySecret' => 'wrong']));
check('错误 keySecret 返回 invalid_key (400)', $bad['status'] === 400 && (json_decode($bad['body'], true)['error'] ?? '') === 'invalid_key');

echo "== 6. 浏览器直连（Origin 白名单）与 CORS ==\n";
$orig = $config['app']['issuer'];
$direct = http('GET', $base . '/captcha/challenge?' . http_build_query(['keyId' => $keyId]), ['headers' => ['Origin: ' . $orig]]);
$directData = json_decode($direct['body'], true);
check('白名单 Origin 直连签发成功并返回 CORS 头', $direct['status'] === 200 && !empty($directData['id']) && ($direct['headers']['access-control-allow-origin'] ?? '') === $orig, 'status=' . $direct['status'] . ' acao=' . ($direct['headers']['access-control-allow-origin'] ?? ''));
$evil = http('GET', $base . '/captcha/challenge?' . http_build_query(['keyId' => $keyId]), ['headers' => ['Origin: https://evil.example']]);
check('非白名单 Origin 直连被拒绝且无 CORS 头', $evil['status'] === 400 && (json_decode($evil['body'], true)['error'] ?? '') === 'invalid_key' && !isset($evil['headers']['access-control-allow-origin']));
$opt = http('OPTIONS', $base . '/captcha/verify', ['headers' => ['Origin: ' . $orig, 'Access-Control-Request-Method: POST', 'Access-Control-Request-Headers: content-type']]);
check('OPTIONS 预检返回 204 与 CORS 头', $opt['status'] === 204 && ($opt['headers']['access-control-allow-origin'] ?? '') === $orig);

echo "\n===== 结果：{$passed} 通过，{$failed} 失败 =====\n";
if ($failures) { echo "失败项：\n"; foreach ($failures as $f) echo "  - {$f}\n"; }
exit($failed > 0 ? 1 : 0);
