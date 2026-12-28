#!/usr/bin/env php
<?php
declare(strict_types=1);

/**
 * Aurora ID (PHP + MySQL) 安装/初始化脚本：
 *   php scripts/setup.php [--reset]
 * 1) 执行 sql/schema.sql 建表（幂等）
 * 2) 创建演示管理员账户（alice@aurora.dev / Aurora#2026）
 * 3) 创建演示客户端 demo-web-app 与 test-app（密钥写入 data/seed.json）
 * 4) 创建 test-app 验证码验证器（5 种题型之一：滑块拼图）
 * 5) 写入系统默认设置
 */
require_once dirname(__DIR__) . '/src/bootstrap.php';

$args = $argv ?? [];
$reset = in_array('--reset', $args, true);
$config = aurora_config();

function ensure_database(array $db): PDO {
    $dsn = sprintf('mysql:host=%s;port=%d;charset=%s', $db['host'], $db['port'], $db['charset']);
    $pdo = new PDO($dsn, $db['user'], $db['pass'], [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
    $pdo->exec('CREATE DATABASE IF NOT EXISTS `' . $db['name'] . '` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci');
    return Store::connect($db);
}

$pdo = ensure_database($config['db']);
$schema = (string)file_get_contents(AURORA_PHP_ROOT . '/sql/schema.sql');
// 去掉注释行后按分号拆分执行
$statements = [];
$buffer = '';
foreach (explode("\n", $schema) as $line) {
    $trim = trim($line);
    if ($trim === '' || str_starts_with($trim, '--')) continue;
    $buffer .= $line . "\n";
    if (str_ends_with($trim, ';')) { $statements[] = $buffer; $buffer = ''; }
}
foreach ($statements as $stmt) $pdo->exec($stmt);
echo "[1/5] 数据库表已就绪（" . count($statements) . " 条语句）\n";

$store = new Store($pdo);
$keyring = new KeyRing($config['paths']['data']);
$key = $keyring->currentSigningKey();
echo "[2/5] 签名密钥已就绪：kid=" . $key['kid'] . "\n";

$demo = $config['demo'];
$user = find_user_by_email($store, $demo['email']);
if (!$user) {
    $user = create_user($store, ['email' => $demo['email'], 'password' => $demo['password'], 'name' => $demo['name'], 'emailVerified' => true]);
    echo "      已创建演示账户：" . $demo['email'] . " / " . $demo['password'] . "\n";
} elseif ($reset) {
    $store->update('users', $user['id'], ['passwordHash' => hash_password($demo['password']), 'disabled' => false]);
    $user = $store->get('users', $user['id']);
    echo "      已重置演示账户密码\n";
} else {
    echo "      演示账户已存在：" . $demo['email'] . "\n";
}
// 管理员邮箱提升为 admin
foreach ($store->all('users') as $account) {
    $shouldBeAdmin = in_array(strtolower((string)$account['email']), array_map('strtolower', (array)($config['security']['admin_emails'] ?? [])), true);
    if ($shouldBeAdmin && ($account['role'] ?? 'user') !== 'admin') $store->update('users', $account['id'], ['role' => 'admin']);
}
$user = $store->get('users', $user['id']);

/** 幂等创建/修复演示客户端，返回 [client, secret] */
function ensure_seed_client(Store $store, array $existingSeed, array $spec): array {
    $client = find_client_by_client_id($store, $spec['clientId']);
    $secret = null;
    if (!$client) {
        $created = create_client($store, [
            'clientId' => $spec['clientId'], 'name' => $spec['name'], 'description' => $spec['description'],
            'homepageUrl' => $spec['homepageUrl'], 'redirectUris' => $spec['redirectUris'], 'postLogoutRedirectUris' => $spec['postLogoutRedirectUris'],
            'scopes' => ['openid', 'email', 'profile', 'offline_access'], 'ownerUserId' => $spec['ownerUserId'], 'isPublic' => false,
        ]);
        $client = $created['client']; $secret = $created['clientSecret'];
    } else {
        $patch = [];
        if (($client['ownerUserId'] ?? null) !== $spec['ownerUserId']) $patch['ownerUserId'] = $spec['ownerUserId'];
        foreach (['redirectUris', 'postLogoutRedirectUris'] as $field) {
            $missing = array_values(array_diff($spec[$field], (array)($client[$field] ?? [])));
            if ($missing) $patch[$field] = array_values(array_unique(array_merge((array)($client[$field] ?? []), $missing)));
        }
        if ($patch) $client = $store->update('clients', $client['id'], $patch);
        $existingSecret = $existingSeed[$spec['seedKey']]['clientSecret'] ?? null;
        if ($existingSecret && !empty($client['clientSecretHash']) && hash_client_secret($existingSecret) === $client['clientSecretHash']) {
            $secret = $existingSecret;
        } else {
            $secret = generate_client_secret();
            $store->update('clients', $client['id'], ['clientSecretHash' => hash_client_secret($secret), 'secretIssuedAt' => now_iso()]);
        }
    }
    return [$client, $secret];
}

$seedFile = $config['paths']['data'] . '/seed.json';
$existingSeed = is_file($seedFile) ? (json_decode((string)file_get_contents($seedFile), true) ?: []) : [];
@mkdir($config['paths']['data'], 0700, true);

$demoClient = ensure_seed_client($store, $existingSeed, [
    'seedKey' => 'demoClient', 'clientId' => 'demo-web-app', 'name' => 'Aurora 示例应用',
    'description' => '示例依赖方应用：演示授权码 + PKCE 接入 Aurora ID 的完整流程',
    'homepageUrl' => $config['app']['issuer'] . '/',
    'redirectUris' => [$config['app']['issuer'] . '/callback', 'http://localhost:4100/callback'],
    'postLogoutRedirectUris' => [$config['app']['issuer'] . '/', 'http://localhost:4100/'],
    'ownerUserId' => $user['id'],
]);
$testAppClient = ensure_seed_client($store, $existingSeed, [
    'seedKey' => 'testAppClient', 'clientId' => 'test-app', 'name' => 'Aurora 测试应用',
    'description' => '带本地账号密码登录与 Aurora ID 第三方登录的测试应用',
    'homepageUrl' => $config['app']['issuer'] . '/',
    'redirectUris' => [$config['app']['issuer'] . '/callback', 'http://localhost:4200/callback'],
    'postLogoutRedirectUris' => [$config['app']['issuer'] . '/', 'http://localhost:4200/'],
    'ownerUserId' => $user['id'],
]);
[$demoClientObj, $demoSecret] = $demoClient;
[$testClientObj, $testSecret] = $testAppClient;
echo "[3/5] 演示客户端已就绪：demo-web-app / test-app\n";

// test-app 验证码验证器
$verifier = null; $captchaSecret = null;
$existingCaptcha = $existingSeed['testAppCaptcha'] ?? null;
if (!empty($existingCaptcha['keyId'])) {
    $found = find_verifier_by_key_id($store, $existingCaptcha['keyId']);
    if ($found && verify_key_secret($found, $existingCaptcha['keySecret'] ?? null) && ($found['clientId'] ?? null) === $testClientObj['clientId']) {
        $verifier = $found; $captchaSecret = $existingCaptcha['keySecret'];
    }
}
if ($verifier) {
    // 确保当前 issuer 在允许的浏览器来源中（首次安装或域名变更后）
    $origins = (array)($verifier['settings']['allowedOrigins'] ?? []);
    if (!in_array($config['app']['issuer'], $origins, true)) {
        $origins[] = $config['app']['issuer'];
        $verifier = $store->update('captchaVerifiers', $verifier['id'], ['settings' => array_merge((array)$verifier['settings'], ['allowedOrigins' => $origins])]);
    }
}
if (!$verifier) {
    $verifier = $store->findOne('captchaVerifiers', fn($v) => ($v['clientId'] ?? null) === $testClientObj['clientId']);
    if ($verifier) {
        // 已有验证器但 seed 中无明文 secret：轮换一个新密钥并写入 seed.json
        $captchaSecret = rotate_key_secret($store, $verifier);
    } else {
        $created = create_verifier($store, [
            'ownerUserId' => $user['id'], 'clientId' => $testClientObj['clientId'], 'name' => '测试应用滑块验证码', 'imageUrl' => '',
            'settings' => ['type' => 'slider', 'tolerance' => 10, 'ttlSeconds' => 300, 'difficulty' => 2, 'whitelistIPs' => [], 'blacklistIPs' => [], 'allowedOrigins' => [$config['app']['issuer']]],
        ]);
        $verifier = $created['verifier']; $captchaSecret = $created['keySecret'];
    }
}
echo "[4/5] 验证码验证器已就绪：keyId=" . $verifier['keyId'] . "\n";

// 默认设置
if (!$store->get('settings', 'system')) {
    $store->insert('settings', ['id' => 'system', 'requireMfa' => false, 'loginCaptchaMode' => null, 'systemVerifierType' => null, 'systemVerifierDifficulty' => null]);
}
$seedInfo = [
    'issuer' => $config['app']['issuer'],
    'generatedAt' => now_iso(),
    'demoUser' => ['email' => $demo['email'], 'password' => $demo['password'], 'name' => $demo['name']],
    'demoClient' => [
        'clientId' => $demoClientObj['clientId'], 'clientName' => $demoClientObj['name'], 'clientSecret' => $demoSecret,
        'redirectUri' => $config['app']['issuer'] . '/callback', 'postLogoutRedirectUri' => $config['app']['issuer'] . '/',
        'redirectUris' => $demoClientObj['redirectUris'], 'postLogoutRedirectUris' => $demoClientObj['postLogoutRedirectUris'],
    ],
    'testAppClient' => [
        'clientId' => $testClientObj['clientId'], 'clientName' => $testClientObj['name'], 'clientSecret' => $testSecret,
        'redirectUri' => $config['app']['issuer'] . '/callback', 'postLogoutRedirectUri' => $config['app']['issuer'] . '/',
        'redirectUris' => $testClientObj['redirectUris'], 'postLogoutRedirectUris' => $testClientObj['postLogoutRedirectUris'],
    ],
    'testAppCaptcha' => ['keyId' => $verifier['keyId'], 'keySecret' => $captchaSecret],
];
file_put_contents($seedFile, json_encode($seedInfo, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES));
@chmod($seedFile, 0600);
echo "[5/5] seed.json 已写入 " . $seedFile . "\n\n";
echo "安装完成！启动开发服务器：\n  cd " . AURORA_PHP_ROOT . " && php -S 127.0.0.1:8080 -t public public/index.php\n";
echo "然后访问 " . $config['app']['issuer'] . " ，使用 " . $demo['email'] . " / " . $demo['password'] . " 登录。\n";
