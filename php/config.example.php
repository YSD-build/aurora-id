<?php
// Aurora ID (PHP + MySQL) 配置文件示例。复制为 config.php 并按环境修改，或使用环境变量覆盖。
return [
    'app' => [
        'name' => 'Aurora ID',
        'issuer' => getenv('ISSUER') ?: 'http://localhost:8080',
        'author' => getenv('AUTHOR_NAME') ?: 'YSD-build',
        'repo_url' => getenv('REPO_URL') ?: 'https://github.com/YSD-build/aurora-id',
        'debug' => (getenv('APP_DEBUG') === '1'),
    ],
    'db' => [
        'host' => getenv('DB_HOST') ?: '127.0.0.1',
        'port' => (int)(getenv('DB_PORT') ?: 3306),
        'name' => getenv('DB_NAME') ?: 'aurora_php',
        'user' => getenv('DB_USER') ?: 'aurora',
        'pass' => getenv('DB_PASS') ?: 'aurora_php_pass',
        'charset' => 'utf8mb4',
    ],
    'security' => [
        'session_ttl' => (int)(getenv('SESSION_TTL_SECONDS') ?: 30 * 24 * 3600),
        'auth_code_ttl' => (int)(getenv('AUTH_CODE_TTL_SECONDS') ?: 300),
        'access_token_ttl' => (int)(getenv('ACCESS_TOKEN_TTL_SECONDS') ?: 3600),
        'id_token_ttl' => (int)(getenv('ID_TOKEN_TTL_SECONDS') ?: 3600),
        'refresh_token_ttl' => (int)(getenv('REFRESH_TOKEN_TTL_SECONDS') ?: 30 * 24 * 3600),
        'auth_request_ttl' => (int)(getenv('AUTH_REQUEST_TTL_SECONDS') ?: 600),
        'login_max_failures' => (int)(getenv('LOGIN_MAX_FAILURES') ?: 15),
        'login_window' => (int)(getenv('LOGIN_WINDOW_SECONDS') ?: 600),
        'login_captcha_after' => (int)(getenv('LOGIN_CAPTCHA_AFTER') ?: 3),
        'login_captcha_mode' => getenv('LOGIN_CAPTCHA_MODE') ?: 'always',
        'cookie_secure' => getenv('COOKIE_SECURE') === '1',
        'trust_proxy' => getenv('TRUST_PROXY') === '1',
        'session_bind_ua' => getenv('SESSION_BIND_UA') !== '0',
        'mfa_key' => getenv('MFA_ENCRYPTION_KEY') ?: '',
        'admin_emails' => array_values(array_filter(array_map('trim', explode(',', getenv('ADMIN_EMAILS') ?: 'alice@aurora.dev')))),
        'metrics_token' => getenv('METRICS_TOKEN') ?: '',
        'cors_origins' => array_values(array_filter(array_map('trim', explode(',', getenv('CORS_ORIGINS') ?: '')))),
    ],
    'demo' => [
        'email' => getenv('DEMO_EMAIL') ?: 'alice@aurora.dev',
        'password' => getenv('DEMO_PASSWORD') ?: 'Aurora#2026',
        'name' => getenv('DEMO_NAME') ?: 'Alice Aurora',
        'client_id' => 'demo-web-app',
        'client_name' => 'Aurora 示例应用',
    ],
    'paths' => [
        'data' => __DIR__ . '/data',
        'views' => __DIR__ . '/views',
    ],
];
