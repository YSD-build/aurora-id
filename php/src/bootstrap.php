<?php
declare(strict_types=1);

define('AURORA_PHP_ROOT', dirname(__DIR__));

function aurora_config(): array {
    static $config = null;
    if ($config !== null) return $config;
    $file = AURORA_PHP_ROOT . '/config.php';
    $config = is_file($file) ? require $file : require AURORA_PHP_ROOT . '/config.example.php';
    $defaults = require AURORA_PHP_ROOT . '/config.example.php';
    // 合并（缺省项从示例补全）
    $config = array_replace_recursive($defaults, is_array($config) ? $config : []);
    $config['app']['issuer'] = rtrim((string)$config['app']['issuer'], '/');
    return $config;
}

/** ISO-8601 UTC 时间，与 Node 版一致：2026-12-29T01:00:00.000Z */
function now_iso(?int $ts = null): string {
    $dt = new DateTimeImmutable('@' . ($ts ?? time()));
    return $dt->format('Y-m-d\TH:i:s.v\Z');
}

function unix_seconds($value = null): int {
    if ($value === null || $value === '') return time();
    if (is_int($value)) return $value > 2000000000 ? (int)floor($value / 1000) : $value;
    if (is_numeric($value)) return (int)$value;
    $ts = strtotime((string)$value);
    return $ts === false ? time() : $ts;
}

function format_datetime($value): string {
    if (!$value) return '';
    if (is_int($value)) $ts = $value > 2000000000 ? (int)floor($value / 1000) : $value;
    else $ts = strtotime((string)$value);
    if ($ts === false) return '';
    $tz = new DateTimeZone('Asia/Shanghai');
    return (new DateTimeImmutable('@' . $ts))->setTimezone($tz)->format('Y-m-d H:i');
}

require_once __DIR__ . '/Store.php';
require_once __DIR__ . '/Crypto.php';
require_once __DIR__ . '/Template.php';
require_once __DIR__ . '/Context.php';
require_once __DIR__ . '/Auth.php';
require_once __DIR__ . '/OAuth.php';
require_once __DIR__ . '/Captcha.php';
require_once __DIR__ . '/Maintenance.php';
require_once __DIR__ . '/i18n.php';

const DASHBOARD_VIEWS = ['console-overview', 'apps', 'app-form', 'app-detail', 'app-claim', 'account', 'activity', 'docs', 'verifiers', 'verifier-form', 'verifier-usage', 'mfa', 'mfa-setup', 'mfa-recovery', 'admin-overview', 'admin-users', 'admin-user', 'admin-clients', 'admin-audit'];

function sidebar_nav(string $path): array {
    return [
        'navOverview' => $path === '/console' || $path === '/',
        'navApps' => str_starts_with($path, '/apps'),
        'navAccount' => $path === '/account',
        'navActivity' => $path === '/activity',
        'navDocs' => $path === '/docs',
        'navCaptcha' => str_starts_with($path, '/captcha'),
        'navAdmin' => str_starts_with($path, '/admin'),
        'navAdminOverview' => $path === '/admin',
        'navAdminUsers' => str_starts_with($path, '/admin/users'),
        'navAdminClients' => str_starts_with($path, '/admin/clients'),
        'navAdminAudit' => str_starts_with($path, '/admin/audit'),
        'navAdminSettings' => str_starts_with($path, '/admin/settings'),
    ];
}

function render_page(Context $ctx, string $view, array $data = [], array $options = []): void {
    $dashboard = in_array($view, DASHBOARD_VIEWS, true);
    $nav = $dashboard ? sidebar_nav($ctx->path) : [];
    $payload = array_merge(['dashboard' => $dashboard], $nav, $data);
    $ctx->renderPage($view, $payload, $options);
}

function current_user_view(?array $user): ?array {
    if (!$user) return null;
    return [
        'id' => $user['id'], 'name' => $user['name'], 'email' => $user['email'],
        'picture' => $user['picture'] ?? null, 'role' => $user['role'] ?? 'user',
        'isAdmin' => ($user['role'] ?? 'user') === 'admin',
    ];
}
