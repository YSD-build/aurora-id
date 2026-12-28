<?php
declare(strict_types=1);

const CAPTCHA_WIDTH = 320;
const CAPTCHA_HEIGHT = 160;
const PIECE_SIZE = 56;
const PIECE_Y = 52;
const SLIDER_WIDTH = 56;
const CLICK_CHAR_W = 44;
const CLICK_CHAR_H = 48;
const CLICK_TOLERANCE = 28;
const ROTATE_TOLERANCE = 10;
const MAX_VERIFIERS_PER_USER = 5;
const SYSTEM_VERIFIER_KEY_ID = 'cvk_aurora_login';
const VERIFIER_TYPES = ['slider', 'click', 'rotate', 'math', 'icon'];
const CLICK_CHARS = ['A','B','C','D','E','F','G','H','J','K','L','M','N','P','R','S','T','U','V','W','X','Y','Z','2','3','4','5','6','7','8','9'];
const ICON_KEYS = ['triangle', 'circle', 'square', 'star', 'heart', 'diamond'];
const ICON_LABELS = ['triangle' => '三角形', 'circle' => '圆形', 'square' => '方形', 'star' => '星形', 'heart' => '心形', 'diamond' => '菱形'];

function default_verifier_settings(): array {
    return ['type' => 'slider', 'tolerance' => 8, 'ttlSeconds' => 300, 'difficulty' => 3, 'whitelistIPs' => [], 'blacklistIPs' => [], 'allowedOrigins' => [], 'requireHttpsImage' => true, 'enabled' => true];
}
function generate_verifier_credentials(): array {
    $keyId = 'cvk_' . random_token(16);
    $keySecret = 'cvs_' . random_token(32);
    return ['keyId' => $keyId, 'keySecret' => $keySecret, 'keySecretHash' => sha256_base64url($keySecret)];
}
function normalize_image_url($value): string {
    $text = trim((string)$value);
    if ($text === '') return '';
    $u = parse_url($text);
    if (!$u || empty($u['scheme']) || !in_array(strtolower($u['scheme']), ['http', 'https'], true)) throw new RuntimeException('图片 URL 必须使用 http 或 https');
    return $text;
}
function normalize_verifier_settings(array $input): array {
    $clamp = function ($value, int $min, int $max, int $fallback): int {
        return is_numeric($value) ? min($max, max($min, (int)$value)) : $fallback;
    };
    $ipList = function ($value): array {
        $raw = is_array($value) ? $value : preg_split('/[\r\n,]/', (string)$value);
        $out = [];
        foreach ($raw as $item) { $t = trim((string)$item); if ($t !== '' && !in_array($t, $out, true)) $out[] = $t; }
        return array_slice($out, 0, 100);
    };
    $originList = function ($value): array {
        $raw = is_array($value) ? $value : preg_split('/[\r\n,]/', (string)$value);
        $out = [];
        foreach ($raw as $item) {
            $text = trim((string)$item);
            if ($text === '') continue;
            $u = parse_url($text);
            if (!$u || empty($u['scheme']) || !in_array(strtolower($u['scheme']), ['http', 'https'], true) || empty($u['host'])) continue;
            $scheme = strtolower($u['scheme']);
            $origin = $scheme . '://' . strtolower($u['host']) . (isset($u['port']) ? ':' . $u['port'] : '');
            if ($origin === 'null' || in_array($origin, $out, true)) continue;
            $out[] = $origin;
            if (count($out) >= 20) break;
        }
        return $out;
    };
    $def = default_verifier_settings();
    return [
        'type' => in_array($input['type'] ?? '', VERIFIER_TYPES, true) ? $input['type'] : $def['type'],
        'tolerance' => $clamp($input['tolerance'] ?? null, 2, 40, $def['tolerance']),
        'ttlSeconds' => $clamp($input['ttlSeconds'] ?? null, 60, 3600, $def['ttlSeconds']),
        'difficulty' => $clamp($input['difficulty'] ?? null, 1, 5, $def['difficulty']),
        'whitelistIPs' => $ipList($input['whitelistIPs'] ?? []),
        'blacklistIPs' => $ipList($input['blacklistIPs'] ?? []),
        'allowedOrigins' => $originList($input['allowedOrigins'] ?? []),
        'requireHttpsImage' => ($input['requireHttpsImage'] ?? true) !== false,
        'enabled' => ($input['enabled'] ?? true) !== false,
    ];
}
function list_verifiers(Store $store, string $userId): array { return $store->find('captchaVerifiers', fn($v) => ($v['ownerUserId'] ?? null) === $userId); }
function check_verifier_quota(Store $store, string $userId): bool { return count(list_verifiers($store, $userId)) < MAX_VERIFIERS_PER_USER; }
function find_verifier_by_key_id(Store $store, ?string $keyId): ?array {
    if (!$keyId) return null;
    return $store->findOne('captchaVerifiers', fn($v) => ($v['keyId'] ?? null) === $keyId);
}
function verify_key_secret(?array $verifier, ?string $keySecret): bool {
    if (!$verifier || empty($verifier['keySecretHash']) || !$keySecret) return false;
    return timing_safe_equal(sha256_base64url((string)$keySecret), (string)$verifier['keySecretHash']);
}
function create_verifier(Store $store, array $input): array {
    $owner = (string)$input['ownerUserId'];
    if (!check_verifier_quota($store, $owner)) throw new RuntimeException('每个账户最多创建 ' . MAX_VERIFIERS_PER_USER . ' 个验证器');
    $existing = $store->findOne('captchaVerifiers', fn($v) => ($v['ownerUserId'] ?? null) === $owner && ($v['clientId'] ?? null) === ($input['clientId'] ?? null));
    if ($existing) throw new RuntimeException('该客户端已绑定验证器，一个客户端只能有一个验证器');
    $creds = generate_verifier_credentials();
    $name = trim((string)($input['name'] ?? '')) ?: '默认验证器';
    $verifier = $store->insert('captchaVerifiers', [
        'keyId' => $creds['keyId'], 'keySecretHash' => $creds['keySecretHash'], 'ownerUserId' => $owner, 'clientId' => $input['clientId'],
        'name' => mb_substr($name, 0, 100), 'imageUrl' => normalize_image_url($input['imageUrl'] ?? ''),
        'settings' => normalize_verifier_settings($input['settings'] ?? []),
    ]);
    return ['verifier' => $verifier, 'keySecret' => $creds['keySecret']];
}
function update_verifier(Store $store, array $verifier, array $patch): array {
    $changes = [];
    if (array_key_exists('name', $patch)) $changes['name'] = mb_substr(trim((string)$patch['name']) ?: (string)$verifier['name'], 0, 100);
    if (array_key_exists('imageUrl', $patch)) $changes['imageUrl'] = normalize_image_url($patch['imageUrl']);
    if (array_key_exists('settings', $patch)) $changes['settings'] = normalize_verifier_settings(array_merge((array)$verifier['settings'], $patch['settings']));
    return $store->update('captchaVerifiers', $verifier['id'], $changes) ?? $verifier;
}
function rotate_key_secret(Store $store, array $verifier): string {
    $keySecret = 'cvs_' . random_token(32);
    $store->update('captchaVerifiers', $verifier['id'], ['keySecretHash' => sha256_base64url($keySecret)]);
    return $keySecret;
}
function ip_matches(string $ip, string $pattern): bool {
    $target = trim($ip); $rule = trim($pattern);
    if ($target === '' || $rule === '') return false;
    if ($rule === '*') return true;
    if (str_ends_with($rule, '.*')) return str_starts_with($target, substr($rule, 0, -1));
    return $target === $rule;
}
function captcha_ip_status(array $verifier, string $ip): string {
    $s = (array)($verifier['settings'] ?? []);
    foreach ($s['blacklistIPs'] ?? [] as $rule) if (ip_matches($ip, (string)$rule)) return 'blacklist';
    foreach ($s['whitelistIPs'] ?? [] as $rule) if (ip_matches($ip, (string)$rule)) return 'whitelist';
    return 'normal';
}
function ensure_login_verifier(Store $store): array {
    $verifier = $store->findOne('captchaVerifiers', fn($v) => ($v['keyId'] ?? null) === SYSTEM_VERIFIER_KEY_ID);
    if ($verifier) return $verifier;
    $system = get_settings($store);
    return $store->insert('captchaVerifiers', [
        'keyId' => SYSTEM_VERIFIER_KEY_ID, 'keySecretHash' => null, 'ownerUserId' => 'system', 'clientId' => 'aurora-id-login',
        'name' => 'Aurora ID 登录安全验证', 'imageUrl' => '', 'system' => true,
        'settings' => normalize_verifier_settings([
            'tolerance' => 10, 'ttlSeconds' => 300, 'difficulty' => $system['systemVerifierDifficulty'] ?? 2,
            'type' => $system['systemVerifierType'] ?? 'slider', 'whitelistIPs' => [], 'blacklistIPs' => [], 'requireHttpsImage' => true, 'enabled' => true,
        ]),
    ]);
}

/* ------------------------------ 验证码图片（GD） ------------------------------ */

function captcha_list_images(): array {
    $dir = AURORA_PHP_ROOT . '/public/assets/captcha';
    $out = [];
    if (is_dir($dir)) {
        foreach (scandir($dir) ?: [] as $name) if (preg_match('/\.(png|jpg|jpeg|webp)$/i', $name)) $out[] = $name;
        sort($out);
    }
    return $out;
}
function inside_piece(float $px, float $py): bool {
    $inRect = fn($x0, $y0, $x1, $y1) => $px >= $x0 && $px <= $x1 && $py >= $y0 && $py <= $y1;
    $inCircle = fn($cx, $cy, $r) => (($px - $cx) ** 2 + ($py - $cy) ** 2) <= $r * $r;
    $body = $inRect(4, 12, 55, 55);
    $top = $inCircle(27, 12, 9);
    $right = $inCircle(47, 34, 9);
    $notch = $inCircle(4, 34, 9);
    return ($body || $top || $right) && !$notch;
}
function edge_of_piece(float $px, float $py): bool {
    return !inside_piece($px - 1, $py) || !inside_piece($px + 1, $py) || !inside_piece($px, $py - 1) || !inside_piece($px, $py + 1);
}
function random_piece_position(int $difficulty = 3): array {
    $d = min(5, max(1, $difficulty));
    $minX = 56 + $d * 6;
    $maxX = CAPTCHA_WIDTH - PIECE_SIZE - 8;
    $x = $minX + random_int(0, max(1, $maxX - $minX) - 1);
    return ['x' => $x, 'y' => PIECE_Y];
}
/** 生成缺口遮罩与拼图块（GD 输出 PNG 二进制） */
function render_captcha_images(string $sourceJpg, int $x, int $y): array {
    $src = @imagecreatefromjpeg($sourceJpg);
    if (!$src) { $src = @imagecreatefromstring((string)@file_get_contents($sourceJpg)); }
    if (!$src) throw new RuntimeException('验证码底图无法读取');
    $sw = imagesx($src); $sh = imagesy($src);
    $hole = imagecreatetruecolor(CAPTCHA_WIDTH, CAPTCHA_HEIGHT);
    imagealphablending($hole, false);
    imagesavealpha($hole, true);
    $transparent = imagecolorallocatealpha($hole, 0, 0, 0, 127);
    imagefill($hole, 0, 0, $transparent);
    $holeWhite = imagecolorallocatealpha($hole, 255, 255, 255, 9);
    $holeDark = imagecolorallocatealpha($hole, 8, 12, 20, 54);
    for ($py = 0; $py < CAPTCHA_HEIGHT; $py++) {
        for ($px = 0; $px < CAPTCHA_WIDTH; $px++) {
            $lx = $px - $x; $ly = $py - $y;
            if ($lx < 0 || $ly < 0 || $lx >= PIECE_SIZE || $ly >= PIECE_SIZE) continue;
            if (!inside_piece($lx, $ly)) continue;
            imagesetpixel($hole, $px, $py, edge_of_piece($lx, $ly) ? $holeWhite : $holeDark);
        }
    }
    $piece = imagecreatetruecolor(PIECE_SIZE, PIECE_SIZE);
    imagealphablending($piece, false);
    imagesavealpha($piece, true);
    imagefill($piece, 0, 0, $transparent);
    $pieceWhite = imagecolorallocatealpha($piece, 255, 255, 255, 5);
    for ($ly = 0; $ly < PIECE_SIZE; $ly++) {
        for ($lx = 0; $lx < PIECE_SIZE; $lx++) {
            if (!inside_piece($lx, $ly)) continue;
            if (edge_of_piece($lx, $ly)) { imagesetpixel($piece, $lx, $ly, $pieceWhite); continue; }
            $sx = (int)round(($x + $lx) / CAPTCHA_WIDTH * $sw);
            $sy = (int)round(($y + $ly) / CAPTCHA_HEIGHT * $sh);
            $sx = max(0, min($sw - 1, $sx)); $sy = max(0, min($sh - 1, $sy));
            $rgb = imagecolorat($src, $sx, $sy);
            $c = imagecolorallocate($piece, ($rgb >> 16) & 0xFF, ($rgb >> 8) & 0xFF, $rgb & 0xFF);
            imagesetpixel($piece, $lx, $ly, $c);
        }
    }
    ob_start(); imagepng($hole); $holePng = (string)ob_get_clean();
    ob_start(); imagepng($piece); $piecePng = (string)ob_get_clean();
    imagedestroy($src); imagedestroy($hole); imagedestroy($piece);
    return ['holePng' => $holePng, 'piecePng' => $piecePng];
}
function png_data_url(string $png): string { return 'data:image/png;base64,' . base64_encode($png); }

/* ------------------------------ 用量统计 ------------------------------ */

function usage_type_labels(): array { return ['issue' => '签发挑战', 'pass' => '验证通过', 'fail' => '验证失败', 'bypass' => '白名单免验证']; }
function record_captcha_usage(Store $store, array $entry): ?array {
    $labels = usage_type_labels();
    if (empty($entry['verifierId']) || !isset($labels[$entry['type'] ?? ''])) return null;
    return $store->insert('captchaUsages', [
        'verifierId' => $entry['verifierId'], 'clientId' => $entry['clientId'] ?? null, 'keyId' => $entry['keyId'] ?? null,
        'ip' => $entry['ip'] ?? null, 'type' => $entry['type'], 'challengeId' => $entry['challengeId'] ?? null, 'at' => now_iso(),
    ]);
}
function usage_day_key(int $ts): string {
    return (new DateTimeImmutable('@' . $ts))->setTimezone(new DateTimeZone('Asia/Shanghai'))->format('Y-m-d');
}
function usage_summary(Store $store, string $verifierId, ?int $now = null): array {
    $now = $now ?? time();
    $records = $store->find('captchaUsages', fn($i) => ($i['verifierId'] ?? null) === $verifierId);
    $todayKey = usage_day_key($now);
    $days = [];
    for ($i = 6; $i >= 0; $i--) {
        $key = usage_day_key($now - $i * 86400);
        $days[$key] = ['key' => $key, 'label' => substr($key, 5), 'issues' => 0, 'pass' => 0, 'fail' => 0, 'bypass' => 0];
    }
    $totals = ['totalIssues' => 0, 'totalPass' => 0, 'totalFail' => 0, 'totalBypass' => 0, 'todayIssues' => 0, 'todayPass' => 0];
    $lastUsedAt = null;
    foreach ($records as $record) {
        $at = strtotime((string)($record['at'] ?? ''));
        if ($at === false) continue;
        if ($lastUsedAt === null || $at > $lastUsedAt) $lastUsedAt = $at;
        $key = usage_day_key($at);
        $type = $record['type'] ?? '';
        if ($type === 'issue') { $totals['totalIssues']++; if (isset($days[$key])) $days[$key]['issues']++; if ($key === $todayKey) $totals['todayIssues']++; }
        elseif ($type === 'pass') { $totals['totalPass']++; if (isset($days[$key])) $days[$key]['pass']++; if ($key === $todayKey) $totals['todayPass']++; }
        elseif ($type === 'fail') { $totals['totalFail']++; if (isset($days[$key])) $days[$key]['fail']++; }
        elseif ($type === 'bypass') { $totals['totalBypass']++; if (isset($days[$key])) $days[$key]['bypass']++; }
    }
    $attempts = $totals['totalPass'] + $totals['totalFail'];
    $rate = $attempts > 0 ? (int)round($totals['totalPass'] / $attempts * 100) : null;
    return array_merge($totals, [
        'attempts' => $attempts, 'successRate' => $rate, 'successRateText' => $rate === null ? '—' : $rate . '%',
        'lastUsedAt' => $lastUsedAt, 'lastUsedText' => $lastUsedAt ? format_datetime($lastUsedAt) : '暂无', 'days' => array_values($days),
    ]);
}
function merge_summaries(array $summaries): array {
    $totals = ['totalIssues' => 0, 'totalPass' => 0, 'totalFail' => 0, 'totalBypass' => 0, 'todayIssues' => 0, 'todayPass' => 0, 'lastUsedAt' => null];
    foreach ($summaries as $item) {
        foreach (['totalIssues', 'totalPass', 'totalFail', 'totalBypass', 'todayIssues', 'todayPass'] as $k) $totals[$k] += (int)($item[$k] ?? 0);
        $at = $item['lastUsedAt'] ?? null;
        if ($at && ($totals['lastUsedAt'] === null || $at > $totals['lastUsedAt'])) $totals['lastUsedAt'] = $at;
    }
    $attempts = $totals['totalPass'] + $totals['totalFail'];
    $rate = $attempts > 0 ? (int)round($totals['totalPass'] / $attempts * 100) : null;
    return array_merge($totals, ['attempts' => $attempts, 'successRate' => $rate, 'successRateText' => $rate === null ? '—' : $rate . '%', 'lastUsedText' => $totals['lastUsedAt'] ? format_datetime($totals['lastUsedAt']) : '暂无']);
}
function recent_usages(Store $store, string $verifierId, int $limit = 50): array {
    $records = $store->find('captchaUsages', fn($i) => ($i['verifierId'] ?? null) === $verifierId);
    usort($records, fn($a, $b) => strcmp((string)($b['at'] ?? ''), (string)($a['at'] ?? '')));
    return array_slice($records, 0, $limit);
}
function build_chart_model(array $summary, int $width = 560, int $height = 160, int $baseY = 128): array {
    $top = 22; $maxBarHeight = $baseY - $top;
    $values = [];
    foreach ($summary['days'] as $day) { $values[] = $day['issues']; $values[] = $day['pass']; }
    $maxValue = max(1, ...($values ?: [1]));
    $groupWidth = $width / max(1, count($summary['days']));
    $barWidth = 18; $gap = 6;
    $items = [];
    foreach ($summary['days'] as $index => $day) {
        $groupCenter = $groupWidth * $index + $groupWidth / 2;
        $issueH = (int)round($day['issues'] / $maxValue * $maxBarHeight);
        $passH = (int)round($day['pass'] / $maxValue * $maxBarHeight);
        $totalWidth = $barWidth * 2 + $gap;
        $issueX = (int)round($groupCenter - $totalWidth / 2);
        $passX = $issueX + $barWidth + $gap;
        $items[] = array_merge($day, [
            'issueX' => $issueX, 'passX' => $passX, 'issueY' => $baseY - $issueH, 'passY' => $baseY - $passH,
            'issueH' => $issueH, 'passH' => $passH, 'issueLabelX' => $issueX + $barWidth / 2, 'passLabelX' => $passX + $barWidth / 2,
            'issueLabelY' => max(12, $baseY - $issueH - 5), 'passLabelY' => max(12, $baseY - $passH - 5),
            'labelX' => (int)round($groupCenter), 'labelY' => $baseY + 20, 'baselineY' => $baseY,
        ]);
    }
    return ['width' => $width, 'height' => $height, 'baseY' => $baseY, 'barWidth' => $barWidth, 'days' => $items];
}

/* ------------------------------ 挑战签发与校验 ------------------------------ */

function captcha_shuffle(array $list): array {
    for ($i = count($list) - 1; $i > 0; $i--) {
        $j = random_int(0, $i);
        [$list[$i], $list[$j]] = [$list[$j], $list[$i]];
    }
    return $list;
}
function captcha_create_challenge(Store $store, array $verifier, array $input = []): array {
    $ip = (string)($input['ip'] ?? '');
    $status = captcha_ip_status($verifier, $ip);
    if ($status === 'blacklist') throw new RuntimeException('IP 已被禁止访问');
    if ($status === 'whitelist') {
        record_captcha_usage($store, ['verifierId' => $verifier['id'], 'clientId' => $verifier['clientId'], 'keyId' => $verifier['keyId'], 'ip' => $ip, 'type' => 'bypass']);
        return ['bypass' => true, 'reason' => 'ip_whitelisted'];
    }
    $settings = (array)($verifier['settings'] ?? []);
    $ttl = (int)($settings['ttlSeconds'] ?? 300);
    $difficulty = (int)($settings['difficulty'] ?? 3);
    $tolerance = (int)($settings['tolerance'] ?? 8);
    $id = random_token(24);
    $images = captcha_list_images();
    $imageUrl = (string)($verifier['imageUrl'] ?? '');
    if ($imageUrl === '' && $images) $imageUrl = '/assets/captcha/' . $images[random_int(0, count($images) - 1)];
    if ($imageUrl === '') $imageUrl = '/assets/captcha-placeholder.svg';
    $type = $settings['type'] ?? 'slider';

    if ($type === 'math') {
        $operators = ['+', '-', '×'];
        $operator = $operators[random_int(0, count($operators) - 1)];
        if ($operator === '×') { $a = random_int(2, 9); $b = random_int(2, 9); $answer = $a * $b; }
        else { $a = random_int(2, 19); $b = random_int(2, 19); if ($operator === '-' && $b > $a) [$a, $b] = [$b, $a]; $answer = $operator === '+' ? $a + $b : $a - $b; }
        $question = $a . ' ' . $operator . ' ' . $b;
        $store->insert('captchaChallenges', [
            'id' => $id, 'verifierId' => $verifier['id'], 'type' => 'math', 'imageUrl' => null, 'question' => $question, 'answer' => $answer,
            'expiresAt' => now_iso(time() + $ttl), 'usedAt' => null,
        ]);
        record_captcha_usage($store, ['verifierId' => $verifier['id'], 'clientId' => $verifier['clientId'], 'keyId' => $verifier['keyId'], 'ip' => $ip, 'type' => 'issue', 'challengeId' => $id]);
        return ['bypass' => false, 'id' => $id, 'type' => 'math', 'question' => $question, 'width' => CAPTCHA_WIDTH, 'height' => CAPTCHA_HEIGHT];
    }

    if ($type === 'rotate') {
        $angle = random_int(45, 315);
        $store->insert('captchaChallenges', [
            'id' => $id, 'verifierId' => $verifier['id'], 'type' => 'rotate', 'imageUrl' => $imageUrl, 'angle' => $angle, 'tolerance' => ROTATE_TOLERANCE,
            'expiresAt' => now_iso(time() + $ttl), 'usedAt' => null,
        ]);
        record_captcha_usage($store, ['verifierId' => $verifier['id'], 'clientId' => $verifier['clientId'], 'keyId' => $verifier['keyId'], 'ip' => $ip, 'type' => 'issue', 'challengeId' => $id]);
        return ['bypass' => false, 'id' => $id, 'type' => 'rotate', 'imageUrl' => $imageUrl, 'width' => CAPTCHA_WIDTH, 'height' => CAPTCHA_HEIGHT, 'angle' => $angle, 'tolerance' => ROTATE_TOLERANCE];
    }

    if ($type === 'click' || $type === 'icon') {
        $isIcon = $type === 'icon';
        $targetCount = 3;
        $noiseCount = min(6, 2 + $difficulty);
        $pool = captcha_shuffle($isIcon ? ICON_KEYS : CLICK_CHARS);
        $targets = array_slice($pool, 0, $targetCount);
        $noisePool = array_slice($pool, $targetCount);
        $slots = [];
        for ($row = 0; $row < 2; $row++) for ($col = 0; $col < 5; $col++) {
            $slots[] = ['x' => $col * 64 + 2 + random_int(0, 9), 'y' => $row * 80 + 8 + random_int(0, 15)];
        }
        $slots = captcha_shuffle($slots);
        $colours = $isIcon
            ? ['#ffe082', '#ff8a80', '#80d8ff', '#b9f6ca', '#f8bbd0', '#fff59d', '#c5e1a5', '#ffffff']
            : ['#ffffff', '#ffe082', '#ff8a80', '#80d8ff', '#b9f6ca', '#f8bbd0', '#fff59d', '#c5e1a5'];
        $items = [];
        foreach ($targets as $t) $items[] = $isIcon ? ['icon' => $t, 'target' => true] : ['char' => $t, 'target' => true];
        for ($i = 0; $i < $noiseCount; $i++) {
            $value = $noisePool[random_int(0, count($noisePool) - 1)];
            $items[] = $isIcon ? ['icon' => $value, 'target' => false] : ['char' => $value, 'target' => false];
        }
        $items = captcha_shuffle($items);
        $chars = [];
        $targetIndexes = [];
        foreach ($items as $index => $item) {
            $slot = $slots[$index];
            $entry = [
                ($isIcon ? 'icon' : 'char') => $isIcon ? $item['icon'] : $item['char'],
                'x' => $slot['x'], 'y' => $slot['y'],
                'color' => $colours[random_int(0, count($colours) - 1)],
                'size' => $isIcon ? random_int(26, 34) : random_int(24, 32),
                'rotate' => $isIcon ? random_int(-16, 16) : random_int(-22, 22),
            ];
            if ($item['target']) $targetIndexes[] = $index;
            $chars[] = $entry;
        }
        $sequence = captcha_shuffle($targetIndexes);
        $store->insert('captchaChallenges', [
            'id' => $id, 'verifierId' => $verifier['id'], 'type' => $type, 'imageUrl' => $imageUrl,
            'chars' => $chars, 'sequence' => $sequence, 'tolerance' => CLICK_TOLERANCE, 'charWidth' => CLICK_CHAR_W, 'charHeight' => CLICK_CHAR_H,
            'expiresAt' => now_iso(time() + $ttl), 'usedAt' => null,
        ]);
        record_captcha_usage($store, ['verifierId' => $verifier['id'], 'clientId' => $verifier['clientId'], 'keyId' => $verifier['keyId'], 'ip' => $ip, 'type' => 'issue', 'challengeId' => $id]);
        $resp = ['bypass' => false, 'id' => $id, 'type' => $type, 'imageUrl' => $imageUrl, 'width' => CAPTCHA_WIDTH, 'height' => CAPTCHA_HEIGHT, 'sequence' => $sequence, 'charWidth' => CLICK_CHAR_W, 'charHeight' => CLICK_CHAR_H, 'tolerance' => CLICK_TOLERANCE];
        if ($isIcon) $resp['icons'] = $chars; else $resp['chars'] = $chars;
        return $resp;
    }

    // 滑块拼图
    $mode = 'legacy';
    $x = 0; $y = 0; $response = [];
    $sourceJpg = null;
    if (($verifier['imageUrl'] ?? '') === '' && preg_match('#^/assets/captcha/([A-Za-z0-9_-]+\.(?:jpg|jpeg|png))$#i', $imageUrl, $m)) {
        $candidate = AURORA_PHP_ROOT . '/public/assets/captcha/' . $m[1];
        if (is_file($candidate)) $sourceJpg = $candidate;
    }
    if ($sourceJpg !== null) {
        $mode = 'image';
        $pos = random_piece_position($difficulty);
        $x = $pos['x']; $y = $pos['y'];
        try {
            $rendered = render_captcha_images($sourceJpg, $x, $y);
            $response = [
                'bypass' => false, 'id' => $id, 'type' => 'slider', 'imageUrl' => $imageUrl, 'mode' => $mode,
                'width' => CAPTCHA_WIDTH, 'height' => CAPTCHA_HEIGHT, 'sliderWidth' => SLIDER_WIDTH,
                'pieceY' => $y, 'pieceWidth' => PIECE_SIZE, 'pieceHeight' => PIECE_SIZE,
                'holeImage' => png_data_url($rendered['holePng']), 'pieceImage' => png_data_url($rendered['piecePng']),
            ];
        } catch (Throwable $e) {
            $sourceJpg = null;
        }
    }
    if ($sourceJpg === null) {
        $mode = 'legacy';
        $margin = 40 + $difficulty * 8;
        $x = $margin + random_int(0, max(1, CAPTCHA_WIDTH - SLIDER_WIDTH - $margin * 2) - 1);
        $y = 20 + random_int(0, max(1, CAPTCHA_HEIGHT - 80) - 1);
        $response = [
            'bypass' => false, 'id' => $id, 'type' => 'slider', 'imageUrl' => $imageUrl, 'mode' => $mode,
            'width' => CAPTCHA_WIDTH, 'height' => CAPTCHA_HEIGHT, 'sliderWidth' => SLIDER_WIDTH,
            'puzzleX' => $x, 'puzzleY' => $y, 'tolerance' => $tolerance,
        ];
    }
    $store->insert('captchaChallenges', [
        'id' => $id, 'verifierId' => $verifier['id'], 'type' => 'slider', 'imageUrl' => $imageUrl, 'mode' => $mode,
        'x' => $x, 'y' => $y, 'tolerance' => $tolerance, 'expiresAt' => now_iso(time() + $ttl), 'usedAt' => null,
    ]);
    record_captcha_usage($store, ['verifierId' => $verifier['id'], 'clientId' => $verifier['clientId'], 'keyId' => $verifier['keyId'], 'ip' => $ip, 'type' => 'issue', 'challengeId' => $id]);
    return $response;
}
function issue_captcha(Store $store, array $input, array $options = []): array {
    $verifier = find_verifier_by_key_id($store, $input['keyId'] ?? '');
    $secretOk = $verifier !== null && verify_key_secret($verifier, $input['keySecret'] ?? null);
    $origin = (string)($input['origin'] ?? '');
    $originOk = $verifier !== null && empty($input['keySecret']) && $origin !== '' && in_array($origin, (array)($verifier['settings']['allowedOrigins'] ?? []), true);
    if (!$verifier || (!$secretOk && !$originOk)) throw new RuntimeException('验证器凭证无效');
    if (empty($verifier['settings']['enabled'])) throw new RuntimeException('验证器已停用');
    if (!empty($input['clientId']) && $verifier['clientId'] !== $input['clientId']) throw new RuntimeException('验证器绑定的客户端不匹配');
    return captcha_create_challenge($store, $verifier, $input);
}
function issue_system_captcha(Store $store, array $input = []): array {
    $verifier = ensure_login_verifier($store);
    if (empty($verifier['settings']['enabled'])) throw new RuntimeException('登录验证码已停用');
    $system = get_settings($store);
    $wantedType = $system['systemVerifierType'] ?? 'slider';
    $wantedDifficulty = $system['systemVerifierDifficulty'] ?? 2;
    if (($verifier['settings']['type'] ?? '') !== $wantedType || (int)($verifier['settings']['difficulty'] ?? 0) !== (int)$wantedDifficulty) {
        $verifier = $store->update('captchaVerifiers', $verifier['id'], ['settings' => array_merge((array)$verifier['settings'], ['type' => $wantedType, 'difficulty' => (int)$wantedDifficulty])]);
    }
    return captcha_create_challenge($store, $verifier, $input);
}
function find_auth_verifier(Store $store, array $input): ?array {
    $verifier = find_verifier_by_key_id($store, $input['keyId'] ?? '');
    if (!$verifier) return null;
    if (verify_key_secret($verifier, $input['keySecret'] ?? null)) return $verifier;
    $origin = (string)($input['origin'] ?? '');
    if (empty($input['keySecret']) && $origin !== '' && in_array($origin, (array)($verifier['settings']['allowedOrigins'] ?? []), true)) return $verifier;
    return null;
}
function verify_against(Store $store, array $verifier, array $input, bool $consume = false): bool {
    $id = (string)($input['id'] ?? '');
    $answer = $input['answer'] ?? null;
    $ip = $input['ip'] ?? null;
    $usage = function (string $type) use ($store, $verifier, $ip, $id) {
        record_captcha_usage($store, ['verifierId' => $verifier['id'], 'clientId' => $verifier['clientId'], 'keyId' => $verifier['keyId'], 'ip' => $ip, 'type' => $type, 'challengeId' => $id]);
    };
    $record = $store->get('captchaChallenges', $id);
    if (!$record || !empty($record['usedAt']) || strtotime((string)$record['expiresAt']) <= time()) { $usage('fail'); return false; }
    if (($record['verifierId'] ?? null) !== $verifier['id']) { $usage('fail'); return false; }
    if (empty($record['preVerifiedAt'])) {
        $type = $record['type'] ?? 'slider';
        $ok = false;
        if ($type === 'click' || $type === 'icon') {
            $points = is_array($answer) ? $answer : null;
            if ($points === null && is_string($answer) && str_starts_with(trim($answer), '[')) { $points = json_decode($answer, true); }
            $seq = (array)($record['sequence'] ?? []);
            if (is_array($points) && count($points) === count($seq)) {
                $ok = true;
                foreach ($seq as $i => $charIndex) {
                    $target = $record['chars'][$charIndex] ?? null;
                    $point = $points[$i] ?? null;
                    if (!$target || !is_array($point)) { $ok = false; break; }
                    $cx = $target['x'] + CLICK_CHAR_W / 2;
                    $cy = $target['y'] + CLICK_CHAR_H / 2;
                    $tol = $record['tolerance'] ?? CLICK_TOLERANCE;
                    if (abs((float)$point[0] - $cx) > $tol || abs((float)$point[1] - $cy) > $tol) { $ok = false; break; }
                }
            }
        } elseif ($type === 'rotate') {
            if (is_numeric($answer)) {
                $normalized = ((((int)$record['angle'] + (float)$answer) % 360) + 360) % 360;
                $diff = min($normalized, 360 - $normalized);
                $ok = $diff <= ($record['tolerance'] ?? ROTATE_TOLERANCE);
            }
        } elseif ($type === 'math') {
            if (is_numeric($answer)) $ok = ((float)$answer) === (float)($record['answer'] ?? NAN);
        } else {
            if (is_numeric($answer)) $ok = abs((float)$answer - (float)($record['x'] ?? 0)) <= (float)($record['tolerance'] ?? 8);
        }
        if (!$ok) { $usage('fail'); return false; }
        $usage('pass');
        if (!$consume) $store->update('captchaChallenges', $record['id'], ['preVerifiedAt' => now_iso(), 'preVerifiedAnswer' => $answer]);
    }
    if ($consume) $store->update('captchaChallenges', $record['id'], ['usedAt' => now_iso()]);
    return true;
}
function verify_captcha(Store $store, array $input): bool {
    $verifier = find_auth_verifier($store, $input);
    if (!$verifier) return false;
    return verify_against($store, $verifier, $input, false);
}
function verify_captcha_for_login(Store $store, array $input): bool {
    $verifier = find_auth_verifier($store, $input);
    if (!$verifier) return false;
    return verify_against($store, $verifier, $input, true);
}
function verify_system_captcha(Store $store, array $input): bool {
    return verify_against($store, ensure_login_verifier($store), $input, false);
}
function verify_system_captcha_for_login(Store $store, array $input): bool {
    return verify_against($store, ensure_login_verifier($store), $input, true);
}
function captcha_answer(Store $store, string $id): ?array {
    $record = $store->get('captchaChallenges', $id);
    return $record ? ['x' => $record['x'] ?? null, 'y' => $record['y'] ?? null, 'imageUrl' => $record['imageUrl'] ?? null] : null;
}
