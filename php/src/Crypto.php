<?php
declare(strict_types=1);

/* ------------------------------ 基础工具 ------------------------------ */

function random_token(int $bytes = 32): string {
    return base64url_encode(random_bytes($bytes));
}
function base64url_encode(string $data): string {
    return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
}
function base64url_decode(string $data): string {
    $pad = strlen($data) % 4;
    if ($pad) $data .= str_repeat('=', 4 - $pad);
    return base64_decode(strtr($data, '-_', '+/')) ?: '';
}
function sha256_base64url(string $value): string {
    return base64url_encode(hash('sha256', $value, true));
}
function sha256_hex(string $value): string {
    return hash('sha256', $value);
}
function timing_safe_equal(string $a, string $b): bool {
    return hash_equals($a, $b);
}
function random_int_range(int $min, int $max): int {
    return $max <= $min ? $min : random_int($min, $max);
}

/* ------------------------------ 密码 ------------------------------ */

const PASSWORD_MIN_LENGTH = 8;
const PASSWORD_MAX_LENGTH = 128;

function check_password_policy(string $password): ?string {
    if (strlen($password) < PASSWORD_MIN_LENGTH) return '密码至少需要 8 位';
    if (strlen($password) > PASSWORD_MAX_LENGTH) return '密码不能超过 128 位';
    if (!preg_match('/[A-Za-z]/', $password) || !preg_match('/[0-9]/', $password)) return '密码需要同时包含字母和数字';
    return null;
}
function hash_password(string $password): string {
    return password_hash($password, PASSWORD_DEFAULT);
}
function verify_password(string $password, string $stored): bool {
    if ($stored === '') return false;
    if (str_starts_with($stored, 'scrypt$')) return verify_node_scrypt($password, $stored);
    return password_verify($password, $stored);
}
/** 兼容 Node 版 scrypt 哈希：scrypt$N$r$p$saltB64$hashB64（可选支持） */
function verify_node_scrypt(string $password, string $stored): bool {
    if (!function_exists('sodium_crypto_pwhash_scryptsalsa208sha256')) return false;
    $parts = explode('$', $stored);
    if (count($parts) !== 6 || $parts[0] !== 'scrypt') return false;
    return false; // PHP 无内置 scrypt；PHP 版新密码使用 bcrypt（password_hash）
}
function burn_password_check(string $password): void {
    static $dummy = null;
    if ($dummy === null) $dummy = hash_password('Aurora-Dummy-Password-1');
    verify_password($password, $dummy);
}

/* ------------------------------ MFA 加密（AES-256-GCM） ------------------------------ */

const SECRET_PREFIX = 'enc:v1:';

function load_or_create_mfa_key(string $dataDir, string $explicitKey = ''): string {
    $fromEnv = trim($explicitKey);
    if ($fromEnv !== '') return $fromEnv;
    $file = rtrim($dataDir, '/') . '/.mfa-key';
    if (is_file($file)) {
        $existing = trim((string)file_get_contents($file));
        if ($existing !== '') return $existing;
    }
    $key = base64_encode(random_bytes(32));
    @mkdir($dataDir, 0700, true);
    @file_put_contents($file, $key);
    @chmod($file, 0600);
    return $key;
}

final class SecretBox {
    private string $key;
    public function __construct(string $masterKey) {
        $this->key = hash('sha256', $masterKey, true);
    }
    public function isEncrypted($value): bool {
        return is_string($value) && str_starts_with($value, SECRET_PREFIX);
    }
    public function encrypt($plain) {
        if ($plain === null || $plain === '') return $plain;
        $text = (string)$plain;
        if (str_starts_with($text, SECRET_PREFIX)) return $text;
        $iv = random_bytes(12);
        $tag = '';
        $cipher = openssl_encrypt($text, 'aes-256-gcm', $this->key, OPENSSL_RAW_DATA, $iv, $tag);
        if ($cipher === false) throw new RuntimeException('加密失败');
        return SECRET_PREFIX . base64_encode($iv . $tag . $cipher);
    }
    public function decrypt($value): string {
        $text = (string)($value ?? '');
        if (!str_starts_with($text, SECRET_PREFIX)) return $text;
        $raw = base64_decode(substr($text, strlen(SECRET_PREFIX)));
        if ($raw === false || strlen($raw) < 28) return '';
        $iv = substr($raw, 0, 12);
        $tag = substr($raw, 12, 16);
        $cipher = substr($raw, 28);
        $plain = openssl_decrypt($cipher, 'aes-256-gcm', $this->key, OPENSSL_RAW_DATA, $iv, $tag);
        return $plain === false ? '' : $plain;
    }
}

/* ------------------------------ TOTP ------------------------------ */

const TOTP_STEP_SECONDS = 30;
const TOTP_DIGITS = 6;
const TOTP_ISSUER = 'Aurora ID';
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const RECOVERY_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

function base32_encode(string $bytes): string {
    $bits = 0; $value = 0; $out = '';
    for ($i = 0; $i < strlen($bytes); $i++) {
        $value = ($value << 8) | ord($bytes[$i]);
        $bits += 8;
        while ($bits >= 5) { $out .= BASE32_ALPHABET[($value >> ($bits - 5)) & 31]; $bits -= 5; }
    }
    if ($bits > 0) $out .= BASE32_ALPHABET[($value << (5 - $bits)) & 31];
    return $out;
}
function base32_decode(string $input): string {
    $cleaned = preg_replace('/[^A-Z2-7]/', '', strtoupper($input));
    $bits = 0; $value = 0; $bytes = '';
    for ($i = 0; $i < strlen($cleaned); $i++) {
        $idx = strpos(BASE32_ALPHABET, $cleaned[$i]);
        if ($idx === false) continue;
        $value = ($value << 5) | $idx; $bits += 5;
        if ($bits >= 8) { $bytes .= chr(($value >> ($bits - 8)) & 0xff); $bits -= 8; }
    }
    return $bytes;
}
function generate_totp_secret(int $bytes = 20): string {
    return base32_encode(random_bytes($bytes));
}
function hotp(string $secret, int $counter, int $digits = TOTP_DIGITS): string {
    $key = base32_decode($secret);
    $counterBuf = pack('N2', intdiv($counter, 0x100000000), $counter & 0xFFFFFFFF);
    $digest = hash_hmac('sha1', $counterBuf, $key, true);
    $offset = ord($digest[strlen($digest) - 1]) & 0x0f;
    $binary = ((ord($digest[$offset]) & 0x7f) << 24) | (ord($digest[$offset + 1]) << 16) | (ord($digest[$offset + 2]) << 8) | ord($digest[$offset + 3]);
    return str_pad((string)($binary % (10 ** $digits)), $digits, '0', STR_PAD_LEFT);
}
function totp_code(string $secret, ?int $time = null, int $step = TOTP_STEP_SECONDS): string {
    return hotp($secret, intdiv($time ?? time(), $step));
}
function verify_totp(string $secret, string $code, int $window = 1, ?int $now = null): bool {
    $normalized = preg_replace('/\s+/', '', $code);
    if (!preg_match('/^\d{' . TOTP_DIGITS . '}$/', $normalized)) return false;
    $counter = intdiv($now ?? time(), TOTP_STEP_SECONDS);
    for ($delta = -$window; $delta <= $window; $delta++) {
        if (hash_equals(hotp($secret, $counter + $delta), $normalized)) return true;
    }
    return false;
}
function format_totp_secret(string $secret): string {
    return trim(preg_replace('/(.{4})/', '$1 ', $secret));
}
function otpauth_uri(string $secret, string $account, string $issuer = TOTP_ISSUER): string {
    $label = rawurlencode($issuer) . ':' . rawurlencode($account);
    return 'otpauth://totp/' . $label . '?secret=' . rawurlencode($secret) . '&issuer=' . rawurlencode($issuer) . '&algorithm=SHA1&digits=' . TOTP_DIGITS . '&period=' . TOTP_STEP_SECONDS;
}
function generate_recovery_codes(int $count = 8): array {
    $codes = [];
    while (count($codes) < $count) {
        $raw = '';
        for ($i = 0; $i < 8; $i++) $raw .= RECOVERY_ALPHABET[random_int(0, strlen(RECOVERY_ALPHABET) - 1)];
        $code = substr($raw, 0, 4) . '-' . substr($raw, 4);
        if (!in_array($code, $codes, true)) $codes[] = $code;
    }
    return $codes;
}
function normalize_recovery_code(string $code): string {
    return preg_replace('/[^A-Z0-9]/', '', strtoupper($code));
}
function hash_recovery_code(string $code): string {
    return sha256_base64url(normalize_recovery_code($code));
}
function build_recovery_codes(array $codes): array {
    $out = [];
    foreach ($codes as $c) $out[] = ['hash' => hash_recovery_code($c), 'usedAt' => null];
    return $out;
}
function consume_recovery_code($mfa, string $code) {
    $normalized = normalize_recovery_code($code);
    if (strlen($normalized) < 8) return null;
    $hash = sha256_base64url($normalized);
    $codes = $mfa['recoveryCodes'] ?? [];
    foreach ($codes as $i => $item) {
        if (empty($item['usedAt']) && timing_safe_equal((string)$item['hash'], $hash)) {
            $codes[$i] = ['hash' => $item['hash'], 'usedAt' => now_iso()];
            $mfa['recoveryCodes'] = $codes;
            return $mfa;
        }
    }
    return null;
}
function unused_recovery_code_count($mfa): int {
    return count(array_filter($mfa['recoveryCodes'] ?? [], fn($c) => empty($c['usedAt'])));
}

/* ------------------------------ JWT / 密钥环 ------------------------------ */

final class Jwt {
    public static function sign(array $payload, string $privateKeyPem, string $kid, string $typ = 'JWT', string $alg = 'RS256'): string {
        $header = ['alg' => $alg, 'typ' => $typ, 'kid' => $kid];
        $input = base64url_encode(json_encode($header, JSON_UNESCAPED_SLASHES)) . '.' . base64url_encode(json_encode($payload, JSON_UNESCAPED_SLASHES));
        $key = openssl_pkey_get_private($privateKeyPem);
        if (!$key) throw new RuntimeException('无效的签名私钥');
        if (!openssl_sign($input, $signature, $key, OPENSSL_ALGO_SHA256)) throw new RuntimeException('签名失败');
        return $input . '.' . base64url_encode($signature);
    }
    public static function decode(string $token): array {
        $parts = explode('.', $token);
        if (count($parts) !== 3) throw new RuntimeException('无效的 JWT 格式');
        $header = json_decode(base64url_decode($parts[0]), true);
        $payload = json_decode(base64url_decode($parts[1]), true);
        if (!is_array($header) || !is_array($payload)) throw new RuntimeException('无效的 JWT 内容');
        return ['header' => $header, 'payload' => $payload, 'signature' => $parts[2], 'signingInput' => $parts[0] . '.' . $parts[1]];
    }
    public static function verify(string $token, string $publicKeyPem, array $algorithms = ['RS256']): array {
        $decoded = self::decode($token);
        if (!in_array($decoded['header']['alg'] ?? '', $algorithms, true) || ($decoded['header']['alg'] ?? '') !== 'RS256') {
            throw new RuntimeException('不支持的 JWT 算法');
        }
        $key = openssl_pkey_get_public($publicKeyPem);
        if (!$key) throw new RuntimeException('缺少有效公钥');
        $ok = openssl_verify($decoded['signingInput'], base64url_decode($decoded['signature']), $key, OPENSSL_ALGO_SHA256);
        if ($ok !== 1) throw new RuntimeException('JWT 签名校验失败');
        return $decoded['payload'];
    }
}

final class KeyRing {
    private string $file;
    public function __construct(string $dataDir) {
        $this->file = rtrim($dataDir, '/') . '/signing-keys.json';
    }
    public function loadKeys(): array {
        if (!is_file($this->file)) return [];
        $record = json_decode((string)file_get_contents($this->file), true);
        if (!is_array($record)) return [];
        if (isset($record['keys']) && is_array($record['keys'])) return $record['keys'];
        if (!empty($record['privateKey']) && !empty($record['publicKey']) && !empty($record['kid'])) {
            return [['kid' => $record['kid'], 'alg' => $record['alg'] ?? 'RS256', 'privateKey' => $record['privateKey'], 'publicKey' => $record['publicKey'], 'createdAt' => $record['createdAt'] ?? now_iso(), 'retiredAt' => null]];
        }
        return [];
    }
    private function saveKeys(array $keys): void {
        @mkdir(dirname($this->file), 0700, true);
        file_put_contents($this->file, json_encode(['version' => 2, 'keys' => $keys], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
        @chmod($this->file, 0600);
    }
    public function currentSigningKey(): array {
        $keys = $this->loadKeys();
        if (!$keys) return $this->rotateKey();
        $active = array_values(array_filter($keys, fn($k) => empty($k['retiredAt'])));
        if (!$active) return $this->rotateKey();
        return $active[count($active) - 1];
    }
    public function rotateKey(): array {
        $keys = $this->loadKeys();
        $now = now_iso();
        foreach ($keys as &$k) if (empty($k['retiredAt'])) $k['retiredAt'] = $now;
        unset($k);
        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        if (!$key) throw new RuntimeException('生成 RSA 密钥失败');
        openssl_pkey_export($key, $privatePem);
        $details = openssl_pkey_get_details($key);
        $fresh = [
            'kid' => 'aurora-' . bin2hex(random_bytes(8)),
            'alg' => 'RS256',
            'privateKey' => $privatePem,
            'publicKey' => $details['key'],
            'createdAt' => $now,
            'retiredAt' => null,
        ];
        $keys[] = $fresh;
        $this->saveKeys($keys);
        return $fresh;
    }
    public function verifyKeys(): array {
        $cutoff = time() - 24 * 3600;
        return array_values(array_filter($this->loadKeys(), fn($k) => empty($k['retiredAt']) || strtotime($k['retiredAt']) > $cutoff));
    }
    public function jwksDocument(): array {
        $out = [];
        foreach ($this->verifyKeys() as $k) {
            $pub = openssl_pkey_get_public($k['publicKey']);
            $d = $pub ? openssl_pkey_get_details($pub) : null;
            if (!$d || empty($d['rsa'])) continue;
            $out[] = ['kty' => 'RSA', 'n' => base64url_encode($d['rsa']['n']), 'e' => base64url_encode($d['rsa']['e']), 'use' => 'sig', 'alg' => $k['alg'] ?? 'RS256', 'kid' => $k['kid']];
        }
        return ['keys' => $out];
    }
}

/* ------------------------------ PKCE ------------------------------ */

function derive_code_challenge_s256(string $verifier): string {
    return base64url_encode(hash('sha256', $verifier, true));
}
function verify_pkce(string $verifier, string $challenge, string $method = 'S256'): bool {
    if (!preg_match('/^[A-Za-z0-9\-._~]{43,128}$/', $verifier)) return false;
    if ($method === 'S256') return timing_safe_equal(derive_code_challenge_s256($verifier), $challenge);
    if ($method === 'plain') return timing_safe_equal($verifier, $challenge);
    return false;
}
