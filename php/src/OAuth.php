<?php
declare(strict_types=1);

const SCOPE_DEFINITIONS = [
    ['key' => 'openid', 'title' => '确认你的身份', 'description' => '允许应用验证你的 Aurora ID 账户身份'],
    ['key' => 'email', 'title' => '查看你的邮箱地址', 'description' => '查看你的主要邮箱地址及其验证状态'],
    ['key' => 'profile', 'title' => '查看你的基本资料', 'description' => '查看你的姓名与头像'],
    ['key' => 'offline_access', 'title' => '保持访问', 'description' => '在你离开应用后继续访问你的数据（签发刷新令牌）'],
];
const SUPPORTED_SCOPES = ['openid', 'email', 'profile', 'offline_access'];
const DEFAULT_SCOPES = ['openid', 'email', 'profile'];
const ACR_PASSWORD = 'urn:aurora-id:acr:password';
const ACR_MFA = 'urn:aurora-id:acr:mfa';
const ACR_VALUES_SUPPORTED = [ACR_PASSWORD, ACR_MFA];

function parse_scopes($scopeText): array {
    if ($scopeText === null) return [];
    $out = [];
    foreach (preg_split('/\s+/', (string)$scopeText) as $s) if ($s !== '' && !in_array($s, $out, true)) $out[] = $s;
    return $out;
}
function is_valid_scope_token(string $scope): bool { return (bool)preg_match('/^[\x21\x23-\x5B\x5D-\x7E]+$/', $scope); }
function sanitize_scopes(array $scopes): array {
    return array_values(array_unique(array_filter($scopes, fn($s) => in_array($s, SUPPORTED_SCOPES, true))));
}
function describe_scopes(array $scopes, bool $includeOpenid = false): array {
    $out = [];
    foreach ($scopes as $scope) {
        if (!$includeOpenid && $scope === 'openid') continue;
        $found = null;
        foreach (SCOPE_DEFINITIONS as $def) if ($def['key'] === $scope) { $found = $def; break; }
        $out[] = $found ?? ['key' => $scope, 'title' => $scope, 'description' => ''];
    }
    return $out;
}
function scope_to_string(array $scopes): string { return implode(' ', $scopes); }
function acr_for_amr(array $amr = []): string {
    foreach ($amr as $m) if ($m === 'otp' || $m === 'recovery-code' || $m === 'passkey') return ACR_MFA;
    return ACR_PASSWORD;
}

/* ------------------------------ 错误类型与参数 ------------------------------ */

final class OAuthError extends RuntimeException {
    public string $error;
    public string $description;
    public int $status;
    public ?array $headers;
    public function __construct(string $error, string $description = '', int $status = 400, ?array $headers = null) {
        parent::__construct($description ?: $error);
        $this->error = $error; $this->description = $description ?: ''; $this->status = $status; $this->headers = $headers;
    }
}
function send_token_error(Context $ctx, string $error, string $description = '', int $status = 400, ?array $headers = null): void {
    if ($headers) foreach ($headers as $k => $v) $ctx->set($k, $v);
    $ctx->json(['error' => $error, 'error_description' => $description ?: $error], $status);
}
function read_single_params(Context $ctx, array $names, array $source): array {
    $values = [];
    foreach ($names as $name) {
        if (isset($ctx->queryAll[$name]) && count($ctx->queryAll[$name]) > 1 && $source === $ctx->query) {
            return ['error' => '参数 ' . $name . ' 重复出现', 'values' => []];
        }
        if (array_key_exists($name, $source)) {
            if (is_array($source[$name])) return ['error' => '参数 ' . $name . ' 重复出现', 'values' => []];
            if ($source[$name] !== null) $values[$name] = (string)$source[$name];
        }
    }
    return ['values' => $values];
}
function read_query_single(Context $ctx, array $names): array {
    $values = [];
    foreach ($names as $name) {
        $all = $ctx->queryAll($name);
        if (count($all) > 1) return ['error' => '参数 ' . $name . ' 重复出现', 'values' => []];
        if (count($all) === 1) $values[$name] = $all[0];
    }
    return ['values' => $values];
}
function single($value) { return is_array($value) ? ($value[0] ?? null) : $value; }
function redirect_with_params(Context $ctx, string $redirectUri, array $params, int $status = 302): void {
    $url = parse_url($redirectUri);
    if ($url === false || empty($url['scheme'])) { $ctx->text('invalid redirect_uri', 400); return; }
    $q = [];
    if (!empty($url['query'])) parse_str($url['query'], $q);
    foreach ($params as $k => $v) {
        if ($v === null || $v === '') continue;
        $q[$k] = (string)$v;
    }
    $base = $url['scheme'] . '://' . $url['host'] . (isset($url['port']) ? ':' . $url['port'] : '') . ($url['path'] ?? '');
    $sep = $q ? '?' : '';
    $frag = isset($url['fragment']) ? '#' . $url['fragment'] : '';
    $ctx->redirect($base . $sep . http_build_query($q, '', '&', PHP_QUERY_RFC3986) . $frag, $status);
}
function redirect_error(Context $ctx, string $redirectUri, ?string $state, string $error, string $description): void {
    redirect_with_params($ctx, $redirectUri, ['error' => $error, 'error_description' => $description, 'state' => $state]);
}

/* ------------------------------ 客户端 ------------------------------ */

function generate_client_id(): string { return 'aurora-' . random_token(15); }
function generate_client_secret(): string { return 'aurora_secret_' . random_token(32); }
function hash_client_secret(string $secret): string { return sha256_hex($secret); }
function find_client_by_client_id(Store $store, ?string $clientId): ?array {
    if (!$clientId) return null;
    return $store->findOne('clients', fn($c) => ($c['clientId'] ?? null) === $clientId);
}
function find_client_by_id(Store $store, ?string $id): ?array { return $store->get('clients', $id); }
function is_valid_redirect_uri($uri): bool {
    if (!is_string($uri) || $uri === '' || strlen($uri) > 2048) return false;
    $u = parse_url($uri);
    if (!$u || empty($u['scheme']) || empty($u['host'])) return false;
    if (!in_array(strtolower($u['scheme']), ['http', 'https'], true)) return false;
    if (isset($u['fragment'])) return false;
    return true;
}
function parse_uri_list($text): array {
    $out = [];
    foreach (preg_split('/\r?\n/', (string)$text) as $raw) {
        $line = trim($raw);
        if ($line === '' || in_array($line, $out, true)) continue;
        $out[] = $line;
    }
    return $out;
}
function validate_client_input(array $input): array {
    $errors = [];
    $name = trim((string)($input['name'] ?? ''));
    if ($name === '') $errors['name'] = '请输入应用名称';
    elseif (mb_strlen($name) > 100) $errors['name'] = '应用名称不能超过 100 个字符';
    $description = trim((string)($input['description'] ?? ''));
    if (mb_strlen($description) > 500) $errors['description'] = '应用描述不能超过 500 个字符';
    $homepageUrl = trim((string)($input['homepageUrl'] ?? ''));
    if ($homepageUrl !== '') {
        $u = parse_url($homepageUrl);
        if (!$u || !in_array(strtolower($u['scheme'] ?? ''), ['http', 'https'], true)) $errors['homepageUrl'] = '主页地址必须是 http(s) 地址';
    }
    $redirectUris = is_array($input['redirectUris'] ?? null) ? $input['redirectUris'] : parse_uri_list($input['redirectUris'] ?? '');
    if (!$redirectUris) $errors['redirectUris'] = '至少需要一个授权回调地址';
    elseif (count($redirectUris) > 10) $errors['redirectUris'] = '回调地址最多 10 个';
    else {
        foreach ($redirectUris as $uri) if (!is_valid_redirect_uri($uri)) { $errors['redirectUris'] = '回调地址不合法（需为不含 # 片段的 http(s) 绝对地址）：' . $uri; break; }
    }
    $postLogoutRedirectUris = is_array($input['postLogoutRedirectUris'] ?? null) ? $input['postLogoutRedirectUris'] : parse_uri_list($input['postLogoutRedirectUris'] ?? '');
    if (count($postLogoutRedirectUris) > 10) $errors['postLogoutRedirectUris'] = '退出后跳转地址最多 10 个';
    else {
        foreach ($postLogoutRedirectUris as $uri) if (!is_valid_redirect_uri($uri)) { $errors['postLogoutRedirectUris'] = '退出后跳转地址不合法（需为不含 # 片段的 http(s) 绝对地址）：' . $uri; break; }
    }
    $backchannelLogoutUri = trim((string)($input['backchannelLogoutUri'] ?? ''));
    if ($backchannelLogoutUri !== '' && !is_valid_redirect_uri($backchannelLogoutUri)) $errors['backchannelLogoutUri'] = 'Back-Channel 登出通知地址不合法（需为不含 # 片段的 http(s) 绝对地址）';
    $frontchannelLogoutUri = trim((string)($input['frontchannelLogoutUri'] ?? ''));
    if ($frontchannelLogoutUri !== '' && !is_valid_redirect_uri($frontchannelLogoutUri)) $errors['frontchannelLogoutUri'] = 'Front-Channel 登出地址不合法（需为不含 # 片段的 http(s) 绝对地址）';
    return [
        'errors' => $errors,
        'error' => $errors ? reset($errors) : null,
        'values' => [
            'name' => $name, 'description' => $description, 'homepageUrl' => $homepageUrl,
            'redirectUris' => $redirectUris, 'postLogoutRedirectUris' => $postLogoutRedirectUris,
            'backchannelLogoutUri' => $backchannelLogoutUri, 'frontchannelLogoutUri' => $frontchannelLogoutUri,
        ],
    ];
}
function create_client(Store $store, array $input): array {
    $isPublic = !empty($input['isPublic']);
    $clientSecret = $isPublic ? null : generate_client_secret();
    $scopes = array_values(array_filter($input['scopes'] ?? ['openid', 'email', 'profile', 'offline_access'], fn($s) => in_array($s, SUPPORTED_SCOPES, true)));
    $client = $store->insert('clients', [
        'clientId' => $input['clientId'] ?? generate_client_id(),
        'clientSecretHash' => $clientSecret ? hash_client_secret($clientSecret) : null,
        'secretIssuedAt' => now_iso(),
        'name' => $input['name'],
        'description' => $input['description'] ?? '',
        'homepageUrl' => $input['homepageUrl'] ?? '',
        'redirectUris' => $input['redirectUris'] ?? [],
        'postLogoutRedirectUris' => $input['postLogoutRedirectUris'] ?? [],
        'backchannelLogoutUri' => ($input['backchannelLogoutUri'] ?? '') ?: null,
        'frontchannelLogoutUri' => ($input['frontchannelLogoutUri'] ?? '') ?: null,
        'scopes' => $scopes ?: DEFAULT_SCOPES,
        'isPublic' => $isPublic,
        'ownerUserId' => $input['ownerUserId'] ?? null,
        'source' => $input['source'] ?? 'console',
        'registeredIp' => $input['registeredIp'] ?? null,
        'disabled' => false,
    ]);
    return ['client' => $client, 'clientSecret' => $clientSecret];
}
function extract_client_auth(Context $ctx, array $params): array {
    $clientId = null; $clientSecret = null; $method = 'none';
    $auth = $ctx->header('authorization');
    if ($auth && preg_match('/^basic\s+/i', $auth)) {
        $method = 'client_secret_basic';
        $decoded = base64_decode(trim(preg_replace('/^basic\s+/i', '', $auth)));
        $idx = strpos($decoded, ':');
        if ($idx === false) throw new OAuthError('invalid_client', 'Basic 认证头格式错误', 401, ['WWW-Authenticate' => 'Basic realm="Aurora ID"']);
        $rawId = substr($decoded, 0, $idx); $rawSecret = substr($decoded, $idx + 1);
        $clientId = rawurldecode($rawId); $clientSecret = rawurldecode($rawSecret);
    } elseif (array_key_exists('client_id', $params) || array_key_exists('client_secret', $params)) {
        $method = array_key_exists('client_secret', $params) ? 'client_secret_post' : 'none';
        $clientId = $params['client_id'] ?? null;
        $clientSecret = $params['client_secret'] ?? null;
    }
    if (!$clientId) throw new OAuthError('invalid_client', '缺少客户端认证信息', 401, ['WWW-Authenticate' => 'Basic realm="Aurora ID"']);
    return ['clientId' => (string)$clientId, 'clientSecret' => $clientSecret === null ? null : (string)$clientSecret, 'method' => $method];
}
function authenticate_client(Context $ctx, Store $store, array $params): array {
    $creds = extract_client_auth($ctx, $params);
    $client = find_client_by_client_id($store, $creds['clientId']);
    $challenge = ['WWW-Authenticate' => 'Basic realm="Aurora ID"'];
    if (!$client || !empty($client['disabled'])) throw new OAuthError('invalid_client', '客户端认证失败', 401, $challenge);
    if (!empty($client['isPublic'])) return $client;
    if ($creds['clientSecret'] === null) throw new OAuthError('invalid_client', '缺少 client_secret', 401, $challenge);
    if (empty($client['clientSecretHash']) || !timing_safe_equal(hash_client_secret($creds['clientSecret']), (string)$client['clientSecretHash'])) {
        throw new OAuthError('invalid_client', '客户端认证失败', 401, $challenge);
    }
    return $client;
}

/* ------------------------------ 授权码与令牌 ------------------------------ */

function hash_authorization_code(string $code): string { return sha256_base64url($code); }
function issue_authorization_code(Store $store, array $config, array $input): array {
    $code = random_token(32);
    $record = $store->insert('authCodes', [
        'codeHash' => hash_authorization_code($code),
        'clientId' => $input['clientId'],
        'userId' => $input['userId'],
        'redirectUri' => $input['redirectUri'],
        'scopes' => $input['scopes'],
        'codeChallenge' => $input['codeChallenge'] ?? null,
        'codeChallengeMethod' => $input['codeChallengeMethod'] ?? null,
        'nonce' => $input['nonce'] ?? null,
        'authTime' => $input['authTime'] ?? now_iso(),
        'amr' => $input['amr'] ?? null,
        'acr' => $input['acr'] ?? null,
        'expiresAt' => now_iso(time() + (int)$config['security']['auth_code_ttl']),
        'usedAt' => null,
    ]);
    return ['code' => $code, 'record' => $record];
}
function user_claims_for_scopes(array $user, array $scopes): array {
    $claims = [];
    if (in_array('email', $scopes, true)) { $claims['email'] = $user['email']; $claims['email_verified'] = (bool)($user['emailVerified'] ?? false); }
    if (in_array('profile', $scopes, true)) { $claims['name'] = $user['name']; if (!empty($user['picture'])) $claims['picture'] = $user['picture']; }
    return $claims;
}
function issue_access_token(array $config, array $keys, string $clientId, string $userId, array $scopes): array {
    $now = time();
    $payload = [
        'iss' => $config['app']['issuer'], 'sub' => $userId, 'aud' => $clientId, 'client_id' => $clientId,
        'scope' => implode(' ', $scopes), 'token_use' => 'access', 'iat' => $now,
        'exp' => $now + (int)$config['security']['access_token_ttl'], 'jti' => random_token(16),
    ];
    return ['token' => Jwt::sign($payload, $keys['privateKey'], $keys['kid'], 'at+jwt'), 'claims' => $payload];
}
function issue_id_token(array $config, array $keys, string $clientId, array $user, array $scopes, ?string $nonce, ?string $authTime, ?array $amr, ?string $acr): array {
    $now = time();
    $amrList = normalize_amr($amr && count($amr) ? $amr : ['pwd']);
    $payload = [
        'iss' => $config['app']['issuer'], 'sub' => $user['id'], 'aud' => $clientId, 'azp' => $clientId, 'iat' => $now,
        'exp' => $now + (int)$config['security']['id_token_ttl'],
        'auth_time' => unix_seconds($authTime ?? time()),
        'amr' => $amrList, 'acr' => $acr ?: acr_for_amr($amrList),
    ];
    $payload = array_merge($payload, user_claims_for_scopes($user, $scopes));
    if ($nonce) $payload['nonce'] = $nonce;
    return ['token' => Jwt::sign($payload, $keys['privateKey'], $keys['kid'], 'JWT'), 'claims' => $payload];
}
function issue_token_response(array $config, Store $store, array $keys, array $client, array $user, array $scopes, ?string $nonce = null, ?string $authTime = null, ?array $amr = null, ?string $acr = null, bool $includeRefreshToken = false, ?string $grantId = null, ?string $parentRefreshId = null): array {
    $access = issue_access_token($config, $keys, $client['clientId'], $user['id'], $scopes);
    $response = ['access_token' => $access['token'], 'token_type' => 'Bearer', 'expires_in' => (int)$config['security']['access_token_ttl'], 'scope' => implode(' ', $scopes)];
    if (in_array('openid', $scopes, true)) {
        $response['id_token'] = issue_id_token($config, $keys, $client['clientId'], $user, $scopes, $nonce, $authTime, $amr, $acr)['token'];
    }
    if ($includeRefreshToken && in_array('offline_access', $scopes, true)) {
        $family = $grantId ?? random_token(16);
        $refreshToken = random_token(32);
        $store->insert('refreshTokens', [
            'tokenHash' => sha256_base64url($refreshToken), 'grantId' => $family, 'clientId' => $client['clientId'], 'userId' => $user['id'],
            'scopes' => $scopes, 'authTime' => $authTime ?? now_iso(), 'amr' => normalize_amr($amr && count($amr) ? $amr : ['pwd']),
            'acr' => $acr ?: acr_for_amr($amr ?? []), 'expiresAt' => now_iso(time() + (int)$config['security']['refresh_token_ttl']),
            'accessJtis' => [$access['claims']['jti']], 'rotatedFrom' => $parentRefreshId, 'revokedAt' => null, 'revokedReason' => null,
        ]);
        $response['refresh_token'] = $refreshToken;
    }
    return $response;
}
function revoke_jti(Store $store, ?string $jti, $expiresAt = null): void {
    if (!$jti) return;
    if ($store->findOne('revokedJtis', fn($r) => ($r['jti'] ?? null) === $jti)) return;
    $exp = is_numeric($expiresAt) ? (int)$expiresAt : unix_seconds($expiresAt ?? time());
    $store->insert('revokedJtis', ['id' => 'jti_' . $jti, 'jti' => $jti, 'exp' => $exp]);
}
function is_jti_revoked(Store $store, ?string $jti): bool {
    if (!$jti) return false;
    return (bool)$store->findOne('revokedJtis', fn($r) => ($r['jti'] ?? null) === $jti);
}
function revoke_grant_family(Store $store, string $grantId, string $reason = 'revoked'): int {
    $now = now_iso(); $count = 0;
    foreach ($store->find('refreshTokens', fn($r) => ($r['grantId'] ?? null) === $grantId && empty($r['revokedAt'])) as $record) {
        $store->update('refreshTokens', $record['id'], ['revokedAt' => $now, 'revokedReason' => $reason]);
        $count++;
        foreach ($record['accessJtis'] ?? [] as $jti) revoke_jti($store, $jti, $record['expiresAt']);
    }
    return $count;
}
function revoke_grants_for_user_client(Store $store, string $userId, string $clientId, string $reason = 'revoked'): int {
    $grantIds = [];
    foreach ($store->find('refreshTokens', fn($r) => ($r['userId'] ?? null) === $userId && ($r['clientId'] ?? null) === $clientId && empty($r['revokedAt'])) as $r) $grantIds[$r['grantId']] = true;
    $count = 0;
    foreach (array_keys($grantIds) as $grantId) $count += revoke_grant_family($store, $grantId, $reason);
    return $count;
}
function revoke_grants_for_client(Store $store, string $clientId, string $reason = 'client_deleted'): int {
    $grantIds = [];
    foreach ($store->find('refreshTokens', fn($r) => ($r['clientId'] ?? null) === $clientId && empty($r['revokedAt'])) as $r) $grantIds[$r['grantId']] = true;
    $count = 0;
    foreach (array_keys($grantIds) as $grantId) $count += revoke_grant_family($store, $grantId, $reason);
    return $count;
}
function verify_access_token(array $config, array $keys, Store $store, string $token): array {
    if ($token === '') throw new RuntimeException('缺少 access token');
    $payload = Jwt::verify($token, $keys['publicKey']);
    if (($payload['token_use'] ?? '') !== 'access') throw new RuntimeException('令牌类型不正确');
    if (($payload['iss'] ?? '') !== $config['app']['issuer']) throw new RuntimeException('令牌签发者不匹配');
    if (($payload['exp'] ?? 0) <= time()) throw new RuntimeException('access token 已过期');
    if (empty($payload['sub']) || empty($payload['client_id'])) throw new RuntimeException('令牌缺少必要声明');
    if (is_jti_revoked($store, $payload['jti'] ?? null)) throw new RuntimeException('access token 已被撤销');
    return $payload;
}

/* ------------------------------ 授权同意 ------------------------------ */

function get_consent(Store $store, string $userId, string $clientId): ?array {
    return $store->findOne('consents', fn($c) => ($c['userId'] ?? null) === $userId && ($c['clientId'] ?? null) === $clientId);
}
function has_consent(Store $store, string $userId, string $clientId, array $scopes): bool {
    $consent = get_consent($store, $userId, $clientId);
    if (!$consent) return false;
    $granted = (array)($consent['scopes'] ?? []);
    foreach ($scopes as $scope) if (!in_array($scope, $granted, true)) return false;
    return true;
}
function grant_consent(Store $store, string $userId, string $clientId, array $scopes): array {
    $existing = get_consent($store, $userId, $clientId);
    if ($existing) {
        $merged = array_values(array_unique(array_merge((array)($existing['scopes'] ?? []), $scopes)));
        return $store->update('consents', $existing['id'], ['scopes' => $merged]);
    }
    return $store->insert('consents', ['userId' => $userId, 'clientId' => $clientId, 'scopes' => array_values(array_unique($scopes)), 'grantedAt' => now_iso()]);
}
function revoke_consent(Store $store, string $userId, string $clientId): int {
    return $store->removeWhere('consents', fn($c) => ($c['userId'] ?? null) === $userId && ($c['clientId'] ?? null) === $clientId);
}
function revoke_consents_for_client(Store $store, string $clientId): int {
    return $store->removeWhere('consents', fn($c) => ($c['clientId'] ?? null) === $clientId);
}
function list_consents(Store $store, string $userId): array {
    return $store->find('consents', fn($c) => ($c['userId'] ?? null) === $userId);
}
