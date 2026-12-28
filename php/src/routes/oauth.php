<?php
declare(strict_types=1);

function register_oauth_routes(App $app, array $deps): void {
    $config = $deps['config']; $store = $deps['store']; $keys = $deps['keys']; $keyring = $deps['keyring'];

    /* ---------------- 发现文档与 JWKS ---------------- */

    $discovery = function (Context $ctx) use ($config, $keys) {
        $issuer = $config['app']['issuer'];
        $ctx->set('Cache-Control', 'public, max-age=300');
        $ctx->json([
            'issuer' => $issuer,
            'authorization_endpoint' => $issuer . '/oauth2/auth',
            'token_endpoint' => $issuer . '/oauth2/token',
            'introspection_endpoint' => $issuer . '/oauth2/introspect',
            'userinfo_endpoint' => $issuer . '/oauth2/userinfo',
            'jwks_uri' => $issuer . '/oauth2/jwks',
            'revocation_endpoint' => $issuer . '/oauth2/revoke',
            'end_session_endpoint' => $issuer . '/logout',
            'response_types_supported' => ['code'],
            'response_modes_supported' => ['query'],
            'grant_types_supported' => ['authorization_code', 'refresh_token', 'client_credentials'],
            'subject_types_supported' => ['public'],
            'id_token_signing_alg_values_supported' => [$keys['alg'] ?? 'RS256'],
            'scopes_supported' => array_column(SCOPE_DEFINITIONS, 'key'),
            'token_endpoint_auth_methods_supported' => ['client_secret_basic', 'client_secret_post', 'none'],
            'revocation_endpoint_auth_methods_supported' => ['client_secret_basic', 'client_secret_post', 'none'],
            'code_challenge_methods_supported' => ['S256'],
            'prompt_values_supported' => ['none', 'login', 'consent', 'select_account'],
            'introspection_endpoint_auth_methods_supported' => ['client_secret_basic', 'client_secret_post'],
            'claims_supported' => ['sub', 'iss', 'aud', 'exp', 'iat', 'auth_time', 'nonce', 'azp', 'amr', 'acr', 'email', 'email_verified', 'name', 'picture', 'updated_at'],
            'acr_values_supported' => ACR_VALUES_SUPPORTED,
            'service_documentation' => $issuer . '/',
        ], 200);
    };
    $app->get('/.well-known/openid-configuration', $discovery);
    $app->get('/.well-known/oauth-authorization-server', $discovery);

    $jwks = function (Context $ctx) use ($keyring) {
        $ctx->set('Cache-Control', 'public, max-age=300');
        $ctx->json($keyring->jwksDocument(), 200);
    };
    $app->get('/oauth2/jwks', $jwks);
    $app->get('/oauth2/v3/certs', $jwks);

    /* ---------------- 授权端点 ---------------- */

    $renderAuthError = function (Context $ctx, int $status, string $title, string $message, string $code = 'invalid_request') {
        render_page($ctx, 'error', ['title' => $title, 'status' => $status, 'message' => $message, 'code' => $code], ['status' => $status]);
    };
    $stripLoginPrompts = function (array $query): string {
        if (!isset($query['prompt'])) return http_build_query($query, '', '&', PHP_QUERY_RFC3986);
        $remaining = array_values(array_filter(preg_split('/\s+/', (string)$query['prompt']), fn($v) => $v !== '' && $v !== 'login' && $v !== 'select_account'));
        if ($remaining) $query['prompt'] = implode(' ', $remaining); else unset($query['prompt']);
        return http_build_query($query, '', '&', PHP_QUERY_RFC3986);
    };

    $authorize = function (Context $ctx) use ($config, $store, $renderAuthError, $stripLoginPrompts) {
        $parsed = read_query_single($ctx, ['response_type', 'client_id', 'redirect_uri', 'scope', 'state', 'nonce', 'code_challenge', 'code_challenge_method', 'prompt', 'login_hint', 'acr_values']);
        if (!empty($parsed['error'])) { $renderAuthError($ctx, 400, '无效的授权请求', $parsed['error']); return; }
        $params = $parsed['values'];
        $client = !empty($params['client_id']) ? find_client_by_client_id($store, $params['client_id']) : null;
        if (!$client || !empty($client['disabled'])) { $renderAuthError($ctx, 400, '无效的授权请求', 'client_id 缺失或对应的应用不存在，请返回应用检查配置。'); return; }
        $redirectUri = $params['redirect_uri'] ?? '';
        if ($redirectUri === '' || !in_array($redirectUri, (array)($client['redirectUris'] ?? []), true)) {
            $renderAuthError($ctx, 400, '无效的授权请求', 'redirect_uri 未在应用控制台中注册，或与注册地址不完全一致。'); return;
        }
        $state = $params['state'] ?? null;
        $fail = function (string $error, string $description) use ($ctx, $redirectUri, $state) { redirect_error($ctx, $redirectUri, $state, $error, $description); };

        if (empty($params['response_type'])) { $fail('invalid_request', '缺少 response_type'); return; }
        if ($params['response_type'] !== 'code') { $fail('unsupported_response_type', '仅支持 response_type=code'); return; }

        if (!isset($params['scope']) || trim($params['scope']) === '') {
            $scopes = array_values(array_filter(DEFAULT_SCOPES, fn($s) => in_array($s, (array)($client['scopes'] ?? []), true)));
        } else { $scopes = parse_scopes($params['scope']); }
        if (!$scopes) { $fail('invalid_scope', '请求的 scope 为空或无效'); return; }
        $notAllowed = array_values(array_filter($scopes, fn($s) => !in_array($s, (array)($client['scopes'] ?? []), true)));
        if ($notAllowed) { $fail('invalid_scope', '应用未被允许请求以下 scope: ' . implode(', ', $notAllowed)); return; }

        if (isset($params['code_challenge'])) {
            if (($params['code_challenge_method'] ?? '') !== 'S256') { $fail('invalid_request', '仅支持 code_challenge_method=S256，且必须显式提供'); return; }
            if (!preg_match('/^[A-Za-z0-9\-_]{43}$/', $params['code_challenge'])) { $fail('invalid_request', 'code_challenge 格式不正确'); return; }
        } else {
            if (isset($params['code_challenge_method'])) { $fail('invalid_request', '提供了 code_challenge_method 但缺少 code_challenge'); return; }
            if (!empty($client['isPublic'])) { $fail('invalid_request', '公共客户端必须使用 PKCE（code_challenge + code_challenge_method=S256）'); return; }
        }

        $prompts = [];
        if (isset($params['prompt'])) {
            $prompts = array_values(array_unique(array_filter(preg_split('/\s+/', $params['prompt']))));
            foreach ($prompts as $p) if (!in_array($p, ['none', 'login', 'consent', 'select_account'], true)) { $fail('invalid_request', '不支持的 prompt 值: ' . $p); return; }
            if (in_array('none', $prompts, true) && count($prompts) > 1) { $fail('invalid_request', 'prompt=none 不能与其他值同时使用'); return; }
        }
        $requestedAcr = isset($params['acr_values']) ? array_values(array_unique(array_filter(preg_split('/\s+/', $params['acr_values'])))) : [];
        $loopFreeQuery = $stripLoginPrompts($ctx->query);
        $loopFreePath = '/oauth2/auth' . ($loopFreeQuery !== '' ? '?' . $loopFreeQuery : '');
        $user = $ctx->state['user'] ?? null;
        $session = $ctx->state['session'] ?? null;

        if (in_array(ACR_MFA, $requestedAcr, true)) {
            $currentAmr = (array)($session['amr'] ?? []);
            $satisfied = in_array('otp', $currentAmr, true) || in_array('recovery-code', $currentAmr, true);
            if (!$satisfied) {
                if (in_array('none', $prompts, true)) { $fail('unmet_authentication_requirements', '当前会话未经过多因素认证'); return; }
                if (!$user) { $ctx->redirect('/login?continue=' . rawurlencode($loopFreePath), 302); return; }
                if (empty($user['mfa']['enabled'])) { $fail('unmet_authentication_requirements', '该账户未启用二次验证，无法满足 acr_values 要求'); return; }
                $ctx->redirect('/login?reauth=1&continue=' . rawurlencode($loopFreePath), 302); return;
            }
        }
        $wantsFreshLogin = in_array('login', $prompts, true);
        $wantsSelectAccount = in_array('select_account', $prompts, true);

        $insertAuthRequest = function () use ($config, $store, $client, $redirectUri, $scopes, $state, $params, $prompts, $loopFreeQuery, $user) {
            return $store->insert('authRequests', [
                'id' => 'req_' . random_token(16), 'clientId' => $client['clientId'], 'redirectUri' => $redirectUri, 'scopes' => $scopes,
                'state' => $state, 'nonce' => $params['nonce'] ?? null, 'codeChallenge' => $params['code_challenge'] ?? null,
                'codeChallengeMethod' => $params['code_challenge_method'] ?? null, 'prompt' => $prompts, 'loginHint' => $params['login_hint'] ?? null,
                'originalQuery' => $loopFreeQuery, 'userId' => $user['id'], 'expiresAt' => now_iso(time() + (int)$config['security']['auth_request_ttl']),
            ]);
        };

        if ($wantsSelectAccount && $user) {
            if (in_array('none', $prompts, true)) { $fail('account_selection_required', '需要选择账户'); return; }
            $authRequest = $insertAuthRequest();
            render_page($ctx, 'select-account', [
                'title' => '选择账户', 'client' => ['name' => $client['name']], 'requestId' => $authRequest['id'],
                'switchUrl' => '/login?reauth=1&continue=' . rawurlencode($loopFreePath),
            ]);
            return;
        }
        if (!$user || $wantsFreshLogin) {
            if (in_array('none', $prompts, true)) { $fail('login_required', '用户尚未登录'); return; }
            $loginUrl = '/login?continue=' . rawurlencode($loopFreePath);
            if ($wantsFreshLogin || $wantsSelectAccount) $loginUrl .= '&reauth=1';
            if (!empty($params['login_hint'])) $loginUrl .= '&login_hint=' . rawurlencode($params['login_hint']);
            $ctx->redirect($loginUrl, 302); return;
        }
        $needsConsent = in_array('consent', $prompts, true) || !has_consent($store, $user['id'], $client['clientId'], $scopes);
        if ($needsConsent) {
            if (in_array('none', $prompts, true)) { $fail('consent_required', '用户尚未授权该应用'); return; }
            $authRequest = $insertAuthRequest();
            render_page($ctx, 'consent', [
                'title' => '授权访问 ' . $client['name'],
                'client' => ['name' => $client['name'], 'description' => $client['description'] ?? '', 'homepageUrl' => $client['homepageUrl'] ?? '', 'initial' => mb_strtoupper(mb_substr($client['name'] ?: 'A', 0, 1))],
                'scopes' => describe_scopes($scopes), 'requestId' => $authRequest['id'],
                'switchUrl' => '/login?reauth=1&continue=' . rawurlencode($loopFreePath), 'error' => null, 'hideHeader' => true,
            ]);
            return;
        }
        $amr = (array)($session['amr'] ?? ['pwd']);
        $issued = issue_authorization_code($store, $config, [
            'clientId' => $client['clientId'], 'userId' => $user['id'], 'redirectUri' => $redirectUri, 'scopes' => $scopes,
            'codeChallenge' => $params['code_challenge'] ?? null, 'codeChallengeMethod' => $params['code_challenge_method'] ?? null,
            'nonce' => $params['nonce'] ?? null, 'authTime' => $session['authTime'] ?? null, 'amr' => $amr, 'acr' => acr_for_amr($amr),
        ]);
        record_audit($store, ['type' => 'oauth.authorize_allowed', 'userId' => $user['id'], 'clientId' => $client['clientId'], 'ip' => $ctx->ip]);
        redirect_with_params($ctx, $redirectUri, ['code' => $issued['code'], 'state' => $state, 'iss' => $config['app']['issuer']]);
    };
    $app->get('/oauth2/auth', $authorize);
    $app->get('/oauth2/v2/auth', $authorize);

    /* ---------------- 同意页提交 ---------------- */

    $app->post('/oauth2/consent', function (Context $ctx) use ($config, $store, $renderAuthError) {
        $body = $ctx->body(); verify_csrf($ctx, $body['_csrf'] ?? null);
        $decision = single($body['decision'] ?? null);
        $requestId = (string)(single($body['request_id'] ?? null) ?? '');
        $request = $requestId ? $store->get('authRequests', $requestId) : null;
        $user = $ctx->state['user'] ?? null;
        if (!$request || strtotime((string)$request['expiresAt']) <= time()) {
            if ($request) $store->remove('authRequests', $request['id']);
            $renderAuthError($ctx, 400, '授权请求已过期', '这次授权请求已经过期，请返回应用重新发起登录。', 'expired'); return;
        }
        if (!$user) { $ctx->redirect('/login?continue=' . rawurlencode('/oauth2/auth' . (!empty($request['originalQuery']) ? '?' . $request['originalQuery'] : '')), 302); return; }
        if (($request['userId'] ?? null) !== $user['id']) { $renderAuthError($ctx, 403, '无法完成授权', '当前登录的账户与发起授权请求的账户不一致，请重新发起授权。', 'user_mismatch'); return; }
        $client = find_client_by_client_id($store, $request['clientId']);
        if (!$client || !empty($client['disabled']) || !in_array($request['redirectUri'], (array)($client['redirectUris'] ?? []), true)) {
            $store->remove('authRequests', $request['id']);
            $renderAuthError($ctx, 400, '授权失败', '应用配置已变更，请返回应用重新发起登录。', 'invalid_request'); return;
        }
        if ($decision !== 'allow') {
            $store->remove('authRequests', $request['id']);
            record_audit($store, ['type' => 'oauth.authorize_denied', 'userId' => $user['id'], 'clientId' => $client['clientId'], 'ip' => $ctx->ip]);
            redirect_with_params($ctx, $request['redirectUri'], ['error' => 'access_denied', 'error_description' => '用户拒绝了授权', 'state' => $request['state']]);
            return;
        }
        $scopes = array_values(array_filter((array)($request['scopes'] ?? []), fn($s) => in_array($s, (array)($client['scopes'] ?? []), true)));
        if (!$scopes) {
            $store->remove('authRequests', $request['id']);
            redirect_with_params($ctx, $request['redirectUri'], ['error' => 'invalid_scope', 'error_description' => '没有可授予的有效 scope', 'state' => $request['state']]);
            return;
        }
        grant_consent($store, $user['id'], $client['clientId'], $scopes);
        $session = $ctx->state['session'] ?? null;
        $amr = (array)($session['amr'] ?? ['pwd']);
        $issued = issue_authorization_code($store, $config, [
            'clientId' => $client['clientId'], 'userId' => $user['id'], 'redirectUri' => $request['redirectUri'], 'scopes' => $scopes,
            'codeChallenge' => $request['codeChallenge'] ?? null, 'codeChallengeMethod' => $request['codeChallengeMethod'] ?? null,
            'nonce' => $request['nonce'] ?? null, 'authTime' => $session['authTime'] ?? null, 'amr' => $amr, 'acr' => acr_for_amr($amr),
        ]);
        $store->remove('authRequests', $request['id']);
        record_audit($store, ['type' => 'oauth.authorize_allowed', 'userId' => $user['id'], 'clientId' => $client['clientId'], 'ip' => $ctx->ip]);
        redirect_with_params($ctx, $request['redirectUri'], ['code' => $issued['code'], 'state' => $request['state'], 'iss' => $config['app']['issuer']]);
    });

    /* ---------------- 令牌端点 ---------------- */

    $token = function (Context $ctx) use ($config, $store, $keys) {
        $ct = strtolower((string)($ctx->header('content-type') ?? ''));
        if (!str_starts_with($ct, 'application/x-www-form-urlencoded')) { send_token_error($ctx, 'invalid_request', 'Content-Type 必须为 application/x-www-form-urlencoded'); return; }
        $body = $ctx->body();
        $parsed = read_single_params($ctx, ['grant_type', 'code', 'redirect_uri', 'code_verifier', 'client_id', 'client_secret', 'refresh_token', 'scope'], $body);
        if (!empty($parsed['error'])) { send_token_error($ctx, 'invalid_request', $parsed['error']); return; }
        $params = $parsed['values'];
        try {
            if (empty($params['grant_type'])) throw new OAuthError('invalid_request', '缺少 grant_type');
            if ($params['grant_type'] === 'client_credentials') {
                $client = authenticate_client($ctx, $store, $params);
                if (!empty($client['isPublic'])) throw new OAuthError('invalid_client', '公共客户端不能使用 client_credentials', 401);
                $scopes = (array)($client['scopes'] ?? []);
                if (isset($params['scope'])) {
                    $requested = parse_scopes($params['scope']);
                    if (!$requested || array_filter($requested, fn($s) => !is_valid_scope_token($s))) throw new OAuthError('invalid_scope', '请求的 scope 无效');
                    foreach ($requested as $s) if (!in_array($s, (array)($client['scopes'] ?? []), true)) throw new OAuthError('invalid_scope', '不能扩大客户端的授权范围: ' . $s);
                    $scopes = $requested;
                }
                $access = issue_access_token($config, $keys, $client['clientId'], $client['clientId'], $scopes);
                record_audit($store, ['type' => 'oauth.client_credentials', 'clientId' => $client['clientId'], 'ip' => $ctx->ip, 'detail' => implode(' ', $scopes)]);
                $ctx->set('Pragma', 'no-cache');
                $ctx->json(['access_token' => $access['token'], 'token_type' => 'Bearer', 'expires_in' => (int)$config['security']['access_token_ttl'], 'scope' => implode(' ', $scopes)], 200);
                return;
            }
            if ($params['grant_type'] === 'authorization_code') {
                $client = authenticate_client($ctx, $store, $params);
                if (empty($params['code'])) throw new OAuthError('invalid_request', '缺少 code');
                $codeHash = hash_authorization_code($params['code']);
                $record = $store->findOne('authCodes', fn($i) => ($i['codeHash'] ?? null) === $codeHash);
                if (!$record) throw new OAuthError('invalid_grant', '授权码无效');
                if (!empty($record['usedAt'])) throw new OAuthError('invalid_grant', '授权码已被使用');
                if (strtotime((string)$record['expiresAt']) <= time()) throw new OAuthError('invalid_grant', '授权码已过期');
                if (($record['clientId'] ?? null) !== $client['clientId']) throw new OAuthError('invalid_grant', '授权码不属于该客户端');
                if (empty($params['redirect_uri']) || $params['redirect_uri'] !== $record['redirectUri']) throw new OAuthError('invalid_grant', 'redirect_uri 与授权请求不一致');
                if (!empty($record['codeChallenge'])) {
                    if (empty($params['code_verifier'])) throw new OAuthError('invalid_grant', '缺少 code_verifier');
                    if (!verify_pkce($params['code_verifier'], $record['codeChallenge'], $record['codeChallengeMethod'] ?? 'S256')) throw new OAuthError('invalid_grant', 'code_verifier 校验失败');
                } elseif (!empty($client['isPublic'])) throw new OAuthError('invalid_grant', '公共客户端必须使用 PKCE');
                $store->update('authCodes', $record['id'], ['usedAt' => now_iso()]);
                $user = $store->get('users', $record['userId']);
                if (!$user || !empty($user['disabled'])) throw new OAuthError('invalid_grant', '用户不存在或已被禁用');
                $includeRefresh = in_array('offline_access', (array)($record['scopes'] ?? []), true);
                $response = issue_token_response(
                    $config, $store, $keys, $client, $user, (array)$record['scopes'], $record['nonce'] ?? null, $record['authTime'] ?? null,
                    $record['amr'] ?? null, $record['acr'] ?? null, $includeRefresh
                );
                record_audit($store, ['type' => 'oauth.token_issued', 'userId' => $user['id'], 'clientId' => $client['clientId'], 'ip' => $ctx->ip, 'detail' => implode(' ', (array)$record['scopes'])]);
                $ctx->set('Pragma', 'no-cache');
                $ctx->json($response, 200);
                return;
            }
            if ($params['grant_type'] === 'refresh_token') {
                $client = authenticate_client($ctx, $store, $params);
                if (empty($params['refresh_token'])) throw new OAuthError('invalid_request', '缺少 refresh_token');
                $tokenHash = sha256_base64url($params['refresh_token']);
                $record = $store->findOne('refreshTokens', fn($i) => ($i['tokenHash'] ?? null) === $tokenHash);
                if (!$record) throw new OAuthError('invalid_grant', 'refresh_token 无效');
                if (($record['clientId'] ?? null) !== $client['clientId']) throw new OAuthError('invalid_grant', 'refresh_token 不属于该客户端');
                if (!empty($record['revokedAt'])) {
                    if (!empty($record['rotatedAt']) || ($record['revokedReason'] ?? '') === 'rotated') {
                        revoke_grant_family($store, $record['grantId'], 'refresh_token_reuse');
                        record_audit($store, ['type' => 'oauth.refresh_reuse_detected', 'userId' => $record['userId'], 'clientId' => $client['clientId'], 'ip' => $ctx->ip]);
                    }
                    throw new OAuthError('invalid_grant', 'refresh_token 已失效，请重新登录');
                }
                if (strtotime((string)$record['expiresAt']) <= time()) throw new OAuthError('invalid_grant', 'refresh_token 已过期');
                $user = $store->get('users', $record['userId']);
                if (!$user || !empty($user['disabled'])) throw new OAuthError('invalid_grant', '用户不存在或已被禁用');
                $scopes = (array)($record['scopes'] ?? []);
                if (isset($params['scope'])) {
                    $requested = parse_scopes($params['scope']);
                    if (!$requested || array_filter($requested, fn($s) => !is_valid_scope_token($s))) throw new OAuthError('invalid_scope', '请求的 scope 无效');
                    foreach ($requested as $s) if (!in_array($s, (array)($record['scopes'] ?? []), true)) throw new OAuthError('invalid_scope', '不能扩大 refresh_token 的授权范围: ' . $s);
                    $scopes = $requested;
                }
                $store->update('refreshTokens', $record['id'], ['revokedAt' => now_iso(), 'revokedReason' => 'rotated', 'rotatedAt' => now_iso()]);
                $response = issue_token_response(
                    $config, $store, $keys, $client, $user, $scopes, null, $record['authTime'] ?? null,
                    $record['amr'] ?? null, $record['acr'] ?? null, true, $record['grantId'], $record['id']
                );
                record_audit($store, ['type' => 'oauth.refresh', 'userId' => $user['id'], 'clientId' => $client['clientId'], 'ip' => $ctx->ip]);
                $ctx->set('Pragma', 'no-cache');
                $ctx->json($response, 200);
                return;
            }
            throw new OAuthError('unsupported_grant_type', '不支持的 grant_type: ' . $params['grant_type']);
        } catch (OAuthError $e) {
            send_token_error($ctx, $e->error, $e->description, $e->status, $e->headers);
        } catch (Throwable $e) {
            send_token_error($ctx, 'server_error', '服务器内部错误', 500);
        }
    };
    $app->post('/oauth2/token', $token);
    $app->post('/oauth2/v4/token', $token);

    /* ---------------- UserInfo ---------------- */

    $userinfo = function (Context $ctx) use ($config, $store, $keys) {
        $bearerError = function (int $status, string $error, string $description, string $extra = '') use ($ctx) {
            $ctx->set('WWW-Authenticate', 'Bearer error="' . $error . '"' . ($extra !== '' ? ', ' . $extra : ''));
            $ctx->json(['error' => $error, 'error_description' => $description], $status);
        };
        $token = null;
        $auth = $ctx->header('authorization');
        if ($auth && preg_match('/^bearer\s+/i', $auth)) $token = trim(preg_replace('/^bearer\s+/i', '', $auth));
        if (!$token && $ctx->method === 'POST') { $body = $ctx->body(); $token = isset($body['access_token']) ? (string)single($body['access_token']) : null; }
        if (!$token) { $bearerError(401, 'invalid_token', '缺少 access token'); return; }
        try { $payload = verify_access_token($config, $keys, $store, $token); } catch (Throwable $e) { $bearerError(401, 'invalid_token', $e->getMessage()); return; }
        $user = $store->get('users', $payload['sub']);
        if (!$user || !empty($user['disabled'])) { $bearerError(401, 'invalid_token', '用户不存在或已被禁用'); return; }
        $scopes = parse_scopes($payload['scope'] ?? '');
        if (!in_array('openid', $scopes, true)) { $bearerError(403, 'insufficient_scope', '该 access token 缺少 openid scope', 'scope="openid"'); return; }
        $claims = array_merge(['sub' => $user['id']], user_claims_for_scopes($user, $scopes));
        if (!empty($user['updatedAt'])) $claims['updated_at'] = unix_seconds($user['updatedAt']);
        $ctx->set('Pragma', 'no-cache');
        $ctx->json($claims, 200);
    };
    $app->get('/oauth2/userinfo', $userinfo);
    $app->post('/oauth2/userinfo', $userinfo);
    $app->get('/oauth2/v2/userinfo', $userinfo);
    $app->post('/oauth2/v2/userinfo', $userinfo);

    /* ---------------- 令牌撤销 ---------------- */

    $revoke = function (Context $ctx) use ($config, $store) {
        $ct = strtolower((string)($ctx->header('content-type') ?? ''));
        if (!str_starts_with($ct, 'application/x-www-form-urlencoded')) { send_token_error($ctx, 'invalid_request', 'Content-Type 必须为 application/x-www-form-urlencoded'); return; }
        $body = $ctx->body();
        $parsed = read_single_params($ctx, ['token', 'token_type_hint', 'client_id', 'client_secret'], $body);
        if (!empty($parsed['error'])) { send_token_error($ctx, 'invalid_request', $parsed['error']); return; }
        $params = $parsed['values'];
        try {
            $client = authenticate_client($ctx, $store, $params);
            if (empty($params['token'])) throw new OAuthError('invalid_request', '缺少 token');
            $tokenHash = sha256_base64url($params['token']);
            $record = $store->findOne('refreshTokens', fn($i) => ($i['tokenHash'] ?? null) === $tokenHash);
            if ($record && ($record['clientId'] ?? null) === $client['clientId']) {
                revoke_grant_family($store, $record['grantId'], 'revoked_by_client');
                record_audit($store, ['type' => 'oauth.revoke', 'userId' => $record['userId'], 'clientId' => $client['clientId'], 'ip' => $ctx->ip]);
            } else {
                try {
                    $decoded = Jwt::decode($params['token']);
                    $payload = $decoded['payload'];
                    if (($payload['token_use'] ?? '') === 'access' && ($payload['client_id'] ?? '') === $client['clientId'] && ($payload['iss'] ?? '') === $config['app']['issuer'] && !empty($payload['jti'])) {
                        revoke_jti($store, $payload['jti'], $payload['exp'] ?? null);
                        record_audit($store, ['type' => 'oauth.revoke', 'userId' => $payload['sub'] ?? null, 'clientId' => $client['clientId'], 'ip' => $ctx->ip]);
                    }
                } catch (Throwable $e) { /* 静默 */ }
            }
            $ctx->set('Pragma', 'no-cache');
            $ctx->emptyResponse(200);
        } catch (OAuthError $e) { send_token_error($ctx, $e->error, $e->description, $e->status, $e->headers); }
        catch (Throwable $e) { send_token_error($ctx, 'server_error', '服务器内部错误', 500); }
    };
    $app->post('/oauth2/revoke', $revoke);

    /* ---------------- 令牌自省 ---------------- */

    $app->post('/oauth2/introspect', function (Context $ctx) use ($config, $store, $keys) {
        $ct = strtolower((string)($ctx->header('content-type') ?? ''));
        if (!str_starts_with($ct, 'application/x-www-form-urlencoded')) { $ctx->json(['error' => 'invalid_request', 'error_description' => 'Content-Type 必须为 application/x-www-form-urlencoded'], 400); return; }
        try {
            $client = authenticate_client($ctx, $store, []);
            $body = $ctx->body();
            $token = (string)($body['token'] ?? '');
            if ($token === '') { $ctx->json(['active' => false], 200); return; }
            $payload = null;
            try { $payload = verify_access_token($config, $keys, $store, $token); } catch (Throwable $e) { $payload = null; }
            if ($payload) {
                record_audit($store, ['type' => 'oauth.introspect', 'clientId' => $client['clientId'], 'ip' => $ctx->ip]);
                $ctx->json(['active' => true, 'scope' => $payload['scope'] ?? '', 'client_id' => $payload['client_id'] ?? $client['clientId'], 'username' => $payload['sub'] ?? null, 'token_type' => 'Bearer', 'exp' => $payload['exp'] ?? null, 'iat' => $payload['iat'] ?? null, 'sub' => $payload['sub'] ?? null], 200);
                return;
            }
            $hash = sha256_base64url($token);
            $record = $store->findOne('refreshTokens', fn($i) => ($i['tokenHash'] ?? null) === $hash && empty($i['revokedAt']) && strtotime((string)$i['expiresAt']) > time());
            if ($record && ($record['clientId'] ?? null) === $client['clientId']) {
                $ctx->json(['active' => true, 'scope' => implode(' ', (array)($record['scopes'] ?? [])), 'client_id' => $record['clientId'], 'username' => $record['userId'], 'token_type' => 'refresh_token', 'exp' => strtotime((string)$record['expiresAt']), 'iat' => strtotime((string)$record['createdAt']), 'sub' => $record['userId']], 200);
                return;
            }
            $ctx->json(['active' => false], 200);
        } catch (OAuthError $e) {
            if ($e->error === 'invalid_client') { $ctx->json(['error' => 'invalid_client', 'error_description' => $e->description], 401); return; }
            $ctx->json(['active' => false], 200);
        } catch (Throwable $e) { $ctx->json(['active' => false], 200); }
    });

    /* ---------------- select_account 继续 ---------------- */

    $app->post('/oauth2/select-account', function (Context $ctx) use ($config, $store) {
        $body = $ctx->body(); verify_csrf($ctx, $body['_csrf'] ?? null);
        $user = $ctx->state['user'] ?? null;
        if (!$user) { $ctx->redirect('/login', 302); return; }
        $authRequest = $store->get('authRequests', (string)($body['request_id'] ?? ''));
        if (!$authRequest || ($authRequest['userId'] ?? null) !== $user['id'] || strtotime((string)$authRequest['expiresAt']) <= time()) throw new HttpError(400, '授权请求无效或已过期', ['code' => 'invalid_request']);
        $client = find_client_by_client_id($store, $authRequest['clientId']);
        if (!$client || !empty($client['disabled']) || !in_array($authRequest['redirectUri'], (array)($client['redirectUris'] ?? []), true)) {
            $store->remove('authRequests', $authRequest['id']);
            throw new HttpError(400, '应用配置已变更，请重新发起授权', ['code' => 'invalid_request']);
        }
        $scopes = array_values(array_filter((array)($authRequest['scopes'] ?? []), fn($s) => in_array($s, (array)($client['scopes'] ?? []), true)));
        grant_consent($store, $user['id'], $client['clientId'], $scopes);
        $session = $ctx->state['session'] ?? null;
        $amr = (array)($session['amr'] ?? ['pwd']);
        $issued = issue_authorization_code($store, $config, [
            'clientId' => $client['clientId'], 'userId' => $user['id'], 'redirectUri' => $authRequest['redirectUri'], 'scopes' => $scopes,
            'codeChallenge' => $authRequest['codeChallenge'] ?? null, 'codeChallengeMethod' => $authRequest['codeChallengeMethod'] ?? null,
            'nonce' => $authRequest['nonce'] ?? null, 'authTime' => $session['authTime'] ?? null, 'amr' => $amr, 'acr' => acr_for_amr($amr),
        ]);
        $store->remove('authRequests', $authRequest['id']);
        redirect_with_params($ctx, $authRequest['redirectUri'], ['code' => $issued['code'], 'state' => $authRequest['state'], 'iss' => $config['app']['issuer']]);
    });

    /* ---------------- 动态客户端注册 RFC 7591 ---------------- */

    $app->post('/oauth2/register', function (Context $ctx) use ($config, $store) {
        $ct = strtolower((string)($ctx->header('content-type') ?? ''));
        if (!str_starts_with($ct, 'application/json')) { $ctx->json(['error' => 'invalid_request', 'error_description' => 'Content-Type 必须为 application/json'], 400); return; }
        $body = $ctx->body();
        $redirectUris = is_array($body['redirect_uris'] ?? null) ? $body['redirect_uris'] : [];
        if (!$redirectUris) { $ctx->json(['error' => 'invalid_client_metadata', 'error_description' => 'redirect_uris 至少需要一个'], 400); return; }
        foreach ($redirectUris as $uri) if (!is_valid_redirect_uri((string)$uri)) { $ctx->json(['error' => 'invalid_redirect_uri', 'error_description' => '回调地址必须为 http(s) 绝对地址且不含 # 片段'], 400); return; }
        $created = create_client($store, [
            'name' => mb_substr((string)($body['client_name'] ?? '动态注册应用'), 0, 100),
            'description' => mb_substr((string)($body['client_description'] ?? ''), 0, 500),
            'homepageUrl' => mb_substr((string)($body['client_uri'] ?? ''), 0, 500),
            'redirectUris' => array_map('strval', $redirectUris),
            'postLogoutRedirectUris' => is_array($body['post_logout_redirect_uris'] ?? null) ? array_map('strval', $body['post_logout_redirect_uris']) : [],
            'scopes' => is_string($body['scope'] ?? null) ? parse_scopes($body['scope']) : ['openid', 'email', 'profile'],
            'ownerUserId' => null, 'source' => 'dcr', 'registeredIp' => $ctx->ip,
        ]);
        $client = $created['client'];
        record_audit($store, ['type' => 'client.registered_dynamically', 'clientId' => $client['clientId'], 'ip' => $ctx->ip]);
        $ctx->set('Cache-Control', 'no-store');
        $ctx->json([
            'client_id' => $client['clientId'], 'client_secret' => $created['clientSecret'], 'client_secret_expires_at' => 0,
            'client_id_issued_at' => unix_seconds($client['createdAt']), 'client_name' => $client['name'], 'redirect_uris' => $client['redirectUris'],
            'grant_types' => ['authorization_code', 'refresh_token'], 'response_types' => ['code'],
            'token_endpoint_auth_method' => 'client_secret_basic', 'scope' => implode(' ', (array)$client['scopes']),
            'owner_claim_url' => $config['app']['issuer'] . '/apps/claim',
        ], 201);
    });
}
