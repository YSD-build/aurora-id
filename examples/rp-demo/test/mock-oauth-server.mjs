/**
 * 测试用最小 OIDC 授权服务器（mock）。
 * 只实现 examples/rp-demo 用到的端点：
 *   GET  /.well-known/openid-configuration
 *   GET  /.well-known/jwks.json
 *   GET  /oauth2/auth      自动同意授权并带 code + state 跳回 redirect_uri
 *   POST /oauth2/token     支持 authorization_code（含 PKCE 校验）与 refresh_token
 *   GET  /oauth2/userinfo
 *   GET  /logout
 *
 * 仅供自动化测试使用，不是生产实现。
 */
import http from 'node:http';
import crypto from 'node:crypto';
import { signJwt } from '../../../src/crypto/jwt.js';

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function sendJson(res, status, body) {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(payload),
    'Cache-Control': 'no-store',
  });
  res.end(payload);
}

function redirect(res, location) {
  res.writeHead(302, { Location: location, 'Cache-Control': 'no-store' });
  res.end();
}

function sha256Base64Url(text) {
  return crypto.createHash('sha256').update(String(text), 'utf8').digest('base64url');
}

export async function createMockOAuthServer(options = {}) {
  const clientId = options.clientId ?? 'demo-web-app';
  const clientSecret = options.clientSecret ?? 'mock-secret';
  const user = options.user ?? {
    sub: 'user-0001',
    email: 'alice@aurora.dev',
    email_verified: true,
    name: 'Alice Aurora',
    picture: 'http://127.0.0.1/avatar.svg',
    updated_at: 1766000000,
  };

  // 每次启动生成一对新的 RS256 签名密钥。
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const exported = publicKey.export({ format: 'jwk' });
  const kid = 'mock-key-1';
  const publicJwk = { kty: exported.kty, n: exported.n, e: exported.e, use: 'sig', alg: 'RS256', kid };

  let issuer = '';

  /** 供测试断言与构造失败场景的内部状态。 */
  const state = {
    authRequests: [],
    tokenRequests: [],
    userinfoRequests: [],
    logoutRequests: [],
    issuedCodes: new Map(),
    accessTokens: new Map(),
    refreshTokens: new Map(),
    lastIdToken: '',
    generation: 0,
    toggles: {
      rejectNextCode: false,
      tamperIdToken: false,
      claimOverrides: {},
      userinfoFail: false,
    },
  };

  /** 签发 access_token / id_token / refresh_token。 */
  function issueTokens(nonce, scope, isRefresh = false) {
    state.generation += 1;
    const now = Math.floor(Date.now() / 1000);
    const accessPayload = {
      iss: issuer,
      sub: user.sub,
      aud: 'aurora-api',
      client_id: clientId,
      scope,
      iat: now,
      exp: now + 3600,
      jti: 'at-' + crypto.randomBytes(8).toString('hex'),
      gen: state.generation,
    };
    const accessToken = signJwt(accessPayload, { privateKey, kid });

    const idClaims = {
      iss: issuer,
      sub: user.sub,
      aud: clientId,
      iat: now,
      exp: now + 3600,
      auth_time: now,
      email: user.email,
      email_verified: user.email_verified,
      name: user.name,
      picture: user.picture,
    };
    if (nonce) idClaims.nonce = nonce;
    // 失败场景注入：可以覆盖任意声明（如 nonce / aud / iss）。
    Object.assign(idClaims, state.toggles.claimOverrides);
    let idToken = signJwt(idClaims, { privateKey, kid });

    if (state.toggles.tamperIdToken) {
      // 篡改 payload（改邮箱）但保留原签名，制造“签名与内容不匹配”。
      const parts = idToken.split('.');
      const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
      payload.email = 'mallory@evil.example';
      parts[1] = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
      idToken = parts.join('.');
    }

    state.lastIdToken = idToken;
    state.accessTokens.set(accessToken, { sub: user.sub, scope, gen: state.generation });

    // 刷新时轮换 refresh_token；授权码流程同理生成新的。
    const refreshToken = 'rt_' + crypto.randomBytes(16).toString('hex');
    state.refreshTokens.set(refreshToken, { sub: user.sub, gen: state.generation, isRefresh });

    return {
      access_token: accessToken,
      token_type: 'Bearer',
      expires_in: 3600,
      scope,
      id_token: idToken,
      refresh_token: refreshToken,
    };
  }

  function handleAuth(req, res, url) {
    const params = url.searchParams;
    const record = {
      clientId: params.get('client_id') ?? '',
      redirectUri: params.get('redirect_uri') ?? '',
      scope: params.get('scope') ?? '',
      state: params.get('state') ?? '',
      nonce: params.get('nonce') ?? '',
      codeChallenge: params.get('code_challenge') ?? '',
      codeChallengeMethod: params.get('code_challenge_method') ?? '',
      responseType: params.get('response_type') ?? '',
    };
    state.authRequests.push(record);

    if (
      record.clientId !== clientId ||
      record.responseType !== 'code' ||
      record.codeChallengeMethod !== 'S256' ||
      !record.codeChallenge ||
      !/^https?:\/\//.test(record.redirectUri)
    ) {
      sendJson(res, 400, { error: 'invalid_request', error_description: 'mock 授权端点收到非法请求' });
      return;
    }

    const code = 'code_' + crypto.randomBytes(12).toString('hex');
    state.issuedCodes.set(code, { ...record, used: false });

    const location = new URL(record.redirectUri);
    location.searchParams.set('code', code);
    location.searchParams.set('state', record.state);
    redirect(res, location.toString());
  }

  async function handleToken(req, res) {
    const params = new URLSearchParams(await readBody(req));

    // 解析 client_secret_basic：base64(encodeURIComponent(id) + ':' + encodeURIComponent(secret))
    const authorization = req.headers.authorization ?? '';
    let authClientId = '';
    let authClientSecret = '';
    if (authorization.startsWith('Basic ')) {
      const decoded = Buffer.from(authorization.slice(6), 'base64').toString('utf8');
      const index = decoded.indexOf(':');
      if (index >= 0) {
        try {
          authClientId = decodeURIComponent(decoded.slice(0, index));
          authClientSecret = decodeURIComponent(decoded.slice(index + 1));
        } catch {
          authClientId = '';
          authClientSecret = '';
        }
      }
    }
    const grantType = params.get('grant_type') ?? '';
    const requestRecord = {
      grantType,
      params: Object.fromEntries(params.entries()),
      hasBasic: authorization.startsWith('Basic '),
      authenticated: authClientId === clientId && authClientSecret === clientSecret,
    };
    state.tokenRequests.push(requestRecord);

    if (!requestRecord.authenticated) {
      sendJson(res, 401, { error: 'invalid_client', error_description: '客户端认证失败' });
      return;
    }

    if (grantType === 'authorization_code') {
      if (state.toggles.rejectNextCode) {
        state.toggles.rejectNextCode = false;
        sendJson(res, 400, { error: 'invalid_grant', error_description: '授权码无效或已过期（mock 模拟）' });
        return;
      }
      const code = params.get('code') ?? '';
      const record = state.issuedCodes.get(code);
      if (!record || record.used) {
        sendJson(res, 400, { error: 'invalid_grant', error_description: '授权码无效或已使用' });
        return;
      }
      record.used = true; // 授权码一次性
      if (params.get('redirect_uri') !== record.redirectUri) {
        sendJson(res, 400, { error: 'invalid_grant', error_description: 'redirect_uri 与授权请求不一致' });
        return;
      }
      const verifier = params.get('code_verifier') ?? '';
      if (!verifier || sha256Base64Url(verifier) !== record.codeChallenge) {
        sendJson(res, 400, { error: 'invalid_grant', error_description: 'PKCE 校验失败：code_verifier 与 code_challenge 不匹配' });
        return;
      }
      sendJson(res, 200, issueTokens(record.nonce, record.scope));
      return;
    }

    if (grantType === 'refresh_token') {
      const token = params.get('refresh_token') ?? '';
      const record = state.refreshTokens.get(token);
      if (!record) {
        sendJson(res, 400, { error: 'invalid_grant', error_description: 'refresh_token 无效或已使用' });
        return;
      }
      state.refreshTokens.delete(token); // 轮换：旧 refresh_token 立即失效
      sendJson(res, 200, issueTokens(null, 'openid email profile offline_access', true));
      return;
    }

    sendJson(res, 400, { error: 'unsupported_grant_type', error_description: '不支持的 grant_type' });
  }

  function handleUserinfo(req, res) {
    const authorization = req.headers.authorization ?? '';
    const token = authorization.startsWith('Bearer ') ? authorization.slice(7) : '';
    const valid = state.accessTokens.has(token);
    state.userinfoRequests.push({ tokenPresent: Boolean(token), tokenValid: valid, fail: state.toggles.userinfoFail });
    if (state.toggles.userinfoFail) {
      sendJson(res, 500, { error: 'server_error', error_description: 'mock userinfo 故障' });
      return;
    }
    if (!valid) {
      sendJson(res, 401, { error: 'invalid_token', error_description: 'access_token 无效' });
      return;
    }
    sendJson(res, 200, {
      sub: user.sub,
      email: user.email,
      email_verified: user.email_verified,
      name: user.name,
      picture: user.picture,
      updated_at: user.updated_at,
    });
  }

  function handleLogout(req, res, url) {
    const params = url.searchParams;
    const record = {
      idTokenHint: params.get('id_token_hint') ?? '',
      postLogoutRedirectUri: params.get('post_logout_redirect_uri') ?? '',
      clientId: params.get('client_id') ?? '',
    };
    state.logoutRequests.push(record);
    if (record.postLogoutRedirectUri) {
      redirect(res, record.postLogoutRedirectUri);
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('logged out');
  }

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (req.method === 'GET' && url.pathname === '/.well-known/openid-configuration') {
        sendJson(res, 200, {
          issuer,
          authorization_endpoint: issuer + '/oauth2/auth',
          token_endpoint: issuer + '/oauth2/token',
          userinfo_endpoint: issuer + '/oauth2/userinfo',
          jwks_uri: issuer + '/.well-known/jwks.json',
          end_session_endpoint: issuer + '/logout',
          response_types_supported: ['code'],
          grant_types_supported: ['authorization_code', 'refresh_token'],
          token_endpoint_auth_methods_supported: ['client_secret_basic'],
          code_challenge_methods_supported: ['S256'],
          scopes_supported: ['openid', 'email', 'profile', 'offline_access'],
          subject_types_supported: ['public'],
          id_token_signing_alg_values_supported: ['RS256'],
        });
        return;
      }
      if (req.method === 'GET' && url.pathname === '/.well-known/jwks.json') {
        sendJson(res, 200, { keys: [publicJwk] });
        return;
      }
      if (req.method === 'GET' && url.pathname === '/oauth2/auth') {
        handleAuth(req, res, url);
        return;
      }
      if (req.method === 'POST' && url.pathname === '/oauth2/token') {
        await handleToken(req, res);
        return;
      }
      if (req.method === 'GET' && url.pathname === '/oauth2/userinfo') {
        handleUserinfo(req, res);
        return;
      }
      if (req.method === 'GET' && url.pathname === '/logout') {
        handleLogout(req, res, url);
        return;
      }
      sendJson(res, 404, { error: 'not_found' });
    } catch (error) {
      sendJson(res, 500, { error: 'server_error', error_description: error && error.message ? error.message : String(error) });
    }
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  issuer = 'http://127.0.0.1:' + server.address().port;

  return {
    issuer,
    port: server.address().port,
    state,
    close() {
      return new Promise((resolve) => server.close(() => resolve()));
    },
  };
}
