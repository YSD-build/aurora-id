import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  startAurora,
  makeUser,
  makeClient,
  DEFAULT_REDIRECT_URI,
  DEFAULT_POST_LOGOUT_URI,
  TestBrowser,
  withSession,
  makePkce,
  buildAuthorizeUrl,
  tokenRequest,
  exchangeCode,
  refreshTokens,
  revokeToken,
  issueCodeDirect,
  driveFlow,
  fetchJwks,
  verifyIdToken,
  extractHidden,
  paramsOfUrl,
  sha256Hex,
  hashClientSecret,
  assertTokenError,
  SESSION_COOKIE,
} from './helpers.js';
import { signJwt, verifyJwt, verifyJwtClaims, decodeJwt } from '../src/crypto/jwt.js';
import { sha256Base64Url } from '../src/crypto/tokens.js';
import { getConsent } from '../src/auth/consents.js';

const ALL_SCOPES = 'openid email profile offline_access';

/* ================================================================== *
 * 发现文档与 JWKS
 * ================================================================== */

describe('OAuth 2.0 / OIDC · 发现文档与 JWKS', () => {
  let srv;
  let base;
  let keys;

  before(async () => {
    srv = await startAurora();
    base = srv.base;
    keys = srv.keys;
  });
  after(async () => {
    await srv.close();
  });

  test('发现文档字段完整，所有端点与 issuer 前缀一致', async () => {
    const res = await fetch(base + '/.well-known/openid-configuration');
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type'), /application\/json/);
    assert.equal(res.headers.get('cache-control'), 'public, max-age=300');
    const doc = await res.json();

    assert.equal(doc.issuer, base);
    assert.equal(doc.authorization_endpoint, base + '/oauth2/auth');
    assert.equal(doc.token_endpoint, base + '/oauth2/token');
    assert.equal(doc.userinfo_endpoint, base + '/oauth2/userinfo');
    assert.equal(doc.jwks_uri, base + '/oauth2/jwks');
    assert.equal(doc.revocation_endpoint, base + '/oauth2/revoke');
    assert.equal(doc.end_session_endpoint, base + '/logout');

    for (const key of ['authorization_endpoint', 'token_endpoint', 'userinfo_endpoint', 'jwks_uri', 'revocation_endpoint', 'end_session_endpoint']) {
      assert.ok(doc[key].startsWith(base + '/'), key + ' 应以 issuer 为前缀');
      assert.equal(new URL(doc[key]).origin, base, key + ' 应属于 issuer origin');
    }

    assert.deepEqual(doc.response_types_supported, ['code']);
    assert.ok(doc.grant_types_supported.includes('authorization_code'));
    assert.ok(doc.grant_types_supported.includes('refresh_token'));
    assert.deepEqual(doc.code_challenge_methods_supported, ['S256'], '仅支持 S256');
    assert.ok(!doc.code_challenge_methods_supported.includes('plain'));
    assert.deepEqual(doc.id_token_signing_alg_values_supported, ['RS256']);
    assert.ok(doc.scopes_supported.includes('openid'));
    assert.ok(doc.scopes_supported.includes('email'));
    assert.ok(doc.scopes_supported.includes('profile'));
    assert.ok(doc.scopes_supported.includes('offline_access'));
    for (const method of ['client_secret_basic', 'client_secret_post', 'none']) {
      assert.ok(doc.token_endpoint_auth_methods_supported.includes(method), '应声明认证方式 ' + method);
    }
    for (const claim of ['sub', 'iss', 'aud', 'exp', 'iat', 'auth_time', 'nonce', 'email', 'email_verified', 'name']) {
      assert.ok(doc.claims_supported.includes(claim), 'claims_supported 应包含 ' + claim);
    }
    assert.ok(doc.prompt_values_supported.includes('none'));
    assert.ok(doc.prompt_values_supported.includes('login'));
    assert.ok(doc.prompt_values_supported.includes('consent'));
    assert.equal(doc.subject_types_supported[0], 'public');
    assert.equal(doc.service_documentation, base + '/');

    // 别名端点返回相同内容
    const alias = await fetch(base + '/.well-known/oauth-authorization-server');
    assert.equal(alias.status, 200);
    assert.deepEqual(await alias.json(), doc);
  });

  test('JWKS 结构正确且 kid 与签名密钥一致', async () => {
    const { res, body } = await fetchJwks(base);
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type'), /application\/json/);
    assert.equal(res.headers.get('cache-control'), 'public, max-age=300');
    assert.ok(Array.isArray(body.keys));
    assert.equal(body.keys.length, 1);
    const jwk = body.keys[0];
    assert.equal(jwk.kty, 'RSA');
    assert.equal(jwk.use, 'sig');
    assert.equal(jwk.alg, 'RS256');
    assert.equal(jwk.kid, keys.kid);
    assert.equal(typeof jwk.n, 'string');
    assert.ok(jwk.n.length > 200);
    assert.equal(jwk.e, 'AQAB');
    // 公共 JWK 不应包含私钥参数
    for (const secretField of ['d', 'p', 'q', 'dp', 'dq', 'qi']) {
      assert.equal(jwk[secretField], undefined, 'JWKS 不应泄露私钥字段 ' + secretField);
    }
    // JWK 可还原为公钥，并与服务端公钥一致
    const publicKey = crypto.createPublicKey({ key: jwk, format: 'jwk' });
    assert.equal(publicKey.export({ type: 'spki', format: 'pem' }).trim(), keys.publicKey.trim());

    // 别名 JWKS 端点
    const alias = await fetch(base + '/oauth2/v3/certs');
    assert.equal(alias.status, 200);
    assert.deepEqual(await alias.json(), body);
  });
});

/* ================================================================== *
 * 协议主体
 * ================================================================== */

describe('OAuth 2.0 / OIDC · 授权码 + PKCE 与协议安全', () => {
  let srv;
  let base;
  let store;
  let keys;
  let config;

  let owner;
  let ownerEmail;
  let otherUser;
  let main;
  let mainClient;
  let mainSecret;
  let other;
  let otherClient;
  let otherSecret;
  let publicApp;
  let restrictedApp;
  let jwksBody;

  const OWNER_PASSWORD = 'Alice#Pass123';

  before(async () => {
    srv = await startAurora();
    base = srv.base;
    store = srv.store;
    keys = srv.keys;
    config = srv.config;

    owner = await makeUser(store, { email: 'alice@example.test', password: OWNER_PASSWORD, name: '爱丽丝' });
    ownerEmail = owner.email;
    otherUser = await makeUser(store, { email: 'bob@example.test', password: 'Bob#Pass1234', name: '鲍勃' });

    main = makeClient(store, owner.id, {
      name: '主测试应用',
      redirectUris: [DEFAULT_REDIRECT_URI],
      postLogoutRedirectUris: [DEFAULT_POST_LOGOUT_URI],
    });
    mainClient = main.client;
    mainSecret = main.clientSecret;

    other = makeClient(store, owner.id, {
      name: '另一个应用',
      redirectUris: ['http://127.0.0.1:4999/other-callback'],
      postLogoutRedirectUris: ['http://127.0.0.1:4999/other-done'],
    });
    otherClient = other.client;
    otherSecret = other.clientSecret;

    publicApp = makeClient(store, owner.id, {
      name: '公共客户端',
      isPublic: true,
      redirectUris: [DEFAULT_REDIRECT_URI],
      postLogoutRedirectUris: [DEFAULT_POST_LOGOUT_URI],
      scopes: ['openid', 'email', 'profile', 'offline_access'],
    });

    restrictedApp = makeClient(store, owner.id, {
      name: '受限范围应用',
      scopes: ['openid', 'email'],
      redirectUris: [DEFAULT_REDIRECT_URI],
    });

    jwksBody = (await fetchJwks(base)).body;
  });

  after(async () => {
    await srv.close();
  });

  /* ---------------- 辅助函数 ---------------- */

  function authorizeParams(overrides = {}) {
    return {
      response_type: 'code',
      client_id: mainClient.clientId,
      redirect_uri: DEFAULT_REDIRECT_URI,
      scope: ALL_SCOPES,
      ...overrides,
    };
  }

  function browserFor(user = owner) {
    const browser = new TestBrowser(base);
    withSession(browser, store, user);
    return browser;
  }

  function newApp(name, extra = {}) {
    return makeClient(store, owner.id, {
      name,
      redirectUris: [DEFAULT_REDIRECT_URI],
      postLogoutRedirectUris: [DEFAULT_POST_LOGOUT_URI],
      ...extra,
    });
  }

  async function jwks() {
    return jwksBody;
  }

  /** 未登录（fetch）请求授权端点，返回状态、Location 与解析后的查询参数。 */
  async function authz(overrides = {}) {
    const res = await fetch(buildAuthorizeUrl(base, authorizeParams(overrides)), { redirect: 'manual' });
    const text = await res.text();
    const location = res.headers.get('location');
    return {
      res,
      status: res.status,
      text,
      location,
      params: location ? paramsOfUrl(location) : null,
      contentType: res.headers.get('content-type') ?? '',
    };
  }

  /** 带浏览器会话请求授权端点。 */
  async function authzAs(browser, overrides = {}) {
    const res = await browser.request(buildAuthorizeUrl(base, authorizeParams(overrides)));
    const text = await res.text();
    const location = res.headers.get('location');
    return { res, status: res.status, text, location, params: location ? paramsOfUrl(location) : null };
  }

  /** 预置会话的浏览器走授权流程（自动同意），拿到授权码。 */
  async function getCode(overrides = {}, options = {}) {
    const browser = options.browser ?? browserFor(options.user ?? owner);
    const params = authorizeParams(overrides);
    const flow = await driveFlow(browser, buildAuthorizeUrl(base, params), { approve: options.approve ?? true });
    assert.equal(flow.external, true, '应重定向到 redirect_uri，实际: ' + JSON.stringify(flow.visited ?? flow.url));
    assert.ok(flow.params.code, '回调应带 code，实际: ' + flow.url);
    return { code: flow.params.code, flow, browser, params };
  }

  /** 完整获取一组令牌（预置会话 + 自动同意 + 兑换）。 */
  async function issueTokensFor(options = {}) {
    const {
      scope = ALL_SCOPES,
      nonce,
      clientId = mainClient.clientId,
      clientSecret = mainSecret,
      authMethod = 'basic',
      pkce,
      redirectUri = DEFAULT_REDIRECT_URI,
      clientApp,
      extraParams = {},
      user = owner,
      state = 'st-' + crypto.randomBytes(4).toString('hex'),
    } = options;
    const browser = browserFor(user);
    const params = authorizeParams({
      client_id: clientId,
      redirect_uri: redirectUri,
      scope,
      state,
      ...(nonce !== undefined ? { nonce } : {}),
      ...(pkce ? { code_challenge: pkce.challenge, code_challenge_method: 'S256' } : {}),
      ...extraParams,
    });
    const flow = await driveFlow(browser, buildAuthorizeUrl(base, params), { approve: true });
    assert.equal(flow.external, true, '应重定向到 redirect_uri: ' + JSON.stringify(flow.visited));
    assert.ok(flow.params.code, '回调应带 code: ' + flow.url);
    const tokenRes = await exchangeCode(base, {
      code: flow.params.code,
      redirectUri,
      codeVerifier: pkce?.verifier,
      clientId,
      clientSecret,
      authMethod,
    });
    assert.equal(tokenRes.status, 200, '换取令牌失败: ' + tokenRes.text);
    return { tokens: tokenRes.json, tokenRes, flow, browser, params, pkce, clientId };
  }

  function assertTokenShape(tokenRes, expectedScope) {
    assert.equal(tokenRes.status, 200, '令牌响应应为 200: ' + tokenRes.text);
    assert.equal(tokenRes.headers.get('cache-control'), 'no-store');
    assert.equal(tokenRes.headers.get('pragma'), 'no-cache');
    assert.match(tokenRes.headers.get('content-type'), /application\/json/);
    const body = tokenRes.json;
    assert.equal(typeof body.access_token, 'string');
    assert.ok(body.access_token.split('.').length === 3, 'access_token 应为 JWT 形式');
    assert.equal(body.token_type, 'Bearer');
    assert.equal(body.expires_in, config.accessTokenTtlSeconds);
    if (expectedScope !== undefined) assert.equal(body.scope, expectedScope);
    return body;
  }

  /* ================================================================ *
   * 授权码 + PKCE 完整流程
   * ================================================================ */

  test('授权码 + PKCE 完整流程（真实登录与同意表单，client_secret_basic）', async () => {
    const app = newApp('完整流程应用', { name: '完整流程应用' });
    const browser = new TestBrowser(base);
    const pkce = makePkce();
    const state = 'state-full-flow';
    const nonce = 'nonce-full-flow';
    const scope = 'openid email profile offline_access';

    const flow = await driveFlow(
      browser,
      buildAuthorizeUrl(base, {
        response_type: 'code',
        client_id: app.client.clientId,
        redirect_uri: DEFAULT_REDIRECT_URI,
        scope,
        state,
        nonce,
        code_challenge: pkce.challenge,
        code_challenge_method: 'S256',
      }),
      { email: ownerEmail, password: OWNER_PASSWORD, approve: true },
    );

    assert.equal(flow.external, true, '最终应重定向回 redirect_uri: ' + JSON.stringify(flow.visited));
    assert.equal(flow.loginShown, true, '未登录时应展示登录页');
    assert.equal(flow.consentShown, true, '首次授权应展示同意页');
    assert.ok(flow.params.code, '回调应携带 code');
    assert.equal(flow.params.state, state, 'state 应原样返回');
    assert.equal(flow.params.iss, base, 'iss 应为 issuer');
    assert.equal(flow.params.error, undefined);
    assert.ok(flow.url.startsWith(DEFAULT_REDIRECT_URI + '?'), '应重定向到已注册的 redirect_uri');

    const tokenRes = await exchangeCode(base, {
      code: flow.params.code,
      redirectUri: DEFAULT_REDIRECT_URI,
      codeVerifier: pkce.verifier,
      clientId: app.client.clientId,
      clientSecret: app.clientSecret,
    });
    const tokens = assertTokenShape(tokenRes, scope);
    assert.equal(typeof tokens.id_token, 'string');
    assert.ok(tokens.id_token.split('.').length === 3);
    assert.equal(typeof tokens.refresh_token, 'string');
    assert.ok(tokens.access_token.startsWith('eyJ'), 'JWT 头部应为 base64url JSON');

    // 授权码只能使用一次
    const replay = await exchangeCode(base, {
      code: flow.params.code,
      redirectUri: DEFAULT_REDIRECT_URI,
      codeVerifier: pkce.verifier,
      clientId: app.client.clientId,
      clientSecret: app.clientSecret,
    });
    assertTokenError(replay, 'invalid_grant');

    // 同一浏览器再次发起相同 scope：已登录且已同意 → 直接 302 带 code，不再展示同意页
    const again = await authzAs(browser, {
      client_id: app.client.clientId,
      scope,
      state: 'state-again',
      nonce: 'nonce-again',
      code_challenge: pkce.challenge,
      code_challenge_method: 'S256',
    });
    assert.equal(again.status, 302, '已同意后应直接重定向');
    assert.ok(again.location.startsWith(DEFAULT_REDIRECT_URI + '?'));
    assert.equal(again.params.code !== undefined, true, '应直接签发授权码');
    assert.equal(again.params.state, 'state-again');
    assert.equal(again.text.includes('request_id'), false, '不应再渲染同意页');

    // 首次授权后应记录同意与审计
    assert.ok(getConsent(store, owner.id, app.client.clientId));
    const audit = store.findOne('auditLogs', (log) => log.type === 'oauth.authorize_allowed' && log.clientId === app.client.clientId);
    assert.ok(audit, '授权成功应写入审计');
  });

  test('不含 offline_access 时不返回 refresh_token', async () => {
    const result = await issueTokensFor({ scope: 'openid email profile' });
    const tokens = assertTokenShape(result.tokenRes, 'openid email profile');
    assert.equal(typeof tokens.id_token, 'string');
    assert.equal(tokens.refresh_token, undefined, '未请求 offline_access 不应签发 refresh_token');
    assert.equal('refresh_token' in tokens, false);
  });

  /* ================================================================ *
   * ID Token
   * ================================================================ */

  test('ID Token：RS256 签名可用 JWKS 独立验签，声明完整正确', async () => {
    const nonce = 'nonce-' + crypto.randomBytes(6).toString('hex');
    const result = await issueTokensFor({ scope: 'openid email profile', nonce });
    const { id_token: idToken } = result.tokens;
    const jwksNow = await jwks();

    // 1) 完全不依赖项目代码，直接用 node:crypto 验签
    const [headerPart, payloadPart, signaturePart] = idToken.split('.');
    const header = JSON.parse(Buffer.from(headerPart, 'base64url').toString('utf8'));
    const payload = JSON.parse(Buffer.from(payloadPart, 'base64url').toString('utf8'));
    assert.equal(header.alg, 'RS256');
    assert.equal(header.typ, 'JWT');
    assert.equal(header.kid, keys.kid);
    const jwk = jwksNow.keys.find((item) => item.kid === header.kid);
    assert.ok(jwk, 'JWKS 中应存在与 ID Token kid 匹配的公钥');
    const publicKey = crypto.createPublicKey({ key: jwk, format: 'jwk' });
    const verified = crypto.verify(
      'RSA-SHA256',
      Buffer.from(headerPart + '.' + payloadPart, 'utf8'),
      publicKey,
      Buffer.from(signaturePart, 'base64url'),
    );
    assert.equal(verified, true, 'ID Token 签名应通过 JWKS 公钥验证');

    // 2) 声明
    const now = Math.floor(Date.now() / 1000);
    assert.equal(payload.iss, base);
    assert.equal(payload.aud, mainClient.clientId);
    assert.equal(payload.azp, mainClient.clientId);
    assert.equal(payload.sub, owner.id);
    assert.equal(typeof payload.iat, 'number');
    assert.ok(Math.abs(now - payload.iat) <= 5, 'iat 应接近当前时间');
    assert.equal(typeof payload.exp, 'number');
    assert.ok(payload.exp > now, 'exp 应晚于当前时间');
    assert.ok(Math.abs(payload.exp - payload.iat - config.idTokenTtlSeconds) <= 2, 'exp - iat 应等于 idTokenTtlSeconds');
    assert.equal(typeof payload.auth_time, 'number');
    assert.ok(payload.auth_time <= now + 1, 'auth_time 不应晚于当前时间');
    assert.equal(payload.nonce, nonce);
    assert.equal(payload.email, ownerEmail);
    assert.equal(payload.email_verified, true);
    assert.equal(payload.name, owner.name);

    // 3) 项目自带验证函数同样通过
    const verifiedPayload = verifyIdToken(idToken, jwksNow, { issuer: base, audience: mainClient.clientId });
    assert.equal(verifiedPayload.sub, owner.id);
    verifyJwtClaims(payload, { issuer: base, audience: mainClient.clientId });

    // 4) 篡改 payload 后验签必须失败
    const tamperedPayload = Buffer.from(JSON.stringify({ ...payload, sub: otherUser.id })).toString('base64url');
    const tampered = headerPart + '.' + tamperedPayload + '.' + signaturePart;
    assert.throws(() => verifyJwt(tampered, { publicKey }), /签名校验失败/);

    // 5) 错误 audience 校验失败
    assert.throws(() => verifyJwtClaims(payload, { issuer: base, audience: otherClient.clientId }), /aud 不匹配/);
    assert.throws(() => verifyJwtClaims(payload, { issuer: 'http://wrong.example', audience: mainClient.clientId }), /iss 不匹配/);
  });

  test('ID Token：未请求 email / profile 时不出现对应声明', async () => {
    // 仅 openid
    const only = await issueTokensFor({ scope: 'openid' });
    const p1 = verifyIdToken(only.tokens.id_token, await jwks(), { issuer: base, audience: mainClient.clientId });
    assert.equal(p1.sub, owner.id);
    assert.equal('email' in p1, false, '仅 openid 不应包含 email');
    assert.equal('email_verified' in p1, false, '仅 openid 不应包含 email_verified');
    assert.equal('name' in p1, false, '仅 openid 不应包含 name');
    assert.equal('picture' in p1, false, '仅 openid 不应包含 picture');
    assert.equal('nonce' in p1, false, '未传 nonce 时不应出现 nonce 声明');

    // openid + email
    const emailOnly = await issueTokensFor({ scope: 'openid email', nonce: 'nonce-email-only' });
    const p2 = verifyIdToken(emailOnly.tokens.id_token, await jwks(), { issuer: base, audience: mainClient.clientId });
    assert.equal(p2.email, ownerEmail);
    assert.equal(p2.email_verified, true);
    assert.equal('name' in p2, false, '未请求 profile 不应包含 name');
    assert.equal(p2.nonce, 'nonce-email-only');

    // openid + profile
    const profileOnly = await issueTokensFor({ scope: 'openid profile' });
    const p3 = verifyIdToken(profileOnly.tokens.id_token, await jwks(), { issuer: base, audience: mainClient.clientId });
    assert.equal(p3.name, owner.name);
    assert.equal('email' in p3, false, '未请求 email 不应包含 email');
    assert.equal('email_verified' in p3, false);
  });

  /* ================================================================ *
   * userinfo
   * ================================================================ */

  test('userinfo：Bearer 访问返回 sub 与按 scope 过滤的声明', async () => {
    const result = await issueTokensFor({ scope: 'openid email profile' });
    const res = await fetch(base + '/oauth2/userinfo', {
      headers: { Authorization: 'Bearer ' + result.tokens.access_token },
    });
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type'), /application\/json/);
    assert.equal(res.headers.get('cache-control'), 'no-store');
    const body = await res.json();
    assert.equal(body.sub, owner.id);
    assert.equal(body.email, ownerEmail);
    assert.equal(body.email_verified, true);
    assert.equal(body.name, owner.name);
    assert.ok(!('passwordHash' in body), '不应泄露敏感字段');

    // 仅 openid：只返回 sub（允许附带 updated_at）
    const onlyOpenid = await issueTokensFor({ scope: 'openid' });
    const minimal = await fetch(base + '/oauth2/userinfo', {
      headers: { Authorization: 'Bearer ' + onlyOpenid.tokens.access_token },
    });
    assert.equal(minimal.status, 200);
    const minimalBody = await minimal.json();
    assert.equal(minimalBody.sub, owner.id);
    for (const key of Object.keys(minimalBody)) {
      assert.ok(['sub', 'updated_at'].includes(key), '仅 openid 不应返回声明 ' + key);
    }
    assert.equal('email' in minimalBody, false);
    assert.equal('name' in minimalBody, false);

    // openid + email
    const emailOnly = await issueTokensFor({ scope: 'openid email' });
    const emailBody = await (
      await fetch(base + '/oauth2/userinfo', { headers: { Authorization: 'Bearer ' + emailOnly.tokens.access_token } })
    ).json();
    assert.equal(emailBody.email, ownerEmail);
    assert.equal('name' in emailBody, false);
  });

  test('userinfo：POST 表单与 Bearer 头均可使用', async () => {
    const result = await issueTokensFor({ scope: 'openid email' });
    const postForm = await fetch(base + '/oauth2/userinfo', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: 'access_token=' + encodeURIComponent(result.tokens.access_token),
    });
    assert.equal(postForm.status, 200);
    const body = await postForm.json();
    assert.equal(body.sub, owner.id);
    assert.equal(body.email, ownerEmail);

    const postBearer = await fetch(base + '/oauth2/userinfo', {
      method: 'POST',
      headers: { Authorization: 'Bearer ' + result.tokens.access_token },
    });
    assert.equal(postBearer.status, 200);
    assert.equal((await postBearer.json()).sub, owner.id);
  });

  test('userinfo：缺失、伪造、错误签名、过期、类型错误的 token → 401 且带 WWW-Authenticate', async () => {
    const result = await issueTokensFor({ scope: 'openid email' });
    const valid = result.tokens.access_token;
    const now = Math.floor(Date.now() / 1000);

    async function callUserinfo(token) {
      const headers = token === null ? {} : { Authorization: 'Bearer ' + token };
      const res = await fetch(base + '/oauth2/userinfo', { headers });
      const text = await res.text();
      let json = null;
      try {
        json = JSON.parse(text);
      } catch {
        /* 非 JSON */
      }
      return { res, status: res.status, json, text, challenge: res.headers.get('www-authenticate') ?? '' };
    }

    // 1) 不带 token
    const missing = await fetch(base + '/oauth2/userinfo');
    assert.equal(missing.status, 401);
    assert.match(missing.headers.get('www-authenticate') ?? '', /^Bearer error="invalid_token"/);
    assert.equal((await missing.json()).error, 'invalid_token');

    // 2) 伪造 / 格式错误
    for (const bogus of ['not-a-jwt', 'a.b.c', 'eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0.']) {
      const r = await callUserinfo(bogus);
      assert.equal(r.status, 401, '伪造 token 应 401: ' + bogus);
      assert.match(r.challenge, /^Bearer /);
      assert.equal(r.json.error, 'invalid_token');
    }

    // 3) 签名被篡改
    const [h, p] = valid.split('.');
    const badSig = h + '.' + p + '.' + crypto.randomBytes(40).toString('base64url');
    const badSigRes = await callUserinfo(badSig);
    assert.equal(badSigRes.status, 401);
    assert.match(badSigRes.challenge, /^Bearer error="invalid_token"/);

    // 4) payload 被篡改（签名不再匹配）
    const original = JSON.parse(Buffer.from(valid.split('.')[1], 'base64url').toString('utf8'));
    const evilPayload = Buffer.from(JSON.stringify({ ...original, sub: otherUser.id })).toString('base64url');
    const evil = valid.split('.')[0] + '.' + evilPayload + '.' + valid.split('.')[2];
    const evilRes = await callUserinfo(evil);
    assert.equal(evilRes.status, 401, '篡改 payload 后签名校验应失败');

    // 5) 已过期（用服务端密钥签发的过期 access token，验证过期检查）
    const expired = signJwt(
      {
        iss: base,
        sub: owner.id,
        aud: mainClient.clientId,
        client_id: mainClient.clientId,
        scope: 'openid email',
        token_use: 'access',
        iat: now - 7200,
        exp: now - 3600,
        jti: 'expired-jti-test',
      },
      { privateKey: keys.privateKey, kid: keys.kid },
    );
    const expiredRes = await callUserinfo(expired);
    assert.equal(expiredRes.status, 401);
    assert.match(expiredRes.challenge, /^Bearer error="invalid_token"/);

    // 6) ID Token 不能当 access token 使用
    const idAsAccess = await callUserinfo(result.tokens.id_token);
    assert.equal(idAsAccess.status, 401, 'ID Token 的 token_use 不是 access');
    assert.match(idAsAccess.challenge, /^Bearer error="invalid_token"/);

    // 7) refresh token 不能当 access token 使用
    const rtAsAccess = await callUserinfo(result.tokens.refresh_token);
    assert.equal(rtAsAccess.status, 401);

    // 8) 合法 token 仍可用
    const okRes = await callUserinfo(valid);
    assert.equal(okRes.status, 200);
    assert.equal(okRes.json.sub, owner.id);
  });

  test('userinfo：access token 缺少 openid scope → 403 insufficient_scope', async () => {
    const result = await issueTokensFor({ scope: 'email' });
    assertTokenShape(result.tokenRes, 'email');
    assert.equal(result.tokens.id_token, undefined, '未请求 openid 不应返回 id_token');
    assert.equal(result.tokens.refresh_token, undefined, '未请求 offline_access 不应返回 refresh_token');
    const res = await fetch(base + '/oauth2/userinfo', {
      headers: { Authorization: 'Bearer ' + result.tokens.access_token },
    });
    assert.equal(res.status, 403);
    const challenge = res.headers.get('www-authenticate') ?? '';
    assert.match(challenge, /^Bearer error="insufficient_scope"/);
    assert.match(challenge, /scope="openid"/);
    const body = await res.json();
    assert.equal(body.error, 'insufficient_scope');
    assert.equal(res.headers.get('cache-control'), 'no-store');
  });

  /* ================================================================ *
   * 授权端点校验
   * ================================================================ */

  test('授权端点：未知 client_id、缺失或未注册 redirect_uri → 400 HTML 错误页且不重定向', async () => {
    const cases = [
      { label: '未知 client_id', overrides: { client_id: 'aurora-does-not-exist', state: 's1' } },
      { label: '缺少 client_id', overrides: { client_id: undefined, state: 's2' } },
      { label: '未注册 redirect_uri', overrides: { redirect_uri: 'http://evil.example/callback', state: 's3' } },
      { label: 'redirect_uri 多一个斜杠', overrides: { redirect_uri: DEFAULT_REDIRECT_URI + '/', state: 's4' } },
      { label: 'redirect_uri 带额外 query', overrides: { redirect_uri: DEFAULT_REDIRECT_URI + '?x=1', state: 's5' } },
      { label: '缺少 redirect_uri', overrides: { redirect_uri: undefined, state: 's6' } },
      { label: 'redirect_uri 换端口', overrides: { redirect_uri: 'http://127.0.0.1:4998/callback', state: 's7' } },
    ];
    for (const item of cases) {
      const r = await authz(item.overrides);
      assert.equal(r.status, 400, item.label + ' 应返回 400，实际 ' + r.status);
      assert.match(r.contentType, /text\/html/, item.label + ' 应为 HTML 错误页');
      assert.equal(r.location, null, item.label + ' 不应返回 Location（不得重定向）');
      assert.ok(r.text.includes('id="error-title"'), item.label + ' 应渲染错误页');
      assert.ok(r.text.includes('无效的授权请求'), item.label + ' 应展示错误提示');
      assert.ok(!r.text.includes('evil.example'), item.label + ' 不得把未注册地址反射到页面');
      assert.ok(r.text.includes('class="site-footer"'), item.label + ' 错误页应包裹在布局中');
    }
  });

  test('授权端点：response_type 缺失或不为 code → 302 带 error 且保留 state', async () => {
    const missing = await authz({ response_type: undefined, state: 'st-no-rt' });
    assert.equal(missing.status, 302);
    assert.ok(missing.location.startsWith(DEFAULT_REDIRECT_URI + '?'));
    assert.equal(missing.params.error, 'invalid_request');
    assert.equal(missing.params.state, 'st-no-rt');
    assert.equal(missing.params.code, undefined);
    assert.equal(typeof missing.params.error_description, 'string');

    const unsupported = await authz({ response_type: 'token', state: 'st-token' });
    assert.equal(unsupported.status, 302);
    assert.equal(unsupported.params.error, 'unsupported_response_type');
    assert.equal(unsupported.params.state, 'st-token');
    assert.equal(unsupported.params.code, undefined);

    const idTokenResp = await authz({ response_type: 'id_token', state: 'st-idt' });
    assert.equal(idTokenResp.params.error, 'unsupported_response_type');
    assert.equal(idTokenResp.params.state, 'st-idt');
  });

  test('授权端点：scope 超出客户端允许范围或含未知 scope → invalid_scope', async () => {
    const restricted = newApp('受限应用 B', { scopes: ['openid', 'email'] });
    const beyond = await authz({ client_id: restricted.client.clientId, scope: 'openid email profile', state: 'st-scope-1' });
    assert.equal(beyond.status, 302);
    assert.ok(beyond.location.startsWith(DEFAULT_REDIRECT_URI + '?'));
    assert.equal(beyond.params.error, 'invalid_scope');
    assert.equal(beyond.params.state, 'st-scope-1');
    assert.equal(beyond.params.code, undefined);

    const unknown = await authz({ scope: 'openid email admin', state: 'st-scope-2' });
    assert.equal(unknown.status, 302);
    assert.equal(unknown.params.error, 'invalid_scope');
    assert.equal(unknown.params.state, 'st-scope-2');
    assert.ok(unknown.params.error_description.includes('admin'));

    const unknown2 = await authz({ scope: 'openid totally_unknown_scope', state: 'st-scope-3' });
    assert.equal(unknown2.params.error, 'invalid_scope');
    assert.equal(unknown2.params.state, 'st-scope-3');

    // 合法的受限请求不应报 invalid_scope（未登录 → 跳登录）
    const allowed = await authz({ client_id: restricted.client.clientId, scope: 'openid email', state: 'st-scope-ok' });
    assert.equal(allowed.status, 302);
    assert.ok(allowed.location.startsWith('/login?'), '合法请求应跳转登录页');
  });

  test('授权端点：prompt 校验（未知值、none 与其它值并用 → invalid_request）', async () => {
    for (const prompt of ['bogus_prompt', 'none consent', 'none login', 'consent none', 'none select_account']) {
      const r = await authz({ prompt, state: 'st-prompt-' + prompt.replace(/\s+/g, '-') });
      assert.equal(r.status, 302, prompt + ' 应 302');
      assert.equal(r.params.error, 'invalid_request', prompt + ' 应为 invalid_request，实际: ' + r.text.slice(0, 200));
      assert.equal(r.params.code, undefined);
      assert.ok(r.params.state.startsWith('st-prompt-'), prompt + ' 应保留 state');
    }

    // 已登录用户在登录判断之前也应得到 invalid_request，而不是 consent/login 跳转
    const browser = browserFor(owner);
    const loggedIn = await authzAs(browser, { prompt: 'none consent', state: 'st-prompt-logged' });
    assert.equal(loggedIn.params.error, 'invalid_request');
    assert.ok(loggedIn.location.startsWith(DEFAULT_REDIRECT_URI + '?'));

    // 合法的 prompt=login 组合不应报 invalid_request（应跳到登录）
    const login = await authz({ prompt: 'login', state: 'st-prompt-login' });
    assert.equal(login.status, 302);
    assert.ok(login.location.startsWith('/login?'));
    assert.equal(login.params.error, undefined);
  });

  test('授权端点：重复参数 → 400 HTML 错误页且不重定向', async () => {
    const baseUrl = buildAuthorizeUrl(base, authorizeParams({ state: 'st-dup' }));
    for (const extra of ['client_id=another-client', 'state=second-state', 'redirect_uri=http://evil.example/cb', 'scope=openid']) {
      const url = new URL(baseUrl);
      const eq = extra.indexOf('=');
      url.searchParams.append(extra.slice(0, eq), extra.slice(eq + 1));
      const res = await fetch(url, { redirect: 'manual' });
      const text = await res.text();
      assert.equal(res.status, 400, '重复参数 ' + extra + ' 应 400');
      assert.equal(res.headers.get('location'), null, '重复参数 ' + extra + ' 不应重定向');
      assert.match(res.headers.get('content-type') ?? '', /text\/html/);
      assert.ok(text.includes('重复出现'), '应提示参数重复: ' + extra);
      assert.ok(!text.includes('evil.example'));
    }
  });

  test('授权端点：合法请求未登录时跳转登录并保留全部参数', async () => {
    const r = await authz({ scope: 'openid email', state: 'st-to-login', nonce: 'n-1', prompt: undefined });
    assert.equal(r.status, 302);
    const loc = new URL(r.location, base);
    assert.equal(loc.pathname, '/login');
    assert.equal(loc.searchParams.get('reauth'), null, '普通未登录不应带 reauth');
    const cont = loc.searchParams.get('continue');
    assert.ok(cont.startsWith('/oauth2/auth?'));
    const contUrl = new URL(cont, base);
    assert.equal(contUrl.pathname, '/oauth2/auth');
    assert.equal(contUrl.searchParams.get('response_type'), 'code');
    assert.equal(contUrl.searchParams.get('client_id'), mainClient.clientId);
    assert.equal(contUrl.searchParams.get('redirect_uri'), DEFAULT_REDIRECT_URI);
    assert.equal(contUrl.searchParams.get('scope'), 'openid email');
    assert.equal(contUrl.searchParams.get('state'), 'st-to-login');
    assert.equal(contUrl.searchParams.get('nonce'), 'n-1');
  });

  /* ================================================================ *
   * PKCE
   * ================================================================ */

  test('PKCE：public client 缺少 code_challenge → 302 invalid_request（未登录也直接报错）', async () => {
    const r = await authz({
      client_id: publicApp.client.clientId,
      scope: 'openid email',
      state: 'st-pkce-none',
    });
    assert.equal(r.status, 302);
    assert.ok(r.location.startsWith(DEFAULT_REDIRECT_URI + '?'), '应直接重定向回 redirect_uri: ' + r.location);
    assert.equal(r.params.error, 'invalid_request');
    assert.match(r.params.error_description, /PKCE/);
    assert.equal(r.params.state, 'st-pkce-none');
    assert.equal(r.params.code, undefined);

    // 已登录的 public client 请求同样被拒
    const browser = browserFor(owner);
    const loggedIn = await authzAs(browser, { client_id: publicApp.client.clientId, scope: 'openid email', state: 'st-pkce-none-2' });
    assert.equal(loggedIn.status, 302);
    assert.equal(loggedIn.params.error, 'invalid_request');
    assert.equal(loggedIn.params.state, 'st-pkce-none-2');
    assert.ok(loggedIn.location.startsWith(DEFAULT_REDIRECT_URI + '?'));

    // 非 public 的机密客户端没有 code_challenge 也可以（进入登录流程）
    const confidential = await authz({ scope: 'openid', state: 'st-no-pkce-ok' });
    assert.equal(confidential.status, 302);
    assert.ok(confidential.location.startsWith('/login?'), '机密客户端可不使用 PKCE');
  });

  test('PKCE：code_challenge_method 缺失、非 S256、或 challenge 格式非法 → invalid_request', async () => {
    const validChallenge = makePkce().challenge;
    const cases = [
      { label: 'method 缺失', overrides: { code_challenge: validChallenge, code_challenge_method: undefined } },
      { label: 'method=plain', overrides: { code_challenge: validChallenge, code_challenge_method: 'plain' } },
      { label: 'method 为其它值', overrides: { code_challenge: validChallenge, code_challenge_method: 's256' } },
      { label: 'challenge 过短', overrides: { code_challenge: 'a'.repeat(42), code_challenge_method: 'S256' } },
      { label: 'challenge 过长', overrides: { code_challenge: 'a'.repeat(44), code_challenge_method: 'S256' } },
      { label: 'challenge 含填充 =', overrides: { code_challenge: 'a'.repeat(42) + '=', code_challenge_method: 'S256' } },
      { label: 'challenge 含非法字符 +', overrides: { code_challenge: 'a'.repeat(42) + '+', code_challenge_method: 'S256' } },
      { label: 'challenge 含非法字符 /', overrides: { code_challenge: '/'.repeat(43), code_challenge_method: 'S256' } },
      { label: 'challenge 为空', overrides: { code_challenge: '', code_challenge_method: 'S256' } },
      { label: '只有 method 没有 challenge', overrides: { code_challenge: undefined, code_challenge_method: 'S256' } },
    ];
    for (const item of cases) {
      const r = await authz({ scope: 'openid', state: 'st-pkce-bad', ...item.overrides });
      assert.equal(r.status, 302, item.label + ' 应 302 到 redirect_uri');
      assert.ok(r.location.startsWith(DEFAULT_REDIRECT_URI + '?'), item.label + ' 不应跳登录页: ' + r.location);
      assert.equal(r.params.error, 'invalid_request', item.label + ' 应返回 invalid_request，实际: ' + JSON.stringify(r.params));
      assert.equal(r.params.state, 'st-pkce-bad', item.label + ' 应保留 state');
      assert.equal(r.params.code, undefined);
    }

    // 合法 challenge 格式（43 位 base64url）且 public client → 通过校验，进入登录流程
    const ok = await authz({
      client_id: publicApp.client.clientId,
      scope: 'openid',
      state: 'st-pkce-ok',
      code_challenge: validChallenge,
      code_challenge_method: 'S256',
    });
    assert.equal(ok.status, 302);
    assert.ok(ok.location.startsWith('/login?'), '合法 PKCE 请求应进入登录流程');
  });

  test('PKCE：public client 授权码流程成功；错误/缺失 verifier → invalid_grant', async () => {
    const pkce = makePkce();
    const browser = browserFor(owner);
    const flow = await driveFlow(
      browser,
      buildAuthorizeUrl(base, {
        response_type: 'code',
        client_id: publicApp.client.clientId,
        redirect_uri: DEFAULT_REDIRECT_URI,
        scope: 'openid email',
        state: 'st-public-flow',
        nonce: 'nonce-public',
        code_challenge: pkce.challenge,
        code_challenge_method: 'S256',
      }),
      { approve: true },
    );
    assert.equal(flow.external, true);
    assert.ok(flow.params.code);
    assert.equal(flow.params.state, 'st-public-flow');
    const code = flow.params.code;

    // 缺 verifier
    const missing = await exchangeCode(base, { code, redirectUri: DEFAULT_REDIRECT_URI, clientId: publicApp.client.clientId, authMethod: 'none' });
    assertTokenError(missing, 'invalid_grant');

    // 错误 verifier
    const wrong = await exchangeCode(base, {
      code,
      redirectUri: DEFAULT_REDIRECT_URI,
      codeVerifier: makePkce().verifier,
      clientId: publicApp.client.clientId,
      authMethod: 'none',
    });
    assertTokenError(wrong, 'invalid_grant');

    // 非法格式 verifier（太短）
    const malformed = await exchangeCode(base, {
      code,
      redirectUri: DEFAULT_REDIRECT_URI,
      codeVerifier: 'too-short',
      clientId: publicApp.client.clientId,
      authMethod: 'none',
    });
    assertTokenError(malformed, 'invalid_grant');

    // 正确的 verifier：public client 只需 client_id
    const ok = await exchangeCode(base, {
      code,
      redirectUri: DEFAULT_REDIRECT_URI,
      codeVerifier: pkce.verifier,
      clientId: publicApp.client.clientId,
      authMethod: 'none',
    });
    const tokens = assertTokenShape(ok, 'openid email');
    assert.equal(typeof tokens.id_token, 'string');
    const payload = verifyIdToken(tokens.id_token, await jwks(), { issuer: base, audience: publicApp.client.clientId });
    assert.equal(payload.aud, publicApp.client.clientId);
    assert.equal(payload.sub, owner.id);
    assert.equal(payload.nonce, 'nonce-public');
    assert.equal(tokens.refresh_token, undefined, '未请求 offline_access 不应签发 refresh_token');
  });

  test('PKCE：public client 在令牌端点不接受无 PKCE 的授权码；机密客户端错误 verifier 被拒', async () => {
    // 直接签发一个没有 codeChallenge 的授权码给 public client，令牌端点必须拒绝
    const direct = await issueCodeDirect(store, config, publicApp.client, owner, {
      redirectUri: DEFAULT_REDIRECT_URI,
      scopes: ['openid'],
    });
    const publicNoPkce = await exchangeCode(base, {
      code: direct.code,
      redirectUri: DEFAULT_REDIRECT_URI,
      clientId: publicApp.client.clientId,
      authMethod: 'none',
    });
    assertTokenError(publicNoPkce, 'invalid_grant');

    // 机密客户端带 PKCE 授权后，错误 verifier 应被拒，正确 verifier 成功
    const pkce = makePkce();
    const issued = await issueTokensFor({ scope: 'openid', pkce });
    // 上面的 issueTokensFor 已用正确 verifier 成功；再拿一个新码测试错误 verifier
    const second = await getCode(
      {
        scope: 'openid',
        code_challenge: pkce.challenge,
        code_challenge_method: 'S256',
        state: 'st-pkce-conf',
      },
      { browser: browserFor(owner) },
    );
    // 授权端点参数需要 code_challenge（getCode 的 overrides 已包含）
    const wrong = await exchangeCode(base, {
      code: second.code,
      redirectUri: DEFAULT_REDIRECT_URI,
      codeVerifier: makePkce().verifier,
      clientId: mainClient.clientId,
      clientSecret: mainSecret,
    });
    assertTokenError(wrong, 'invalid_grant');
    const ok = await exchangeCode(base, {
      code: second.code,
      redirectUri: DEFAULT_REDIRECT_URI,
      codeVerifier: pkce.verifier,
      clientId: mainClient.clientId,
      clientSecret: mainSecret,
    });
    assert.equal(ok.status, 200, ok.text);
    assert.equal(issued.tokens.access_token !== ok.json.access_token, true);
  });

  /* ================================================================ *
   * 授权码
   * ================================================================ */

  test('授权码：一次性使用，重放 → invalid_grant', async () => {
    const { code } = await getCode({ scope: 'openid email' });
    const first = await exchangeCode(base, { code, redirectUri: DEFAULT_REDIRECT_URI, clientId: mainClient.clientId, clientSecret: mainSecret });
    assert.equal(first.status, 200, first.text);
    const replay = await exchangeCode(base, { code, redirectUri: DEFAULT_REDIRECT_URI, clientId: mainClient.clientId, clientSecret: mainSecret });
    assertTokenError(replay, 'invalid_grant');
    assert.match(replay.json.error_description, /已使用|已被使用/);
  });

  test('授权码：过期 → invalid_grant', async () => {
    const direct = await issueCodeDirect(store, config, mainClient, owner, { redirectUri: DEFAULT_REDIRECT_URI, scopes: ['openid'] });
    store.update('authCodes', direct.record.id, { expiresAt: new Date(Date.now() - 5000).toISOString() });
    const res = await exchangeCode(base, { code: direct.code, redirectUri: DEFAULT_REDIRECT_URI, clientId: mainClient.clientId, clientSecret: mainSecret });
    assertTokenError(res, 'invalid_grant');
    assert.match(res.json.error_description, /过期/);

    // 通过真实授权流程拿到的 code，把 store 中 expiresAt 改到过去同样失效
    const { code } = await getCode({ scope: 'openid' });
    const hash = sha256Base64Url(code);
    const record = store.findOne('authCodes', (item) => item.codeHash === hash);
    assert.ok(record, '授权码在库中应以哈希形式保存');
    assert.equal(record.code, undefined, '库中不应保存明文授权码');
    store.update('authCodes', record.id, { expiresAt: new Date(Date.now() - 1000).toISOString() });
    const res2 = await exchangeCode(base, { code, redirectUri: DEFAULT_REDIRECT_URI, clientId: mainClient.clientId, clientSecret: mainSecret });
    assertTokenError(res2, 'invalid_grant');
  });

  test('授权码：redirect_uri 不一致或缺失 → invalid_grant', async () => {
    const { code } = await getCode({ scope: 'openid' });
    const mismatched = await exchangeCode(base, {
      code,
      redirectUri: DEFAULT_REDIRECT_URI + '/',
      clientId: mainClient.clientId,
      clientSecret: mainSecret,
    });
    assertTokenError(mismatched, 'invalid_grant');

    // 另一个已注册地址也不行（必须与授权请求完全一致）
    const otherUri = await exchangeCode(base, {
      code,
      redirectUri: 'http://127.0.0.1:4999/other-callback',
      clientId: mainClient.clientId,
      clientSecret: mainSecret,
    });
    assertTokenError(otherUri, 'invalid_grant');

    const missingRes = await exchangeCode(base, { code, clientId: mainClient.clientId, clientSecret: mainSecret, redirectUri: '' });
    assertTokenError(missingRes, 'invalid_grant');
    assert.match(missingRes.json.error_description, /redirect_uri/);

    // 以上失败尝试都没有消费授权码，正确的 redirect_uri 仍然可以兑换
    const ok = await exchangeCode(base, { code, redirectUri: DEFAULT_REDIRECT_URI, clientId: mainClient.clientId, clientSecret: mainSecret });
    assert.equal(ok.status, 200, ok.text);
  });

  test('授权码：属于其他客户端、伪造、缺失 → invalid_grant / invalid_request', async () => {
    const { code } = await getCode({ scope: 'openid' });
    // 用另一个客户端的凭据兑换
    const wrongClient = await exchangeCode(base, {
      code,
      redirectUri: DEFAULT_REDIRECT_URI,
      clientId: otherClient.clientId,
      clientSecret: otherSecret,
    });
    assertTokenError(wrongClient, 'invalid_grant');
    assert.match(wrongClient.json.error_description, /不属于/);

    // 伪造 code
    const forged = await exchangeCode(base, {
      code: 'forged-' + crypto.randomBytes(20).toString('base64url'),
      redirectUri: DEFAULT_REDIRECT_URI,
      clientId: mainClient.clientId,
      clientSecret: mainSecret,
    });
    assertTokenError(forged, 'invalid_grant');

    // 缺少 code
    const missingCode = await tokenRequest(base, {
      form: { grant_type: 'authorization_code', redirect_uri: DEFAULT_REDIRECT_URI },
      clientId: mainClient.clientId,
      clientSecret: mainSecret,
    });
    assertTokenError(missingCode, 'invalid_request');

    // 重复 code 参数
    const duplicate = await tokenRequest(base, {
      form: { grant_type: 'authorization_code', code: [code, 'another-code'], redirect_uri: DEFAULT_REDIRECT_URI },
      clientId: mainClient.clientId,
      clientSecret: mainSecret,
    });
    assertTokenError(duplicate, 'invalid_request');
    assert.match(duplicate.json.error_description, /重复/);

    // 原授权码仍未被消费（失败尝试不应消耗）
    const stillValid = await exchangeCode(base, { code, redirectUri: DEFAULT_REDIRECT_URI, clientId: mainClient.clientId, clientSecret: mainSecret });
    assert.equal(stillValid.status, 200, stillValid.text);
  });

  /* ================================================================ *
   * 客户端认证
   * ================================================================ */

  test('客户端认证：错误 secret、缺失 secret、未知 client → 401 invalid_client 且带 WWW-Authenticate', async () => {
    const { code } = await getCode({ scope: 'openid' });

    const wrongSecret = await exchangeCode(base, { code, clientId: mainClient.clientId, clientSecret: 'wrong-secret' });
    assertTokenError(wrongSecret, 'invalid_client', 401);
    assert.match(wrongSecret.headers.get('www-authenticate') ?? '', /^Basic realm="Aurora ID"/);
    assert.equal(wrongSecret.headers.get('cache-control'), 'no-store');

    // Basic 中缺少 secret
    const missingSecret = await exchangeCode(base, { code, clientId: mainClient.clientId, clientSecret: '' });
    assertTokenError(missingSecret, 'invalid_client', 401);
    assert.match(missingSecret.headers.get('www-authenticate') ?? '', /^Basic realm="Aurora ID"/);

    // post 方式仅提供 client_id 不给 secret
    const postNoSecret = await tokenRequest(base, {
      form: { grant_type: 'authorization_code', code, redirect_uri: DEFAULT_REDIRECT_URI },
      clientId: mainClient.clientId,
      authMethod: 'post',
    });
    assertTokenError(postNoSecret, 'invalid_client', 401);

    // 完全没有认证信息
    const anonymous = await tokenRequest(base, {
      form: { grant_type: 'authorization_code', code, redirect_uri: DEFAULT_REDIRECT_URI },
      authMethod: 'none',
    });
    assertTokenError(anonymous, 'invalid_client', 401);
    assert.match(anonymous.headers.get('www-authenticate') ?? '', /^Basic realm="Aurora ID"/);

    // 未知 client
    const unknownClient = await exchangeCode(base, { code, clientId: 'aurora-unknown', clientSecret: 'whatever' });
    assertTokenError(unknownClient, 'invalid_client', 401);

    // 格式错误的 Basic 头（没有冒号）
    const malformed = await fetch(base + '/oauth2/token', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Authorization: 'Basic ' + Buffer.from(mainClient.clientId).toString('base64'),
      },
      body: new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri: DEFAULT_REDIRECT_URI }).toString(),
    });
    assert.equal(malformed.status, 401);
    assert.equal((await malformed.json()).error, 'invalid_client');
    assert.match(malformed.headers.get('www-authenticate') ?? '', /^Basic realm="Aurora ID"/);

    // 认证失败不得消费授权码
    const ok = await exchangeCode(base, { code, redirectUri: DEFAULT_REDIRECT_URI, clientId: mainClient.clientId, clientSecret: mainSecret });
    assert.equal(ok.status, 200, ok.text);
  });

  test('客户端认证：client_secret_post 与 URI 编码的 Basic 凭证均可成功', async () => {
    // client_secret_post
    const { code } = await getCode({ scope: 'openid' });
    const post = await exchangeCode(base, {
      code,
      redirectUri: DEFAULT_REDIRECT_URI,
      clientId: mainClient.clientId,
      clientSecret: mainSecret,
      authMethod: 'post',
    });
    assert.equal(post.status, 200, post.text);
    assertTokenShape(post, 'openid');

    // Basic 中 URI 编码的 client_id / client_secret
    const special = newApp('特殊字符密钥应用');
    const specialSecret = 'p@ss:w/rd+x?y=z%20&~';
    store.update('clients', special.client.id, { clientSecretHash: hashClientSecret(specialSecret) });
    const direct = await issueCodeDirect(store, config, special.client, owner, {
      redirectUri: DEFAULT_REDIRECT_URI,
      scopes: ['openid', 'email'],
    });
    const encoded = await exchangeCode(base, {
      code: direct.code,
      redirectUri: DEFAULT_REDIRECT_URI,
      clientId: special.client.clientId,
      clientSecret: specialSecret,
      encodeBasic: true,
    });
    assert.equal(encoded.status, 200, 'URI 编码凭证应认证成功: ' + encoded.text);
    assertTokenShape(encoded, 'openid email');

    // 同样的凭证不编码直接放 Basic：含 % 的 secret 会被 decodeURIComponent 改写，认证应失败
    const direct2 = await issueCodeDirect(store, config, special.client, owner, {
      redirectUri: DEFAULT_REDIRECT_URI,
      scopes: ['openid'],
    });
    const raw = await exchangeCode(base, {
      code: direct2.code,
      redirectUri: DEFAULT_REDIRECT_URI,
      clientId: special.client.clientId,
      clientSecret: specialSecret,
      encodeBasic: false,
    });
    assertTokenError(raw, 'invalid_client', 401);

    // 正确的编码凭证仍可兑换该授权码
    const ok = await exchangeCode(base, {
      code: direct2.code,
      redirectUri: DEFAULT_REDIRECT_URI,
      clientId: special.client.clientId,
      clientSecret: specialSecret,
      encodeBasic: true,
    });
    assert.equal(ok.status, 200, ok.text);

    // 哈希匹配：库中存的是 sha256 哈希，不存明文
    const stored = store.get('clients', special.client.id);
    assert.equal(stored.clientSecretHash, sha256Hex(specialSecret));
    assert.equal(JSON.stringify(stored).includes(specialSecret), false, '库中不应存储明文 secret');
  });

  test('令牌端点：grant_type 校验、Content-Type 校验、方法限制与重复参数', async () => {
    // 未知 grant_type
    const unknownGrant = await tokenRequest(base, { form: { grant_type: 'password', username: 'alice', password: 'x' }, clientId: mainClient.clientId, clientSecret: mainSecret });
    assertTokenError(unknownGrant, 'unsupported_grant_type');
    assert.match(unknownGrant.json.error_description, /password/);

    // client_credentials 已支持（梯队2）：返回 access_token，不返回 id_token / refresh_token
    const clientCreds = await tokenRequest(base, { form: { grant_type: 'client_credentials' }, clientId: mainClient.clientId, clientSecret: mainSecret });
    assert.equal(clientCreds.status, 200, clientCreds.text);
    assert.ok(clientCreds.json.access_token && clientCreds.json.token_type === 'Bearer');
    assert.equal(clientCreds.json.id_token, undefined, 'client_credentials 不应签发 id_token');
    assert.equal(clientCreds.json.refresh_token, undefined, 'client_credentials 不应签发 refresh_token');

    // 缺少 grant_type
    const noGrant = await tokenRequest(base, { form: {}, clientId: mainClient.clientId, clientSecret: mainSecret });
    assertTokenError(noGrant, 'invalid_request');

    // Content-Type 非 form
    const jsonBody = await fetch(base + '/oauth2/token', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Basic ' + Buffer.from(mainClient.clientId + ':' + mainSecret).toString('base64'),
      },
      body: JSON.stringify({ grant_type: 'authorization_code', code: 'x', redirect_uri: DEFAULT_REDIRECT_URI }),
    });
    assert.equal(jsonBody.status, 400);
    const jsonErr = await jsonBody.json();
    assert.equal(jsonErr.error, 'invalid_request');
    assert.match(jsonErr.error_description, /Content-Type/);
    assert.equal(jsonBody.headers.get('cache-control'), 'no-store');

    // GET 方法不支持 → 405 + Allow
    const getToken = await fetch(base + '/oauth2/token');
    assert.equal(getToken.status, 405);
    assert.equal(getToken.headers.get('allow'), 'POST');
    assert.equal((await getToken.json()).error, 'method_not_allowed');

    // OPTIONS → 204 + Allow
    const options = await fetch(base + '/oauth2/token', { method: 'OPTIONS' });
    assert.equal(options.status, 204);
    assert.equal(options.headers.get('allow'), 'POST');

    // 重复 grant_type → invalid_request
    const duplicateGrant = await tokenRequest(base, {
      form: { grant_type: ['authorization_code', 'refresh_token'] },
      clientId: mainClient.clientId,
      clientSecret: mainSecret,
    });
    assertTokenError(duplicateGrant, 'invalid_request');
    assert.match(duplicateGrant.json.error_description, /重复/);
  });

  /* ================================================================ *
   * 刷新令牌
   * ================================================================ */

  test('刷新令牌：成功轮换（新 access/id/refresh token 且互不相同），重放旧 token 撤销整个家族', async () => {
    const seed = await issueTokensFor({ scope: ALL_SCOPES, nonce: 'nonce-refresh' });
    const original = seed.tokens;
    assert.equal(typeof original.refresh_token, 'string');
    const originalIdPayload = decodeJwt(original.id_token).payload;

    const refresh = await refreshTokens(base, {
      refreshToken: original.refresh_token,
      clientId: mainClient.clientId,
      clientSecret: mainSecret,
    });
    assert.equal(refresh.status, 200, refresh.text);
    assert.equal(refresh.headers.get('cache-control'), 'no-store');
    assert.equal(refresh.headers.get('pragma'), 'no-cache');
    const next = refresh.json;
    assert.equal(next.token_type, 'Bearer');
    assert.equal(next.expires_in, config.accessTokenTtlSeconds);
    assert.equal(next.scope, ALL_SCOPES);
    assert.equal(typeof next.access_token, 'string');
    assert.notEqual(next.access_token, original.access_token, '应签发新的 access_token');
    assert.equal(typeof next.id_token, 'string');
    assert.notEqual(next.id_token, original.id_token, '应签发新的 id_token');
    assert.equal(typeof next.refresh_token, 'string');
    assert.notEqual(next.refresh_token, original.refresh_token, 'refresh_token 应轮换');

    // 新 ID Token 的声明
    const nextPayload = verifyIdToken(next.id_token, await jwks(), { issuer: base, audience: mainClient.clientId });
    assert.equal(nextPayload.sub, owner.id);
    assert.equal(nextPayload.email, ownerEmail);
    assert.equal(nextPayload.name, owner.name);
    assert.equal(nextPayload.nonce, undefined, '刷新签发的 ID Token 不应带 nonce');
    assert.equal(nextPayload.auth_time, originalIdPayload.auth_time, '刷新应保留原 auth_time');

    // 新 access token 可访问 userinfo
    const ui = await fetch(base + '/oauth2/userinfo', { headers: { Authorization: 'Bearer ' + next.access_token } });
    assert.equal(ui.status, 200);
    assert.equal((await ui.json()).sub, owner.id);

    // 重放旧 refresh token → invalid_grant，并撤销整个家族
    const replay = await refreshTokens(base, {
      refreshToken: original.refresh_token,
      clientId: mainClient.clientId,
      clientSecret: mainSecret,
    });
    assertTokenError(replay, 'invalid_grant');
    assert.match(replay.json.error_description, /失效|重新登录/);

    // 新 refresh token 也随家族一起失效
    const newAfterReplay = await refreshTokens(base, {
      refreshToken: next.refresh_token,
      clientId: mainClient.clientId,
      clientSecret: mainSecret,
    });
    assertTokenError(newAfterReplay, 'invalid_grant');

    // 家族内 access token 被拉黑 → userinfo 401
    const uiRevoked = await fetch(base + '/oauth2/userinfo', { headers: { Authorization: 'Bearer ' + next.access_token } });
    assert.equal(uiRevoked.status, 401, '家族撤销后 access token 应失效');
    assert.match(uiRevoked.headers.get('www-authenticate') ?? '', /^Bearer error="invalid_token"/);

    // 审计记录 oauth.refresh_reuse_detected
    const audit = store.findOne('auditLogs', (log) => log.type === 'oauth.refresh_reuse_detected' && log.userId === owner.id && log.clientId === mainClient.clientId);
    assert.ok(audit, '重放检测应写入 oauth.refresh_reuse_detected 审计');
    assert.ok(store.findOne('auditLogs', (log) => log.type === 'oauth.refresh' && log.userId === owner.id && log.clientId === mainClient.clientId));
  });

  test('刷新令牌：缺少 refresh_token、伪造、属于其他客户端、过期 → 对应错误', async () => {
    const seed = await issueTokensFor({ scope: 'openid email offline_access' });

    const missing = await refreshTokens(base, { clientId: mainClient.clientId, clientSecret: mainSecret });
    assertTokenError(missing, 'invalid_request');
    assert.match(missing.json.error_description, /refresh_token/);

    const forged = await refreshTokens(base, {
      refreshToken: 'forged-refresh-token',
      clientId: mainClient.clientId,
      clientSecret: mainSecret,
    });
    assertTokenError(forged, 'invalid_grant');

    // 用其他客户端凭据刷新
    const wrongClient = await refreshTokens(base, {
      refreshToken: seed.tokens.refresh_token,
      clientId: otherClient.clientId,
      clientSecret: otherSecret,
    });
    assertTokenError(wrongClient, 'invalid_grant');
    assert.match(wrongClient.json.error_description, /不属于/);

    // 缺少客户端认证
    const noAuth = await tokenRequest(base, {
      form: { grant_type: 'refresh_token', refresh_token: seed.tokens.refresh_token },
      authMethod: 'none',
    });
    assertTokenError(noAuth, 'invalid_client', 401);

    // 以上失败不应撤销/轮换原 refresh token：过期测试前先验证它仍可用
    const stillWorks = await refreshTokens(base, {
      refreshToken: seed.tokens.refresh_token,
      clientId: mainClient.clientId,
      clientSecret: mainSecret,
    });
    assert.equal(stillWorks.status, 200, stillWorks.text);

    // 过期 refresh token
    const fresh = await issueTokensFor({ scope: 'openid email offline_access' });
    const hash = sha256Base64Url(fresh.tokens.refresh_token);
    const record = store.findOne('refreshTokens', (item) => item.tokenHash === hash);
    assert.ok(record, 'refresh token 应以哈希形式入库');
    assert.equal(record.tokenHash.includes(fresh.tokens.refresh_token), false, '库中不应存明文 refresh token');
    store.update('refreshTokens', record.id, { expiresAt: new Date(Date.now() - 5000).toISOString() });
    const expired = await refreshTokens(base, {
      refreshToken: fresh.tokens.refresh_token,
      clientId: mainClient.clientId,
      clientSecret: mainSecret,
    });
    assertTokenError(expired, 'invalid_grant');
    assert.match(expired.json.error_description, /过期/);
  });

  test('刷新令牌：scope 缩小允许、扩大或非法 → invalid_scope 且不轮换原 token', async () => {
    // 缩小：去掉 profile
    const shrink = await issueTokensFor({ scope: 'openid email profile offline_access' });
    const narrowed = await refreshTokens(base, {
      refreshToken: shrink.tokens.refresh_token,
      clientId: mainClient.clientId,
      clientSecret: mainSecret,
      scope: 'openid email',
    });
    assert.equal(narrowed.status, 200, narrowed.text);
    assert.equal(narrowed.json.scope, 'openid email');
    assert.equal(narrowed.json.refresh_token, undefined, '缩小后不含 offline_access，不再签发 refresh_token');
    const narrowedPayload = verifyIdToken(narrowed.json.id_token, await jwks(), { issuer: base, audience: mainClient.clientId });
    assert.equal(narrowedPayload.email, ownerEmail);
    assert.equal('name' in narrowedPayload, false, '缩小后不应再有 profile 声明');

    // 缩小到不含 openid：无 id_token，access token 访问 userinfo 403
    const t2 = await issueTokensFor({ scope: 'openid email offline_access' });
    const toEmail = await refreshTokens(base, {
      refreshToken: t2.tokens.refresh_token,
      clientId: mainClient.clientId,
      clientSecret: mainSecret,
      scope: 'email',
    });
    assert.equal(toEmail.status, 200, toEmail.text);
    assert.equal(toEmail.json.scope, 'email');
    assert.equal(toEmail.json.id_token, undefined, '不含 openid 时不应签发 id_token');
    assert.equal(toEmail.json.refresh_token, undefined);
    const ui = await fetch(base + '/oauth2/userinfo', { headers: { Authorization: 'Bearer ' + toEmail.json.access_token } });
    assert.equal(ui.status, 403);
    assert.match(ui.headers.get('www-authenticate') ?? '', /scope="openid"/);

    // 扩大 / 未知 / 非法 scope 均被拒，且不轮换原 refresh token
    const t3 = await issueTokensFor({ scope: 'openid email offline_access' });
    const attempt = (scope) =>
      refreshTokens(base, {
        refreshToken: t3.tokens.refresh_token,
        clientId: mainClient.clientId,
        clientSecret: mainSecret,
        scope,
      });
    const expand = await attempt('openid email profile offline_access');
    assertTokenError(expand, 'invalid_scope');
    assert.match(expand.json.error_description, /扩大|profile/);
    const unknownScope = await attempt('openid email admin');
    assertTokenError(unknownScope, 'invalid_scope');
    const emptyScope = await attempt('');
    assertTokenError(emptyScope, 'invalid_scope');
    const badScope = await attempt('openid bad<scope');
    assertTokenError(badScope, 'invalid_scope');

    // 原 refresh token 仍然有效（失败的请求没有轮换它）
    const ok = await attempt('openid email offline_access');
    assert.equal(ok.status, 200, ok.text);
    assert.equal(ok.json.scope, 'openid email offline_access');
    assert.equal(typeof ok.json.refresh_token, 'string');
    assert.notEqual(ok.json.refresh_token, t3.tokens.refresh_token);
  });

  /* ================================================================ *
   * 撤销端点
   * ================================================================ */

  test('撤销端点：revoke refresh_token → 200，随后刷新失败；重复 revoke 与无效 token 仍 200', async () => {
    const seed = await issueTokensFor({ scope: 'openid email offline_access' });
    const { access_token: accessToken, refresh_token: refreshToken } = seed.tokens;

    const revoke = await revokeToken(base, { token: refreshToken, clientId: mainClient.clientId, clientSecret: mainSecret });
    assert.equal(revoke.status, 200, revoke.text);
    assert.equal(revoke.text, '', '撤销成功响应体应为空');
    assert.equal(revoke.headers.get('cache-control'), 'no-store');
    assert.equal(revoke.headers.get('pragma'), 'no-cache');

    const refreshAfter = await refreshTokens(base, {
      refreshToken,
      clientId: mainClient.clientId,
      clientSecret: mainSecret,
    });
    assertTokenError(refreshAfter, 'invalid_grant');

    // 撤销整个家族后，家族内 access token 也失效
    const ui = await fetch(base + '/oauth2/userinfo', { headers: { Authorization: 'Bearer ' + accessToken } });
    assert.equal(ui.status, 401);

    // 再次撤销同一 token 仍返回 200（幂等）
    const again = await revokeToken(base, { token: refreshToken, clientId: mainClient.clientId, clientSecret: mainSecret });
    assert.equal(again.status, 200);

    // 无效 / 未知 token 同样 200（RFC 7009，避免泄露 token 是否存在）
    const bogus = await revokeToken(base, { token: 'not-a-real-token-at-all', clientId: mainClient.clientId, clientSecret: mainSecret });
    assert.equal(bogus.status, 200);
    assert.equal(bogus.text, '');

    // 审计
    assert.ok(store.findOne('auditLogs', (log) => log.type === 'oauth.revoke' && log.clientId === mainClient.clientId && log.userId === owner.id));
  });

  test('撤销端点：撤销 access token 后 userinfo 401；不会误伤 refresh token', async () => {
    const seed = await issueTokensFor({ scope: 'openid email offline_access' });
    const { access_token: accessToken, refresh_token: refreshToken } = seed.tokens;

    const revoke = await revokeToken(base, { token: accessToken, clientId: mainClient.clientId, clientSecret: mainSecret });
    assert.equal(revoke.status, 200);

    const ui = await fetch(base + '/oauth2/userinfo', { headers: { Authorization: 'Bearer ' + accessToken } });
    assert.equal(ui.status, 401, '撤销后的 access token 访问 userinfo 应 401');
    assert.match(ui.headers.get('www-authenticate') ?? '', /^Bearer error="invalid_token"/);

    // refresh token 未被撤销，仍可刷新
    const refresh = await refreshTokens(base, { refreshToken, clientId: mainClient.clientId, clientSecret: mainSecret });
    assert.equal(refresh.status, 200, refresh.text);
    const uiNew = await fetch(base + '/oauth2/userinfo', { headers: { Authorization: 'Bearer ' + refresh.json.access_token } });
    assert.equal(uiNew.status, 200);
  });

  test('撤销端点：认证失败 → 401；缺 token / 非表单 / 重复参数 → 400；他人客户端不能撤销', async () => {
    const seed = await issueTokensFor({ scope: 'openid email offline_access' });

    const wrongSecret = await revokeToken(base, { token: seed.tokens.refresh_token, clientId: mainClient.clientId, clientSecret: 'nope' });
    assertTokenError(wrongSecret, 'invalid_client', 401);
    assert.match(wrongSecret.headers.get('www-authenticate') ?? '', /^Basic realm="Aurora ID"/);

    const noAuth = await tokenRequest(base, { form: { token: seed.tokens.refresh_token }, path: '/oauth2/revoke', authMethod: 'none' });
    assertTokenError(noAuth, 'invalid_client', 401);

    const unknownClient = await revokeToken(base, { token: seed.tokens.refresh_token, clientId: 'aurora-nope', clientSecret: 'x' });
    assertTokenError(unknownClient, 'invalid_client', 401);

    // 缺少 token
    const noToken = await revokeToken(base, { clientId: mainClient.clientId, clientSecret: mainSecret });
    assertTokenError(noToken, 'invalid_request');

    // 重复 token 参数
    const dup = await tokenRequest(base, {
      form: { token: [seed.tokens.refresh_token, 'other'] },
      clientId: mainClient.clientId,
      clientSecret: mainSecret,
      path: '/oauth2/revoke',
    });
    assertTokenError(dup, 'invalid_request');
    assert.match(dup.json.error_description, /重复/);

    // Content-Type 非表单
    const jsonRevoke = await fetch(base + '/oauth2/revoke', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Basic ' + Buffer.from(mainClient.clientId + ':' + mainSecret).toString('base64'),
      },
      body: JSON.stringify({ token: seed.tokens.refresh_token }),
    });
    assert.equal(jsonRevoke.status, 400);
    assert.equal((await jsonRevoke.json()).error, 'invalid_request');

    // 其他客户端尝试撤销本客户端的 refresh token：仍返回 200，但实际不生效
    const foreign = await revokeToken(base, {
      token: seed.tokens.refresh_token,
      clientId: otherClient.clientId,
      clientSecret: otherSecret,
    });
    assert.equal(foreign.status, 200, '不得泄露 token 是否属于该客户端');
    assert.equal(foreign.text, '');

    const stillValid = await refreshTokens(base, {
      refreshToken: seed.tokens.refresh_token,
      clientId: mainClient.clientId,
      clientSecret: mainSecret,
    });
    assert.equal(stillValid.status, 200, '其他客户端不能撤销本客户端的 refresh token: ' + stillValid.text);

    // 支持 client_secret_post 认证
    const postRevoke = await revokeToken(base, {
      token: stillValid.json.refresh_token,
      clientId: mainClient.clientId,
      clientSecret: mainSecret,
      authMethod: 'post',
    });
    assert.equal(postRevoke.status, 200);
    const afterPost = await refreshTokens(base, {
      refreshToken: stillValid.json.refresh_token,
      clientId: mainClient.clientId,
      clientSecret: mainSecret,
    });
    assertTokenError(afterPost, 'invalid_grant');
  });

  /* ================================================================ *
   * 登录与同意流程（真实页面）
   * ================================================================ */

  describe('登录与同意流程', () => {
    test('未登录 → 登录页 → 同意页 → 302 回调带 code；再次发起相同 scope 直接发码', async () => {
      const app = newApp('流程应用甲');
      const browser = new TestBrowser(base);
      const state = 'st-flow-login';
      const authUrl = buildAuthorizeUrl(base, {
        response_type: 'code',
        client_id: app.client.clientId,
        redirect_uri: DEFAULT_REDIRECT_URI,
        scope: 'openid email',
        state,
      });

      // 1) 未登录访问授权端点 → 302 到登录页
      const first = await browser.request(authUrl);
      assert.equal(first.status, 302);
      const loginLoc = new URL(first.headers.get('location'), base);
      assert.equal(loginLoc.pathname, '/login');
      const continuePath = loginLoc.searchParams.get('continue');
      assert.ok(continuePath.startsWith('/oauth2/auth?'), 'continue 应指回授权端点');
      assert.ok(continuePath.includes('client_id=' + app.client.clientId));
      assert.ok(continuePath.includes('state=' + state));
      await first.arrayBuffer().catch(() => {});

      // 2) 登录页：包含应用名，隐藏字段带 CSRF 与 continue
      const { res: loginRes, html: loginHtml } = await browser.page(loginLoc.pathname + loginLoc.search);
      assert.equal(loginRes.status, 200);
      assert.match(loginRes.headers.get('content-type'), /text\/html/);
      assert.ok(loginHtml.includes('id="login-email"'));
      assert.ok(loginHtml.includes(app.client.name), '登录页应展示第三方应用名称');
      assert.ok(loginHtml.includes('name="_csrf"'));
      const csrf = extractHidden(loginHtml, '_csrf');
      const continueValue = extractHidden(loginHtml, 'continue');
      assert.ok(csrf && csrf.length >= 16);
      assert.equal(continueValue, continuePath, 'continue 隐藏字段应与跳转参数一致（HTML 实体已解码）');
      assert.equal(browser.getCookie('aurora_csrf'), csrf, 'CSRF Cookie 应与表单隐藏字段一致');

      // 3) 提交登录表单 → 303 回到授权端点
      const loginPost = await browser.request('/login', {
        method: 'POST',
        form: { _csrf: csrf, continue: continueValue, email: ownerEmail, password: OWNER_PASSWORD },
      });
      assert.equal(loginPost.status, 303);
      assert.equal(loginPost.headers.get('location'), continueValue, '登录成功应 303 回 continue');
      await loginPost.arrayBuffer().catch(() => {});
      const sessionId = browser.getCookie(SESSION_COOKIE);
      assert.ok(sessionId, '登录成功后应设置会话 Cookie');

      // 4) 回到授权端点 → 同意页
      const { res: consentRes, html: consentHtml } = await browser.page(continueValue);
      assert.equal(consentRes.status, 200);
      assert.match(consentRes.headers.get('content-type'), /text\/html/);
      assert.ok(consentHtml.includes('name="request_id"'), '应展示同意页');
      assert.ok(consentHtml.includes(app.client.name), '同意页应展示应用名称');
      assert.ok(consentHtml.includes('查看你的邮箱地址'), '同意页应展示 email scope 的说明');
      assert.ok(consentHtml.includes('value="allow"'));
      assert.ok(consentHtml.includes('value="deny"'));
      const consentCsrf = extractHidden(consentHtml, '_csrf');
      const requestId = extractHidden(consentHtml, 'request_id');
      assert.ok(consentCsrf && requestId && requestId.startsWith('req_'));
      const pending = store.get('authRequests', requestId);
      assert.ok(pending, '同意页应对应一条待确认的授权请求');
      assert.equal(pending.userId, owner.id);
      assert.equal(pending.clientId, app.client.clientId);
      assert.deepEqual(pending.scopes, ['openid', 'email']);
      assert.equal(pending.state, state);

      // 5) 提交同意 → 302 到 redirect_uri，带 code / state / iss
      const allow = await browser.request('/oauth2/consent', {
        method: 'POST',
        form: { _csrf: consentCsrf, request_id: requestId, decision: 'allow' },
      });
      assert.equal(allow.status, 302);
      const callback = new URL(allow.headers.get('location'));
      assert.equal(callback.origin + callback.pathname, DEFAULT_REDIRECT_URI);
      assert.ok(callback.searchParams.get('code'), '回调应带 code');
      assert.equal(callback.searchParams.get('state'), state);
      assert.equal(callback.searchParams.get('iss'), base);
      assert.equal(callback.searchParams.get('error'), null);
      assert.equal(store.get('authRequests', requestId), null, '授权请求使用后应被删除');
      assert.ok(getConsent(store, owner.id, app.client.clientId), '同意后应记录 consent');

      // 授权码可以正常兑换
      const tokenRes = await exchangeCode(base, {
        code: callback.searchParams.get('code'),
        redirectUri: DEFAULT_REDIRECT_URI,
        clientId: app.client.clientId,
        clientSecret: app.clientSecret,
      });
      assertTokenShape(tokenRes, 'openid email');

      // 6) 再次发起相同 scope：已登录 + 已同意 → 直接 302 带 code，无同意页
      const again = await browser.request(
        buildAuthorizeUrl(base, {
          response_type: 'code',
          client_id: app.client.clientId,
          redirect_uri: DEFAULT_REDIRECT_URI,
          scope: 'openid email',
          state: 'st-flow-again',
        }),
      );
      assert.equal(again.status, 302, '再次授权应直接跳转');
      const againLoc = new URL(again.headers.get('location'));
      assert.equal(againLoc.origin + againLoc.pathname, DEFAULT_REDIRECT_URI);
      assert.ok(againLoc.searchParams.get('code'), '应直接签发授权码');
      assert.equal(againLoc.searchParams.get('state'), 'st-flow-again');
      assert.equal(againLoc.searchParams.get('iss'), base);
    });

    test('prompt=consent：即使已同意也展示同意页', async () => {
      const app = newApp('流程应用乙');
      const browser = browserFor(owner);
      const baseParams = {
        response_type: 'code',
        client_id: app.client.clientId,
        redirect_uri: DEFAULT_REDIRECT_URI,
        scope: 'openid email',
      };
      // 先完成一次同意
      const first = await driveFlow(browser, buildAuthorizeUrl(base, { ...baseParams, state: 'st-c-1' }), { approve: true });
      assert.equal(first.external, true);
      assert.equal(first.consentShown, true);
      // 普通再请求：直接发码
      const plain = await authzAs(browser, { client_id: app.client.clientId, scope: 'openid email', state: 'st-c-plain' });
      assert.equal(plain.status, 302);
      assert.ok(plain.params.code);

      // prompt=consent：即使已同意也必须展示同意页
      const shown = await authzAs(browser, { client_id: app.client.clientId, scope: 'openid email', state: 'st-c-2', prompt: 'consent' });
      assert.equal(shown.status, 200, 'prompt=consent 应渲染同意页');
      assert.match(shown.res.headers.get('content-type'), /text\/html/);
      assert.ok(shown.text.includes('name="request_id"'));
      const csrf = extractHidden(shown.text, '_csrf');
      const requestId = extractHidden(shown.text, 'request_id');
      const allow = await browser.request('/oauth2/consent', {
        method: 'POST',
        form: { _csrf: csrf, request_id: requestId, decision: 'allow' },
      });
      assert.equal(allow.status, 302);
      const callback = new URL(allow.headers.get('location'));
      assert.ok(callback.searchParams.get('code'));
      assert.equal(callback.searchParams.get('state'), 'st-c-2');
      assert.equal(callback.searchParams.get('iss'), base);
    });

    test('prompt=login：已登录也会被送回登录页重新认证（reauth=1），完成后继续授权', async () => {
      const app = newApp('流程应用丙');
      const browser = browserFor(owner);
      const state = 'st-relogin';
      const r = await authzAs(browser, {
        client_id: app.client.clientId,
        scope: 'openid email',
        state,
        prompt: 'login',
      });
      assert.equal(r.status, 302);
      assert.ok(r.location.startsWith('/login?'), '应跳转到登录页: ' + r.location);
      const loc = new URL(r.location, base);
      assert.equal(loc.pathname, '/login');
      assert.equal(loc.searchParams.get('reauth'), '1', '已登录用户应带 reauth=1');
      const cont = loc.searchParams.get('continue');
      assert.ok(cont.startsWith('/oauth2/auth?'));
      assert.ok(cont.includes('client_id=' + app.client.clientId));
      assert.ok(cont.includes('state=' + state));
      assert.ok(!cont.includes('prompt='), 'continue 中应去掉 prompt=login，避免循环');
      assert.equal(loc.searchParams.get('error'), null);

      // 登录页即使在登录态也应展示表单（reauth）
      const { res: loginPage, html } = await browser.page('/login' + loc.search);
      assert.equal(loginPage.status, 200);
      assert.ok(html.includes('id="login-email"'), 'reauth 时应重新展示登录表单');
      const csrf = extractHidden(html, '_csrf');
      const continueValue = extractHidden(html, 'continue');
      assert.equal(continueValue, cont);
      const oldSession = browser.getCookie(SESSION_COOKIE);
      const oldSessionRecord = store.get('sessions', oldSession);
      assert.ok(oldSessionRecord, '重新认证前应存在旧会话');

      const post = await browser.request('/login', {
        method: 'POST',
        form: { _csrf: csrf, continue: continueValue, email: ownerEmail, password: OWNER_PASSWORD },
      });
      assert.equal(post.status, 303);
      assert.equal(post.headers.get('location'), cont, '重新登录后应回到授权端点');
      await post.arrayBuffer().catch(() => {});
      // 会话固定防护：登录后换发新会话 ID，旧会话作废
      const newSession = browser.getCookie(SESSION_COOKIE);
      assert.ok(newSession && newSession !== oldSession, '重新登录应换发新会话');
      assert.equal(store.get('sessions', oldSession), null, '旧会话应被销毁');

      // 继续授权：新 client 首次同意 → 展示同意页
      const { res: consentRes, html: consentHtml } = await browser.page(cont);
      assert.equal(consentRes.status, 200);
      assert.ok(consentHtml.includes('name="request_id"'));
      const consentCsrf = extractHidden(consentHtml, '_csrf');
      const requestId = extractHidden(consentHtml, 'request_id');
      const allow = await browser.request('/oauth2/consent', {
        method: 'POST',
        form: { _csrf: consentCsrf, request_id: requestId, decision: 'allow' },
      });
      assert.equal(allow.status, 302);
      const callback = new URL(allow.headers.get('location'));
      assert.ok(callback.searchParams.get('code'));
      assert.equal(callback.searchParams.get('state'), state);
    });

    test('prompt=none：未登录 → login_required；未同意 → consent_required；已同意 → 直接发码', async () => {
      const app = newApp('静默授权应用');
      const state = 'st-silent';

      // 1) 未登录
      const anonymous = new TestBrowser(base);
      const notLoggedIn = await anonymous.request(
        buildAuthorizeUrl(base, {
          response_type: 'code',
          client_id: app.client.clientId,
          redirect_uri: DEFAULT_REDIRECT_URI,
          scope: 'openid email',
          state,
          prompt: 'none',
        }),
      );
      assert.equal(notLoggedIn.status, 302);
      const loc1 = new URL(notLoggedIn.headers.get('location'));
      assert.equal(loc1.origin + loc1.pathname, DEFAULT_REDIRECT_URI, '应直接重定向回 redirect_uri');
      assert.equal(loc1.searchParams.get('error'), 'login_required');
      assert.equal(loc1.searchParams.get('state'), state);
      assert.equal(loc1.searchParams.get('code'), null);
      assert.ok(loc1.searchParams.get('error_description'));
      await notLoggedIn.arrayBuffer().catch(() => {});

      // 2) 已登录但未同意 → consent_required
      const browser = browserFor(owner);
      const notConsented = await authzAs(browser, {
        client_id: app.client.clientId,
        scope: 'openid email',
        state: 'st-silent-consent',
        prompt: 'none',
      });
      assert.equal(notConsented.status, 302);
      assert.ok(notConsented.location.startsWith(DEFAULT_REDIRECT_URI + '?'));
      assert.equal(notConsented.params.error, 'consent_required');
      assert.equal(notConsented.params.state, 'st-silent-consent');
      assert.equal(notConsented.params.code, undefined);
      assert.equal(
        store.findOne('authRequests', (item) => item.clientId === app.client.clientId && item.userId === owner.id && item.state === 'st-silent-consent'),
        null,
        'prompt=none 不应留下待确认授权请求',
      );

      // 3) 完成同意 → prompt=none 直接发码
      const agreed = await driveFlow(
        browser,
        buildAuthorizeUrl(base, {
          response_type: 'code',
          client_id: app.client.clientId,
          redirect_uri: DEFAULT_REDIRECT_URI,
          scope: 'openid email',
          state: 'st-silent-agree',
        }),
        { approve: true },
      );
      assert.equal(agreed.external, true);
      assert.ok(agreed.params.code);

      const silent = await authzAs(browser, {
        client_id: app.client.clientId,
        scope: 'openid email',
        state: 'st-silent-ok',
        prompt: 'none',
      });
      assert.equal(silent.status, 302);
      assert.ok(silent.location.startsWith(DEFAULT_REDIRECT_URI + '?'));
      assert.ok(silent.params.code, '已同意时 prompt=none 应直接发码');
      assert.equal(silent.params.state, 'st-silent-ok');
      assert.equal(silent.params.error, undefined);
      assert.equal(silent.params.iss, base);
    });

    test('拒绝同意 → 302 带 access_denied 并保留 state，不签发 code、不记录 consent', async () => {
      const app = newApp('拒绝授权应用');
      const browser = browserFor(owner);
      const state = 'st-deny';
      const flow = await driveFlow(
        browser,
        buildAuthorizeUrl(base, {
          response_type: 'code',
          client_id: app.client.clientId,
          redirect_uri: DEFAULT_REDIRECT_URI,
          scope: 'openid email profile',
          state,
        }),
        { approve: false },
      );
      assert.equal(flow.external, true);
      assert.equal(flow.consentShown, true);
      assert.equal(flow.params.error, 'access_denied');
      assert.equal(flow.params.state, state);
      assert.equal(flow.params.code, undefined);
      assert.equal(flow.params.error_description, '用户拒绝了授权');
      assert.ok(!flow.url.includes('code='));
      assert.equal(getConsent(store, owner.id, app.client.clientId), null, '拒绝后不应记录 consent');
      assert.equal(
        store.find('authRequests', (item) => item.clientId === app.client.clientId).length,
        0,
        '拒绝后待确认请求应被清理',
      );
      assert.ok(store.findOne('auditLogs', (log) => log.type === 'oauth.authorize_denied' && log.clientId === app.client.clientId));
    });

    test('同意页 POST：缺少或错误 CSRF → 403；request_id 不存在/已使用/过期 → 400；他人会话提交 → 403', async () => {
      const app = newApp('请求校验应用');
      const browser = browserFor(owner);
      const authParams = {
        response_type: 'code',
        client_id: app.client.clientId,
        redirect_uri: DEFAULT_REDIRECT_URI,
        scope: 'openid email',
        state: 'st-req',
      };

      // 准备一条待确认授权请求
      const { res: pageRes, html } = await browser.page(buildAuthorizeUrl(base, authParams));
      assert.equal(pageRes.status, 200);
      const csrf = extractHidden(html, '_csrf');
      const requestId = extractHidden(html, 'request_id');
      assert.ok(requestId);
      const pending = () => store.get('authRequests', requestId);

      // 1) 缺少 _csrf → 403（cookie 存在但表单没有 token）
      const noCsrf = await browser.request('/oauth2/consent', {
        method: 'POST',
        form: { request_id: requestId, decision: 'allow' },
      });
      assert.equal(noCsrf.status, 403);
      assert.equal((await noCsrf.json()).error, 'csrf_failed');
      assert.ok(pending(), 'CSRF 失败不应消费授权请求');

      // 2) 错误的 _csrf（与 cookie 不一致）→ 403
      const wrongCsrf = await browser.request('/oauth2/consent', {
        method: 'POST',
        form: { _csrf: 'not-the-right-token-value', request_id: requestId, decision: 'allow' },
      });
      assert.equal(wrongCsrf.status, 403);
      assert.equal((await wrongCsrf.json()).error, 'csrf_failed');
      assert.ok(pending());

      // 3) 完全没有 CSRF cookie 与字段的原始 POST → 403
      const naked = await fetch(base + '/oauth2/consent', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ request_id: requestId, decision: 'allow' }).toString(),
      });
      assert.equal(naked.status, 403);
      assert.ok(pending());

      // 4) 使用另一个用户的会话提交 → 403，且请求不被消费
      const bobBrowser = browserFor(otherUser);
      const bobCsrf = await bobBrowser.getCsrf('/');
      const bobPost = await bobBrowser.request('/oauth2/consent', {
        method: 'POST',
        form: { _csrf: bobCsrf, request_id: requestId, decision: 'allow' },
      });
      assert.equal(bobPost.status, 403);
      assert.match(bobPost.headers.get('content-type') ?? '', /text\/html/);
      const bobHtml = await bobPost.text();
      assert.ok(bobHtml.includes('id="error-title"'));
      assert.ok(bobHtml.includes('403'));
      assert.ok(pending(), '他人的失败尝试不应消费授权请求');
      assert.equal(getConsent(store, otherUser.id, app.client.clientId), null);
      assert.equal(getConsent(store, owner.id, app.client.clientId), null);

      // 5) 原用户用正确 CSRF 提交 → 成功
      const allow = await browser.request('/oauth2/consent', {
        method: 'POST',
        form: { _csrf: csrf, request_id: requestId, decision: 'allow' },
      });
      assert.equal(allow.status, 302);
      const callback = new URL(allow.headers.get('location'));
      assert.ok(callback.searchParams.get('code'));
      assert.equal(callback.searchParams.get('state'), 'st-req');
      assert.equal(pending(), null, '成功后授权请求应被删除');
      assert.ok(await (async () => {
        // 已使用 request_id 再次提交（重新获取 CSRF 页面）→ 400
        const reused = await browser.request('/oauth2/consent', {
          method: 'POST',
          form: { _csrf: csrf, request_id: requestId, decision: 'allow' },
        });
        assert.equal(reused.status, 400);
        assert.match(reused.headers.get('content-type') ?? '', /text\/html/);
        const reusedHtml = await reused.text();
        assert.ok(reusedHtml.includes('id="error-title"'));
        assert.ok(reusedHtml.includes('400'));
        assert.ok(reusedHtml.includes('错误代码'));
        assert.ok(reusedHtml.includes('expired'));
        return true;
      })());

      // 6) 不存在的 request_id → 400 HTML 错误页
      const unknown = await browser.request('/oauth2/consent', {
        method: 'POST',
        form: { _csrf: csrf, request_id: 'req_does_not_exist', decision: 'allow' },
      });
      assert.equal(unknown.status, 400);
      assert.match(unknown.headers.get('content-type') ?? '', /text\/html/);
      const unknownHtml = await unknown.text();
      assert.ok(unknownHtml.includes('400'));
      assert.ok(unknownHtml.includes('错误代码'));
      assert.ok(unknownHtml.includes('expired'));

      // 7) 缺少 request_id → 400
      const missingId = await browser.request('/oauth2/consent', {
        method: 'POST',
        form: { _csrf: csrf, decision: 'allow' },
      });
      assert.equal(missingId.status, 400);

      // 8) 过期的授权请求 → 400，并从库中清理
      const { html: html2 } = await browser.page(
        buildAuthorizeUrl(base, { ...authParams, state: 'st-req-expired', scope: 'openid' }),
      );
      // 该 client 已同意 openid email，scope=openid 是子集 → 会直接发码；因此改用新 client 生成待确认请求
      const app2 = newApp('请求过期应用');
      const page2 = await browser.page(
        buildAuthorizeUrl(base, {
          response_type: 'code',
          client_id: app2.client.clientId,
          redirect_uri: DEFAULT_REDIRECT_URI,
          scope: 'openid',
          state: 'st-req-expired',
        }),
      );
      assert.equal(page2.res.status, 200);
      const csrf2 = extractHidden(page2.html, '_csrf');
      const requestId2 = extractHidden(page2.html, 'request_id');
      const record2 = store.get('authRequests', requestId2);
      assert.ok(record2);
      store.update('authRequests', requestId2, { expiresAt: new Date(Date.now() - 1000).toISOString() });
      const expired = await browser.request('/oauth2/consent', {
        method: 'POST',
        form: { _csrf: csrf2, request_id: requestId2, decision: 'allow' },
      });
      assert.equal(expired.status, 400);
      const expiredHtml = await expired.text();
      assert.ok(expiredHtml.includes('已过期'));
      assert.equal(store.get('authRequests', requestId2), null, '过期的授权请求应被清理');
    });
  });

  /* ================================================================ *
   * 登出
   * ================================================================ */

  describe('登出', () => {
    test('POST /logout（带 CSRF）清除会话；之后授权端点需要重新登录', async () => {
      const app = newApp('登出测试应用');
      const browser = browserFor(owner);
      const sessionId = browser.getCookie(SESSION_COOKIE);
      assert.ok(store.get('sessions', sessionId));
      const csrf = await browser.getCsrf('/');

      const res = await browser.request('/logout', { method: 'POST', form: { _csrf: csrf } });
      assert.equal(res.status, 303);
      assert.equal(res.headers.get('location'), '/logged-out');
      assert.equal(browser.getCookie(SESSION_COOKIE), null, '应清除会话 Cookie');
      assert.equal(store.get('sessions', sessionId), null, '服务端会话应被销毁');
      assert.ok(store.findOne('auditLogs', (log) => log.type === 'user.logout' && log.userId === owner.id));

      const auth = await browser.request(
        buildAuthorizeUrl(base, {
          response_type: 'code',
          client_id: app.client.clientId,
          redirect_uri: DEFAULT_REDIRECT_URI,
          scope: 'openid',
          state: 'st-after-logout',
        }),
      );
      assert.equal(auth.status, 302);
      assert.ok(auth.headers.get('location').startsWith('/login?'), '登出后访问授权端点应要求重新登录');
    });

    test('POST /logout 支持 next 参数（站内路径）；外部地址回退默认页', async () => {
      for (const [next, expected] of [
        ['/account', '/account'],
        ['https://evil.example/steal', '/logged-out'],
        ['//evil.example/x', '/logged-out'],
      ]) {
        const browser = browserFor(owner);
        const csrf = await browser.getCsrf('/');
        const res = await browser.request('/logout', { method: 'POST', form: { _csrf: csrf, next } });
        assert.equal(res.status, 303);
        assert.equal(res.headers.get('location'), expected, 'next=' + next + ' 的跳转目标不正确');
        assert.equal(browser.getCookie(SESSION_COOKIE), null);
      }
    });

    test('GET /logout 无参数：渲染已退出页并清除会话', async () => {
      const app = newApp('GET 登出应用');
      const browser = browserFor(owner);
      const sessionId = browser.getCookie(SESSION_COOKIE);
      const res = await browser.request('/logout');
      assert.equal(res.status, 200);
      assert.match(res.headers.get('content-type'), /text\/html/);
      const html = await res.text();
      assert.ok(html.includes('logged-out-title') || html.includes('你已安全退出'), '应渲染已退出页面');
      assert.equal(res.headers.get('location'), null, '无参数时不应重定向');
      assert.equal(browser.getCookie(SESSION_COOKIE), null);
      assert.equal(store.get('sessions', sessionId), null);

      const auth = await browser.request(
        buildAuthorizeUrl(base, {
          response_type: 'code',
          client_id: app.client.clientId,
          redirect_uri: DEFAULT_REDIRECT_URI,
          scope: 'openid',
        }),
      );
      assert.equal(auth.status, 302);
      assert.ok(auth.headers.get('location').startsWith('/login?'));
    });

    test('RP 发起登出：id_token_hint + 已注册 post_logout_redirect_uri + state → 302 跳回并清除会话', async () => {
      const app = newApp('RP 登出应用');
      const issued = await issueTokensFor({
        clientId: app.client.clientId,
        clientSecret: app.clientSecret,
        scope: 'openid email',
        nonce: 'nonce-logout',
      });
      const browser = issued.browser;
      const sessionId = browser.getCookie(SESSION_COOKIE);
      assert.ok(sessionId && store.get('sessions', sessionId));
      const idToken = issued.tokens.id_token;

      const query = new URLSearchParams({
        id_token_hint: idToken,
        post_logout_redirect_uri: DEFAULT_POST_LOGOUT_URI,
        state: 'logout-state-xyz',
      });
      const res = await browser.request('/logout?' + query.toString());
      assert.equal(res.status, 302);
      const target = new URL(res.headers.get('location'));
      assert.equal(target.origin + target.pathname, DEFAULT_POST_LOGOUT_URI);
      assert.equal(target.searchParams.get('state'), 'logout-state-xyz');
      assert.equal(browser.getCookie(SESSION_COOKIE), null, '应清除会话 Cookie');
      assert.equal(store.get('sessions', sessionId), null, '服务端会话应被销毁');
      assert.ok(store.findOne('auditLogs', (log) => log.type === 'user.logout' && log.userId === owner.id));

      // 会话已失效：再访问授权端点（prompt=none）→ login_required
      const after = await browser.request(
        buildAuthorizeUrl(base, {
          response_type: 'code',
          client_id: app.client.clientId,
          redirect_uri: DEFAULT_REDIRECT_URI,
          scope: 'openid',
          state: 'st-after-rp-logout',
          prompt: 'none',
        }),
      );
      assert.equal(after.status, 302);
      const loc = new URL(after.headers.get('location'));
      assert.equal(loc.searchParams.get('error'), 'login_required');
      assert.equal(loc.searchParams.get('state'), 'st-after-rp-logout');
    });

    test('RP 发起登出：未注册的 post_logout_redirect_uri 不跳转；无 hint 时 client_id 也可放行', async () => {
      const app = newApp('RP 登出应用二');

      // 未注册的 post_logout_redirect_uri（带有效 id_token_hint）→ 不跳转
      const issued = await issueTokensFor({
        clientId: app.client.clientId,
        clientSecret: app.clientSecret,
        scope: 'openid email',
      });
      const browser = issued.browser;
      const sessionId = browser.getCookie(SESSION_COOKIE);
      const idToken = issued.tokens.id_token;
      const query = new URLSearchParams({
        id_token_hint: idToken,
        post_logout_redirect_uri: 'http://evil.example/after-logout',
        state: 'st-evil',
      });
      const res = await browser.request('/logout?' + query.toString());
      assert.equal(res.status, 200, '未注册地址不应重定向');
      assert.equal(res.headers.get('location'), null);
      const html = await res.text();
      assert.ok(!html.includes('evil.example'), '不得将未注册地址反射到页面');
      assert.ok(html.includes('logged-out-title') || html.includes('你已安全退出'));
      assert.equal(browser.getCookie(SESSION_COOKIE), null);
      assert.equal(store.get('sessions', sessionId), null, '即便不跳转也必须完成本地登出');

      // client_id + 已注册 post_logout_redirect_uri，无 id_token_hint → 允许跳转并保留 state
      const browser2 = browserFor(owner);
      const query2 = new URLSearchParams({
        client_id: app.client.clientId,
        post_logout_redirect_uri: DEFAULT_POST_LOGOUT_URI,
        state: 'st-client-id',
      });
      const res2 = await browser2.request('/logout?' + query2.toString());
      assert.equal(res2.status, 302);
      const target = new URL(res2.headers.get('location'));
      assert.equal(target.origin + target.pathname, DEFAULT_POST_LOGOUT_URI);
      assert.equal(target.searchParams.get('state'), 'st-client-id');
      assert.equal(browser2.getCookie(SESSION_COOKIE), null);

      // 无效 id_token_hint 且无 client_id → 忽略 hint，不跳转但仍登出
      const browser3 = browserFor(owner);
      const session3 = browser3.getCookie(SESSION_COOKIE);
      const query3 = new URLSearchParams({
        id_token_hint: 'not-a-valid-jwt',
        post_logout_redirect_uri: DEFAULT_POST_LOGOUT_URI,
      });
      const res3 = await browser3.request('/logout?' + query3.toString());
      assert.equal(res3.status, 200);
      assert.equal(res3.headers.get('location'), null);
      assert.equal(store.get('sessions', session3), null);
    });

    test('RP 发起登出：id_token_hint 属于 A 客户端时不能使用 B 客户端注册的跳转地址', async () => {
      const appA = newApp('登出应用 A');
      const issued = await issueTokensFor({
        clientId: appA.client.clientId,
        clientSecret: appA.clientSecret,
        scope: 'openid email',
      });
      const browser = issued.browser;
      const sessionId = browser.getCookie(SESSION_COOKIE);
      const query = new URLSearchParams({
        id_token_hint: issued.tokens.id_token,
        // 该地址只在 otherClient 注册，不属于 appA
        post_logout_redirect_uri: 'http://127.0.0.1:4999/other-done',
        state: 'st-cross',
      });
      const res = await browser.request('/logout?' + query.toString());
      assert.equal(res.status, 200, '跨客户端注册的登出地址不应放行');
      assert.equal(res.headers.get('location'), null);
      const html = await res.text();
      assert.ok(!html.includes('other-done'), '不得将未授权地址反射到页面');
      assert.equal(store.get('sessions', sessionId), null, '本地登出仍应完成');
    });
  });
});

/* ================================================================== *
 * 短有效期：真实签发的过期令牌与过期授权码
 * ================================================================== */

describe('OAuth 2.0 / OIDC · 短有效期过期行为', () => {
  let srv;
  let base;
  let store;
  let owner;
  let app;
  let appClient;
  let appSecret;

  before(async () => {
    srv = await startAurora({ accessTokenTtlSeconds: 1, idTokenTtlSeconds: 1, authCodeTtlSeconds: 1, refreshTokenTtlSeconds: 60 });
    base = srv.base;
    store = srv.store;
    owner = await makeUser(store, { email: 'short@example.test', password: 'Short#Pass123', name: '短效用户' });
    app = makeClient(store, owner.id, { name: '短效应用' });
    appClient = app.client;
    appSecret = app.clientSecret;
  });

  after(async () => {
    await srv.close();
  });

  test('access token / ID Token / 授权码在 TTL 到期后失效', async () => {
    const browser = new TestBrowser(base);
    withSession(browser, store, owner);
    const authParams = {
      response_type: 'code',
      client_id: appClient.clientId,
      redirect_uri: DEFAULT_REDIRECT_URI,
      scope: 'openid email',
    };

    // 1) 立即用新签发的令牌访问 userinfo → 200
    const firstFlow = await driveFlow(browser, buildAuthorizeUrl(base, { ...authParams, state: 'st-short-1' }), { approve: true });
    assert.equal(firstFlow.external, true);
    assert.ok(firstFlow.params.code);
    const tokens = (await exchangeCode(base, {
      code: firstFlow.params.code,
      redirectUri: DEFAULT_REDIRECT_URI,
      clientId: appClient.clientId,
      clientSecret: appSecret,
    })).json;
    const freshInfo = await fetch(base + '/oauth2/userinfo', { headers: { Authorization: 'Bearer ' + tokens.access_token } });
    assert.equal(freshInfo.status, 200, '刚签发的 access token 应可用');
    assert.equal(tokens.expires_in, 1);

    // 2) 再获取一个授权码，暂不兑换
    const secondFlow = await driveFlow(browser, buildAuthorizeUrl(base, { ...authParams, state: 'st-short-2' }), { approve: true });
    assert.equal(secondFlow.external, true);
    const codeToExpire = secondFlow.params.code;
    assert.ok(codeToExpire);

    // 3) 等待超过 TTL（exp 为整数秒，多等一点确保 now 的整秒数严格大于 exp）
    await new Promise((resolve) => setTimeout(resolve, 2250));

    // access token 过期 → userinfo 401
    const expiredInfo = await fetch(base + '/oauth2/userinfo', { headers: { Authorization: 'Bearer ' + tokens.access_token } });
    assert.equal(expiredInfo.status, 401, '过期的 access token 应被拒绝');
    assert.match(expiredInfo.headers.get('www-authenticate') ?? '', /^Bearer error="invalid_token"/);
    const expiredBody = await expiredInfo.json();
    assert.equal(expiredBody.error, 'invalid_token');

    // ID Token 过期：签名仍然有效，但声明校验（exp）失败
    const jwks = (await fetchJwks(base)).body;
    const decoded = decodeJwt(tokens.id_token);
    const jwk = jwks.keys.find((item) => item.kid === decoded.header.kid);
    const publicKey = crypto.createPublicKey({ key: jwk, format: 'jwk' });
    assert.equal(verifyJwt(tokens.id_token, { publicKey }).sub, owner.id, '过期 ID Token 的签名本身仍有效');
    assert.ok(decoded.payload.exp < Math.floor(Date.now() / 1000), 'ID Token 的 exp 应已过期');
    assert.throws(() => verifyJwtClaims(decoded.payload, { issuer: base, audience: appClient.clientId, clockTolerance: 0 }), /过期/);

    // 授权码过期 → invalid_grant
    const expiredCode = await exchangeCode(base, {
      code: codeToExpire,
      redirectUri: DEFAULT_REDIRECT_URI,
      clientId: appClient.clientId,
      clientSecret: appSecret,
    });
    assert.equal(expiredCode.status, 400);
    assert.equal(expiredCode.json.error, 'invalid_grant');
    assert.match(expiredCode.json.error_description, /过期/);
  });
});
