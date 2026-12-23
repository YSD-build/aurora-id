import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { loadConfig } from '../src/config.js';
import { createAuroraApp } from '../src/app.js';
import { createUser } from '../src/auth/users.js';
import { createClient, hashClientSecret } from '../src/oauth/clients.js';
import { createSession, SESSION_COOKIE, CSRF_COOKIE } from '../src/auth/sessions.js';
import { verifyJwt, verifyJwtClaims, decodeJwt } from '../src/crypto/jwt.js';

/* ------------------------------------------------------------------ *
 * 通用：临时目录、ID
 * ------------------------------------------------------------------ */

export function makeTempDir(prefix = 'aurora-test-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

export function rmDir(dir) {
  try {
    fs.rmSync(dir, { recursive: true, force: true });
  } catch {
    /* 清理失败不影响测试结论 */
  }
}

/* ------------------------------------------------------------------ *
 * 启动认证服务器（进程内）
 * ------------------------------------------------------------------ */

export async function startAurora(overrides = {}) {
  const dataDir = overrides.dataDir ?? makeTempDir();
  const config = loadConfig(
    {},
    {
      dataDir,
      port: 0,
      issuer: 'http://127.0.0.1:1',
      logLevel: 'silent',
      // 测试默认沿用「连续失败后触发验证码」模式（产品默认是始终要求），避免所有登录用例都要先过验证码
      loginCaptchaMode: 'after_failures',
      ...overrides,
    },
  );
  const aurora = createAuroraApp({ config, requestLog: false });
  const server = await aurora.listen(0, '127.0.0.1');
  const port = server.address().port;
  config.issuer = 'http://127.0.0.1:' + port;
  const base = config.issuer;
  return {
    aurora,
    config,
    store: aurora.store,
    keys: aurora.keys,
    base,
    port,
    dataDir,
    async close() {
      try {
        aurora.server?.closeAllConnections?.();
      } catch {
        /* 忽略 */
      }
      await aurora.close();
      rmDir(dataDir);
    },
  };
}

/* ------------------------------------------------------------------ *
 * 数据准备
 * ------------------------------------------------------------------ */

/**
 * 用例级隔离：为每个测试单独启动一个应用实例（独立数据目录、独立 Store、独立限流计数），
 * 结束后自动关闭并清理临时目录。用法：
 *   await withAurora(async (app) => { ... });
 *   await withAurora({ storage: 'sqlite' }, async (app) => { ... });
 */
export async function withAurora(overrides, fn) {
  let options = overrides;
  let handler = fn;
  if (typeof overrides === 'function') {
    handler = overrides;
    options = {};
  }
  const app = await startAurora(options ?? {});
  try {
    return await handler(app);
  } finally {
    await app.close();
  }
}

export async function makeUser(store, input = {}) {
  const suffix = crypto.randomBytes(4).toString('hex');
  return createUser(store, {
    email: `user-${suffix}@example.test`,
    password: 'Passw0rd!2026',
    name: '测试用户',
    ...input,
  });
}

export const DEFAULT_REDIRECT_URI = 'http://127.0.0.1:4999/callback';
export const DEFAULT_POST_LOGOUT_URI = 'http://127.0.0.1:4999/done';

export function makeClient(store, ownerUserId, overrides = {}) {
  return createClient(store, {
    name: '测试应用',
    redirectUris: [DEFAULT_REDIRECT_URI],
    postLogoutRedirectUris: [DEFAULT_POST_LOGOUT_URI],
    scopes: ['openid', 'email', 'profile', 'offline_access'],
    ownerUserId,
    ...overrides,
  });
}

export function createSessionFor(store, user, options = {}) {
  return createSession(store, user.id, options);
}

/** 直接写入会话 Cookie 的浏览器。 */
export function withSession(browser, store, user, options = {}) {
  const { sessionId } = createSession(store, user.id, options);
  browser.setCookie(browser.baseOrigin, SESSION_COOKIE, sessionId);
  return sessionId;
}

/* ------------------------------------------------------------------ *
 * PKCE / 客户端认证 / 令牌端点
 * ------------------------------------------------------------------ */

export function makePkce() {
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier, 'ascii').digest('base64url');
  return { verifier, challenge, method: 'S256' };
}

export function basicAuthHeader(clientId, secret, { encode = false } = {}) {
  const left = encode ? encodeURIComponent(clientId) : String(clientId);
  const right = encode ? encodeURIComponent(secret ?? '') : String(secret ?? '');
  return 'Basic ' + Buffer.from(left + ':' + right, 'utf8').toString('base64');
}

export function buildAuthorizeUrl(base, params = {}) {
  const url = new URL('/oauth2/auth', base);
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null) continue;
    url.searchParams.set(key, String(value));
  }
  return url.toString();
}

/**
 * 调用令牌端点。默认使用 client_secret_basic；可切换 post / none。
 * @returns {Promise<{res: Response, status: number, text: string, json: any, headers: Headers}>}
 */
export async function tokenRequest(base, options = {}) {
  const { form = {}, clientId, clientSecret, authMethod = 'basic', encodeBasic = false, headers = {}, path: tokenPath = '/oauth2/token' } = options;
  const body = new URLSearchParams();
  for (const [key, value] of Object.entries(form)) {
    if (value === undefined || value === null) continue;
    if (Array.isArray(value)) {
      for (const item of value) body.append(key, String(item));
    } else {
      body.append(key, String(value));
    }
  }
  const finalHeaders = { 'Content-Type': 'application/x-www-form-urlencoded', ...headers };
  if (authMethod === 'basic') {
    finalHeaders.Authorization = basicAuthHeader(clientId, clientSecret, { encode: encodeBasic });
  } else if (authMethod === 'post') {
    body.set('client_id', clientId);
    if (clientSecret !== undefined) body.set('client_secret', clientSecret);
  } else if (authMethod === 'none') {
    if (clientId !== undefined) body.set('client_id', clientId);
  }
  const res = await fetch(base + tokenPath, {
    method: 'POST',
    headers: finalHeaders,
    body: body.toString(),
    redirect: 'manual',
  });
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    /* 非 JSON 响应 */
  }
  return { res, status: res.status, text, json, headers: res.headers };
}

export async function exchangeCode(base, options = {}) {
  const { code, redirectUri = DEFAULT_REDIRECT_URI, codeVerifier, clientId, clientSecret, authMethod = 'basic', encodeBasic = false } = options;
  const form = { grant_type: 'authorization_code', code, redirect_uri: redirectUri };
  if (codeVerifier !== undefined) form.code_verifier = codeVerifier;
  return tokenRequest(base, { form, clientId, clientSecret, authMethod, encodeBasic });
}

export async function refreshTokens(base, options = {}) {
  const { refreshToken, clientId, clientSecret, authMethod = 'basic', scope } = options;
  const form = { grant_type: 'refresh_token' };
  if (refreshToken !== undefined) form.refresh_token = refreshToken;
  if (scope !== undefined) form.scope = scope;
  return tokenRequest(base, { form, clientId, clientSecret, authMethod });
}

export async function revokeToken(base, options = {}) {
  const { token, clientId, clientSecret, authMethod = 'basic', extra = {} } = options;
  const form = { ...extra };
  if (token !== undefined) form.token = token;
  return tokenRequest(base, { form, clientId, clientSecret, authMethod, path: '/oauth2/revoke' });
}

/** 直接调用内部模块签发授权码（绕过授权端点，便于做令牌端点边界测试）。 */
export async function issueCodeDirect(store, config, client, user, overrides = {}) {
  const { issueAuthorizationCode } = await import('../src/oauth/codes.js');
  return issueAuthorizationCode(store, config, {
    clientId: client.clientId,
    userId: user.id,
    redirectUri: DEFAULT_REDIRECT_URI,
    scopes: ['openid', 'email', 'profile', 'offline_access'],
    codeChallenge: null,
    codeChallengeMethod: null,
    nonce: null,
    ...overrides,
  });
}

/* ------------------------------------------------------------------ *
 * HTML 解析辅助
 * ------------------------------------------------------------------ */

export function decodeHtml(text) {
  return String(text ?? '')
    .replaceAll('&amp;', '&')
    .replaceAll('&lt;', '<')
    .replaceAll('&gt;', '>')
    .replaceAll('&quot;', '"')
    .replaceAll('&#39;', "'")
    .replaceAll('&#x27;', "'");
}

function escapeRegExp(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** 从 HTML 中提取隐藏字段值（name=... value=...，属性顺序任意）。 */
export function extractHidden(html, name) {
  const escaped = escapeRegExp(name);
  const patterns = [
    new RegExp('<input[^>]*name="' + escaped + '"[^>]*value="([^"]*)"', 'i'),
    new RegExp('<input[^>]*value="([^"]*)"[^>]*name="' + escaped + '"', 'i'),
  ];
  for (const re of patterns) {
    const match = re.exec(String(html ?? ''));
    if (match) return decodeHtml(match[1]);
  }
  return null;
}

export function extractAllHidden(html, name) {
  const escaped = escapeRegExp(name);
  const re = new RegExp('<input[^>]*name="' + escaped + '"[^>]*value="([^"]*)"', 'gi');
  const out = [];
  let match;
  while ((match = re.exec(String(html ?? ''))) !== null) out.push(decodeHtml(match[1]));
  return out;
}

/** 提取应用详情页中一次性展示的客户端密钥。 */
export function extractClientSecret(html) {
  const match = /<code id="client-secret">([^<]+)<\/code>/.exec(String(html ?? ''));
  return match ? decodeHtml(match[1]) : null;
}

export function parseSetCookie(raw) {
  const parts = String(raw).split(';');
  const first = parts.shift() ?? '';
  const index = first.indexOf('=');
  return {
    name: first.slice(0, index).trim(),
    value: first.slice(index + 1).trim(),
    attrs: parts.map((item) => item.trim()).filter(Boolean),
    raw,
  };
}

export function locationOf(res) {
  return res.headers.get('location');
}

export function paramsOfUrl(url) {
  const target = new URL(url, 'http://internal.local');
  const out = {};
  for (const [key, value] of target.searchParams) out[key] = value;
  return out;
}

/* ------------------------------------------------------------------ *
 * 测试浏览器：按 origin 维护 Cookie 罐，支持手动跟随重定向
 * ------------------------------------------------------------------ */

function hasHeader(headers, name) {
  const lower = String(name).toLowerCase();
  return Object.keys(headers ?? {}).some((key) => key.toLowerCase() === lower);
}

export function encodeForm(form) {
  const body = new URLSearchParams();
  for (const [key, value] of Object.entries(form ?? {})) {
    if (value === undefined || value === null) continue;
    if (Array.isArray(value)) {
      for (const item of value) body.append(key, String(item));
    } else {
      body.append(key, String(value));
    }
  }
  return body.toString();
}

export class TestBrowser {
  /**
   * @param {string} baseUrl 相对路径的基准（通常为认证服务器 issuer）
   */
  constructor(baseUrl) {
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.baseOrigin = new URL(this.baseUrl).origin;
    this.jars = new Map();
  }

  jar(origin) {
    if (!this.jars.has(origin)) this.jars.set(origin, new Map());
    return this.jars.get(origin);
  }

  setCookie(origin, name, value) {
    const target = origin === undefined ? this.baseOrigin : origin;
    this.jar(target).set(name, value);
  }

  getCookie(name, origin = this.baseOrigin) {
    return this.jars.get(origin)?.get(name) ?? null;
  }

  cookieHeader(origin) {
    const jar = this.jars.get(origin);
    if (!jar || jar.size === 0) return null;
    return [...jar.entries()].map(([key, value]) => key + '=' + value).join('; ');
  }

  _storeCookies(origin, res) {
    const list =
      typeof res.headers.getSetCookie === 'function'
        ? res.headers.getSetCookie()
        : res.headers.get('set-cookie')
          ? [res.headers.get('set-cookie')]
          : [];
    for (const raw of list) {
      const parsed = parseSetCookie(raw);
      if (!parsed.name) continue;
      const jar = this.jar(origin);
      const expired = !parsed.value || parsed.attrs.some((attr) => /^max-age=0$/i.test(attr));
      if (expired) jar.delete(parsed.name);
      else jar.set(parsed.name, parsed.value);
    }
  }

  resolve(pathOrUrl) {
    if (/^https?:\/\//i.test(String(pathOrUrl))) return new URL(pathOrUrl).toString();
    return new URL(pathOrUrl, this.baseUrl).toString();
  }

  async request(pathOrUrl, options = {}) {
    const { method = 'GET', form, json, body: rawBody, headers = {} } = options;
    const url = this.resolve(pathOrUrl);
    const origin = new URL(url).origin;
    const finalHeaders = { ...headers };
    let body;
    if (form !== undefined) {
      body = encodeForm(form);
      if (!hasHeader(finalHeaders, 'content-type')) finalHeaders['Content-Type'] = 'application/x-www-form-urlencoded';
    } else if (json !== undefined) {
      body = JSON.stringify(json);
      if (!hasHeader(finalHeaders, 'content-type')) finalHeaders['Content-Type'] = 'application/json';
    } else if (rawBody !== undefined) {
      body = rawBody;
    }
    const cookie = this.cookieHeader(origin);
    if (cookie && !hasHeader(finalHeaders, 'cookie')) finalHeaders.Cookie = cookie;
    const res = await fetch(url, { method, headers: finalHeaders, body, redirect: 'manual' });
    this._storeCookies(origin, res);
    res.__url = url;
    return res;
  }

  /**
   * 手动跟随重定向。默认不跨 origin（跨到外部地址即停止），
   * 传入 crossOrigin: true 时真实跟随（用于 E2E）。
   */
  async follow(res, options = {}) {
    let current = res;
    let url = current.__url;
    const chain = [];
    let count = 0;
    const maxRedirects = options.maxRedirects ?? 10;
    while (current.status >= 300 && current.status < 400) {
      const location = current.headers.get('location');
      if (!location) break;
      if (count++ >= maxRedirects) throw new Error('重定向次数过多，起点: ' + res.__url);
      const nextUrl = new URL(location, url).toString();
      chain.push({ status: current.status, from: url, location });
      await current.arrayBuffer().catch(() => {});
      if (!options.crossOrigin && new URL(nextUrl).origin !== new URL(url).origin) {
        return { res: current, url: nextUrl, external: true, chain };
      }
      current = await this.request(nextUrl, { method: 'GET' });
      url = current.__url;
    }
    return { res: current, url, external: false, chain };
  }

  async navigate(pathOrUrl, options = {}) {
    const res = await this.request(pathOrUrl, options);
    return this.follow(res, options);
  }

  /** GET 页面并返回 { res, html }。 */
  async page(pathOrUrl, options = {}) {
    const res = await this.request(pathOrUrl, options);
    return { res, html: await res.text(), url: res.__url };
  }

  /** 走真实登录表单：GET /login → 提取 CSRF 与 continue → POST。返回 POST 响应（手动跟随）。 */
  async loginThroughForm({ email, password, continuePath, reauth = false } = {}) {
    const query = [];
    if (continuePath !== undefined) query.push('continue=' + encodeURIComponent(continuePath));
    if (reauth) query.push('reauth=1');
    const loginUrl = '/login' + (query.length ? '?' + query.join('&') : '');
    const { res: pageRes, html } = await this.page(loginUrl);
    if (pageRes.status !== 200) throw new Error('登录页未返回 200，实际 ' + pageRes.status);
    const csrf = extractHidden(html, '_csrf');
    const continueValue = extractHidden(html, 'continue') ?? '';
    return this.request('/login', {
      method: 'POST',
      form: { _csrf: csrf, continue: continueValue, email, password },
    });
  }

  /** 从当前会话的页面中读取 CSRF（无则先 GET 一个页面取得 cookie）。 */
  async getCsrf(pathForCookie = '/') {
    let token = this.getCookie(CSRF_COOKIE);
    if (!token) {
      await this.request(pathForCookie);
      token = this.getCookie(CSRF_COOKIE);
    }
    return token;
  }
}

/* ------------------------------------------------------------------ *
 * 页面流程状态机：登录 → 同意 → 回调
 * ------------------------------------------------------------------ */

export function isLoginHtml(html) {
  return /id="login-email"/.test(String(html ?? ''));
}

export function isConsentHtml(html) {
  return /name="request_id"/.test(String(html ?? ''));
}

/**
 * 驱动浏览器走完登录 / 同意流程。
 * 从 startUrl 出发，自动提交登录表单与同意表单，直到：
 *  - 遇到跨 origin 重定向（默认不跟随）：返回 { external: true, url, params }
 *  - 遇到普通 200 页面（如 RP 资料页）：返回 { done: true, html, url, status }
 *  - 登录/同意失败（错误页）：返回 { done: false, page: 'login-error' | 'consent-error', html, status }
 */
export async function driveFlow(browser, startUrl, options = {}) {
  const { email, password, approve = true, crossOrigin = false, maxSteps = 24, stopWhen } = options;
  let res = await browser.request(startUrl);
  let loginShown = false;
  let consentShown = false;
  const visited = [];

  for (let step = 0; step < maxSteps; step += 1) {
    visited.push({ status: res.status, url: res.__url });
    const location = res.status >= 300 && res.status < 400 ? res.headers.get('location') : null;
    if (location) {
      await res.arrayBuffer().catch(() => {});
      const nextUrl = new URL(location, res.__url).toString();
      if (!crossOrigin && new URL(nextUrl).origin !== new URL(res.__url).origin) {
        return {
          external: true,
          done: false,
          url: nextUrl,
          params: paramsOfUrl(nextUrl),
          response: res,
          loginShown,
          consentShown,
          visited,
        };
      }
      res = await browser.request(nextUrl);
      continue;
    }
    const html = await res.text();
    if (res.status === 200 && isLoginHtml(html)) {
      if (loginShown && /alert-error/.test(html)) {
        return { done: false, page: 'login-error', html, status: res.status, url: res.__url, response: res, loginShown, consentShown, visited };
      }
      loginShown = true;
      if (email === undefined || password === undefined) {
        return { done: false, page: 'login', html, status: res.status, url: res.__url, response: res, loginShown, consentShown, visited };
      }
      const csrf = extractHidden(html, '_csrf');
      const continueValue = extractHidden(html, 'continue') ?? '';
      res = await browser.request('/login', { method: 'POST', form: { _csrf: csrf, continue: continueValue, email, password } });
      continue;
    }
    if (res.status === 200 && isConsentHtml(html)) {
      if (consentShown && /alert-error/.test(html)) {
        return { done: false, page: 'consent-error', html, status: res.status, url: res.__url, response: res, loginShown, consentShown, visited };
      }
      consentShown = true;
      if (approve === 'stop') {
        return { done: false, page: 'consent', html, status: res.status, url: res.__url, response: res, loginShown, consentShown, visited };
      }
      const csrf = extractHidden(html, '_csrf');
      const requestId = extractHidden(html, 'request_id');
      res = await browser.request('/oauth2/consent', {
        method: 'POST',
        form: { _csrf: csrf, request_id: requestId, decision: approve ? 'allow' : 'deny' },
      });
      continue;
    }
    if (res.status >= 400) {
      return { done: false, page: 'error', html, status: res.status, url: res.__url, response: res, loginShown, consentShown, visited };
    }
    if (typeof stopWhen === 'function' && stopWhen({ url: res.__url, html, res })) {
      return { done: true, external: false, html, status: res.status, url: res.__url, response: res, loginShown, consentShown, visited };
    }
    return { done: true, external: false, html, status: res.status, url: res.__url, response: res, loginShown, consentShown, visited };
  }
  throw new Error('driveFlow 步数超限: ' + JSON.stringify(visited));
}

/* ------------------------------------------------------------------ *
 * JWKS / ID Token 校验
 * ------------------------------------------------------------------ */

export async function fetchJwks(base) {
  const res = await fetch(base + '/oauth2/jwks');
  return { res, body: await res.json() };
}

/** 用 JWKS 中与 kid 匹配的 JWK 验证 RS256 签名与标准声明。 */
export function verifyIdToken(idToken, jwks, options = {}) {
  const decoded = decodeJwt(idToken);
  const jwk = jwks.keys.find((item) => item.kid === decoded.header.kid);
  if (!jwk) throw new Error('JWKS 中找不到 kid: ' + decoded.header.kid);
  const publicKey = crypto.createPublicKey({ key: jwk, format: 'jwk' });
  const payload = verifyJwt(idToken, { publicKey });
  if (options.issuer !== undefined || options.audience !== undefined) {
    verifyJwtClaims(payload, { issuer: options.issuer, audience: options.audience, clockTolerance: options.clockTolerance ?? 60 });
  }
  return payload;
}

/* ------------------------------------------------------------------ *
 * 其他断言辅助
 * ------------------------------------------------------------------ */

export function sha256Hex(value) {
  return crypto.createHash('sha256').update(String(value)).digest('hex');
}

export function assertTokenError(result, expectedError, expectedStatus = 400) {
  assert.equal(result.status, expectedStatus, '令牌端点状态码应为 ' + expectedStatus + '，实际响应: ' + result.text);
  assert.equal(result.json?.error, expectedError, '错误码应为 ' + expectedError + '，实际响应: ' + result.text);
  assert.equal(typeof result.json?.error_description, 'string');
  assert.equal(result.headers.get('cache-control'), 'no-store');
}

/** 校验响应头中的安全头（HTML 响应）。 */
export function assertSecurityHeaders(res) {
  assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(res.headers.get('x-frame-options'), 'DENY');
  assert.equal(res.headers.get('referrer-policy'), 'no-referrer');
  const csp = res.headers.get('content-security-policy') ?? '';
  assert.ok(csp.includes("default-src 'self'"), 'CSP 应包含 default-src \'self\'');
  assert.ok(csp.includes("script-src 'self'"), 'CSP 应限制 script-src');
  assert.ok(csp.includes("frame-ancestors 'none'"));
}

export { SESSION_COOKIE, CSRF_COOKIE, hashClientSecret };
