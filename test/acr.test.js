import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import {
  startAurora, makeUser, makeClient, TestBrowser, driveFlow, tokenRequest,
  extractHidden, DEFAULT_REDIRECT_URI,
} from './helpers.js';
import { decodeJwt } from '../src/crypto/jwt.js';
import { totpCode, generateTotpSecret, buildRecoveryCodes, generateRecoveryCodes } from '../src/auth/totp.js';
import { ACR_PASSWORD, ACR_MFA } from '../src/oauth/acr.js';

const password = 'AcrPassw0rd!2026';

/** 登录（必要时完成两步验证），返回最后一次 POST 响应。 */
async function doLogin(browser, email, secret) {
  const { html } = await browser.page('/login');
  const csrf = extractHidden(html, '_csrf');
  let res = await browser.request('/login', { method: 'POST', form: { _csrf: csrf, continue: '/account', email, password } });
  if (res.status === 303 && res.headers.get('location') === '/login/mfa') {
    await res.arrayBuffer().catch(() => {});
    const { html: mfaHtml } = await browser.page('/login/mfa');
    res = await browser.request('/login/mfa', { method: 'POST', form: { _csrf: extractHidden(mfaHtml, '_csrf'), code: totpCode(secret) } });
  }
  return res;
}

function authorizeUrl(client, scopes, extra = {}) {
  const url = new URL('/oauth2/auth', 'http://placeholder');
  const params = {
    response_type: 'code', client_id: client.clientId, redirect_uri: DEFAULT_REDIRECT_URI,
    scope: scopes, state: 'st-acr', nonce: 'n-acr', ...extra,
  };
  for (const [key, value] of Object.entries(params)) url.searchParams.set(key, value);
  return url.pathname + '?' + url.searchParams.toString();
}

describe('ID Token 的 amr / acr 与 acr_values', () => {
  let app;
  let plainUser;
  let mfaUser;
  let mfaSecret;
  let client;
  let clientSecret;

  before(async () => {
    app = await startAurora();
    plainUser = await makeUser(app.store, { email: 'plain-acr@example.test', password, name: '普通用户' });
    mfaUser = await makeUser(app.store, { email: 'mfa-acr@example.test', password, name: 'MFA 用户' });
    mfaSecret = generateTotpSecret();
    app.store.update('users', mfaUser.id, {
      mfa: { enabled: true, secret: mfaSecret, recoveryCodes: buildRecoveryCodes(generateRecoveryCodes(8)), enabledAt: new Date().toISOString() },
    });
    ({ client, clientSecret } = makeClient(app.store, plainUser.id));
  });
  after(async () => { await app.close(); });

  test('发现文档声明 acr_values_supported 与 amr/acr claims', async () => {
    const res = await fetch(app.base + '/.well-known/openid-configuration');
    const doc = await res.json();
    assert.deepEqual(doc.acr_values_supported, [ACR_PASSWORD, ACR_MFA]);
    assert.ok(doc.claims_supported.includes('amr'));
    assert.ok(doc.claims_supported.includes('acr'));
  });

  test('密码登录：ID Token 含 amr=["pwd"] 与 acr=password', async () => {
    const browser = new TestBrowser(app.base);
    const login = await doLogin(browser, plainUser.email);
    assert.equal(login.status, 303);
    const flow = await driveFlow(browser, authorizeUrl(client, 'openid email'));
    assert.equal(flow.external, true, '应重定向回 RP 回调');
    const code = flow.params.code;
    const token = await tokenRequest(app.base, { form: { grant_type: 'authorization_code', code, redirect_uri: DEFAULT_REDIRECT_URI }, clientId: client.clientId, clientSecret });
    assert.equal(token.status, 200, token.text);
    const claims = decodeJwt(token.json.id_token).payload;
    assert.deepEqual(claims.amr, ['pwd']);
    assert.equal(claims.acr, ACR_PASSWORD);
    assert.equal(claims.auth_time, Math.floor(Date.parse(app.store.get('sessions', browser.getCookie('aurora_session')).authTime) / 1000));
  });

  test('两步验证登录：ID Token 含 amr=["pwd","otp"] 与 acr=mfa；刷新后保持', async () => {
    const browser = new TestBrowser(app.base);
    const login = await doLogin(browser, mfaUser.email, mfaSecret);
    assert.equal(login.status, 303);
    const flow = await driveFlow(browser, authorizeUrl(client, 'openid email offline_access'));
    const token = await tokenRequest(app.base, { form: { grant_type: 'authorization_code', code: flow.params.code, redirect_uri: DEFAULT_REDIRECT_URI }, clientId: client.clientId, clientSecret });
    assert.equal(token.status, 200, token.text);
    const claims = decodeJwt(token.json.id_token).payload;
    assert.deepEqual(claims.amr, ['pwd', 'otp']);
    assert.equal(claims.acr, ACR_MFA);
    assert.ok(token.json.refresh_token);
    const refreshed = await tokenRequest(app.base, { form: { grant_type: 'refresh_token', refresh_token: token.json.refresh_token }, clientId: client.clientId, clientSecret });
    assert.equal(refreshed.status, 200, refreshed.text);
    assert.ok(refreshed.json.id_token, '刷新应返回新的 ID Token');
    const refreshedClaims = decodeJwt(refreshed.json.id_token).payload;
    assert.deepEqual(refreshedClaims.amr, ['pwd', 'otp'], '刷新后 amr 应保持');
    assert.equal(refreshedClaims.acr, ACR_MFA);
  });

  test('acr_values=mfa：未登录先登录；已登录未开 MFA 返回 unmet_authentication_requirements', async () => {
    const anon = new TestBrowser(app.base);
    const redirectToLogin = await anon.request(authorizeUrl(client, 'openid', { acr_values: ACR_MFA }));
    assert.equal(redirectToLogin.status, 302);
    assert.ok(redirectToLogin.headers.get('location').startsWith('/login?continue='));

    const plain = new TestBrowser(app.base);
    await doLogin(plain, plainUser.email);
    const unmet = await plain.request(authorizeUrl(client, 'openid', { acr_values: ACR_MFA }));
    assert.equal(unmet.status, 302);
    const loc = new URL(unmet.headers.get('location'));
    assert.equal(loc.origin + loc.pathname, DEFAULT_REDIRECT_URI.replace(/\/$/, '') || DEFAULT_REDIRECT_URI);
    assert.equal(loc.searchParams.get('error'), 'unmet_authentication_requirements');
  });

  test('acr_values=mfa：会话仅有密码时要求重新认证，完成两步验证后满足', async () => {
    const browser = new TestBrowser(app.base);
    // 先用密码建立仅 pwd 的会话（绕过 MFA：直接写入会话，模拟历史会话）
    const sessionRes = await browser.page('/login');
    assert.equal(sessionRes.res.status, 200);
    // 通过真实登录（用户开启 MFA，会话将含 otp）；随后构造一个仅 pwd 的会话场景
    const { createSession } = await import('../src/auth/sessions.js');
    const pwdOnly = createSession(app.store, mfaUser.id, { amr: ['pwd'] });
    browser.setCookie(undefined, 'aurora_session', pwdOnly.sessionId);
    const reauth = await browser.request(authorizeUrl(client, 'openid', { acr_values: ACR_MFA }));
    assert.equal(reauth.status, 302);
    assert.ok(reauth.headers.get('location').startsWith('/login?reauth=1'), '应要求重新登录以完成 MFA');

    // 完成 MFA 登录后，同一请求可正常发码
    await browser.request('/login?reauth=1');
    const { html } = await browser.page('/login?reauth=1');
    const csrf = extractHidden(html, '_csrf');
    let res = await browser.request('/login', { method: 'POST', form: { _csrf: csrf, continue: '/account', email: mfaUser.email, password } });
    assert.equal(res.headers.get('location'), '/login/mfa');
    await res.arrayBuffer().catch(() => {});
    const { html: mfaHtml } = await browser.page('/login/mfa');
    res = await browser.request('/login/mfa', { method: 'POST', form: { _csrf: extractHidden(mfaHtml, '_csrf'), code: totpCode(mfaSecret) } });
    assert.equal(res.status, 303);
    const flow = await driveFlow(browser, authorizeUrl(client, 'openid', { acr_values: ACR_MFA }));
    assert.equal(flow.external, true, '满足 acr 后应重定向回 RP');
    const token = await tokenRequest(app.base, { form: { grant_type: 'authorization_code', code: flow.params.code, redirect_uri: DEFAULT_REDIRECT_URI }, clientId: client.clientId, clientSecret });
    assert.equal(token.status, 200, token.text);
    assert.equal(decodeJwt(token.json.id_token).payload.acr, ACR_MFA);
  });

  test('acr_values=mfa 且 prompt=none：会话不满足时返回错误而非交互', async () => {
    const browser = new TestBrowser(app.base);
    await doLogin(browser, plainUser.email);
    const res = await browser.request(authorizeUrl(client, 'openid', { acr_values: ACR_MFA, prompt: 'none' }));
    assert.equal(res.status, 302);
    const loc = new URL(res.headers.get('location'));
    assert.equal(loc.searchParams.get('error'), 'unmet_authentication_requirements');
  });
});
