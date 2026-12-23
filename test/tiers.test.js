import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { loadConfig } from '../src/config.js';
import { openStore } from '../src/store/db.js';
import { createAuroraApp } from '../src/app.js';
import { createUser } from '../src/auth/users.js';
import { createClient } from '../src/oauth/clients.js';
import { rotateWithGrace, verifyWithGrace } from '../src/auth/client-secret.js';
import { issueOneTimeToken, consumeOneTimeToken, EMAIL_VERIFY_TTL_SECONDS } from '../src/auth/one-time-tokens.js';
import { createKeyRing } from '../src/crypto/keyring.js';
import { createRateLimiter, byIp } from '../src/middleware/rate-limit.js';
import { createCors } from '../src/middleware/cors.js';
import { createApp } from '../src/framework/index.js';

const state = { dir: null, aurora: null, server: null, base: null, store: null, client: null, secret: null };

function extractHidden(html, name) {
  const m = new RegExp('name="' + name + '"[^>]*value="([^"]*)"').exec(html);
  return m ? m[1] : null;
}
async function postForm(url, form, cookie) {
  const headers = { 'Content-Type': 'application/x-www-form-urlencoded' };
  if (cookie) headers.cookie = cookie;
  const res = await fetch(url, { method: 'POST', headers, body: new URLSearchParams(form), redirect: 'manual' });
  return { status: res.status, text: await res.text(), location: res.headers.get('location'), headers: res.headers };
}
async function postJson(url, body, headers = {}) {
  const res = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: JSON.stringify(body), redirect: 'manual' });
  return { status: res.status, json: await res.json().catch(() => null), headers: res.headers };
}

describe('四梯队新增能力', () => {
  before(async () => {
    state.dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aurora-tiers-'));
    const config = loadConfig({}, { dataDir: state.dir, port: 0, issuer: 'http://127.0.0.1:1', logLevel: 'silent', loginCaptchaMode: 'after_failures' });
    state.aurora = createAuroraApp({ config, requestLog: false });
    state.store = state.aurora.store;
    state.server = await state.aurora.listen(0, '127.0.0.1');
    state.base = 'http://127.0.0.1:' + state.server.address().port;
    config.issuer = state.base;
    const created = createClient(state.store, { name: 'Tier Client', redirectUris: ['http://127.0.0.1:4999/cb'], scopes: ['openid','email','profile'] });
    state.client = created.client;
    state.secret = created.clientSecret;
  });
  after(async () => {
    if (state.aurora) await state.aurora.close().catch(() => {});
    if (state.dir) fs.rmSync(state.dir, { recursive: true, force: true });
  });

  // 梯队1
  test('梯队1：一次性令牌哈希存储、用完即焚', async () => {
    const user = await createUser(state.store, { email: 'otp@example.com', password: 'Password123', name: 'OTP' });
    const { token, record } = issueOneTimeToken(state.store, 'emailTokens', { userId: user.id, email: user.email, ttlSeconds: EMAIL_VERIFY_TTL_SECONDS });
    assert.ok(!JSON.stringify(record).includes(token), '库里不应存明文令牌');
    assert.ok(record.tokenHash);
    assert.ok(consumeOneTimeToken(state.store, 'emailTokens', token));
    assert.equal(consumeOneTimeToken(state.store, 'emailTokens', token), null, '令牌应一次性');
  });

  test('梯队1：客户端密钥宽限期，新旧密钥均可用', async () => {
    const oldSecret = state.secret;
    const newSecret = rotateWithGrace(state.store, state.client, 600);
    assert.notEqual(newSecret, oldSecret);
    const client = state.store.get('clients', state.client.id);
    assert.ok(verifyWithGrace(client, newSecret), '新密钥应可用');
    assert.ok(verifyWithGrace(client, oldSecret), '宽限期内旧密钥应可用');
    assert.ok(!verifyWithGrace(client, 'wrong-secret'), '错误密钥应拒绝');
  });

  test('梯队1：RFC 7591 动态客户端注册', async () => {
    const r = await postJson(state.base + '/oauth2/register', {
      client_name: 'DCR App',
      redirect_uris: ['https://dcr.example/callback'],
      scope: 'openid email',
    });
    assert.equal(r.status, 201, JSON.stringify(r.json));
    assert.ok(r.json.client_id && r.json.client_secret);
    assert.equal(r.json.client_secret_expires_at, 0);
    assert.deepEqual(r.json.redirect_uris, ['https://dcr.example/callback']);
    const bad = await postJson(state.base + '/oauth2/register', { redirect_uris: ['javascript:alert(1)'] });
    assert.equal(bad.status, 400);
    assert.equal(bad.json.error, 'invalid_redirect_uri');
  });

  test('梯队1：找回密码防枚举', async () => {
    const submit = async (email) => {
      const page = await fetch(state.base + '/forgot-password');
      const html = await page.text();
      const csrf = extractHidden(html, '_csrf');
      const setCookie = page.headers.get('set-cookie');
      const cookie = setCookie ? setCookie.split(';')[0] : '';
      return postForm(state.base + '/forgot-password', { _csrf: csrf, email }, cookie);
    };
    const r1 = await submit('exists@example.com');
    const r2 = await submit('not-exists@example.com');
    assert.equal(r1.status, 200, r1.text.slice(0, 200));
    assert.equal(r2.status, 200, r2.text.slice(0, 200));
    assert.equal(r1.text.includes('如果该邮箱已注册'), r2.text.includes('如果该邮箱已注册'), '响应应一致防枚举');
  });

  // 梯队2（使用独立客户端，避免被梯队1的密钥轮换测试影响）
  function tier2Client() {
    const created = createClient(state.store, { name: 'Tier2 Client', redirectUris: ['http://127.0.0.1:4999/cb2'], scopes: ['openid','email','profile'] });
    const auth = 'Basic ' + Buffer.from(encodeURIComponent(created.client.clientId) + ':' + encodeURIComponent(created.clientSecret)).toString('base64');
    return auth;
  }

  test('梯队2：client_credentials 签发 access_token 且无 id_token/refresh_token', async () => {
    const auth = tier2Client();
    const res = await fetch(state.base + '/oauth2/token', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded', Authorization: auth }, body: new URLSearchParams({ grant_type: 'client_credentials', scope: 'openid email' }) });
    const json = await res.json();
    assert.equal(res.status, 200, JSON.stringify(json));
    assert.ok(json.access_token);
    assert.equal(json.id_token, undefined);
    assert.equal(json.refresh_token, undefined);
  });

  test('梯队2：令牌自省 active / inactive', async () => {
    const auth = tier2Client();
    const check = async (token) => {
      const res = await fetch(state.base + '/oauth2/introspect', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded', Authorization: auth }, body: new URLSearchParams({ token }) });
      return { status: res.status, json: await res.json() };
    };
    const bad = await check('not-a-token');
    assert.equal(bad.status, 200);
    assert.equal(bad.json.active, false);
    // 用 client_credentials 拿一个有效 token 再自省
    const tr = await fetch(state.base + '/oauth2/token', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded', Authorization: auth }, body: new URLSearchParams({ grant_type: 'client_credentials' }) });
    const tokens = await tr.json();
    assert.equal(tr.status, 200, JSON.stringify(tokens));
    const good = await check(tokens.access_token);
    assert.equal(good.json.active, true);
    assert.ok(good.json.client_id && good.json.exp);
  });

  test('梯队2：JWKS 密钥轮换后含多把公钥', async () => {
    const ring = createKeyRing(state.dir);
    ring.rotateKey();
    const jwks = ring.jwksDocument();
    assert.ok(jwks.keys.length >= 2, '轮换后应含新旧公钥');
    assert.ok(jwks.keys.some((k) => k.kid), '每个公钥应有 kid');
  });

  // 梯队3
  test('梯队3：限流中间件超限返回 429', async () => {
    const app = createApp({});
    app.use(createRateLimiter({ max: 2, windowMs: 60000, keyFn: byIp }));
    app.get('/x', async (ctx) => ctx.text('ok'));
    const server = await app.listen(0, '127.0.0.1');
    const base = 'http://127.0.0.1:' + server.address().port;
    const codes = [];
    for (let i = 0; i < 4; i++) codes.push((await fetch(base + '/x')).status);
    await new Promise((r) => server.close(r));
    assert.deepEqual(codes, [200, 200, 429, 429]);
  });

  test('梯队3：CORS 白名单与预检', async () => {
    const app = createApp({});
    app.use(createCors({ origins: ['https://allowed.example'] }));
    app.get('/x', async (ctx) => ctx.text('ok'));
    const server = await app.listen(0, '127.0.0.1');
    const base = 'http://127.0.0.1:' + server.address().port;
    const bad = await fetch(base + '/x', { headers: { Origin: 'https://evil.example' } });
    assert.equal(bad.headers.get('access-control-allow-origin'), null);
    const pre = await fetch(base + '/x', { method: 'OPTIONS', headers: { Origin: 'https://allowed.example' } });
    assert.equal(pre.status, 204);
    assert.equal(pre.headers.get('access-control-allow-origin'), 'https://allowed.example');
    await new Promise((r) => server.close(r));
  });

  test('梯队3：审计导出 CSV', async () => {
    const user = await createUser(state.store, { email: 'audit@example.com', password: 'Password123', name: 'Audit' });
    const { createSession } = await import('../src/auth/sessions.js');
    const s = createSession(state.store, user.id);
    const res = await fetch(state.base + '/account/audit/export?format=csv', { headers: { cookie: 'aurora_session=' + s.sessionId } });
    assert.equal(res.status, 200);
    assert.ok(String(res.headers.get('content-type')).includes('text/csv'));
    assert.ok(String(res.headers.get('content-disposition')).includes('attachment'));
    const text = await res.text();
    assert.ok(text.includes('time,type,clientId,ip,detail'));
  });

  test('梯队3：SQLite 后端与 Store API 兼容', async () => {
    const { openSqliteStore } = await import('../src/store/sqlite-store.js');
    const s = openSqliteStore(state.dir);
    const doc = s.insert('emailTokens', { tokenHash: 'abc', userId: 'u1', expiresAt: new Date(Date.now() + 1000).toISOString() });
    assert.deepEqual(s.get('emailTokens', doc.id), doc);
    assert.equal(s.find('emailTokens', (x) => x.userId === 'u1').length, 1);
    assert.ok(s.remove('emailTokens', doc.id));
    s.close();
  });
});
