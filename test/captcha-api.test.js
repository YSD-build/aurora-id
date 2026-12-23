import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startAurora, makeUser, TestBrowser, extractHidden } from './helpers.js';
import { createClient } from '../src/oauth/clients.js';
import { createVerifier, normalizeSettings, findVerifierByKeyId } from '../src/captcha/verifiers.js';
import { captchaAnswer } from '../src/captcha/captcha.js';

const password = 'OpenApiPassw0rd!2026';
const ALLOWED = 'https://app.example.com';

describe('验证器 API 对外开放（公开文档 / 来源白名单 / 浏览器直连）', () => {
  let app;
  let user;
  let client;
  let verifier;
  let keySecret;

  before(async () => {
    app = await startAurora();
    user = await makeUser(app.store, { email: 'openapi-user@example.test', password, name: '开放 API 用户' });
    client = createClient(app.store, { name: '开放 API 应用', redirectUris: ['http://127.0.0.1:4999/cb'], ownerUserId: user.id }).client;
    const created = createVerifier(app.store, {
      ownerUserId: user.id,
      clientId: client.clientId,
      name: '开放 API 验证器',
      settings: { type: 'slider', difficulty: 3, allowedOrigins: ALLOWED + '\nhttp://localhost:3000' },
    });
    verifier = created.verifier;
    keySecret = created.keySecret;
  });
  after(async () => { await app.close(); });

  async function challenge(params, headers = {}) {
    const url = app.base + '/captcha/challenge?' + new URLSearchParams({ keyId: verifier.keyId, ...params }).toString();
    return fetch(url, { headers });
  }
  async function verifyJson(body, headers = {}) {
    return fetch(app.base + '/captcha/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...headers },
      body: JSON.stringify(body),
    });
  }

  test('公开文档页 /captcha-api：无需登录即可访问，包含端点、5 种题型与接入模式', async () => {
    const res = await fetch(app.base + '/captcha-api');
    assert.equal(res.status, 200);
    const html = await res.text();
    assert.ok(html.includes('验证码 API'));
    for (const text of ['/captcha/challenge', '/captcha/verify', 'data-key-id', 'data-endpoint', 'allowedOrigins', '浏览器直连', '服务端调用', '5 种题型']) {
      assert.ok(html.includes(text), '页面应包含 ' + text);
    }
    for (const type of ['slider', 'click', 'icon', 'rotate', 'math']) assert.ok(html.includes('<code>' + type + '</code>'), '应列出题型 ' + type);
    assert.ok(html.includes('/register') && html.includes('/login'), '未登录时应有注册/登录入口');
    assert.ok(!html.includes('{{'), '模板应完整渲染，无残留占位符');
    assert.ok(html.includes('keySecret') && html.includes('不要') || html.includes('只保存在服务端'), '应包含密钥安全提示');
  });

  test('allowedOrigins 归一化：规范化 origin、去重、忽略非法值', () => {
    const settings = normalizeSettings({
      allowedOrigins: 'https://app.example.com/\nhttp://localhost:3000\nnot-a-url\nhttps://app.example.com/path\nftp://x.example\nhttps://app.example.com',
    });
    assert.deepEqual(settings.allowedOrigins, ['https://app.example.com', 'http://localhost:3000']);
    assert.deepEqual(normalizeSettings({}).allowedOrigins, []);
    assert.equal(findVerifierByKeyId(app.store, verifier.keyId).settings.allowedOrigins.length, 2);
  });

  test('验证器表单包含允许来源字段，创建时保存 allowedOrigins', async () => {
    const browser = new TestBrowser(app.base);
    const login = await browser.page('/login');
    await browser.request('/login', { method: 'POST', form: { _csrf: extractHidden(login.html, '_csrf'), continue: '/captcha/verifiers/new', email: user.email, password } });
    const form = await browser.page('/captcha/verifiers/new');
    assert.equal(form.res.status, 200);
    assert.ok(form.html.includes('name="allowedOrigins"'), '表单应包含允许来源字段');
    assert.ok(form.html.includes('允许的浏览器来源'));
    // 用另一个客户端创建验证器（绑定新客户端）
    const client2 = createClient(app.store, { name: '表单创建应用', redirectUris: ['http://127.0.0.1:4999/cb'], ownerUserId: user.id }).client;
    const created = await browser.request('/captcha/verifiers', {
      method: 'POST',
      form: {
        _csrf: extractHidden(form.html, '_csrf'),
        name: '带来源的验证器',
        clientId: client2.clientId,
        imageUrl: '',
        type: 'rotate',
        allowedOrigins: 'https://shop.example.com/\nhttp://localhost:5173',
        settingsText: '{}',
      },
    });
    assert.equal(created.status, 200);
    const stored = app.store.findOne('captchaVerifiers', (v) => v.name === '带来源的验证器');
    assert.ok(stored, '应创建验证器');
    assert.deepEqual(stored.settings.allowedOrigins, ['https://shop.example.com', 'http://localhost:5173']);
    // 编辑页回填
    const edit = await browser.page('/captcha/verifiers/' + stored.id);
    assert.ok(edit.html.includes('https://shop.example.com'));
  });

  test('服务端模式：keyId + keySecret 正常签发与校验（无 Origin 也可）', async () => {
    const chRes = await challenge({ keySecret, clientId: client.clientId });
    assert.equal(chRes.status, 200);
    const ch = await chRes.json();
    assert.equal(ch.type, 'slider');
    const x = captchaAnswer(app.store, ch.id).x;
    const verifyRes = await verifyJson({ keyId: verifier.keyId, keySecret, id: ch.id, answer: x });
    const verifyData = await verifyRes.json();
    assert.equal(verifyData.ok, true);
    // 错误 secret 拒绝
    const bad = await challenge({ keySecret: 'wrong-secret' });
    assert.equal(bad.status, 400);
    assert.equal((await bad.json()).error, 'invalid_key');
  });

  test('浏览器直连：keyId + 白名单 Origin（无 keySecret）可签发与校验，并返回 CORS 头', async () => {
    const chRes = await challenge({}, { origin: ALLOWED });
    assert.equal(chRes.status, 200);
    assert.equal(chRes.headers.get('access-control-allow-origin'), ALLOWED);
    assert.match(chRes.headers.get('vary') ?? '', /Origin/);
    const ch = await chRes.json();
    assert.equal(ch.type, 'slider');
    const x = captchaAnswer(app.store, ch.id).x;
    const verifyRes = await verifyJson({ keyId: verifier.keyId, id: ch.id, answer: x }, { origin: ALLOWED });
    assert.equal(verifyRes.status, 200);
    assert.equal(verifyRes.headers.get('access-control-allow-origin'), ALLOWED);
    assert.equal((await verifyRes.json()).ok, true);
    // 第二个允许来源也可用
    const ch2 = await (await challenge({}, { origin: 'http://localhost:3000' })).json();
    assert.equal(ch2.type, 'slider');
  });

  test('不在白名单的 Origin：无 keySecret 时拒绝且不返回 CORS 头；OPTIONS 同样不放行', async () => {
    const res = await challenge({}, { origin: 'https://evil.example' });
    assert.equal(res.status, 400);
    assert.equal(res.headers.get('access-control-allow-origin'), null);
    assert.equal((await res.json()).error, 'invalid_key');

    const preflight = await fetch(app.base + '/captcha/verify', {
      method: 'OPTIONS',
      headers: { origin: 'https://evil.example', 'access-control-request-method': 'POST', 'access-control-request-headers': 'content-type' },
    });
    assert.equal(preflight.status, 204);
    assert.equal(preflight.headers.get('access-control-allow-origin'), null);

    const allowedPreflight = await fetch(app.base + '/captcha/verify', {
      method: 'OPTIONS',
      headers: { origin: ALLOWED, 'access-control-request-method': 'POST', 'access-control-request-headers': 'content-type' },
    });
    assert.equal(allowedPreflight.status, 204);
    assert.equal(allowedPreflight.headers.get('access-control-allow-origin'), ALLOWED);
    assert.match(allowedPreflight.headers.get('access-control-allow-methods') ?? '', /POST/);
    assert.match(allowedPreflight.headers.get('access-control-allow-headers') ?? '', /Content-Type/i);
  });

  test('未配置允许来源的验证器：浏览器直连被拒绝，服务端模式照常', async () => {
    const client3 = createClient(app.store, { name: '无来源应用', redirectUris: ['http://127.0.0.1:4999/cb'], ownerUserId: user.id }).client;
    const created = createVerifier(app.store, { ownerUserId: user.id, clientId: client3.clientId, name: '无来源验证器', settings: { type: 'slider' } });
    const url = app.base + '/captcha/challenge?keyId=' + encodeURIComponent(created.verifier.keyId);
    const direct = await fetch(url, { headers: { origin: ALLOWED } });
    assert.equal(direct.status, 400);
    assert.equal((await direct.json()).error, 'invalid_key');
    const server = await fetch(url + '&keySecret=' + encodeURIComponent(created.keySecret));
    assert.equal(server.status, 200);
  });

  test('直连模式的 verify 不带 keyId 时拒绝', async () => {
    const ch = await (await challenge({}, { origin: ALLOWED })).json();
    const x = captchaAnswer(app.store, ch.id).x;
    const res = await verifyJson({ id: ch.id, answer: x }, { origin: ALLOWED });
    assert.equal(res.status, 200);
    assert.equal((await res.json()).ok, false);
  });
});
