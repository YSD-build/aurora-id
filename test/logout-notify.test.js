import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { startAurora, makeUser, makeClient, TestBrowser, extractHidden, DEFAULT_REDIRECT_URI } from './helpers.js';
import { decodeJwt, verifyJwt } from '../src/crypto/jwt.js';
import { BACKCHANNEL_LOGOUT_EVENT, buildLogoutToken } from '../src/oauth/logout-notify.js';

const password = 'LogoutPassw0rd!2026';

/** 启动一个本地回环服务，接收 POST 的 logout_token 并记录。 */
function startReceiver() {
  const received = [];
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (chunk) => { body += chunk; });
    req.on('end', () => {
      received.push({ url: req.url, method: req.method, contentType: req.headers['content-type'], body });
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('ok');
    });
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const base = 'http://127.0.0.1:' + server.address().port;
      resolve({ base, received, close: () => new Promise((r) => server.close(r)) });
    });
  });
}

describe('OIDC 登出联合（Back-Channel / Front-Channel Logout）', () => {
  let app; let user; let receiver; let client;

  before(async () => {
    receiver = await startReceiver();
    app = await startAurora();
    user = await makeUser(app.store, { email: 'logout-user@example.test', password, name: '登出用户' });
    // 客户端登记 Back-Channel 与 Front-Channel 地址（指向本地接收服务）
    ({ client } = makeClient(app.store, user.id, {
      backchannelLogoutUri: receiver.base + '/backchannel',
      frontchannelLogoutUri: receiver.base + '/frontchannel',
    }));
    // 建立授权同意，才被视为“相关客户端”
    app.store.insert('consents', { userId: user.id, clientId: client.clientId, scopes: ['openid', 'email'], grantedAt: new Date().toISOString() });
  });
  after(async () => {
    await app.close();
    await receiver.close();
  });

  test('logout_token 结构符合规范（events / aud / iss / jti，无 nonce）', () => {
    const token = buildLogoutToken({ config: app.config, keys: app.keys, clientId: client.clientId, userId: user.id, sid: 'sess-1' });
    const payload = decodeJwt(token).payload;
    assert.equal(payload.iss, app.base);
    assert.equal(payload.aud, client.clientId);
    assert.ok(payload.jti && payload.iat && payload.exp);
    assert.ok(payload.events[BACKCHANNEL_LOGOUT_EVENT]);
    assert.equal(payload.sub, user.id);
    assert.equal(payload.sid, 'sess-1');
    assert.equal(payload.nonce, undefined, 'logout_token 不得包含 nonce');
    // 签名可被 JWKS 公钥验证
    const verified = verifyJwt(token, { publicKey: app.keys.publicKey });
    assert.equal(verified.aud, client.clientId);
  });

  test('GET /logout 触发 Back-Channel 通知与 Front-Channel iframe', async () => {
    const browser = new TestBrowser(app.base);
    const { html } = await browser.page('/login');
    await browser.request('/login', { method: 'POST', form: { _csrf: extractHidden(html, '_csrf'), continue: '/account', email: user.email, password } });
    assert.ok(browser.getCookie('aurora_session'));

    receiver.received.length = 0;
    const res = await browser.request('/logout');
    assert.equal(res.status, 200);
    const page = await res.text();
    assert.ok(page.includes('/frontchannel'), '登出页应包含 front-channel iframe');
    await new Promise((r) => setTimeout(r, 300));

    const backchannelCalls = receiver.received.filter((item) => item.url === '/backchannel');
    assert.equal(backchannelCalls.length, 1, '应向 Back-Channel 地址发送一次通知');
    assert.ok(String(backchannelCalls[0].contentType).includes('application/x-www-form-urlencoded'));
    const params = new URLSearchParams(backchannelCalls[0].body);
    const logoutToken = params.get('logout_token');
    assert.ok(logoutToken, '请求体应带 logout_token');
    const payload = verifyJwt(logoutToken, { publicKey: app.keys.publicKey });
    assert.equal(payload.aud, client.clientId);
    assert.ok(payload.events[BACKCHANNEL_LOGOUT_EVENT]);
    assert.ok(app.store.findOne('auditLogs', (log) => log.type === 'logout.backchannel_sent' && log.clientId === client.clientId));
  });

  test('POST /logout（站内退出）同样发送 Back-Channel 通知', async () => {
    const browser = new TestBrowser(app.base);
    const { html } = await browser.page('/login');
    await browser.request('/login', { method: 'POST', form: { _csrf: extractHidden(html, '_csrf'), continue: '/account', email: user.email, password } });
    const csrf = await browser.getCsrf('/account');
    receiver.received.length = 0;
    const res = await browser.request('/logout', { method: 'POST', form: { _csrf: csrf, next: '/' } });
    assert.equal(res.status, 303);
    await new Promise((r) => setTimeout(r, 300));
    assert.ok(receiver.received.some((item) => item.url === '/backchannel'), 'POST 登出也应通知 Back-Channel');
    assert.equal(browser.getCookie('aurora_session'), null);
  });

  test('通知失败不影响登出，并写入失败审计', async () => {
    // 登记一个无法访问的地址
    const { client: brokenClient } = makeClient(app.store, user.id, {
      backchannelLogoutUri: 'http://127.0.0.1:1/unreachable',
    });
    app.store.insert('consents', { userId: user.id, clientId: brokenClient.clientId, scopes: ['openid'], grantedAt: new Date().toISOString() });
    const browser = new TestBrowser(app.base);
    const { html } = await browser.page('/login');
    await browser.request('/login', { method: 'POST', form: { _csrf: extractHidden(html, '_csrf'), continue: '/account', email: user.email, password } });
    const res = await browser.request('/logout');
    assert.equal(res.status, 200, '通知失败不应影响登出页面');
    assert.equal(browser.getCookie('aurora_session'), null);
    assert.ok(app.store.findOne('auditLogs', (log) => log.type === 'logout.backchannel_failed' && log.clientId === brokenClient.clientId));
  });

  test('客户端表单可登记登出地址并在详情页展示', async () => {
    const browser = new TestBrowser(app.base);
    const { html } = await browser.page('/login');
    await browser.request('/login', { method: 'POST', form: { _csrf: extractHidden(html, '_csrf'), continue: '/apps', email: user.email, password } });
    const csrf = await browser.getCsrf('/apps');
    const created = await browser.request('/apps', {
      method: 'POST',
      form: {
        _csrf: csrf, name: 'Logout App', redirectUris: 'https://lo.example/cb', homepageUrl: '', description: '',
        backchannelLogoutUri: 'https://lo.example/bc', frontchannelLogoutUri: 'https://lo.example/fc',
      },
    });
    assert.equal(created.status, 303);
    const appClient = app.store.findOne('clients', (c) => c.name === 'Logout App');
    assert.equal(appClient.backchannelLogoutUri, 'https://lo.example/bc');
    assert.equal(appClient.frontchannelLogoutUri, 'https://lo.example/fc');
    const detail = await browser.page('/apps/' + appClient.id);
    assert.ok(detail.html.includes('https://lo.example/bc') && detail.html.includes('https://lo.example/fc'));
  });
});
