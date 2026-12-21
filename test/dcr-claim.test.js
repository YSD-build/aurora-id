import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startAurora, makeUser, TestBrowser, extractHidden } from './helpers.js';

const password = 'ClaimPassw0rd!2026';

async function postRegister(base, body) {
  const res = await fetch(base + '/oauth2/register', {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
  });
  return { status: res.status, json: await res.json().catch(() => null) };
}

describe('动态注册（RFC 7591）客户端归属与认领', () => {
  let app; let user; let browser;

  before(async () => {
    app = await startAurora();
    user = await makeUser(app.store, { email: 'claimer@example.test', password, name: '认领者' });
    browser = new TestBrowser(app.base);
    const { html } = await browser.page('/login');
    await browser.request('/login', { method: 'POST', form: { _csrf: extractHidden(html, '_csrf'), continue: '/apps', email: user.email, password } });
  });
  after(async () => { await app.close(); });

  test('动态注册返回认领地址，客户端初始无归属且标记来源 dcr', async () => {
    const r = await postRegister(app.base, { client_name: 'DCR App', redirect_uris: ['https://dcr.example/cb'], scope: 'openid email' });
    assert.equal(r.status, 201, JSON.stringify(r.json));
    assert.equal(r.json.owner_claim_url, app.base + '/apps/claim');
    const client = app.store.findOne('clients', (c) => c.clientId === r.json.client_id);
    assert.equal(client.ownerUserId, null);
    assert.equal(client.source, 'dcr');
  });

  test('未登录认领 → 跳转登录；错误 secret → 400；正确 secret → 绑定并可管理', async () => {
    const reg = await postRegister(app.base, { client_name: 'Claimable', redirect_uris: ['https://claim.example/cb'] });
    const anon = new TestBrowser(app.base);
    const anonPage = await anon.request('/apps/claim');
    assert.equal(anonPage.status, 302);
    assert.ok(anonPage.headers.get('location').startsWith('/login?continue='));

    const { html } = await browser.page('/apps/claim');
    const csrf = extractHidden(html, '_csrf');
    const wrong = await browser.request('/apps/claim', { method: 'POST', form: { _csrf: csrf, client_id: reg.json.client_id, client_secret: 'wrong-secret' } });
    assert.equal(wrong.status, 400);
    assert.ok((await wrong.text()).includes('不正确'));
    assert.equal(app.store.findOne('clients', (c) => c.clientId === reg.json.client_id).ownerUserId, null);

    const ok = await browser.request('/apps/claim', { method: 'POST', form: { _csrf: csrf, client_id: reg.json.client_id, client_secret: reg.json.client_secret } });
    assert.equal(ok.status, 303);
    assert.equal(ok.headers.get('location'), '/apps?claim=ok');
    assert.equal(app.store.findOne('clients', (c) => c.clientId === reg.json.client_id).ownerUserId, user.id);
    assert.ok(app.store.findOne('auditLogs', (log) => log.type === 'client.claimed' && log.clientId === reg.json.client_id));

    // 认领后出现在“我的应用”，且再次认领被拒
    const list = await browser.page('/apps?claim=ok');
    assert.equal(list.res.status, 200);
    assert.ok(list.html.includes('Claimable') && list.html.includes('动态注册'));
    const again = await browser.request('/apps/claim', { method: 'POST', form: { _csrf: csrf, client_id: reg.json.client_id, client_secret: reg.json.client_secret } });
    assert.equal(again.status, 400, '已认领的应用不能再被认领');

    // 认领后可在详情页管理（编辑回调地址）
    const client = app.store.findOne('clients', (c) => c.clientId === reg.json.client_id);
    const detail = await browser.page('/apps/' + client.id);
    assert.equal(detail.res.status, 200);
  });

  test('控制台创建的应用来源为 console 且直接归属自己', async () => {
    const created = await browser.request('/apps', {
      method: 'POST',
      form: { _csrf: await browser.getCsrf('/apps'), name: 'Console App', redirectUris: 'https://console.example/cb', homepageUrl: '', description: '' },
    });
    assert.equal(created.status, 303);
    const client = app.store.findOne('clients', (c) => c.name === 'Console App');
    assert.equal(client.source, 'console');
    assert.equal(client.ownerUserId, user.id);
  });
});
