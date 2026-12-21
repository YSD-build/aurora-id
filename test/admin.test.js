import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startAurora, makeUser, TestBrowser, extractHidden } from './helpers.js';

const password = 'AdminPassw0rd!2026';

async function login(browser, email, pwd = password) {
  const { html } = await browser.page('/login');
  return browser.request('/login', { method: 'POST', form: { _csrf: extractHidden(html, '_csrf'), continue: '/admin', email, password: pwd } });
}

describe('管理后台与角色', () => {
  let app; let admin; let member; let adminBrowser;

  before(async () => {
    app = await startAurora();
    admin = await makeUser(app.store, { email: 'root-admin@example.test', password, name: '根管理员', role: 'admin' });
    member = await makeUser(app.store, { email: 'plain-member@example.test', password, name: '普通成员' });
    adminBrowser = new TestBrowser(app.base);
    const res = await login(adminBrowser, admin.email);
    assert.equal(res.status, 303);
  });
  after(async () => { await app.close(); });

  test('非管理员访问 /admin 返回 403，未登录跳转登录', async () => {
    const anon = new TestBrowser(app.base);
    const redirect = await anon.request('/admin');
    assert.equal(redirect.status, 302);
    assert.ok(redirect.headers.get('location').startsWith('/login?continue='));

    const memberBrowser = new TestBrowser(app.base);
    await login(memberBrowser, member.email);
    const forbidden = await memberBrowser.request('/admin');
    assert.equal(forbidden.status, 403);
    // 侧边栏不显示管理后台入口
    const consolePage = await memberBrowser.page('/console');
    assert.ok(!consolePage.html.includes('href="/admin"'), '普通用户侧边栏不应出现管理后台');
  });

  test('管理员可见概览、用户列表、客户端与审计；侧边栏有管理后台入口', async () => {
    const consolePage = await adminBrowser.page('/console');
    assert.ok(consolePage.html.includes('href="/admin"'), '管理员侧边栏应有管理后台');
    const overview = await adminBrowser.page('/admin');
    assert.equal(overview.res.status, 200);
    assert.ok(overview.html.includes('用户总数') && overview.html.includes('客户端总数'));
    const users = await adminBrowser.page('/admin/users');
    assert.equal(users.res.status, 200);
    assert.ok(users.html.includes(admin.email) && users.html.includes(member.email));
    const clients = await adminBrowser.page('/admin/clients');
    assert.equal(clients.res.status, 200);
    const audit = await adminBrowser.page('/admin/audit');
    assert.equal(audit.res.status, 200);
    assert.ok(audit.html.includes('审计日志'));
    const detail = await adminBrowser.page('/admin/users/' + member.id);
    assert.equal(detail.res.status, 200);
    assert.ok(detail.html.includes(member.email));
  });

  test('禁用 / 启用 / 强制下线 / 角色切换，且不能操作自己', async () => {
    const csrf = await adminBrowser.getCsrf('/admin/users');
    const disable = await adminBrowser.request('/admin/users/' + member.id + '/disable', { method: 'POST', form: { _csrf: csrf } });
    assert.equal(disable.status, 303);
    assert.equal(app.store.get('users', member.id).disabled, true);
    // 被禁用后无法登录
    const blockedBrowser = new TestBrowser(app.base);
    const blocked = await login(blockedBrowser, member.email);
    assert.equal(blocked.status, 200);
    assert.ok((await blocked.text()).includes('邮箱或密码不正确'));

    const enable = await adminBrowser.request('/admin/users/' + member.id + '/enable', { method: 'POST', form: { _csrf: csrf } });
    assert.equal(enable.status, 303);
    assert.equal(app.store.get('users', member.id).disabled, false);

    const role = await adminBrowser.request('/admin/users/' + member.id + '/role', { method: 'POST', form: { _csrf: csrf } });
    assert.equal(role.status, 303);
    assert.equal(app.store.get('users', member.id).role, 'admin');
    await adminBrowser.request('/admin/users/' + member.id + '/role', { method: 'POST', form: { _csrf: csrf } });
    assert.equal(app.store.get('users', member.id).role, 'user');

    // 强制下线
    const memberBrowser = new TestBrowser(app.base);
    await login(memberBrowser, member.email);
    const sessionId = memberBrowser.getCookie('aurora_session');
    assert.ok(app.store.get('sessions', sessionId));
    const logout = await adminBrowser.request('/admin/users/' + member.id + '/logout', { method: 'POST', form: { _csrf: csrf } });
    assert.equal(logout.status, 303);
    assert.equal(app.store.get('sessions', sessionId), null, '强制下线应销毁该用户所有会话');

    // 不能禁用/降级自己
    const selfDisable = await adminBrowser.request('/admin/users/' + admin.id + '/disable', { method: 'POST', form: { _csrf: csrf } });
    assert.equal(selfDisable.status, 400);
    const selfRole = await adminBrowser.request('/admin/users/' + admin.id + '/role', { method: 'POST', form: { _csrf: csrf } });
    assert.equal(selfRole.status, 400);
    assert.equal(app.store.get('users', admin.id).role, 'admin');
    assert.ok(app.store.findOne('auditLogs', (log) => log.type === 'admin.user_disabled'));
  });

  test('管理员可禁用客户端；未认领的动态注册客户端在列表中标注', async () => {
    const reg = await fetch(app.base + '/oauth2/register', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ client_name: 'DCR Admin', redirect_uris: ['https://dcr2.example/cb'] }),
    });
    const regJson = await reg.json();
    const client = app.store.findOne('clients', (c) => c.clientId === regJson.client_id);
    const csrf = await adminBrowser.getCsrf('/admin/clients');
    const list = await adminBrowser.page('/admin/clients');
    assert.ok(list.html.includes('未认领'), '未认领的动态注册客户端应标注');
    const disable = await adminBrowser.request('/admin/clients/' + client.id + '/disable', { method: 'POST', form: { _csrf: csrf } });
    assert.equal(disable.status, 303);
    assert.equal(app.store.get('clients', client.id).disabled, true);
    const enable = await adminBrowser.request('/admin/clients/' + client.id + '/enable', { method: 'POST', form: { _csrf: csrf } });
    assert.equal(enable.status, 303);
    assert.equal(app.store.get('clients', client.id).disabled, false);
  });

  test('审计页可按事件类型筛选', async () => {
    const filtered = await adminBrowser.page('/admin/audit?type=admin.user_disabled');
    assert.equal(filtered.res.status, 200);
    assert.ok(filtered.html.includes('admin.user_disabled'));
    const none = await adminBrowser.page('/admin/audit?type=nonexistent.type');
    assert.ok(none.html.includes('没有匹配的记录'));
  });
});
