import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startAurora, makeUser, TestBrowser, extractHidden } from './helpers.js';

const password = 'ThemePassw0rd!2026';

describe('管理后台主题（经典 / 炫彩）', () => {
  let app; let adminBrowser;

  before(async () => {
    app = await startAurora();
    const admin = await makeUser(app.store, { email: 'theme-admin@example.test', password, name: '主题管理员', role: 'admin' });
    adminBrowser = new TestBrowser(app.base);
    const { html } = await adminBrowser.page('/login');
    await adminBrowser.request('/login', { method: 'POST', form: { _csrf: extractHidden(html, '_csrf'), continue: '/admin', email: admin.email, password } });
  });
  after(async () => { await app.close(); });

  test('默认经典主题，无 vivid 类；页面提供主题切换按钮', async () => {
    const { res, html } = await adminBrowser.page('/admin');
    assert.equal(res.status, 200);
    assert.ok(html.includes('<body class="adm-body">'), '默认应为经典主题 body 类');
    assert.ok(!html.includes('adm-vivid"'), '默认不应带炫彩类');
    assert.ok(html.includes('action="/admin/theme"'));
    assert.ok(html.includes('经典') && html.includes('炫彩'));
  });

  test('切换到炫彩：Cookie 生效、body 带 adm-vivid、切换后留在当前页', async () => {
    const { html } = await adminBrowser.page('/admin/users');
    const csrf = extractHidden(html, '_csrf');
    const res = await adminBrowser.request('/admin/theme', {
      method: 'POST',
      form: { _csrf: csrf, theme: 'vivid', next: '/admin/users' },
    });
    assert.equal(res.status, 303);
    assert.equal(res.headers.get('location'), '/admin/users');
    const page = await adminBrowser.page('/admin/users');
    assert.ok(page.html.includes('adm-body adm-vivid'), '应启用炫彩主题类');
    assert.ok(page.html.includes('admin-vivid.css'), '炫彩样式应被引用');
    assert.ok(page.html.includes('adm-theme-vivid is-on'), '炫彩按钮应为选中态');
    // 其它管理页同样生效
    const overview = await adminBrowser.page('/admin');
    assert.ok(overview.html.includes('adm-vivid'));
    // 切回经典
    const back = await adminBrowser.request('/admin/theme', { method: 'POST', form: { _csrf: csrf, theme: 'classic', next: '/admin' } });
    assert.equal(back.status, 303);
    const classic = await adminBrowser.page('/admin');
    assert.ok(classic.html.includes('<body class="adm-body">'));
    assert.ok(classic.html.includes('adm-theme-classic is-on'));
  });

  test('非管理员不能切换主题；未登录被拒绝', async () => {
    const member = await makeUser(app.store, { email: 'theme-member@example.test', password, name: '普通成员' });
    const memberBrowser = new TestBrowser(app.base);
    const { html } = await memberBrowser.page('/login');
    await memberBrowser.request('/login', { method: 'POST', form: { _csrf: extractHidden(html, '_csrf'), continue: '/account', email: member.email, password } });
    const csrf = await memberBrowser.getCsrf('/account');
    const forbidden = await memberBrowser.request('/admin/theme', { method: 'POST', form: { _csrf: csrf, theme: 'vivid', next: '/admin' } });
    assert.equal(forbidden.status, 403);

    const anon = new TestBrowser(app.base);
    const anonRes = await anon.request('/admin/theme', { method: 'POST', form: { _csrf: 'x', theme: 'vivid' } });
    assert.equal(anonRes.status, 302);
    assert.ok(anonRes.headers.get('location').startsWith('/login'));
  });

  test('主题 Cookie 限制在 /admin 路径，且 next 防开放重定向', async () => {
    const { html } = await adminBrowser.page('/admin/audit');
    const csrf = extractHidden(html, '_csrf');
    const res = await adminBrowser.request('/admin/theme', {
      method: 'POST',
      form: { _csrf: csrf, theme: 'vivid', next: 'https://evil.example/phish' },
    });
    assert.equal(res.status, 303);
    assert.equal(res.headers.get('location'), '/admin', '外部 next 应回退到 /admin');
    // 前台页面不应用后台主题类
    const consolePage = await adminBrowser.page('/console');
    assert.ok(!consolePage.html.includes('adm-vivid'));
    // 恢复经典
    await adminBrowser.request('/admin/theme', { method: 'POST', form: { _csrf: csrf, theme: 'classic', next: '/admin' } });
  });
});
