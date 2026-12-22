import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startAurora, makeUser, TestBrowser, extractHidden } from './helpers.js';

const password = 'LangPassw0rd!2026';

describe('界面语言切换（i18n）', () => {
  let app;

  before(async () => {
    app = await startAurora();
    await makeUser(app.store, { email: 'lang-user@example.test', password, name: '语言用户', role: 'admin' });
  });
  after(async () => { await app.close(); });

  test('默认中文：登录页、注册页、错误页为中文文案', async () => {
    const browser = new TestBrowser(app.base);
    const { res, html } = await browser.page('/login');
    assert.equal(res.status, 200);
    assert.ok(html.includes('使用你的 Aurora ID 账户'));
    assert.ok(html.includes('忘记密码？'));
    const reg = await browser.page('/register');
    assert.ok(reg.html.includes('创建你的 Aurora ID 账户'));
    const err = await browser.page('/nope');
    assert.equal(err.res.status, 404);
    assert.ok(err.html.includes('返回首页'));
  });

  test('POST /lang 切换到英文：Cookie 生效，核心页面显示英文文案', async () => {
    const browser = new TestBrowser(app.base);
    const { html } = await browser.page('/login');
    const csrf = extractHidden(html, '_csrf');
    const res = await browser.request('/lang', { method: 'POST', form: { _csrf: csrf, lang: 'en', next: '/login' } });
    assert.equal(res.status, 303);
    assert.equal(res.headers.get('location'), '/login');
    assert.equal(browser.getCookie('aurora_lang'), 'en');

    const en = await browser.page('/login');
    assert.ok(en.html.includes('Use your Aurora ID account'), '登录页应显示英文副标题');
    assert.ok(en.html.includes('Sign in'));
    assert.ok(en.html.includes('Forgot password?'));
    assert.ok(en.html.includes('<html lang="en">'));
    assert.ok(en.html.includes('中文'), '英文界面下语言按钮应显示可切换到的中文');

    const reg = await browser.page('/register');
    assert.ok(reg.html.includes('Create your Aurora ID account'));
    assert.ok(reg.html.includes('Confirm password'));

    const err = await browser.page('/nope');
    assert.ok(err.html.includes('Back to home'), '错误页应为英文');

    // 切回中文
    const zh = await browser.request('/lang', { method: 'POST', form: { _csrf: csrf, lang: 'zh', next: '/login' } });
    assert.equal(zh.status, 303);
    const back = await browser.page('/login');
    assert.ok(back.html.includes('使用你的 Aurora ID 账户'));
  });

  test('后台顶栏与侧栏随语言切换；未登录/非管理员也可切换语言', async () => {
    const adminBrowser = new TestBrowser(app.base);
    const { html } = await adminBrowser.page('/login');
    const csrf = extractHidden(html, '_csrf');
    await adminBrowser.request('/login', { method: 'POST', form: { _csrf: csrf, continue: '/admin', email: 'lang-user@example.test', password } });
    await adminBrowser.request('/lang', { method: 'POST', form: { _csrf: csrf, lang: 'en', next: '/admin' } });
    const adminPage = await adminBrowser.page('/admin');
    assert.ok(adminPage.html.includes('Overview'), '后台侧栏应为英文');
    assert.ok(adminPage.html.includes('Users') && adminPage.html.includes('Clients') && adminPage.html.includes('Audit log'));
    assert.ok(adminPage.html.includes('Welcome,'));
    // 切回中文
    await adminBrowser.request('/lang', { method: 'POST', form: { _csrf: csrf, lang: 'zh', next: '/admin' } });
    const zhAdmin = await adminBrowser.page('/admin');
    assert.ok(zhAdmin.html.includes('系统概览') && zhAdmin.html.includes('欢迎您'));
  });

  test('/lang 的 next 防开放重定向；未知语言回退中文', async () => {
    const browser = new TestBrowser(app.base);
    const { html } = await browser.page('/login');
    const csrf = extractHidden(html, '_csrf');
    const res = await browser.request('/lang', { method: 'POST', form: { _csrf: csrf, lang: 'en', next: 'https://evil.example/x' } });
    assert.equal(res.status, 303);
    assert.equal(res.headers.get('location'), '/');
    const res2 = await browser.request('/lang', { method: 'POST', form: { _csrf: csrf, lang: 'fr', next: '/login' } });
    assert.equal(res2.status, 303);
    assert.equal(browser.getCookie('aurora_lang'), 'zh', '不支持的语言应回退中文');
  });
});
