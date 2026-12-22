import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startAurora, makeUser, makeClient, TestBrowser, extractHidden, createSessionFor } from './helpers.js';
import { createVerifier } from '../src/captcha/verifiers.js';
import { createSession, SESSION_COOKIE } from '../src/auth/sessions.js';

const password = 'DeletePassw0rd!2026';

describe('账户数据导出与账户删除', () => {
  let app;

  before(async () => { app = await startAurora(); });
  after(async () => { await app.close(); });

  async function login(browser, email) {
    const { html } = await browser.page('/login');
    return browser.request('/login', { method: 'POST', form: { _csrf: extractHidden(html, '_csrf'), continue: '/account', email, password } });
  }

  test('导出个人数据：包含用户、会话、客户端、验证器与审计，不含密码哈希与 MFA 密钥', async () => {
    const user = await makeUser(app.store, { email: 'export-me@example.test', password, name: '导出用户' });
    const { client } = makeClient(app.store, user.id);
    createVerifier(app.store, { ownerUserId: user.id, clientId: client.clientId, name: '我的验证器' });
    const browser = new TestBrowser(app.base);
    await login(browser, user.email);
    const res = await browser.request('/account/export');
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type') ?? '', /application\/json/);
    assert.match(res.headers.get('content-disposition') ?? '', /attachment; filename="aurora-account-export\.json"/);
    const data = await res.json();
    assert.equal(data.user.email, user.email);
    assert.ok(Array.isArray(data.sessions) && data.sessions.length >= 1);
    assert.ok(data.clients.some((c) => c.clientId === client.clientId));
    assert.ok(data.captchaVerifiers.some((v) => v.name === '我的验证器'));
    assert.ok(Array.isArray(data.audits));
    const text = JSON.stringify(data);
    assert.ok(!text.includes('passwordHash'), '不应导出密码哈希');
    assert.ok(!text.includes(user.passwordHash), '不应包含密码哈希值');
    assert.ok(!text.includes('secret'), '不应包含 MFA 密钥字段');
  });

  test('删除账户：密码或确认错误时不删除；正确时级联清理并可重新注册', async () => {
    const user = await makeUser(app.store, { email: 'delete-me@example.test', password, name: '待删用户' });
    const { client } = makeClient(app.store, user.id);
    createVerifier(app.store, { ownerUserId: user.id, clientId: client.clientId, name: '待删验证器' });
    createSession(app.store, user.id, { ttlSeconds: 3600, userAgent: 'UA', ip: '127.0.0.1' });
    const browser = new TestBrowser(app.base);
    await login(browser, user.email);
    const { html } = await browser.page('/account');
    assert.ok(html.includes('数据与隐私') && html.includes('导出我的数据'));
    const csrf = extractHidden(html, '_csrf');

    // 密码错误
    const wrongPass = await browser.request('/account/delete', { method: 'POST', form: { _csrf: csrf, password: 'wrong-password', confirm: 'DELETE' } });
    assert.equal(wrongPass.status, 303);
    assert.equal(wrongPass.headers.get('location'), '/account?delete_error=password');
    assert.ok(app.store.get('users', user.id), '密码错误时不应删除用户');

    // 确认串错误
    const wrongConfirm = await browser.request('/account/delete', { method: 'POST', form: { _csrf: csrf, password, confirm: 'delete' } });
    assert.equal(wrongConfirm.headers.get('location'), '/account?delete_error=confirm');
    assert.ok(app.store.get('users', user.id), '确认串错误时不应删除用户');

    // 正确删除
    const ok = await browser.request('/account/delete', { method: 'POST', form: { _csrf: csrf, password, confirm: 'DELETE' } });
    assert.equal(ok.status, 303);
    assert.equal(ok.headers.get('location'), '/logged-out');
    assert.equal(app.store.get('users', user.id), null, '用户应被删除');
    assert.equal(app.store.findOne('sessions', (s) => s.userId === user.id), null, '会话应被清理');
    assert.equal(app.store.findOne('clients', (c) => c.ownerUserId === user.id), null, '客户端应被清理');
    assert.equal(app.store.findOne('captchaVerifiers', (v) => v.ownerUserId === user.id), null, '验证器应被清理');
    assert.equal(app.store.findOne('consents', (c) => c.userId === user.id), null, '授权同意应被清理');
    assert.ok(app.store.findOne('auditLogs', (i) => i.type === 'user.account_deleted'), '应记录删除审计');
    // 删除后无法登录（用干净的浏览器）
    const freshBrowser = new TestBrowser(app.base);
    const page = await freshBrowser.page('/login');
    assert.equal(page.res.status, 200);
    const relogin = await freshBrowser.request('/login', { method: 'POST', form: { _csrf: extractHidden(page.html, '_csrf'), continue: '/account', email: user.email, password } });
    assert.equal(relogin.status, 200, '已删除账户无法登录');
    assert.ok((await relogin.text()).includes('邮箱或密码不正确'));
  });

  test('未登录不能导出或删除', async () => {
    const anon = new TestBrowser(app.base);
    const exp = await anon.request('/account/export');
    assert.equal(exp.status, 302);
    assert.ok(exp.headers.get('location').startsWith('/login'));
    const del = await anon.request('/account/delete', { method: 'POST', form: { password: 'x', confirm: 'DELETE' } });
    assert.equal(del.status, 302);
  });
});
