import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startAurora, makeUser, TestBrowser, extractHidden } from './helpers.js';
import { generateTotpSecret, totpCode, generateRecoveryCodes, buildRecoveryCodes } from '../src/auth/totp.js';
import { getSettings, updateSettings } from '../src/auth/settings.js';

const password = 'RequireMfaPassw0rd!2026';

function enableMfaDirectly(store, user) {
  const secret = generateTotpSecret();
  store.update('users', user.id, { mfa: { enabled: true, secret, recoveryCodes: buildRecoveryCodes(generateRecoveryCodes(8)), enabledAt: new Date().toISOString() } });
  return secret;
}

describe('强制 MFA 策略与系统设置页', () => {
  let app; let adminBrowser; let admin; let plainUser; let mfaUser;

  before(async () => {
    app = await startAurora();
    admin = await makeUser(app.store, { email: 'mfa-policy-admin@example.test', password, name: '策略管理员', role: 'admin' });
    plainUser = await makeUser(app.store, { email: 'mfa-policy-plain@example.test', password, name: '普通用户' });
    mfaUser = await makeUser(app.store, { email: 'mfa-policy-mfa@example.test', password, name: '已开MFA用户' });
    enableMfaDirectly(app.store, mfaUser);
    adminBrowser = new TestBrowser(app.base);
    const { html } = await adminBrowser.page('/login');
    await adminBrowser.request('/login', { method: 'POST', form: { _csrf: extractHidden(html, '_csrf'), continue: '/admin/settings', email: admin.email, password } });
  });
  after(async () => { await app.close(); });

  test('默认不强制：设置页显示关闭状态，未开 MFA 的用户可正常访问', async () => {
    assert.equal(getSettings(app.store).requireMfa, false);
    const { res, html } = await adminBrowser.page('/admin/settings');
    assert.equal(res.status, 200);
    assert.ok(html.includes('强制所有用户开启二次验证'));
    assert.ok(html.includes('ADMIN_EMAILS'));
    // 普通用户可访问 /account
    const plainBrowser = new TestBrowser(app.base);
    const page = await plainBrowser.page('/login');
    await plainBrowser.request('/login', { method: 'POST', form: { _csrf: extractHidden(page.html, '_csrf'), continue: '/account', email: plainUser.email, password } });
    const account = await plainBrowser.page('/account');
    assert.equal(account.res.status, 200);
  });

  test('管理员开启后：未开 MFA 的用户被引导到 MFA 设置页；已开 MFA 的用户不受影响', async () => {
    const { html } = await adminBrowser.page('/admin/settings');
    const save = await adminBrowser.request('/admin/settings', { method: 'POST', form: { _csrf: extractHidden(html, '_csrf'), requireMfa: '1' } });
    assert.equal(save.status, 303);
    assert.equal(save.headers.get('location'), '/admin/settings?saved=1');
    assert.equal(getSettings(app.store).requireMfa, true);
    // 审计记录
    assert.ok(app.store.find('auditLogs', (i) => i.type === 'admin.settings_updated').length >= 1);

    // 普通用户（未开 MFA）登录后访问 /account → 被引导到 MFA 设置
    const plainBrowser = new TestBrowser(app.base);
    const loginPage = await plainBrowser.page('/login');
    await plainBrowser.request('/login', { method: 'POST', form: { _csrf: extractHidden(loginPage.html, '_csrf'), continue: '/account', email: plainUser.email, password } });
    const blocked = await plainBrowser.request('/account');
    assert.equal(blocked.status, 302);
    assert.equal(blocked.headers.get('location'), '/account/mfa?force=1');
    // 允许访问 MFA 设置页本身
    const mfaPage = await plainBrowser.page('/account/mfa?force=1');
    assert.equal(mfaPage.res.status, 200);

    // 已开 MFA 的用户登录（走两步）→ 可访问 /account
    const mfaBrowser = new TestBrowser(app.base);
    const mfaLogin = await mfaBrowser.page('/login');
    await mfaBrowser.request('/login', { method: 'POST', form: { _csrf: extractHidden(mfaLogin.html, '_csrf'), continue: '/account', email: mfaUser.email, password } });
    const mfaStep = await mfaBrowser.page('/login/mfa');
    const secret = app.store.get('users', mfaUser.id).mfa.secret;
    await mfaBrowser.request('/login/mfa', { method: 'POST', form: { _csrf: extractHidden(mfaStep.html, '_csrf'), code: totpCode(secret) } });
    const account = await mfaBrowser.request('/account');
    assert.equal(account.status, 200, '已开 MFA 的用户应可访问账户页');
  });

  test('未开 MFA 的用户完成 MFA 设置后即可正常访问', async () => {
    assert.equal(getSettings(app.store).requireMfa, true);
    const browser = new TestBrowser(app.base);
    const loginPage = await browser.page('/login');
    await browser.request('/login', { method: 'POST', form: { _csrf: extractHidden(loginPage.html, '_csrf'), continue: '/account', email: plainUser.email, password } });
    const { html } = await browser.page('/account/mfa?force=1');
    const setup = await browser.request('/account/mfa/setup', { method: 'POST', form: { _csrf: extractHidden(html, '_csrf') } });
    assert.equal(setup.status, 303);
    const setupPage = await browser.page(setup.headers.get('location'));
    const secret = /id="mfa-secret">([^<]+)</.exec(setupPage.html)[1].replace(/\s+/g, '');
    const enable = await browser.request('/account/mfa/enable', { method: 'POST', form: { _csrf: extractHidden(setupPage.html, '_csrf'), setup_id: extractHidden(setupPage.html, 'setup_id'), code: totpCode(secret) } });
    assert.equal(enable.status, 200);
    assert.ok(app.store.get('users', plainUser.id).mfa.enabled);
    const account = await browser.request('/account');
    assert.equal(account.status, 200, '完成 MFA 设置后应可访问账户页');
  });

  test('关闭强制 MFA 后恢复正常；非管理员不能访问设置页', async () => {
    updateSettings(app.store, { requireMfa: false });
    assert.equal(getSettings(app.store).requireMfa, false);
    // 新的未开 MFA 用户：关闭策略后可正常访问
    const fresh = await makeUser(app.store, { email: 'mfa-policy-fresh@example.test', password, name: '新用户' });
    const browser = new TestBrowser(app.base);
    const page = await browser.page('/login');
    await browser.request('/login', { method: 'POST', form: { _csrf: extractHidden(page.html, '_csrf'), continue: '/account', email: fresh.email, password } });
    const account = await browser.request('/account');
    assert.equal(account.status, 200);
    // 非管理员访问设置页 → 403
    const forbidden = await browser.request('/admin/settings');
    assert.equal(forbidden.status, 403);
  });
});
