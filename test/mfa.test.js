import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startAurora, makeUser, TestBrowser, extractHidden } from './helpers.js';
import { MFA_COOKIE } from '../src/auth/sessions.js';
import {
  totpCode, verifyTotp, base32Encode, generateTotpSecret,
  generateRecoveryCodes, buildRecoveryCodes, consumeRecoveryCode, unusedRecoveryCodeCount,
} from '../src/auth/totp.js';

const password = 'MfaPassw0rd!2026';
const email = 'mfa-user@example.test';
const saved = { secret: null, codes: null };

function wrongCode(secret) {
  for (let i = 0; i < 50; i += 1) {
    const candidate = String(i).padStart(6, '0');
    if (!verifyTotp(secret, candidate)) return candidate;
  }
  return '999999';
}

describe('两步验证（TOTP）', () => {
  let app;
  let user;

  before(async () => {
    app = await startAurora();
    user = await makeUser(app.store, { email, password, name: 'MFA 用户' });
  });
  after(async () => {
    await app.close();
  });

  test('TOTP 算法符合 RFC 6238 测试向量，允许 ±1 时间窗', () => {
    const secret = base32Encode(Buffer.from('12345678901234567890', 'ascii'));
    assert.equal(secret, 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
    assert.equal(totpCode(secret, 59000), '287082');
    assert.equal(totpCode(secret, 1111111109000), '081804');
    assert.ok(verifyTotp(secret, '287082', { now: 59000 }));
    assert.ok(!verifyTotp(secret, '000000', { now: 59000 }));
    assert.ok(verifyTotp(secret, totpCode(secret, 59000), { now: 59000 + 30000 }), '±1 时间步应允许');
    assert.ok(!verifyTotp(secret, totpCode(secret, 59000), { now: 59000 + 300000 }), '超出窗口应拒绝');
    assert.ok(!verifyTotp(secret, '12345'), '非 6 位应拒绝');
  });

  test('恢复码只存哈希且仅可使用一次', () => {
    const codes = generateRecoveryCodes(3);
    const mfa = { enabled: true, recoveryCodes: buildRecoveryCodes(codes) };
    assert.equal(unusedRecoveryCodeCount(mfa), 3);
    assert.ok(!JSON.stringify(mfa).includes(codes[0]), '恢复码不应明文存储');
    const next = consumeRecoveryCode(mfa, codes[0].toLowerCase());
    assert.ok(next, '大小写与连字符不敏感');
    assert.equal(unusedRecoveryCodeCount(next), 2);
    assert.equal(consumeRecoveryCode(next, codes[0]), null, '恢复码应一次性');
    assert.ok(consumeRecoveryCode(next, codes[1]));
  });

  test('设置向导：开启二次验证并一次性展示 8 个恢复码', async () => {
    const browser = new TestBrowser(app.base);
    const login = await browser.loginThroughForm({ email, password, continuePath: '/account/mfa' });
    assert.equal(login.status, 303);
    assert.equal(login.headers.get('location'), '/account/mfa');
    const { res: page, html } = await browser.page('/account/mfa');
    assert.equal(page.status, 200);
    assert.ok(html.includes('开启二次验证'));
    const csrf = extractHidden(html, '_csrf');
    const setup = await browser.request('/account/mfa/setup', { method: 'POST', form: { _csrf: csrf } });
    assert.equal(setup.status, 303);
    const setupLoc = setup.headers.get('location');
    assert.ok(setupLoc.startsWith('/account/mfa/setup'));
    const { res: setupPage, html: setupHtml } = await browser.page(setupLoc);
    assert.equal(setupPage.status, 200);
    const secretFormatted = /id="mfa-secret">([^<]+)</.exec(setupHtml)[1];
    const secret = secretFormatted.replace(/\s+/g, '');
    const setupId = extractHidden(setupHtml, 'setup_id');
    assert.ok(setupId);
    const csrf2 = extractHidden(setupHtml, '_csrf');
    const bad = await browser.request('/account/mfa/enable', { method: 'POST', form: { _csrf: csrf2, setup_id: setupId, code: wrongCode(secret) } });
    assert.equal(bad.status, 400);
    assert.ok((await bad.text()).includes('验证码不正确'));
    const good = await browser.request('/account/mfa/enable', { method: 'POST', form: { _csrf: csrf2, setup_id: setupId, code: totpCode(secret) } });
    assert.equal(good.status, 200);
    const goodHtml = await good.text();
    const codes = [...goodHtml.matchAll(/<code>([A-Z0-9]{4}-[A-Z0-9]{4})<\/code>/g)].map((match) => match[1]);
    assert.equal(codes.length, 8, '应一次性展示 8 个恢复码');
    const stored = app.store.get('users', user.id);
    assert.equal(stored.mfa.enabled, true);
    assert.ok(stored.mfa.secret.startsWith('enc:v1:'), 'MFA 密钥应加密存储');
    assert.equal(app.aurora.deps.secretBox.decrypt(stored.mfa.secret), secret, '解密后应与原始密钥一致');
    assert.equal(stored.mfa.recoveryCodes.length, 8);
    assert.ok(!JSON.stringify(stored.mfa).includes(codes[0]), '恢复码只存哈希');
    assert.equal(app.store.findOne('mfaSetups', (item) => item.userId === user.id), null, '设置会话应已清理');
    saved.secret = secret;
    saved.codes = codes;
    assert.ok((await browser.page('/account')).html.includes('管理二次验证'));
  });

  test('登录：密码通过后进入两步验证，TOTP 通过才建立会话', async () => {
    const guest = new TestBrowser(app.base);
    const direct = await guest.request('/login/mfa');
    assert.equal(direct.status, 302, '没有待验证记录时不应进入两步验证页');
    assert.equal(direct.headers.get('location'), '/login');

    const browser = new TestBrowser(app.base);
    const first = await browser.loginThroughForm({ email, password, continuePath: '/account' });
    assert.equal(first.status, 303);
    assert.equal(first.headers.get('location'), '/login/mfa');
    assert.ok(browser.getCookie(MFA_COOKIE), '应设置 MFA 待验证 Cookie');
    assert.equal(browser.getCookie('aurora_session'), null, '未完成两步验证前不应建立会话');
    const { res: page, html } = await browser.page('/login/mfa');
    assert.equal(page.status, 200);
    assert.ok(html.includes('输入验证码'));
    assert.ok(html.includes(email));
    const csrf = extractHidden(html, '_csrf');
    const bad = await browser.request('/login/mfa', { method: 'POST', form: { _csrf: csrf, code: wrongCode(saved.secret) } });
    assert.equal(bad.status, 400);
    assert.equal(browser.getCookie('aurora_session'), null);
    const good = await browser.request('/login/mfa', { method: 'POST', form: { _csrf: csrf, code: totpCode(saved.secret) } });
    assert.equal(good.status, 303);
    assert.equal(good.headers.get('location'), '/account');
    assert.ok(browser.getCookie('aurora_session'), '两步验证通过后应建立会话');
    const account = await browser.page('/account');
    assert.equal(account.res.status, 200);
    assert.ok(app.store.findOne('auditLogs', (log) => log.type === 'user.mfa_verified' && log.userId === user.id));
  });

  test('登录：恢复码可登录一次，重复使用失败', async () => {
    const browser = new TestBrowser(app.base);
    const first = await browser.loginThroughForm({ email, password, continuePath: '/account' });
    assert.equal(first.headers.get('location'), '/login/mfa');
    const { html } = await browser.page('/login/mfa');
    const csrf = extractHidden(html, '_csrf');
    const r1 = await browser.request('/login/mfa', { method: 'POST', form: { _csrf: csrf, code: saved.codes[0] } });
    assert.equal(r1.status, 303);
    assert.equal(r1.headers.get('location'), '/account');
    assert.equal(unusedRecoveryCodeCount(app.store.get('users', user.id).mfa), 7);

    const browser2 = new TestBrowser(app.base);
    await browser2.loginThroughForm({ email, password, continuePath: '/account' });
    const { html: html2 } = await browser2.page('/login/mfa');
    const csrf2 = extractHidden(html2, '_csrf');
    const reuse = await browser2.request('/login/mfa', { method: 'POST', form: { _csrf: csrf2, code: saved.codes[0] } });
    assert.equal(reuse.status, 400, '已使用的恢复码应失效');
    assert.equal(browser2.getCookie('aurora_session'), null);
    const r2 = await browser2.request('/login/mfa', { method: 'POST', form: { _csrf: csrf2, code: saved.codes[1] } });
    assert.equal(r2.status, 303);
    assert.equal(unusedRecoveryCodeCount(app.store.get('users', user.id).mfa), 6);
  });

  test('账户页：关闭二次验证与重新生成恢复码都需要正确密码', async () => {
    const browser = new TestBrowser(app.base);
    const first = await browser.loginThroughForm({ email, password, continuePath: '/account/mfa' });
    assert.equal(first.headers.get('location'), '/login/mfa');
    const { html: mfaLoginHtml } = await browser.page('/login/mfa');
    const mfaLoginCsrf = extractHidden(mfaLoginHtml, '_csrf');
    const verify = await browser.request('/login/mfa', { method: 'POST', form: { _csrf: mfaLoginCsrf, code: totpCode(saved.secret) } });
    assert.equal(verify.status, 303);
    const { res: page, html } = await browser.page('/account/mfa');
    assert.equal(page.status, 200);
    assert.ok(html.includes('已开启'));
    const csrf = extractHidden(html, '_csrf');
    const wrong = await browser.request('/account/mfa/disable', { method: 'POST', form: { _csrf: csrf, password: 'wrong-password' } });
    assert.equal(wrong.status, 400);
    assert.ok(app.store.get('users', user.id).mfa.enabled, '密码错误时不应关闭');
    const regen = await browser.request('/account/mfa/recovery-codes', { method: 'POST', form: { _csrf: csrf, password } });
    assert.equal(regen.status, 200);
    const newCodes = [...(await regen.text()).matchAll(/<code>([A-Z0-9]{4}-[A-Z0-9]{4})<\/code>/g)].map((match) => match[1]);
    assert.equal(newCodes.length, 8);
    assert.equal(unusedRecoveryCodeCount(app.store.get('users', user.id).mfa), 8);
    assert.equal(consumeRecoveryCode(app.store.get('users', user.id).mfa, saved.codes[2]), null, '旧恢复码应失效');
    const disabled = await browser.request('/account/mfa/disable', { method: 'POST', form: { _csrf: csrf, password } });
    assert.equal(disabled.status, 303);
    assert.ok(disabled.headers.get('location').startsWith('/account/mfa'));
    assert.equal(app.store.get('users', user.id).mfa, null);

    const fresh = new TestBrowser(app.base);
    const login = await fresh.loginThroughForm({ email, password, continuePath: '/account' });
    assert.equal(login.status, 303);
    assert.equal(login.headers.get('location'), '/account', '关闭二次验证后应可直接登录');
    assert.ok(fresh.getCookie('aurora_session'));
  });

  test('两步验证连续失败 5 次后要求重新登录', async () => {
    const lockApp = await startAurora();
    try {
      const secret = generateTotpSecret();
      const lockEmail = 'mfa-lock@example.test';
      const lockUser = await makeUser(lockApp.store, { email: lockEmail, password, name: 'Lock' });
      lockApp.store.update('users', lockUser.id, {
        mfa: { enabled: true, secret, recoveryCodes: buildRecoveryCodes(generateRecoveryCodes(8)), enabledAt: new Date().toISOString() },
      });
      const browser = new TestBrowser(lockApp.base);
      const first = await browser.loginThroughForm({ email: lockEmail, password, continuePath: '/account' });
      assert.equal(first.headers.get('location'), '/login/mfa');
      const bad = wrongCode(secret);
      let last;
      for (let i = 0; i < 5; i += 1) {
        const { res, html } = await browser.page('/login/mfa');
        assert.equal(res.status, 200);
        last = await browser.request('/login/mfa', { method: 'POST', form: { _csrf: extractHidden(html, '_csrf'), code: bad } });
      }
      assert.equal(last.status, 303);
      assert.equal(last.headers.get('location'), '/login?mfa_failed=1');
      assert.equal(browser.getCookie(MFA_COOKIE), null, '失败次数用尽后应清除待验证 Cookie');
      assert.equal(browser.getCookie('aurora_session'), null);
      const loginPage = await browser.page('/login?mfa_failed=1');
      assert.ok(loginPage.html.includes('两步验证失败次数过多'));
    } finally {
      await lockApp.close();
    }
  });
});
