import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { loadConfig } from '../src/config.js';
import { startAurora, makeUser, TestBrowser, extractHidden } from './helpers.js';
import { captchaAnswer } from '../src/captcha/captcha.js';
import { SYSTEM_VERIFIER_KEY_ID } from '../src/captcha/verifiers.js';

const password = 'SysCaptchaPassw0rd!2026';

function clickPoints(challenge) {
  return challenge.sequence.map((index) => {
    const c = challenge.chars[index];
    return [c.x + challenge.charWidth / 2, c.y + challenge.charHeight / 2];
  });
}

describe('主站自有验证系统（系统验证器 + 登录验证码策略）', () => {
  let app; let admin; let adminBrowser;

  before(async () => {
    // 产品默认：主站登录始终要求验证码（测试辅助默认是 after_failures，这里显式覆盖为默认行为）
    app = await startAurora({ loginCaptchaMode: 'always' });
    admin = await makeUser(app.store, { email: 'syscaptcha-admin@example.test', password, name: '验证码管理员', role: 'admin' });
    adminBrowser = new TestBrowser(app.base);
    const { html } = await adminBrowser.page('/login');
    // 管理员登录需要先过验证码
    const challenge = await (await adminBrowser.request('/login/captcha/challenge')).json();
    await adminBrowser.request('/login', {
      method: 'POST',
      form: {
        _csrf: extractHidden(html, '_csrf'),
        continue: '/admin/settings',
        email: admin.email,
        password,
        captcha_id: challenge.id,
        captcha_answer: String(captchaAnswer(app.store, challenge.id).x),
      },
    });
  });
  after(async () => { await app.close(); });

  test('配置默认 loginCaptchaMode 为 always', () => {
    const config = loadConfig({}, { dataDir: '/tmp/aurora-config-probe', port: 0, issuer: 'http://127.0.0.1:1', logLevel: 'silent' });
    assert.equal(config.loginCaptchaMode, 'always');
  });

  test('默认策略：登录页展示验证码；不带验证码不能登录；完成验证码后可登录', async () => {
    const browser = new TestBrowser(app.base);
    const { res, html } = await browser.page('/login');
    assert.equal(res.status, 200);
    assert.ok(html.includes('data-captcha="1"'), '登录页应包含验证码组件');
    assert.ok(html.includes('data-endpoint="/login/captcha"'));

    // 不带验证码提交 → 被要求先完成验证
    const csrf = extractHidden(html, '_csrf');
    const noCaptcha = await browser.request('/login', { method: 'POST', form: { _csrf: csrf, continue: '/account', email: admin.email, password } });
    assert.equal(noCaptcha.status, 200);
    assert.ok((await noCaptcha.text()).includes('请先完成下方的安全验证'));

    // 完成验证码后登录成功（默认是滑块拼图；若被设置为文字点选则按序点击）
    const challenge = await (await browser.request('/login/captcha/challenge')).json();
    assert.ok(challenge.mode === 'image' || challenge.mode === 'legacy' || challenge.type === 'click', '应返回可用的验证码挑战');
    const answer = challenge.type === 'click' ? JSON.stringify(clickPoints(challenge)) : String(captchaAnswer(app.store, challenge.id).x);
    const ok = await browser.request('/login', {
      method: 'POST',
      form: { _csrf: csrf, continue: '/account', email: admin.email, password, captcha_id: challenge.id, captcha_answer: answer },
    });
    assert.ok([302, 303].includes(ok.status), '完成验证码后应登录成功');
    assert.equal(ok.headers.get('location'), '/account');
  });

  test('设置页：把策略改为 after_failures 后登录页不再默认展示验证码；改回 always 恢复', async () => {
    const { html } = await adminBrowser.page('/admin/settings');
    assert.ok(html.includes('主站登录验证码'));
    assert.ok(html.includes('始终要求') && html.includes('连续失败后要求'));
    const csrf = extractHidden(html, '_csrf');
    const saved = await adminBrowser.request('/admin/settings', { method: 'POST', form: { _csrf: csrf, section: 'captcha', loginCaptchaMode: 'after_failures', systemVerifierType: 'slider', systemVerifierDifficulty: '2' } });
    assert.equal(saved.status, 303);
    assert.equal(saved.headers.get('location'), '/admin/settings?saved=1');

    const memberBrowser = new TestBrowser(app.base);
    const page = await memberBrowser.page('/login');
    assert.ok(!page.html.includes('data-captcha="1"'), '失败后触发模式下首屏不展示验证码');
    // 一次失败仍不显示
    const failed = await memberBrowser.request('/login', { method: 'POST', form: { _csrf: extractHidden(page.html, '_csrf'), continue: '/account', email: admin.email, password: 'wrong-password' } });
    assert.equal(failed.status, 200);

    // 改回 always
    const back = await adminBrowser.request('/admin/settings', { method: 'POST', form: { _csrf: csrf, section: 'captcha', loginCaptchaMode: 'always', systemVerifierType: 'slider', systemVerifierDifficulty: '2' } });
    assert.equal(back.status, 303);
    const page2 = await new TestBrowser(app.base).page('/login');
    assert.ok(page2.html.includes('data-captcha="1"'));

    // 审计记录了设置修改
    assert.ok(app.store.find('auditLogs', (i) => i.type === 'admin.settings_updated' && String(i.detail).includes('loginCaptchaMode=always')).length >= 1);
  });

  test('系统验证器：主站题型切为文字点选后挑战返回 chars，按序点击通过登录', async () => {
    const { html } = await adminBrowser.page('/admin/settings');
    const csrf = extractHidden(html, '_csrf');
    const saved = await adminBrowser.request('/admin/settings', { method: 'POST', form: { _csrf: csrf, section: 'captcha', loginCaptchaMode: 'always', systemVerifierType: 'click', systemVerifierDifficulty: '3' } });
    assert.equal(saved.status, 303);
    // 系统验证器记录被同步
    const verifier = app.store.findOne('captchaVerifiers', (v) => v.keyId === SYSTEM_VERIFIER_KEY_ID);
    assert.equal(verifier.settings.type, 'click');
    assert.equal(verifier.settings.difficulty, 3);
    assert.equal(verifier.ownerUserId, 'system', '系统验证器不归属任何用户，不占配额');

    const browser = new TestBrowser(app.base);
    const { html: loginHtml } = await browser.page('/login');
    const ch = await (await browser.request('/login/captcha/challenge')).json();
    assert.equal(ch.type, 'click');
    assert.ok(ch.chars.length >= 6, '应包含干扰字符');
    assert.equal(ch.sequence.length, 3);
    assert.ok(Array.isArray(ch.sequence));
    const ok = await browser.request('/login', {
      method: 'POST',
      form: {
        _csrf: extractHidden(loginHtml, '_csrf'),
        continue: '/account',
        email: admin.email,
        password,
        captcha_id: ch.id,
        captcha_answer: JSON.stringify(clickPoints(ch)),
      },
    });
    assert.ok([302, 303].includes(ok.status), '文字点选按序通过后应登录成功');

    // 收尾：改回滑块，避免影响其它用例（每个测试独立目录，但保持清晰）
    await adminBrowser.request('/admin/settings', { method: 'POST', form: { _csrf: csrf, section: 'captcha', loginCaptchaMode: 'always', systemVerifierType: 'slider', systemVerifierDifficulty: '2' } });
  });

  test('系统验证器创建设置沿用系统设置；关闭策略后登录页不展示验证码', async () => {
    // 新实例：直接预置设置，验证 ensureLoginVerifier 创建时读取
    const app2 = await startAurora({ loginCaptchaMode: 'always' });
    try {
      app2.store.insert('settings', { id: 'system', requireMfa: false, loginCaptchaMode: 'off', systemVerifierType: 'click', systemVerifierDifficulty: 4 });
      const page = await new TestBrowser(app2.base).page('/login');
      assert.ok(!page.html.includes('data-captcha="1"'), 'off 策略下登录页不展示验证码');
      // 直接签发系统验证器验证（注册页仍需要验证码，不受登录策略影响）
      const ch = await (await new TestBrowser(app2.base).request('/login/captcha/challenge')).json();
      assert.equal(ch.type, 'click');
      const verifier = app2.store.findOne('captchaVerifiers', (v) => v.keyId === SYSTEM_VERIFIER_KEY_ID);
      assert.equal(verifier.settings.type, 'click');
      assert.equal(verifier.settings.difficulty, 4);
    } finally {
      await app2.close();
    }
  });
});
