import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startAurora, TestBrowser, extractHidden } from './helpers.js';
import { captchaAnswer } from '../src/captcha/captcha.js';

describe('注册验证码（防批量注册）', () => {
  let app;

  before(async () => { app = await startAurora(); });
  after(async () => { await app.close(); });

  async function register(browser, fields) {
    const { html } = await browser.page('/register');
    return browser.request('/register', {
      method: 'POST',
      form: { _csrf: extractHidden(html, '_csrf'), continue: '/account', name: '注册用户', email: 'reg-' + Date.now() + Math.random().toString(16).slice(2, 6) + '@example.test', password: 'RegUser#2026', password2: 'RegUser#2026', ...fields },
    });
  }

  test('注册页展示安全验证组件', async () => {
    const browser = new TestBrowser(app.base);
    const { res, html } = await browser.page('/register');
    assert.equal(res.status, 200);
    assert.ok(html.includes('data-captcha="1"'), '应包含验证码组件');
    assert.ok(html.includes('data-endpoint="/login/captcha"'));
    assert.ok(html.includes('name="captcha_id"') && html.includes('name="captcha_answer"'));
  });

  test('未完成验证码或答案错误 → 不创建用户', async () => {
    const browser = new TestBrowser(app.base);
    const before = app.store.collection('users').length;
    const missing = await register(browser, {});
    assert.equal(missing.status, 200, '缺少验证码应返回页面错误');
    assert.ok((await missing.text()).includes('请先完成下方的安全验证'));
    assert.equal(app.store.collection('users').length, before);

    const challenge = await (await browser.request('/login/captcha/challenge')).json();
    const wrong = await register(browser, { captcha_id: challenge.id, captcha_answer: String(captchaAnswer(app.store, challenge.id).x + 60) });
    assert.equal(wrong.status, 200);
    assert.equal(app.store.collection('users').length, before);
  });

  test('完成验证码后注册成功，挑战一次性使用', async () => {
    const browser = new TestBrowser(app.base);
    const challenge = await (await browser.request('/login/captcha/challenge')).json();
    const answer = captchaAnswer(app.store, challenge.id).x;
    const before = app.store.collection('users').length;
    const ok = await register(browser, { captcha_id: challenge.id, captcha_answer: String(answer) });
    assert.equal(ok.status, 303);
    assert.equal(ok.headers.get('location'), '/account');
    assert.equal(app.store.collection('users').length, before + 1);
    // 同一挑战重放（换一个未登录的浏览器）→ 失败
    const replayBrowser = new TestBrowser(app.base);
    const replay = await register(replayBrowser, { captcha_id: challenge.id, captcha_answer: String(answer) });
    assert.equal(replay.status, 200, '已消费的挑战不能重放');
  });
});
