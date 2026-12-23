import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startAurora, makeUser, TestBrowser, extractHidden } from './helpers.js';
import { captchaAnswer } from '../src/captcha/captcha.js';

const email = 'login-captcha@example.test';
const password = 'Passw0rd!2026';

describe('主站登录：自适应滑块验证码、限流与文档', () => {
  let app;

  before(async () => {
    app = await startAurora({ loginCaptchaAfter: 2 });
    await makeUser(app.store, { email, password, name: '登录验证码用户' });
  });
  after(async () => {
    await app.close();
  });

  test('连续失败后登录页出现验证码，验证通过后才能登录（一次性消费）', async () => {
    const browser = new TestBrowser(app.base);
    for (let i = 0; i < 2; i += 1) {
      const res = await browser.loginThroughForm({ email, password: 'wrong-password', continuePath: '/account' });
      assert.equal(res.status, 200);
      assert.ok((await res.text()).includes('邮箱或密码不正确'));
    }
    const { res: pageRes, html } = await browser.page('/login');
    assert.equal(pageRes.status, 200);
    assert.ok(html.includes('data-endpoint="/login/captcha"'), '达到阈值后应显示登录验证码');
    const csrf = extractHidden(html, '_csrf');
    const continueValue = extractHidden(html, 'continue') ?? '/account';

    const missing = await browser.request('/login', { method: 'POST', form: { _csrf: csrf, continue: continueValue, email, password } });
    assert.equal(missing.status, 200);
    assert.ok((await missing.text()).includes('请先完成下方的安全验证'));
    assert.equal(browser.getCookie('aurora_session'), null, '未完成验证码不应建立会话');

    const chRes = await browser.request('/login/captcha/challenge');
    assert.equal(chRes.status, 200);
    const challenge = await chRes.json();
    assert.equal(challenge.mode, 'image');
    assert.equal(challenge.puzzleX, undefined, '登录验证码响应不应包含缺口坐标');
    assert.ok(challenge.holeImage && challenge.pieceImage);
    const x = captchaAnswer(app.store, challenge.id).x;
    const badVerify = await (await browser.request('/login/captcha/verify', { method: 'POST', json: { id: challenge.id, answer: -100 } })).json();
    assert.equal(badVerify.ok, false);
    const goodVerify = await (await browser.request('/login/captcha/verify', { method: 'POST', json: { id: challenge.id, answer: x } })).json();
    assert.equal(goodVerify.ok, true);
    assert.equal(goodVerify.targetX, x);

    const login = await browser.request('/login', {
      method: 'POST',
      form: { _csrf: csrf, continue: continueValue, email, password, captcha_id: challenge.id, captcha_answer: String(x) },
    });
    assert.equal(login.status, 303);
    assert.equal(login.headers.get('location'), '/account');
    assert.ok(browser.getCookie('aurora_session'));

    const fresh = new TestBrowser(app.base);
    const freshPage = await fresh.page('/login');
    assert.equal(freshPage.res.status, 200);
    assert.ok(!freshPage.html.includes('data-endpoint="/login/captcha"'), '成功登录清零失败计数后不再显示验证码');

    const replay = await (await browser.request('/login/captcha/verify', { method: 'POST', json: { id: challenge.id, answer: x } })).json();
    assert.equal(replay.ok, false, '已消费的挑战不能重放');
  });

  test('开发者文档包含验证码接入章节', async () => {
    const browser = new TestBrowser(app.base);
    await browser.loginThroughForm({ email, password, continuePath: '/docs' });
    const { res, html } = await browser.page('/docs');
    assert.equal(res.status, 200);
    assert.ok(html.includes('id="captcha"'));
    assert.ok(html.includes('验证码服务（5 种题型）'));
    assert.ok(html.includes('href="/captcha-api"'), '文档应链接到开放 API 文档');
    assert.ok(html.includes('/captcha/challenge') && html.includes('/captcha/verify'));
    assert.ok(html.includes('mode=image'));
    assert.ok(html.includes('purpose'));
  });

  test('敏感表单限流：找回密码 60 秒内超过上限返回 429', async () => {
    const browser = new TestBrowser(app.base);
    let limited = false;
    for (let i = 0; i < 45; i += 1) {
      const res = await browser.request('/forgot-password');
      if (res.status === 429) { limited = true; await res.arrayBuffer().catch(() => {}); break; }
      await res.arrayBuffer().catch(() => {});
    }
    assert.ok(limited, '超过 40 次/分钟应返回 429');
  });
});
