import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  startAurora,
  makeUser,
  makeClient,
  DEFAULT_REDIRECT_URI,
  DEFAULT_POST_LOGOUT_URI,
  TestBrowser,
  withSession,
  buildAuthorizeUrl,
  exchangeCode,
  refreshTokens,
  issueCodeDirect,
  driveFlow,
  extractHidden,
  extractClientSecret,
  assertSecurityHeaders,
  decodeHtml,
  SESSION_COOKIE,
  CSRF_COOKIE,
  sha256Hex,
} from './helpers.js';
import { findUserByEmail } from '../src/auth/users.js';
import { verifyPassword } from '../src/crypto/password.js';
import { getConsent } from '../src/auth/consents.js';
import { captchaAnswer } from '../src/captcha/captcha.js';

const OWNER_PASSWORD = 'Owner#Pass123';
const SECOND_PASSWORD = 'Second#Pass123';

function uniqueEmail(tag) {
  return tag + '-' + crypto.randomBytes(4).toString('hex') + '@example.test';
}

describe('页面与账户 · 注册 / 登录 / 账户 / 开发者控制台', () => {
  let srv;
  let base;
  let store;
  let config;
  let owner;
  let ownerEmail;
  let second;
  let secondEmail;

  before(async () => {
    srv = await startAurora();
    base = srv.base;
    store = srv.store;
    config = srv.config;
    owner = await makeUser(store, { email: 'owner@example.test', password: OWNER_PASSWORD, name: '所有者' });
    ownerEmail = owner.email;
    second = await makeUser(store, { email: 'second@example.test', password: SECOND_PASSWORD, name: '第二用户' });
    secondEmail = second.email;
  });

  after(async () => {
    await srv.close();
  });

  /* ---------------- 辅助函数 ---------------- */

  function browserFor(user) {
    const browser = new TestBrowser(base);
    withSession(browser, store, user);
    return browser;
  }

  function authUrlFor(clientId, options = {}) {
    return buildAuthorizeUrl(base, {
      response_type: 'code',
      client_id: clientId,
      redirect_uri: options.redirectUri ?? DEFAULT_REDIRECT_URI,
      scope: options.scope ?? 'openid email',
      state: options.state ?? 'st-' + crypto.randomBytes(3).toString('hex'),
    });
  }

  async function registerThroughForm(browser, fields = {}) {
    const { res: pageRes, html } = await browser.page('/register');
    assert.equal(pageRes.status, 200, '注册页应返回 200');
    const csrf = extractHidden(html, '_csrf');
    const cont = extractHidden(html, 'continue') ?? '';
    // 注册需要先完成安全验证（系统验证器）
    const challenge = await (await browser.request('/login/captcha/challenge')).json();
    const answer = captchaAnswer(store, challenge.id).x;
    const form = {
      _csrf: csrf,
      continue: cont,
      name: '新注册用户',
      email: uniqueEmail('reg'),
      password: 'NewUser#2026',
      password2: 'NewUser#2026',
      captcha_id: challenge.id,
      captcha_answer: String(answer),
      ...fields,
    };
    const res = await browser.request('/register', { method: 'POST', form });
    const text = await res.text();
    return { res, status: res.status, location: res.headers.get('location'), text, csrf, cont, form };
  }

  async function createAppThroughForm(browser, overrides = {}) {
    const { html: formHtml } = await browser.page('/apps/new');
    const csrf = extractHidden(formHtml, '_csrf');
    const name = overrides.name ?? '控制台应用-' + crypto.randomBytes(3).toString('hex');
    const redirectUris = overrides.redirectUris ?? DEFAULT_REDIRECT_URI;
    const form = {
      name,
      description: '描述',
      homepageUrl: '',
      redirectUris,
      postLogoutRedirectUris: '',
      ...overrides,
      _csrf: csrf,
    };
    const res = await browser.request('/apps', { method: 'POST', form });
    const text = await res.text();
    const location = res.headers.get('location');
    const id = res.status === 303 && location ? location.split('/').pop() : null;
    return { res, status: res.status, location, text, id, name, redirectUris, csrf };
  }

  async function appDetail(browser, id) {
    const { res, html } = await browser.page('/apps/' + id);
    return { res, html, secret: extractClientSecret(html) };
  }

  function clientCount() {
    return store.collection('clients').length;
  }

  function userCount() {
    return store.collection('users').length;
  }

  /* ================================================================ *
   * 公共页面与静态资源
   * ================================================================ */

  test('GET / 首页 200 含品牌名与安全响应头；/healthz 返回 JSON；未知页面 404', async () => {
    const home = await fetch(base + '/');
    assert.equal(home.status, 200);
    assert.match(home.headers.get('content-type'), /text\/html/);
    assertSecurityHeaders(home);
    assert.ok(home.headers.get('x-request-id'));
    const html = await home.text();
    assert.ok(html.includes('Aurora ID'), '首页应含品牌名');
    assert.ok(html.includes('<!doctype html>'));
    assert.ok(html.includes('/assets/styles.css'));

    const health = await fetch(base + '/healthz');
    assert.equal(health.status, 200);
    assert.match(health.headers.get('content-type'), /application\/json/);
    assert.equal(health.headers.get('cache-control'), 'no-store');
    const healthBody = await health.json();
    assert.equal(healthBody.status, 'ok');
    assert.equal(healthBody.service, 'aurora-id');
    assert.equal(healthBody.issuer, base);
    assert.ok(!Number.isNaN(Date.parse(healthBody.time)));

    const missing = await fetch(base + '/this-page-does-not-exist');
    assert.equal(missing.status, 404);
    assert.match(missing.headers.get('content-type'), /text\/html/);
    assertSecurityHeaders(missing);
    const missingHtml = await missing.text();
    assert.ok(missingHtml.includes('status-shell'));
    assert.ok(missingHtml.includes('404'));
    assert.ok(!missingHtml.includes('stack'));

    // 公共静态资源可访问
    const css = await fetch(base + '/assets/styles.css');
    assert.equal(css.status, 200);
    assert.equal(css.headers.get('content-type'), 'text/css; charset=utf-8');
    const js = await fetch(base + '/assets/app.js');
    assert.equal(js.status, 200);
    assert.equal(js.headers.get('content-type'), 'text/javascript; charset=utf-8');
    const icon = await fetch(base + '/favicon.ico', { redirect: 'manual' });
    assert.equal(icon.status, 302);
    assert.equal(icon.headers.get('location'), '/assets/favicon.svg');
  });

  test('页面模板：所有 script 标签均引用外部文件，无内联事件处理器', async () => {
    const browser = browserFor(owner);
    const app = makeClient(store, owner.id, { name: '模板检查应用', redirectUris: [DEFAULT_REDIRECT_URI] });
    const newBrowser = new TestBrowser(base);
    const samples = [
      { browser: newBrowser, path: '/' },
      { browser: newBrowser, path: '/login' },
      { browser: newBrowser, path: '/register' },
      { browser, path: '/account' },
      { browser, path: '/apps' },
      { browser, path: '/apps/new' },
      { browser, path: '/apps/' + app.client.id },
      { browser, path: '/apps/' + app.client.id + '/edit' },
    ];
    for (const sample of samples) {
      const { res, html } = await sample.browser.page(sample.path);
      assert.equal(res.status, 200, sample.path + ' 应 200');
      const scriptTags = html.match(/<script\b[^>]*>/gi) ?? [];
      for (const tag of scriptTags) {
        assert.match(tag, /\bsrc=/, sample.path + ' 不应包含内联脚本: ' + tag);
      }
      assert.ok(!/\son[a-z]+\s*=\s*["']/i.test(html), sample.path + ' 不应包含内联事件处理器（on*=）');
      // 模板中的动态内容不会直接输出 javascript: 链接
      assert.ok(!/href="javascript:/i.test(html), sample.path + ' 不应有 javascript: 链接');
    }
  });

  /* ================================================================ *
   * 注册
   * ================================================================ */

  test('注册：GET 拿 CSRF → POST 新用户 → 303 到 /account 且已登录；密码以 scrypt 哈希保存', async () => {
    const browser = new TestBrowser(base);
    const email = uniqueEmail('reg-ok');
    const { res: getRes, html: getHtml } = await browser.page('/register');
    assert.equal(getRes.status, 200);
    assertSecurityHeaders(getRes);
    assert.ok(getHtml.includes('name="name"'));
    assert.ok(getHtml.includes('name="email"'));
    assert.ok(getHtml.includes('name="password"'));
    assert.ok(getHtml.includes('name="password2"'));
    assert.ok(getHtml.includes('id="register-email"'));
    const csrf = extractHidden(getHtml, '_csrf');
    assert.ok(csrf && csrf.length >= 16);
    assert.equal(browser.getCookie(CSRF_COOKIE), csrf);
    const cont = extractHidden(getHtml, 'continue');
    assert.equal(cont, '/account', '注册页默认 continue 应为 /account');

    const before = userCount();
    const password = 'RegUser#2026';
    const challenge = await (await browser.request('/login/captcha/challenge')).json();
    const answer = captchaAnswer(store, challenge.id).x;
    const post = await browser.request('/register', {
      method: 'POST',
      form: { _csrf: csrf, continue: cont, name: '注册用户甲', email, password, password2: password, captcha_id: challenge.id, captcha_answer: String(answer) },
    });
    assert.equal(post.status, 303);
    assert.equal(post.headers.get('location'), '/account');
    const setCookies = post.headers.getSetCookie();
    assert.ok(setCookies.some((item) => item.startsWith('aurora_session=')), '注册成功应设置会话 Cookie');
    assert.ok(setCookies.some((item) => item.startsWith('aurora_session=') && item.includes('HttpOnly')));
    assert.ok(browser.getCookie(SESSION_COOKIE));
    await post.arrayBuffer().catch(() => {});

    assert.equal(userCount(), before + 1);
    const user = findUserByEmail(store, email);
    assert.ok(user, '新用户应写入数据库');
    assert.equal(user.name, '注册用户甲');
    assert.equal(user.email, email);
    assert.equal(user.emailVerified, true);
    assert.ok(user.passwordHash.startsWith('scrypt$'), '密码应为 scrypt 哈希');
    assert.notEqual(user.passwordHash, password);
    assert.ok(!user.passwordHash.includes(password), '哈希中不应包含明文密码');
    assert.equal(await verifyPassword(password, user.passwordHash), true);
    assert.equal(await verifyPassword('WrongPassword1', user.passwordHash), false);

    // 审计
    assert.ok(store.findOne('auditLogs', (log) => log.type === 'user.registered' && log.userId === user.id));
    assert.ok(store.findOne('auditLogs', (log) => log.type === 'user.login' && log.userId === user.id));

    // 已登录：账户页 200 并显示邮箱与姓名
    const { res: accountRes, html: accountHtml } = await browser.page('/account');
    assert.equal(accountRes.status, 200);
    assert.match(accountRes.headers.get('content-type'), /text\/html/);
    assert.ok(accountHtml.includes(email), '账户页应显示用户邮箱');
    assert.ok(accountHtml.includes('注册用户甲'), '账户页应显示用户姓名');
    assert.ok(accountHtml.includes('账户中心'));
  });

  test('注册：重复邮箱、弱密码、两次密码不一致、姓名缺失、非法邮箱 → 页面错误且不创建用户', async () => {
    const cases = [
      { label: '重复邮箱', fields: { email: ownerEmail }, expected: '该邮箱已注册' },
      { label: '密码过短', fields: { email: uniqueEmail('weak1'), password: 'a1b2c3', password2: 'a1b2c3' }, expected: '密码至少需要 8 位' },
      { label: '密码缺数字', fields: { email: uniqueEmail('weak2'), password: 'abcdefgh', password2: 'abcdefgh' }, expected: '密码需要同时包含字母和数字' },
      { label: '密码缺字母', fields: { email: uniqueEmail('weak3'), password: '12345678', password2: '12345678' }, expected: '密码需要同时包含字母和数字' },
      { label: '两次密码不一致', fields: { email: uniqueEmail('mismatch'), password: 'ValidPass#123', password2: 'ValidPass#124' }, expected: '两次输入的密码不一致' },
      { label: '姓名缺失', fields: { email: uniqueEmail('noname'), name: '   ' }, expected: '请输入姓名' },
      { label: '非法邮箱', fields: { email: 'not-an-email' }, expected: '请输入有效的邮箱地址' },
    ];
    for (const item of cases) {
      const browser = new TestBrowser(base);
      const before = userCount();
      const result = await registerThroughForm(browser, item.fields);
      assert.equal(result.status, 200, item.label + ' 应返回 200 错误页，实际 ' + result.status);
      assert.match(result.res.headers.get('content-type'), /text\/html/);
      assert.equal(result.location, null, item.label + ' 不应重定向');
      assert.ok(result.text.includes(item.expected), item.label + ' 应显示错误“' + item.expected + '”');
      assert.ok(result.text.includes('id="register-email"'), item.label + ' 应重新展示注册表单');
      assert.equal(result.text.includes('id="login-email"'), false);
      assert.equal(userCount(), before, item.label + ' 不应创建用户');
      assert.equal(browser.getCookie(SESSION_COOKIE), null, item.label + ' 失败时不应设置会话');
    }
    // 确认重复邮箱未影响原用户
    assert.equal(findUserByEmail(store, ownerEmail).id, owner.id);
  });

  test('注册：已登录访问 /register → 302 回 continue', async () => {
    const browser = browserFor(owner);
    const res = await browser.request('/register');
    assert.equal(res.status, 302);
    assert.equal(res.headers.get('location'), '/account');
    await res.arrayBuffer().catch(() => {});

    const withCont = await browser.request('/register?continue=' + encodeURIComponent('/apps'));
    assert.equal(withCont.status, 302);
    assert.equal(withCont.headers.get('location'), '/apps');
  });

  /* ================================================================ *
   * CSRF
   * ================================================================ */

  test('CSRF：POST /login、/register、/logout、/apps、/oauth2/consent 缺少或伪造 token → 403 且无副作用', async () => {
    const targets = [
      { path: '/login', body: 'email=x%40example.test&password=whatever' },
      { path: '/register', body: 'name=x&email=x%40example.test&password=ValidPass1&password2=ValidPass1' },
      { path: '/logout', body: 'next=%2F' },
      { path: '/apps', body: 'name=x&redirectUris=http%3A%2F%2F127.0.0.1%3A4999%2Fcallback' },
      { path: '/oauth2/consent', body: 'request_id=req_x&decision=allow' },
      { path: '/account/consents/aurora-x/revoke', body: 'x=1' },
    ];
    // 1) 完全没有 CSRF Cookie 与字段
    for (const target of targets) {
      const res = await fetch(base + target.path, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: target.body,
      });
      assert.equal(res.status, 403, '无 CSRF 提交 ' + target.path + ' 应 403');
      const text = await res.text();
      assert.ok(!text.includes('AuraSecret'), '响应不应泄露数据');
    }

    // 2) 有合法 CSRF Cookie，但表单字段伪造
    const browser = new TestBrowser(base);
    await browser.request('/');
    const csrfCookie = browser.getCookie(CSRF_COOKIE);
    assert.ok(csrfCookie);
    const userCountBefore = userCount();
    const clientCountBefore = clientCount();
    for (const target of targets) {
      const res = await browser.request(target.path, {
        method: 'POST',
        form: { _csrf: 'forged-csrf-token-value', ...Object.fromEntries(new URLSearchParams(target.body)) },
      });
      assert.equal(res.status, 403, '伪造 CSRF 提交 ' + target.path + ' 应 403');
      const text = await res.text();
      assert.ok(text.includes('csrf_failed') || text.includes('校验失败'), target.path + ' 应提示 CSRF 校验失败');
      assert.equal(browser.getCookie(SESSION_COOKIE), null, target.path + ' 失败时不应登录');
    }
    assert.equal(userCount(), userCountBefore, 'CSRF 失败不应创建用户');
    assert.equal(clientCount(), clientCountBefore, 'CSRF 失败不应创建应用');
  });

  test('CSRF：已登录但缺少或伪造 _csrf 的 POST 被拒且不改变状态', async () => {
    // 1) /logout 缺少 _csrf：会话保持有效
    const browser = browserFor(owner);
    const sessionId = browser.getCookie(SESSION_COOKIE);
    const csrf = await browser.getCsrf('/');
    const logoutNoCsrf = await browser.request('/logout', { method: 'POST', form: { next: '/' } });
    assert.equal(logoutNoCsrf.status, 403);
    assert.ok(store.get('sessions', sessionId), '缺少 CSRF 的登出不应销毁会话');
    const logoutWrong = await browser.request('/logout', { method: 'POST', form: { _csrf: 'wrong-token', next: '/' } });
    assert.equal(logoutWrong.status, 403);
    assert.ok(store.get('sessions', sessionId));
    assert.ok(browser.getCookie(SESSION_COOKIE), '会话 Cookie 不应被清除');

    // 2) /apps 未带 _csrf 或有 session 但无 token：不创建应用
    const clientCountBefore = clientCount();
    const appsNoCsrf = await browser.request('/apps', {
      method: 'POST',
      form: { name: '不应创建', redirectUris: DEFAULT_REDIRECT_URI },
    });
    assert.equal(appsNoCsrf.status, 403);
    const appsWrongCsrf = await browser.request('/apps', {
      method: 'POST',
      form: { _csrf: 'wrong-token', name: '不应创建', redirectUris: DEFAULT_REDIRECT_URI },
    });
    assert.equal(appsWrongCsrf.status, 403);
    assert.equal(clientCount(), clientCountBefore, 'CSRF 失败不应创建应用');

    // 3) 另一个没有 CSRF Cookie 的已登录会话提交 /apps（缺少 Cookie 与字段）→ 403
    const bare = new TestBrowser(base);
    bare.setCookie(bare.baseOrigin, SESSION_COOKIE, sessionId);
    const barePost = await bare.request('/apps', { method: 'POST', form: { name: '不应创建', redirectUris: DEFAULT_REDIRECT_URI } });
    assert.equal(barePost.status, 403);
    assert.equal(clientCount(), clientCountBefore);

    // 4) 合法 CSRF 仍可创建（证明前面失败仅因 CSRF）
    const created = await createAppThroughForm(browser, { name: '合法创建应用' });
    assert.equal(created.status, 303);
    assert.equal(clientCount(), clientCountBefore + 1);
    assert.equal(typeof csrf, 'string');
  });

  /* ================================================================ *
   * 登录
   * ================================================================ */

  test('登录：错误密码 → 200 页面含错误且不设置会话；正确密码 → 303 到 continue', async () => {
    const browser = new TestBrowser(base);
    const { res: pageRes, html } = await browser.page('/login');
    assert.equal(pageRes.status, 200);
    assert.ok(html.includes('id="login-email"'));
    assertSecurityHeaders(pageRes);
    const csrf = extractHidden(html, '_csrf');
    const cont = extractHidden(html, 'continue');
    assert.equal(cont, '/account');
    const sessionsBefore = store.collection('sessions').length;

    // 错误密码
    const wrong = await browser.request('/login', {
      method: 'POST',
      form: { _csrf: csrf, continue: cont, email: ownerEmail, password: 'WrongPassword#1' },
    });
    assert.equal(wrong.status, 200, '错误密码应重新渲染登录页');
    assert.match(wrong.headers.get('content-type'), /text\/html/);
    const wrongSetCookies = wrong.headers.getSetCookie();
    assert.ok(!wrongSetCookies.some((item) => item.startsWith('aurora_session=')), '登录失败不应设置会话 Cookie');
    assert.equal(browser.getCookie(SESSION_COOKIE), null);
    const wrongHtml = await wrong.text();
    assert.ok(wrongHtml.includes('邮箱或密码不正确'), '应显示登录错误提示');
    assert.ok(wrongHtml.includes('id="login-email"'));
    assert.ok(wrongHtml.includes(ownerEmail), '应回填邮箱');
    assert.equal(store.collection('sessions').length, sessionsBefore, '登录失败不应创建会话');
    assert.ok(store.findOne('auditLogs', (log) => log.type === 'user.login_failed' && log.detail === ownerEmail), '登录失败应写审计');

    // 正确密码（复用同一页面上的 CSRF）
    const good = await browser.request('/login', {
      method: 'POST',
      form: { _csrf: csrf, continue: cont, email: ownerEmail, password: OWNER_PASSWORD },
    });
    assert.equal(good.status, 303);
    assert.equal(good.headers.get('location'), '/account');
    await good.arrayBuffer().catch(() => {});
    const setCookies = good.headers.getSetCookie();
    assert.ok(setCookies.some((item) => item.startsWith('aurora_session=') && item.includes('HttpOnly') && item.includes('SameSite=Lax') && item.includes('Path=/')));
    const sessionId = browser.getCookie(SESSION_COOKIE);
    assert.ok(sessionId);
    const session = store.get('sessions', sessionId);
    assert.ok(session);
    assert.equal(session.userId, owner.id);
    assert.ok(store.findOne('auditLogs', (log) => log.type === 'user.login' && log.userId === owner.id));

    // 登录后 /account 可访问
    const { res: accountRes, html: accountHtml } = await browser.page('/account');
    assert.equal(accountRes.status, 200);
    assert.ok(accountHtml.includes(ownerEmail));
  });

  test('登录：成功登录换发新会话 ID，旧会话失效（会话固定防护）', async () => {
    const browser = browserFor(owner);
    const oldSessionId = browser.getCookie(SESSION_COOKIE);
    assert.ok(oldSessionId && store.get('sessions', oldSessionId), '应预置一条旧会话');
    const csrf = await browser.getCsrf('/');

    const res = await browser.request('/login', {
      method: 'POST',
      form: { _csrf: csrf, continue: '/account', email: ownerEmail, password: OWNER_PASSWORD },
    });
    assert.equal(res.status, 303);
    assert.equal(res.headers.get('location'), '/account');
    await res.arrayBuffer().catch(() => {});

    const newSessionId = browser.getCookie(SESSION_COOKIE);
    assert.ok(newSessionId, '应设置新会话 Cookie');
    assert.notEqual(newSessionId, oldSessionId, '登录成功必须换发新的会话 ID');
    assert.equal(store.get('sessions', oldSessionId), null, '旧会话必须被销毁');
    const record = store.get('sessions', newSessionId);
    assert.ok(record);
    assert.equal(record.userId, owner.id);

    // 再用旧会话 ID 请求（伪造 Cookie）→ 视为未登录
    const stale = new TestBrowser(base);
    stale.setCookie(stale.baseOrigin, SESSION_COOKIE, oldSessionId);
    const staleAccount = await stale.request('/account');
    assert.equal(staleAccount.status, 302);
    assert.ok(staleAccount.headers.get('location').startsWith('/login?continue='), '旧会话应已失效');
  });

  test('登录：continue 开放重定向防护（外站 / 协议相对 / 反斜杠 / 控制字符 → /account）', async () => {
    const malicious = [
      'https://evil.example/steal',
      'http://evil.example/steal',
      '//evil.example/steal',
      '/\\evil.example/steal',
      'javascript:alert(1)',
      'data:text/html,<script>alert(1)</script>',
      '/account\r\nLocation: https://evil.example',
      ' /account',
    ];
    for (const cont of malicious) {
      const browser = new TestBrowser(base);
      const { html } = await browser.page('/login');
      const csrf = extractHidden(html, '_csrf');
      const res = await browser.request('/login', {
        method: 'POST',
        form: { _csrf: csrf, continue: cont, email: ownerEmail, password: OWNER_PASSWORD },
      });
      assert.equal(res.status, 303, 'continue=' + JSON.stringify(cont) + ' 应完成登录');
      const location = res.headers.get('location');
      assert.equal(location, '/account', 'continue=' + JSON.stringify(cont) + ' 不应跳转到 ' + location);
      assert.ok(!location.includes('evil.example'));
      await res.arrayBuffer().catch(() => {});

      // GET /login 上的 continue 同样被净化
      const page = await browser.page('/login?continue=' + encodeURIComponent(cont));
      assert.equal(page.res.status, 302, '已登录后 GET /login 应重定向');
      assert.equal(page.res.headers.get('location'), '/account');
    }

    // 未登录时 GET /login?continue=<恶意值> 的隐藏字段应已回退为 /account
    const anon = new TestBrowser(base);
    const anonPage = await anon.page('/login?continue=' + encodeURIComponent('https://evil.example/x'));
    assert.equal(anonPage.res.status, 200);
    assert.equal(extractHidden(anonPage.html, 'continue'), '/account');
  });

  test('登录：continue 为站内路径时保留查询串（/oauth2/auth?... 原样透传）', async () => {
    const cont = '/oauth2/auth?response_type=code&client_id=aurora-demo&scope=openid%20email&state=st-keep&nonce=n-keep';
    const browser = new TestBrowser(base);
    const { res: pageRes, html } = await browser.page('/login?continue=' + encodeURIComponent(cont));
    assert.equal(pageRes.status, 200);
    const hiddenCont = extractHidden(html, 'continue');
    assert.equal(hiddenCont, cont, '登录页隐藏字段应原样保留 continue 查询串（& 已按 HTML 转义再还原）');
    const csrf = extractHidden(html, '_csrf');
    const res = await browser.request('/login', {
      method: 'POST',
      form: { _csrf: csrf, continue: hiddenCont, email: ownerEmail, password: OWNER_PASSWORD },
    });
    assert.equal(res.status, 303);
    assert.equal(res.headers.get('location'), cont, '登录成功应 303 回原 continue（含完整查询串）');
    await res.arrayBuffer().catch(() => {});

    // 注册页的 continue 同样透传
    const regBrowser = new TestBrowser(base);
    const { html: regHtml } = await regBrowser.page('/register?continue=' + encodeURIComponent(cont));
    assert.equal(extractHidden(regHtml, 'continue'), cont);
    assert.equal(extractHidden(regHtml, '_csrf').length >= 16, true);
  });

  test('登录：已登录访问 /login → 302 回 continue；login_hint 回填邮箱', async () => {
    const browser = browserFor(owner);
    const plain = await browser.request('/login');
    assert.equal(plain.status, 302);
    assert.equal(plain.headers.get('location'), '/account');
    await plain.arrayBuffer().catch(() => {});

    const toApps = await browser.request('/login?continue=' + encodeURIComponent('/apps?tab=mine'));
    assert.equal(toApps.status, 302);
    assert.equal(toApps.headers.get('location'), '/apps?tab=mine');
    await toApps.arrayBuffer().catch(() => {});

    const anon = new TestBrowser(base);
    const { res, html } = await anon.page('/login?login_hint=' + encodeURIComponent(ownerEmail));
    assert.equal(res.status, 200);
    assert.ok(html.includes('value="' + ownerEmail + '"'), 'login_hint 应回填到邮箱输入框');
  });

  /* ================================================================ *
   * 账户页
   * ================================================================ */

  test('账户页：未登录访问受保护页面 → 302 到 /login?continue=...', async () => {
    const browser = new TestBrowser(base);
    const cases = [
      ['/account', '/login?continue=%2Faccount'],
      ['/apps', '/login?continue=%2Fapps'],
      ['/apps/new', '/login?continue=%2Fapps%2Fnew'],
    ];
    for (const [path, expected] of cases) {
      const res = await browser.request(path);
      assert.equal(res.status, 302, path + ' 未登录应 302');
      assert.equal(res.headers.get('location'), expected, path + ' 的登录跳转不正确');
      assert.equal(browser.getCookie(SESSION_COOKIE), null);
    }
  });

  test('账户页：已登录 200，显示邮箱、姓名、已授权应用与最近活动', async () => {
    const app = makeClient(store, owner.id, { name: '账户页展示应用-' + crypto.randomBytes(2).toString('hex') });
    const browser = browserFor(owner);
    // 先登录一次写入审计，并授权该应用
    const csrf = await browser.getCsrf('/');
    const login = await browser.request('/login', {
      method: 'POST',
      form: { _csrf: csrf, continue: '/account', email: ownerEmail, password: OWNER_PASSWORD },
    });
    assert.equal(login.status, 303);
    await login.arrayBuffer().catch(() => {});

    const flow = await driveFlow(browser, authUrlFor(app.client.clientId, { scope: 'openid email', state: 'st-account' }), { approve: true });
    assert.equal(flow.external, true);

    const { res, html } = await browser.page('/account');
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type'), /text\/html/);
    assertSecurityHeaders(res);
    assert.ok(html.includes(ownerEmail), '应显示邮箱');
    assert.ok(html.includes(owner.name), '应显示姓名');
    assert.ok(html.includes('账户中心'));
    assert.ok(html.includes(app.client.name), '应显示已授权应用名称');
    assert.ok(html.includes('/account/consents/' + app.client.clientId + '/revoke'), '应包含撤销授权表单');
    assert.ok(html.includes('最近活动'));
    assert.ok(html.includes('登录成功'), '最近活动应显示登录审计');
    assert.ok(html.includes('授权应用'), '最近活动应显示授权审计');
  });

  /* ================================================================ *
   * 开发者控制台
   * ================================================================ */

  test('控制台：创建应用 → 303 到 /apps/:id；详情页一次性显示 clientSecret，再次刷新不再显示；库中只存哈希', async () => {
    const browser = browserFor(owner);
    const appName = '控制台应用-' + crypto.randomBytes(3).toString('hex');
    const redirect1 = DEFAULT_REDIRECT_URI;
    const redirect2 = 'http://127.0.0.1:4999/callback2';
    const { res: formRes, html: formHtml } = await browser.page('/apps/new');
    assert.equal(formRes.status, 200);
    assert.ok(formHtml.includes('name="name"'));
    assert.ok(formHtml.includes('name="redirectUris"'));
    assert.ok(formHtml.includes('name="postLogoutRedirectUris"'));
    const csrf = extractHidden(formHtml, '_csrf');
    assert.ok(csrf);

    const before = clientCount();
    const post = await browser.request('/apps', {
      method: 'POST',
      form: {
        _csrf: csrf,
        name: appName,
        description: '由控制台创建的应用',
        homepageUrl: 'https://app.example.test/',
        redirectUris: redirect1 + '\n' + redirect2,
        postLogoutRedirectUris: DEFAULT_POST_LOGOUT_URI,
      },
    });
    assert.equal(post.status, 303, '创建成功应 303');
    const location = post.headers.get('location');
    assert.match(location, /^\/apps\/[0-9a-f-]+$/);
    const id = location.split('/').pop();
    await post.arrayBuffer().catch(() => {});
    assert.equal(clientCount(), before + 1);

    const client = store.get('clients', id);
    assert.ok(client, '新应用应写入 store');
    assert.equal(client.name, appName);
    assert.equal(client.description, '由控制台创建的应用');
    assert.equal(client.homepageUrl, 'https://app.example.test/');
    assert.deepEqual(client.redirectUris, [redirect1, redirect2]);
    assert.deepEqual(client.postLogoutRedirectUris, [DEFAULT_POST_LOGOUT_URI]);
    assert.equal(client.ownerUserId, owner.id);
    assert.equal(client.isPublic, false);
    assert.equal(client.disabled, false);
    assert.match(client.clientId, /^aurora-/);

    // 第一次 GET 详情页：一次性展示 secret
    const first = await appDetail(browser, id);
    assert.equal(first.res.status, 200);
    assertSecurityHeaders(first.res);
    assert.ok(first.res.headers.get('content-type').includes('text/html'));
    const secret = first.secret;
    assert.ok(secret, '首次详情页应显示 clientSecret');
    assert.match(secret, /^aurora_secret_[A-Za-z0-9_-]+$/);
    assert.ok(first.html.includes(secret), '页面应包含 secret 值');
    assert.ok(first.html.includes('id="client-secret"'));
    assert.ok(first.html.includes(client.clientId), '页面应显示 clientId');
    assert.ok(first.html.includes(appName));
    assert.ok(first.html.includes('应用已创建'), '应显示创建成功提示');
    assert.ok(first.html.includes(redirect1) && first.html.includes(redirect2));

    // 数据库中只存 secret 的 sha256 哈希
    assert.equal(client.clientSecretHash, sha256Hex(secret));
    assert.notEqual(client.clientSecretHash, secret);
    assert.equal(JSON.stringify(client).includes(secret), false, '库中不应出现明文 secret');
    assert.equal(JSON.stringify(store.data).includes(secret), false, '整个库中不应出现明文 secret');

    // 第二次 GET 详情页：不再显示 secret（一次性）
    const second = await appDetail(browser, id);
    assert.equal(second.res.status, 200);
    assert.equal(second.secret, null, '再次刷新不应再显示 clientSecret');
    assert.equal(second.html.includes(secret), false, '页面不应再包含 secret 值');
    assert.equal(second.html.includes('id="client-secret"'), false);
    assert.ok(second.html.includes(client.clientId), '仍应显示 clientId');

    // 审计与列表
    assert.ok(store.findOne('auditLogs', (log) => log.type === 'client.created' && log.clientId === client.clientId && log.userId === owner.id && log.detail === appName));
    const { html: listHtml } = await browser.page('/apps');
    assert.ok(listHtml.includes(appName), '应用列表应展示新应用');
    assert.ok(listHtml.includes('/apps/' + id), '应用列表应包含详情链接');
    assert.equal(listHtml.includes(secret), false, '列表页不应泄露 secret');
  });

  test('控制台：创建应用表单校验失败 → 400 且不创建', async () => {
    const browser = browserFor(owner);
    const longName = 'x'.repeat(101);
    const cases = [
      { label: '无回调地址', fields: { redirectUris: '' }, expected: '至少需要一个授权回调地址' },
      { label: '回调地址为 javascript:', fields: { redirectUris: 'javascript:alert(1)' }, expected: '回调地址不合法' },
      { label: '回调地址带 # 片段', fields: { redirectUris: 'http://127.0.0.1:4999/callback#frag' }, expected: '回调地址不合法' },
      { label: '回调地址非绝对地址', fields: { redirectUris: '/callback' }, expected: '回调地址不合法' },
      { label: '名称超长', fields: { name: longName }, expected: '应用名称不能超过 100 个字符' },
      { label: '名称为空', fields: { name: '   ' }, expected: '请输入应用名称' },
      { label: '主页地址非法', fields: { homepageUrl: 'ftp://example.test' }, expected: '主页地址必须是 http(s) 地址' },
      { label: '退出跳转地址非法', fields: { postLogoutRedirectUris: 'not-a-url' }, expected: '退出后跳转地址不合法' },
      { label: '回调地址超过 10 个', fields: { redirectUris: Array.from({ length: 11 }, (_, i) => 'http://127.0.0.1:4999/cb' + i).join('\n') }, expected: '回调地址最多 10 个' },
    ];
    const before = clientCount();
    for (const item of cases) {
      const result = await createAppThroughForm(browser, item.fields);
      assert.equal(result.status, 400, item.label + ' 应返回 400，实际 ' + result.status);
      assert.match(result.res.headers.get('content-type') ?? '', /text\/html/);
      assert.equal(result.location, null, item.label + ' 不应重定向');
      assert.ok(result.text.includes(item.expected), item.label + ' 应显示“' + item.expected + '”');
      assert.ok(result.text.includes('id="app-name"'), item.label + ' 应回显创建表单');
      assert.equal(clientCount(), before, item.label + ' 不应创建应用');
    }
  });

  test('控制台：编辑应用 → 详情页与 store 更新；非法编辑 → 400 且不改变数据', async () => {
    const browser = browserFor(owner);
    const created = await createAppThroughForm(browser, { name: '编辑前应用', redirectUris: 'http://127.0.0.1:4999/before' });
    assert.equal(created.status, 303);
    const id = created.id;
    const original = store.get('clients', id);
    const originalClientId = original.clientId;
    const originalHash = original.clientSecretHash;

    // 编辑页回填
    const { res: editPage, html: editHtml } = await browser.page('/apps/' + id + '/edit');
    assert.equal(editPage.status, 200);
    assert.ok(editHtml.includes('编辑前应用'));
    assert.ok(editHtml.includes('http://127.0.0.1:4999/before'));
    assert.ok(editHtml.includes(originalClientId));
    assert.ok(editHtml.includes('id="app-name"'));
    const csrf = extractHidden(editHtml, '_csrf');

    const newName = '编辑后应用-' + crypto.randomBytes(2).toString('hex');
    const newRedirect = 'http://127.0.0.1:4999/after';
    const post = await browser.request('/apps/' + id, {
      method: 'POST',
      form: {
        _csrf: csrf,
        name: newName,
        description: '更新后的描述',
        homepageUrl: 'https://after.example.test',
        redirectUris: newRedirect,
        postLogoutRedirectUris: DEFAULT_POST_LOGOUT_URI,
      },
    });
    assert.equal(post.status, 303);
    assert.equal(post.headers.get('location'), '/apps/' + id);
    await post.arrayBuffer().catch(() => {});

    const updated = store.get('clients', id);
    assert.equal(updated.name, newName);
    assert.equal(updated.description, '更新后的描述');
    assert.equal(updated.homepageUrl, 'https://after.example.test');
    assert.deepEqual(updated.redirectUris, [newRedirect]);
    assert.deepEqual(updated.postLogoutRedirectUris, [DEFAULT_POST_LOGOUT_URI]);
    assert.equal(updated.clientId, originalClientId, 'clientId 不应改变');
    assert.equal(updated.clientSecretHash, originalHash, '编辑不应改变 secret');
    assert.ok(updated.updatedAt);

    const detail = await appDetail(browser, id);
    assert.ok(detail.html.includes(newName));
    assert.ok(detail.html.includes(newRedirect));
    assert.equal(detail.html.includes('http://127.0.0.1:4999/before'), false, '旧回调地址不应再显示');
    assert.equal(detail.html.includes(created.secret), false, '编辑后不应显示 secret');
    assert.ok(store.findOne('auditLogs', (log) => log.type === 'client.updated' && log.clientId === originalClientId && log.detail === newName));

    // 非法编辑 → 400，store 不变
    const bad = await browser.request('/apps/' + id, {
      method: 'POST',
      form: { _csrf: csrf, name: '非法编辑', redirectUris: 'javascript:alert(1)', description: '', homepageUrl: '', postLogoutRedirectUris: '' },
    });
    assert.equal(bad.status, 400);
    const badHtml = await bad.text();
    assert.ok(badHtml.includes('回调地址不合法'));
    assert.equal(store.get('clients', id).name, newName, '校验失败不应修改 store');
    assert.deepEqual(store.get('clients', id).redirectUris, [newRedirect]);
  });

  test('控制台：重置密钥 → 新 secret 仅显示一次，旧 secret 认证失败、新 secret 成功', async () => {
    const browser = browserFor(owner);
    const created = await createAppThroughForm(browser, { name: '重置密钥应用', redirectUris: DEFAULT_REDIRECT_URI });
    assert.equal(created.status, 303);
    const id = created.id;
    const client = store.get('clients', id);
    // 读取首次创建的 secret，随后会被替换
    const firstDetail = await appDetail(browser, id);
    const oldSecret = firstDetail.secret;
    assert.ok(oldSecret);
    const oldHash = client.clientSecretHash;
    assert.equal(oldHash, sha256Hex(oldSecret));

    // 详情页里有重置密钥表单（带 _csrf）
    assert.ok(firstDetail.html.includes('action="/apps/' + id + '/secret"'));
    const csrf = extractHidden(firstDetail.html, '_csrf');
    assert.ok(csrf);

    const reset = await browser.request('/apps/' + id + '/secret', { method: 'POST', form: { _csrf: csrf } });
    assert.equal(reset.status, 303);
    assert.equal(reset.headers.get('location'), '/apps/' + id);
    await reset.arrayBuffer().catch(() => {});

    // 跟随 GET → 显示新 secret（仅一次）
    const afterReset = await appDetail(browser, id);
    assert.equal(afterReset.res.status, 200);
    const newSecret = afterReset.secret;
    assert.ok(newSecret, '重置后应显示新 secret');
    assert.match(newSecret, /^aurora_secret_[A-Za-z0-9_-]+$/);
    assert.notEqual(newSecret, oldSecret, '新 secret 应与旧的不同');
    assert.ok(afterReset.html.includes('客户端密钥已重置'), '应显示重置提示');
    const again = await appDetail(browser, id);
    assert.equal(again.secret, null, '新 secret 仅显示一次');
    assert.equal(again.html.includes(newSecret), false);

    // store 只存新哈希
    const updated = store.get('clients', id);
    assert.equal(updated.clientSecretHash, sha256Hex(newSecret));
    assert.notEqual(updated.clientSecretHash, oldHash);
    assert.equal(updated.clientId, client.clientId, '重置密钥不应改变 clientId');
    assert.equal(JSON.stringify(updated).includes(newSecret), false);
    assert.ok(store.findOne('auditLogs', (log) => log.type === 'client.secret_reset' && log.clientId === client.clientId && log.userId === owner.id));

    // 令牌端点验证：旧 secret 认证失败（401 invalid_client），新 secret 可换取令牌
    const direct = await issueCodeDirect(store, config, updated, owner, { redirectUri: DEFAULT_REDIRECT_URI, scopes: ['openid'] });
    const oldAttempt = await exchangeCode(base, {
      code: direct.code,
      redirectUri: DEFAULT_REDIRECT_URI,
      clientId: updated.clientId,
      clientSecret: oldSecret,
    });
    assert.equal(oldAttempt.status, 401, '旧 secret 应认证失败: ' + oldAttempt.text);
    assert.equal(oldAttempt.json.error, 'invalid_client');

    const newAttempt = await exchangeCode(base, {
      code: direct.code,
      redirectUri: DEFAULT_REDIRECT_URI,
      clientId: updated.clientId,
      clientSecret: newSecret,
    });
    assert.equal(newAttempt.status, 200, '新 secret 应认证成功: ' + newAttempt.text);
    assert.equal(newAttempt.json.token_type, 'Bearer');
    assert.equal(typeof newAttempt.json.access_token, 'string');
  });

  test('控制台：删除应用 → 清理 consent / 授权码 / 刷新令牌，授权端点报错，列表不再展示', async () => {
    const browser = browserFor(owner);
    const created = await createAppThroughForm(browser, {
      name: '待删除应用-' + crypto.randomBytes(2).toString('hex'),
      redirectUris: DEFAULT_REDIRECT_URI,
      postLogoutRedirectUris: DEFAULT_POST_LOGOUT_URI,
    });
    assert.equal(created.status, 303);
    const id = created.id;
    const client = store.get('clients', id);
    const secret = (await appDetail(browser, id)).secret;
    assert.ok(secret);

    // 建立 consent + refresh token（同时产生授权码记录与审计）
    const flow = await driveFlow(browser, authUrlFor(client.clientId, { scope: 'openid email offline_access', state: 'st-del' }), { approve: true });
    assert.equal(flow.external, true);
    assert.ok(flow.params.code);
    const tokenRes = await exchangeCode(base, {
      code: flow.params.code,
      redirectUri: DEFAULT_REDIRECT_URI,
      clientId: client.clientId,
      clientSecret: secret,
    });
    assert.equal(tokenRes.status, 200, tokenRes.text);
    const refreshToken = tokenRes.json.refresh_token;
    assert.ok(refreshToken);
    assert.ok(getConsent(store, owner.id, client.clientId));
    assert.ok(store.find('refreshTokens', (item) => item.clientId === client.clientId).length > 0);
    assert.ok(store.find('authCodes', (item) => item.clientId === client.clientId).length > 0);

    // 删除
    const detail = await appDetail(browser, id);
    const csrf = extractHidden(detail.html, '_csrf');
    const del = await browser.request('/apps/' + id + '/delete', { method: 'POST', form: { _csrf: csrf } });
    assert.equal(del.status, 303);
    assert.equal(del.headers.get('location'), '/apps');
    await del.arrayBuffer().catch(() => {});

    assert.equal(store.get('clients', id), null, '应用应被删除');
    assert.equal(getConsent(store, owner.id, client.clientId), null, '对应 consent 应被删除');
    assert.equal(store.find('authCodes', (item) => item.clientId === client.clientId).length, 0, '未使用的授权码应被清理');
    assert.equal(
      store.find('refreshTokens', (item) => item.clientId === client.clientId && !item.revokedAt).length,
      0,
      '该应用的 refresh token 应全部撤销',
    );
    assert.ok(store.find('refreshTokens', (item) => item.clientId === client.clientId).every((item) => item.revokedAt));
    // 客户端已被删除：刷新请求在客户端认证阶段就被拒绝（401 invalid_client）
    const refreshAfter = await refreshTokens(base, { refreshToken, clientId: client.clientId, clientSecret: secret });
    assert.equal(refreshAfter.status, 401, '删除应用后刷新请求应被拒绝: ' + refreshAfter.text);
    assert.equal(refreshAfter.json.error, 'invalid_client');
    assert.ok(store.findOne('auditLogs', (log) => log.type === 'client.deleted' && log.clientId === client.clientId && log.userId === owner.id));

    // 授权端点报错（client 不存在）→ 400 HTML，无 Location
    const authRes = await fetch(authUrlFor(client.clientId, { scope: 'openid', state: 'st-after-del' }), { redirect: 'manual' });
    const authText = await authRes.text();
    assert.equal(authRes.status, 400);
    assert.match(authRes.headers.get('content-type') ?? '', /text\/html/);
    assert.equal(authRes.headers.get('location'), null, '应用删除后不得重定向');
    assert.ok(authText.includes('无效的授权请求'));

    // 列表不再展示；详情页 404
    const { html: listHtml } = await browser.page('/apps');
    assert.equal(listHtml.includes(created.name), false, '删除后应用列表不应再展示');
    const detailAfter = await browser.request('/apps/' + id);
    assert.equal(detailAfter.status, 404);
  });

  test('控制台：访问他人应用（查看/编辑/重置/删除）→ 404；不存在的应用 → 404', async () => {
    const victim = makeClient(store, owner.id, { name: '受害者应用-' + crypto.randomBytes(2).toString('hex'), redirectUris: [DEFAULT_REDIRECT_URI] });
    const victimId = victim.client.id;
    const victimHash = victim.client.clientSecretHash;
    const victimName = victim.client.name;

    const secondBrowser = browserFor(second);
    const secondCsrf = await secondBrowser.getCsrf('/');
    assert.ok(secondCsrf);

    // GET 详情 / 编辑
    for (const path of ['/apps/' + victimId, '/apps/' + victimId + '/edit']) {
      const res = await secondBrowser.request(path);
      const text = await res.text();
      assert.equal(res.status, 404, path + ' 应返回 404');
      assert.match(res.headers.get('content-type') ?? '', /text\/html/);
      assert.ok(text.includes('404'));
      assert.ok(text.includes('status-shell'));
      assert.ok(!text.includes(victim.client.clientId), '不应泄露他人应用信息');
      assert.ok(!text.includes(victimName));
    }

    // POST 编辑
    const edit = await secondBrowser.request('/apps/' + victimId, {
      method: 'POST',
      form: { _csrf: secondCsrf, name: '被篡改', redirectUris: DEFAULT_REDIRECT_URI, description: '', homepageUrl: '', postLogoutRedirectUris: '' },
    });
    assert.equal(edit.status, 404);
    assert.equal(store.get('clients', victimId).name, victimName, '他人不能修改应用');

    // POST 重置密钥
    const reset = await secondBrowser.request('/apps/' + victimId + '/secret', { method: 'POST', form: { _csrf: secondCsrf } });
    assert.equal(reset.status, 404);
    assert.equal(store.get('clients', victimId).clientSecretHash, victimHash, '他人不能重置密钥');

    // POST 删除
    const del = await secondBrowser.request('/apps/' + victimId + '/delete', { method: 'POST', form: { _csrf: secondCsrf } });
    assert.equal(del.status, 404);
    assert.ok(store.get('clients', victimId), '他人不能删除应用');

    // 列表看不到他人的应用
    const { html: listHtml } = await secondBrowser.page('/apps');
    assert.equal(listHtml.includes(victimName), false, '他人应用不应出现在自己的列表中');

    // 不存在的应用
    const missing = await secondBrowser.request('/apps/does-not-exist');
    assert.equal(missing.status, 404);
    assert.ok((await missing.text()).includes('404'));

    // 未登录访问应用详情 → 302 到登录页
    const anon = new TestBrowser(base);
    const anonRes = await anon.request('/apps/' + victimId);
    assert.equal(anonRes.status, 302);
    assert.equal(anonRes.headers.get('location'), '/login?continue=%2Fapps');
  });

  /* ================================================================ *
   * 账户页：撤销授权
   * ================================================================ */

  test('账户页：撤销授权 → consent 删除、refresh token 撤销、会话仍有效、再次授权需重新同意', async () => {
    const revokeUser = await makeUser(store, { email: uniqueEmail('revoke'), password: 'Revoke#Pass123', name: '撤销测试用户' });
    const app = makeClient(store, revokeUser.id, { name: '撤销测试应用-' + crypto.randomBytes(2).toString('hex') });
    const clientId = app.client.clientId;
    const browser = browserFor(revokeUser);

    // 建立 consent 与 refresh token
    const flow = await driveFlow(browser, authUrlFor(clientId, { scope: 'openid email offline_access', state: 'st-revoke' }), { approve: true });
    assert.equal(flow.external, true);
    const tokenRes = await exchangeCode(base, {
      code: flow.params.code,
      redirectUri: DEFAULT_REDIRECT_URI,
      clientId,
      clientSecret: app.clientSecret,
    });
    assert.equal(tokenRes.status, 200, tokenRes.text);
    const refreshToken = tokenRes.json.refresh_token;
    assert.ok(refreshToken);
    assert.ok(getConsent(store, revokeUser.id, clientId));
    assert.ok(store.find('refreshTokens', (item) => item.userId === revokeUser.id && item.clientId === clientId).length > 0);

    // 账户页展示该应用与撤销表单
    const { res: accountRes, html: accountHtml } = await browser.page('/account');
    assert.equal(accountRes.status, 200);
    assert.ok(accountHtml.includes(app.client.name), '账户页应展示已授权应用');
    const revokeAction = '/account/consents/' + encodeURIComponent(clientId) + '/revoke';
    assert.ok(accountHtml.includes('action="' + revokeAction + '"'));
    const csrf = extractHidden(accountHtml, '_csrf');
    assert.ok(csrf);

    const revoke = await browser.request(revokeAction, { method: 'POST', form: { _csrf: csrf } });
    assert.equal(revoke.status, 303);
    assert.equal(revoke.headers.get('location'), '/account');
    await revoke.arrayBuffer().catch(() => {});

    // consent 被删除、refresh token 被撤销、审计
    assert.equal(getConsent(store, revokeUser.id, clientId), null, 'consent 记录应被删除');
    const records = store.find('refreshTokens', (item) => item.userId === revokeUser.id && item.clientId === clientId);
    assert.ok(records.length > 0);
    assert.ok(records.every((item) => item.revokedAt), '该用户对该客户端的 refresh token 应全部撤销');
    const refreshAfter = await refreshTokens(base, { refreshToken, clientId, clientSecret: app.clientSecret });
    assert.equal(refreshAfter.status, 400);
    assert.equal(refreshAfter.json.error, 'invalid_grant');
    assert.ok(store.findOne('auditLogs', (log) => log.type === 'account.consent_revoked' && log.userId === revokeUser.id && log.clientId === clientId));

    // 会话仍有效，但账户页不再展示该应用
    const { res: accountAfter, html: accountHtmlAfter } = await browser.page('/account');
    assert.equal(accountAfter.status, 200, '撤销授权不应影响登录会话');
    assert.ok(accountHtmlAfter.includes(revokeUser.email));
    assert.equal(accountHtmlAfter.includes(app.client.name), false, '撤销后账户页不应再展示该应用');
    assert.ok(accountHtmlAfter.includes('尚未授权任何应用') || !accountHtmlAfter.includes('/account/consents/' + encodeURIComponent(clientId)));

    // 再次访问授权端点：已登录但未同意 → 重新展示同意页
    const again = await authzAsBrowser(browser, clientId, { scope: 'openid email', state: 'st-revoke-again' });
    assert.equal(again.status, 200, '撤销后应重新要求同意');
    assert.match(again.res.headers.get('content-type'), /text\/html/);
    assert.ok(again.text.includes('name="request_id"'), '应展示同意页');
  });

  async function authzAsBrowser(browser, clientId, options = {}) {
    const res = await browser.request(authUrlFor(clientId, options));
    const text = await res.text();
    return { res, status: res.status, text, location: res.headers.get('location') };
  }

  test('账户页：撤销授权仅影响当前用户；未登录撤销 → 302 登录；未知 client 幂等 303', async () => {
    const app = makeClient(store, owner.id, { name: '授权隔离应用-' + crypto.randomBytes(2).toString('hex') });
    const clientId = app.client.clientId;

    // owner 授权（先确保已有 consent）
    const ownerBrowser = browserFor(owner);
    if (!getConsent(store, owner.id, clientId)) {
      const flow = await driveFlow(ownerBrowser, authUrlFor(clientId, { scope: 'openid email', state: 'st-iso' }), { approve: true });
      assert.equal(flow.external, true);
    }
    assert.ok(getConsent(store, owner.id, clientId));

    // second 用户尝试撤销 owner 的授权：对其自身无影响，也不得删除 owner 的 consent
    const secondBrowser = browserFor(second);
    const secondCsrf = await secondBrowser.getCsrf('/');
    const secondRevoke = await secondBrowser.request('/account/consents/' + encodeURIComponent(clientId) + '/revoke', {
      method: 'POST',
      form: { _csrf: secondCsrf },
    });
    assert.equal(secondRevoke.status, 303);
    assert.ok(getConsent(store, owner.id, clientId), '他人不能撤销该用户的授权');

    // 未知 client 幂等
    const unknown = await ownerBrowser.request('/account/consents/aurora-unknown/revoke', {
      method: 'POST',
      form: { _csrf: await ownerBrowser.getCsrf('/') },
    });
    assert.equal(unknown.status, 303);
    assert.equal(unknown.headers.get('location'), '/account');

    // 未登录提交（CSRF 合法）→ 302 登录
    const anon = new TestBrowser(base);
    const anonCsrf = await anon.getCsrf('/');
    const anonRevoke = await anon.request('/account/consents/' + encodeURIComponent(clientId) + '/revoke', {
      method: 'POST',
      form: { _csrf: anonCsrf },
    });
    assert.equal(anonRevoke.status, 302);
    assert.equal(anonRevoke.headers.get('location'), '/login?continue=%2Faccount');
    assert.ok(getConsent(store, owner.id, clientId));
  });

  /* ================================================================ *
   * 审计与最近活动
   * ================================================================ */

  test('审计：登录、创建应用、授权写入 auditLogs 且账户页最近活动展示', async () => {
    const auditUser = await makeUser(store, { email: uniqueEmail('audit'), password: 'Audit#Pass123', name: '审计用户' });
    const browser = new TestBrowser(base);

    // 真实登录
    const { res: loginPage, html: loginHtml } = await browser.page('/login');
    assert.equal(loginPage.status, 200);
    const loginCsrf = extractHidden(loginHtml, '_csrf');
    const loginPost = await browser.request('/login', {
      method: 'POST',
      form: { _csrf: loginCsrf, continue: '/account', email: auditUser.email, password: 'Audit#Pass123' },
    });
    assert.equal(loginPost.status, 303);
    await loginPost.arrayBuffer().catch(() => {});

    // 创建应用
    const appName = '审计应用-' + crypto.randomBytes(2).toString('hex');
    const created = await createAppThroughForm(browser, { name: appName, redirectUris: DEFAULT_REDIRECT_URI });
    assert.equal(created.status, 303);

    // 授权（首次会经过同意页）
    const flow = await driveFlow(browser, authUrlFor(created.id && store.get('clients', created.id).clientId, { scope: 'openid email', state: 'st-audit' }), { approve: true });
    assert.equal(flow.external, true);
    assert.equal(flow.consentShown, true);

    // store 中应存在三类审计
    const types = new Set(
      store
        .find('auditLogs', (log) => log.userId === auditUser.id)
        .map((log) => log.type),
    );
    assert.ok(types.has('user.login'), '应记录登录审计');
    assert.ok(types.has('client.created'), '应记录创建应用审计');
    assert.ok(types.has('oauth.authorize_allowed'), '应记录授权审计');
    const createdLog = store.findOne('auditLogs', (log) => log.type === 'client.created' && log.userId === auditUser.id);
    assert.equal(createdLog.detail, appName);
    assert.equal(createdLog.clientId, store.get('clients', created.id).clientId);
    assert.ok(!Number.isNaN(Date.parse(createdLog.at)));

    // 账户页最近活动展示这些标签
    const { res: accountRes, html: accountHtml } = await browser.page('/account');
    assert.equal(accountRes.status, 200);
    assert.ok(accountHtml.includes('登录成功'), '最近活动应展示登录成功');
    assert.ok(accountHtml.includes('创建应用'), '最近活动应展示创建应用');
    assert.ok(accountHtml.includes('授权应用'), '最近活动应展示授权应用');
    assert.ok(accountHtml.includes(appName), '账户页应展示已授权应用名');
  });
});
