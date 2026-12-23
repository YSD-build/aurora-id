import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import net from 'node:net';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { loadConfig } from '../src/config.js';
import { createAuroraApp } from '../src/app.js';
import { createUser } from '../src/auth/users.js';
import { createClient } from '../src/oauth/clients.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const APP_SERVER = path.resolve(__dirname, '..', 'examples', 'test-app', 'server.js');

function getFreePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.unref();
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
}

function extractHidden(html, name) {
  const match = new RegExp('name="' + name + '"[^>]*value="([^"]*)"').exec(html);
  return match ? match[1].replaceAll('&amp;', '&') : null;
}

class Browser {
  constructor() {
    this.cookies = new Map();
  }

  async request(url, options = {}) {
    const headers = { ...(options.headers || {}) };
    if (this.cookies.size > 0) headers.cookie = [...this.cookies].map(([name, value]) => name + '=' + value).join('; ');
    let body;
    if (options.form) {
      headers['content-type'] = 'application/x-www-form-urlencoded';
      body = new URLSearchParams(options.form).toString();
    }
    const method = options.method || (options.form ? 'POST' : 'GET');
    const response = await fetch(url, { method, headers, body, redirect: 'manual' });
    const setCookies = typeof response.headers.getSetCookie === 'function'
      ? response.headers.getSetCookie()
      : (response.headers.get('set-cookie') ? [response.headers.get('set-cookie')] : []);
    for (const cookieLine of setCookies) {
      const [pair, ...attrs] = cookieLine.split(';');
      const index = pair.indexOf('=');
      if (index === -1) continue;
      const name = pair.slice(0, index).trim();
      const value = decodeURIComponent(pair.slice(index + 1).trim());
      const expired = value === '' || attrs.some((attr) => /max-age=0/i.test(attr.trim()));
      if (expired) this.cookies.delete(name);
      else this.cookies.set(name, value);
    }
    const text = await response.text();
    return { status: response.status, location: response.headers.get('location'), headers: response.headers, text, url };
  }

  async walk(startUrl, options = {}) {
    let url = startUrl;
    const chain = [];
    let response = null;
    for (let i = 0; i < 16; i += 1) {
      response = await this.request(url, i === 0 ? options : {});
      chain.push({ status: response.status, url });
      if (response.status >= 300 && response.status < 400 && response.location) {
        const next = new URL(response.location, url);
        if (next.hostname !== '127.0.0.1' && next.hostname !== 'localhost') {
          chain.push({ status: 'external', url: next.href });
          break;
        }
        url = next.href;
        continue;
      }
      break;
    }
    return { ...response, chain, finalUrl: url };
  }
}

const state = {
  dataDir: null,
  aurora: null,
  authServer: null,
  authBase: null,
  appBase: null,
  appProcess: null,
  appLogs: '',
  clientId: null,
  clientSecret: null,
};

async function waitForAppReady(base, child, timeoutMs = 12000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) throw new Error('测试应用提前退出（exitCode=' + child.exitCode + '）：\n' + state.appLogs);
    try {
      const response = await fetch(base + '/healthz', { signal: AbortSignal.timeout(1500) });
      if (response.status === 200) return;
    } catch {
      /* 继续等待 */
    }
    await new Promise((resolve) => setTimeout(resolve, 120));
  }
  throw new Error('测试应用未在 ' + timeoutMs + 'ms 内就绪：\n' + state.appLogs);
}

describe('端到端：Aurora 测试应用（本地账号密码登录 + Aurora ID 登录）', () => {
  before(async () => {
    assert.ok(fs.existsSync(APP_SERVER), '缺少 examples/test-app/server.js');
    state.dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aurora-test-app-'));
    const config = loadConfig({}, { dataDir: state.dataDir, port: 0, issuer: 'http://127.0.0.1:1', logLevel: 'silent', loginCaptchaMode: 'after_failures' });
    state.aurora = createAuroraApp({ config, requestLog: false });
    state.authServer = await state.aurora.listen(0, '127.0.0.1');
    state.authBase = 'http://127.0.0.1:' + state.authServer.address().port;
    config.issuer = state.authBase;

    const appPort = await getFreePort();
    state.appBase = 'http://127.0.0.1:' + appPort;

    const user = await createUser(state.aurora.store, { email: 'alice@aurora.dev', password: 'Aurora#2026', name: 'Alice Aurora' });
    const created = createClient(state.aurora.store, {
      name: 'Aurora 测试应用',
      redirectUris: [state.appBase + '/callback'],
      postLogoutRedirectUris: [state.appBase + '/'],
      scopes: ['openid', 'email', 'profile'],
      ownerUserId: user.id,
      clientId: 'test-app',
    });
    state.clientId = created.client.clientId;
    state.clientSecret = created.clientSecret;

    const child = spawn(process.execPath, [APP_SERVER], {
      env: {
        ...process.env,
        TEST_APP_PORT: String(appPort),
        TEST_APP_HOST: '127.0.0.1',
        TEST_APP_BASE_URL: state.appBase,
        AURORA_ISSUER: state.authBase,
        TEST_APP_CLIENT_ID: state.clientId,
        TEST_APP_CLIENT_SECRET: state.clientSecret,
        CAPTCHA_DISABLED: '1',
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    state.appProcess = child;
    child.stdout.on('data', (chunk) => { state.appLogs += chunk.toString(); });
    child.stderr.on('data', (chunk) => { state.appLogs += chunk.toString(); });
    await waitForAppReady(state.appBase, child);
  });

  after(async () => {
    if (state.appProcess && state.appProcess.exitCode === null) {
      await new Promise((resolve) => {
        const timer = setTimeout(() => {
          if (state.appProcess.exitCode === null) state.appProcess.kill('SIGKILL');
          resolve();
        }, 3000);
        state.appProcess.once('exit', () => {
          clearTimeout(timer);
          resolve();
        });
        state.appProcess.kill('SIGTERM');
      });
    }
    if (state.aurora) await state.aurora.close().catch(() => {});
    if (state.dataDir) fs.rmSync(state.dataDir, { recursive: true, force: true });
  });

  test('主页有登录入口；登录页包含本地账号密码表单与"其他登录方式：使用 Aurora ID 登录"', { timeout: 30000 }, async () => {
    const browser = new Browser();
    const home = await browser.walk(state.appBase + '/');
    assert.equal(home.status, 200);
    assert.ok(home.text.includes('Aurora 测试应用'));
    assert.ok(home.text.includes('href="/login"'), '主页应包含登录入口');
    const homeCsp = home.headers.get('content-security-policy') ?? '';
    assert.ok(homeCsp.includes("form-action 'self' http: https:"), '主页含退出登录表单（Aurora 会话下会跳到认证中心），form-action 应允许 http(s) 跳转');

    const login = await browser.walk(state.appBase + '/login');
    assert.equal(login.status, 200);
    const loginCsp = login.headers.get('content-security-policy') ?? '';
    assert.ok(loginCsp.includes("form-action 'self'") && !loginCsp.includes('http: https:'), '登录页（本地表单提交后同源跳转）form-action 应保持严格的 self');
    assert.ok(login.text.includes('action="/login"') && login.text.includes('name="password"'), '登录页应包含本地账号密码表单');
    assert.ok(login.text.includes('其他登录方式'), '登录页下方应有其他登录方式');
    assert.ok(login.text.includes('使用 Aurora ID 登录') && login.text.includes('href="/auth/aurora"'), '应有 Aurora ID 登录按钮');
    assert.ok(login.text.includes('tester@test.local'), '登录页应展示本地测试账号');
  });

  test('本地账号密码登录：错误密码被拒绝；成功进入控制台并展示登录时间与退出登录按钮', { timeout: 30000 }, async () => {
    const browser = new Browser();
    let page = await browser.walk(state.appBase + '/login');
    let csrf = extractHidden(page.text, '_csrf');
    assert.ok(csrf, '登录页应包含 CSRF 字段');

    const wrong = await browser.walk(state.appBase + '/login', { form: { _csrf: csrf, email: 'tester@test.local', password: 'wrong-password' } });
    assert.equal(wrong.status, 200);
    assert.ok(wrong.text.includes('邮箱或密码不正确'), '错误密码应显示错误提示');
    assert.equal(browser.cookies.has('testapp_session'), false, '错误密码不应建立会话');

    const ok = await browser.walk(state.appBase + '/login', { form: { _csrf: csrf, email: 'tester@test.local', password: 'Test#2026' } });
    assert.equal(ok.status, 200, '最终应停在控制台页: ' + JSON.stringify(ok.chain));
    assert.equal(ok.finalUrl, state.appBase + '/console', '本地登录成功应跳转到控制台');
    assert.ok(ok.text.includes('测试用户') && ok.text.includes('本应用账号密码'), '控制台应展示本地账户与登录方式');
    assert.ok(ok.text.includes('登录时间'), '控制台应展示登录时间');
    assert.match(ok.text, /\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}/, '控制台应展示格式化后的登录时间');
    assert.ok(ok.text.includes('退出登录') && ok.text.includes('action="/logout"'), '控制台应有退出登录按钮');
    assert.ok((ok.headers.get('content-security-policy') ?? '').includes("form-action 'self' http: https:"), '控制台放宽 form-action 以允许 Aurora 单点登出跳转');
    assert.ok(browser.cookies.has('testapp_session'), '应建立 testapp_session 会话');

    // 退出登录
    const consoleCsrf = extractHidden(ok.text, '_csrf');
    const logout = await browser.walk(state.appBase + '/logout', { form: { _csrf: consoleCsrf } });
    assert.equal(logout.status, 200);
    assert.equal(logout.finalUrl, state.appBase + '/', '本地登录退出后应回到主页');
    assert.equal(browser.cookies.has('testapp_session'), false, '退出后会话 Cookie 应被清除');
    const afterLogout = await browser.walk(state.appBase + '/console');
    assert.equal(afterLogout.finalUrl, state.appBase + '/login', '退出后访问控制台应跳转登录页');
  });

  test('Aurora ID 登录：同意 → 回调验签 → 控制台；退出时同时单点登出 Aurora ID', { timeout: 30000 }, async () => {
    const browser = new Browser();
    // 点击"使用 Aurora ID 登录"
    let page = await browser.walk(state.appBase + '/auth/aurora');
    assert.ok(page.finalUrl.startsWith(state.authBase + '/login'), '应跳转到认证中心登录页: ' + page.finalUrl);
    assert.ok(browser.cookies.has('testapp_tx'), '应设置一次性事务 Cookie');
    const authCsrf = extractHidden(page.text, '_csrf');
    const continueValue = extractHidden(page.text, 'continue');
    assert.ok(authCsrf && continueValue && continueValue.startsWith('/oauth2/auth'), '认证中心登录表单字段完整');

    page = await browser.walk(state.authBase + '/login', { form: { _csrf: authCsrf, continue: continueValue, email: 'alice@aurora.dev', password: 'Aurora#2026' } });
    assert.equal(page.status, 200, '应进入授权同意页: ' + JSON.stringify(page.chain));
    assert.ok(page.finalUrl.startsWith(state.authBase + '/oauth2/auth') && page.text.includes('request_id'), '应展示授权同意页');
    assert.ok(page.text.includes('Aurora 测试应用') && page.text.includes('alice@aurora.dev'), '同意页应展示应用与当前账号');
    const consentCsp = page.headers.get('content-security-policy') ?? '';
    assert.ok(consentCsp.includes("form-action 'self' http: https:"), '同意页应放宽 form-action，允许"允许"后重定向到客户端回调地址');
    const consentCsrf = extractHidden(page.text, '_csrf');
    const requestId = extractHidden(page.text, 'request_id');

    page = await browser.walk(state.authBase + '/oauth2/consent', { form: { _csrf: consentCsrf, request_id: requestId, decision: 'allow' } });
    assert.equal(page.status, 200, '应进入测试应用控制台: ' + JSON.stringify(page.chain));
    assert.equal(page.finalUrl, state.appBase + '/console', 'Aurora 登录成功应进入控制台');
    assert.ok(page.chain.some((step) => step.url.startsWith(state.appBase + '/callback') && step.status === 303), '应经过测试应用回调');
    assert.ok(page.text.includes('Alice Aurora') && page.text.includes('alice@aurora.dev'), '控制台应展示 Aurora ID 用户信息');
    assert.ok(page.text.includes('Aurora ID 单点登录'), '控制台应标注登录方式为 Aurora ID 单点登录');
    assert.ok(page.text.includes('登录时间') && /\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}/.test(page.text), '控制台应展示登录时间');
    assert.ok(page.text.includes('退出登录'), '控制台应有退出登录按钮');
    assert.ok(browser.cookies.has('testapp_session') && browser.cookies.has('aurora_session'), '应同时持有测试应用与 Aurora ID 会话');

    // 在认证中心的会话仍有效时，再次点击 Aurora 登录应免登录、免同意直接进入控制台（SSO）
    const second = new Browser();
    second.cookies.set('aurora_session', browser.cookies.get('aurora_session'));
    second.cookies.set('aurora_csrf', browser.cookies.get('aurora_csrf'));
    const sso = await second.walk(state.appBase + '/auth/aurora');
    assert.equal(sso.status, 200, 'SSO 应直接进入控制台: ' + JSON.stringify(sso.chain));
    assert.equal(sso.finalUrl, state.appBase + '/console');
    assert.ok(sso.text.includes('alice@aurora.dev'));
    assert.ok(!sso.chain.some((step) => step.url.startsWith(state.authBase + '/login?')), 'SSO 不应再次要求输入账号密码');
    assert.ok(!sso.chain.some((step) => step.url.startsWith(state.authBase + '/oauth2/auth') && step.status === 200), 'SSO 不应再次弹出同意页');

    // 退出登录：应同时单点登出 Aurora ID
    const consoleCsrf = extractHidden(page.text, '_csrf');
    const logout = await browser.walk(state.appBase + '/logout', { form: { _csrf: consoleCsrf } });
    assert.equal(logout.status, 200);
    assert.ok(logout.chain.some((step) => step.url.startsWith(state.authBase + '/logout')), 'Aurora 登录的退出应跳转认证中心 /logout');
    assert.equal(logout.finalUrl, state.appBase + '/', '单点登出后应回到测试应用主页');
    assert.equal(browser.cookies.has('testapp_session'), false, '退出后测试应用会话应被清除');
    assert.equal(browser.cookies.has('aurora_session'), false, '退出后 Aurora ID 会话应被清除');
    assert.ok(!logout.text.includes('alice@aurora.dev'), '登出后主页不应再展示用户信息');
  });
});
