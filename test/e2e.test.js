import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import net from 'node:net';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

import { loadConfig } from '../src/config.js';
import { openStore } from '../src/store/db.js';
import { loadOrCreateKeys } from '../src/crypto/keys.js';
import { createAuroraApp } from '../src/app.js';
import { createUser } from '../src/auth/users.js';
import { createClient } from '../src/oauth/clients.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const RP_SERVER = path.resolve(__dirname, '..', 'examples', 'rp-demo', 'server.js');

/* ------------------------------------------------------------------ *
 * 工具
 * ------------------------------------------------------------------ */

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
  const pattern = new RegExp('name="' + name + '"[^>]*value="([^"]*)"');
  const match = pattern.exec(html);
  return match ? match[1].replaceAll('&amp;', '&') : null;
}

/** 简易浏览器：Cookie Jar（Cookie 名唯一，跨同主机端口共享，与真实浏览器一致）+ 手动重定向。 */
class Browser {
  constructor() {
    this.cookies = new Map();
  }

  cookieHeader() {
    return [...this.cookies].map(([name, value]) => name + '=' + value).join('; ');
  }

  async request(url, options = {}) {
    const headers = { ...(options.headers || {}) };
    if (this.cookies.size > 0) headers.cookie = this.cookieHeader();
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
    return { status: response.status, headers: response.headers, location: response.headers.get('location'), text, url };
  }

  /** 跟随站内重定向（localhost/127.0.0.1 的 auth 与 RP 都算站内），返回最终响应与访问轨迹。 */
  async walk(startUrl, options = {}) {
    let url = startUrl;
    const chain = [];
    let response = null;
    const max = options.maxRedirects ?? 15;
    for (let i = 0; i < max; i += 1) {
      response = await this.request(url, i === 0 ? options : {});
      chain.push({ status: response.status, url });
      if (response.status >= 300 && response.status < 400 && response.location) {
        const next = new URL(response.location, url);
        if (next.hostname !== '127.0.0.1' && next.hostname !== 'localhost') {
          chain.push({ status: response.status, url: next.href, external: true });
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
  server: null,
  base: null,
  rpBase: null,
  rpProcess: null,
  rpLogs: '',
  user: null,
  clientId: null,
  clientSecret: null,
  browser: null,
  userAgent: null,
};

async function waitForRpReady(rpBase, child, timeoutMs = 12000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) throw new Error('示例 RP 提前退出（exitCode=' + child.exitCode + '）：\n' + state.rpLogs);
    try {
      const response = await fetch(rpBase + '/', { signal: AbortSignal.timeout(1500) });
      if (response.status === 200) return;
    } catch {
      /* 尚未监听，继续重试 */
    }
    await new Promise((resolve) => setTimeout(resolve, 120));
  }
  throw new Error('示例 RP 未在 ' + timeoutMs + 'ms 内就绪：\n' + state.rpLogs);
}

/* ------------------------------------------------------------------ *
 * 端到端：真实 RP 子进程 + 认证中心，走完整单点登录与单点登出
 * ------------------------------------------------------------------ */

describe('端到端：示例 RP 的授权码 + PKCE 单点登录与单点登出', () => {
  before(async () => {
    assert.ok(fs.existsSync(RP_SERVER), '缺少 examples/rp-demo/server.js');
    state.dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aurora-e2e-'));
    const config = loadConfig({}, { dataDir: state.dataDir, port: 0, issuer: 'http://127.0.0.1:1', logLevel: 'silent', loginCaptchaMode: 'after_failures' });
    state.aurora = createAuroraApp({ config, requestLog: false });
    state.server = await state.aurora.listen(0, '127.0.0.1');
    state.base = 'http://127.0.0.1:' + state.server.address().port;
    config.issuer = state.base;

    const rpPort = await getFreePort();
    state.rpBase = 'http://127.0.0.1:' + rpPort;

    state.user = await createUser(state.aurora.store, { email: 'e2e@example.com', password: 'E2ePassword1', name: '端到端用户' });
    const created = createClient(state.aurora.store, {
      name: '端到端演示应用',
      description: '用于真实 E2E 测试的 OAuth 客户端',
      redirectUris: [state.rpBase + '/callback'],
      postLogoutRedirectUris: [state.rpBase + '/'],
      scopes: ['openid', 'email', 'profile', 'offline_access'],
      ownerUserId: state.user.id,
    });
    state.clientId = created.client.clientId;
    state.clientSecret = created.clientSecret;

    const child = spawn(process.execPath, [RP_SERVER], {
      env: {
        ...process.env,
        RP_PORT: String(rpPort),
        RP_HOST: '127.0.0.1',
        RP_BASE_URL: state.rpBase,
        AURORA_ISSUER: state.base,
        RP_CLIENT_ID: state.clientId,
        RP_CLIENT_SECRET: state.clientSecret,
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    state.rpProcess = child;
    child.stdout.on('data', (chunk) => { state.rpLogs += chunk.toString(); });
    child.stderr.on('data', (chunk) => { state.rpLogs += chunk.toString(); });
    await waitForRpReady(state.rpBase, child);
    state.browser = new Browser();
  });

  after(async () => {
    if (state.rpProcess && state.rpProcess.exitCode === null) {
      await new Promise((resolve) => {
        const timer = setTimeout(() => {
          if (state.rpProcess.exitCode === null) state.rpProcess.kill('SIGKILL');
          resolve();
        }, 3000);
        state.rpProcess.once('exit', () => {
          clearTimeout(timer);
          resolve();
        });
        state.rpProcess.kill('SIGTERM');
      });
    }
    if (state.aurora) await state.aurora.close().catch(() => {});
    if (state.dataDir) fs.rmSync(state.dataDir, { recursive: true, force: true });
  });

  test('未登录访问 RP：首页为落地页，点击登录后进入认证中心登录页', { timeout: 30000 }, async () => {
    const landing = await state.browser.walk(state.rpBase + '/');
    assert.equal(landing.status, 200);
    assert.match(landing.text, /Aurora 示例应用/);
    assert.ok(landing.text.includes('/login'), '落地页应包含登录入口');

    const loginPage = await state.browser.walk(state.rpBase + '/login');
    assert.equal(loginPage.status, 200, '应最终停在登录页: ' + JSON.stringify(loginPage.chain));
    assert.ok(loginPage.finalUrl.startsWith(state.base + '/login'), '应跳转到认证中心登录页: ' + loginPage.finalUrl);
    assert.ok(loginPage.text.includes('name="password"') && extractHidden(loginPage.text, '_csrf'), '登录页应包含表单与 CSRF');
    assert.ok(state.browser.cookies.has('rp_tx'), 'RP 应设置一次性事务 Cookie rp_tx');
    const txCookie = state.browser.cookies.get('rp_tx');
    assert.ok(txCookie && txCookie.length >= 20, 'rp_tx 应为高熵随机值');
  });

  test('登录 + 同意后回调：RP 完成令牌交换、ID Token 验签与 userinfo，展示用户资料', { timeout: 30000 }, async () => {
    // 接续上一个用例停在的登录页：提交登录表单
    const loginPage = await state.browser.walk(state.rpBase + '/login');
    // 上一个用例后 auth 可能已经基于 /login 重定向；这里重新进入保证停在登录页
    let page = loginPage;
    if (page.status === 200 && page.text.includes('name="password"')) {
      // ok
    } else {
      throw new Error('未停在登录页: ' + JSON.stringify(page.chain));
    }
    const loginCsrf = extractHidden(page.text, '_csrf');
    const continueValue = extractHidden(page.text, 'continue');
    assert.ok(loginCsrf && continueValue && continueValue.startsWith('/oauth2/auth'), '登录表单字段完整');

    const afterLogin = await state.browser.request(state.base + '/login', {
      form: { _csrf: loginCsrf, continue: continueValue, email: 'e2e@example.com', password: 'E2ePassword1' },
    });
    assert.equal(afterLogin.status, 303, '登录成功应 303 回到授权端点');
    assert.ok(afterLogin.location.startsWith('/oauth2/auth'), '应回到授权端点: ' + afterLogin.location);
    assert.ok(state.browser.cookies.has('aurora_session'), '认证中心应设置会话 Cookie');

    const consentPage = await state.browser.walk(state.base + afterLogin.location);
    assert.equal(consentPage.status, 200, '应展示同意页: ' + JSON.stringify(consentPage.chain));
    assert.ok(consentPage.text.includes('request_id'), '同意页应包含 request_id');
    assert.ok(consentPage.text.includes('端到端演示应用'), '同意页应展示应用名称');
    assert.ok(consentPage.text.includes('e2e@example.com'), '同意页应展示当前账户');
    const consentCsrf = extractHidden(consentPage.text, '_csrf');
    const requestId = extractHidden(consentPage.text, 'request_id');
    assert.ok(consentCsrf && requestId, '同意表单字段完整');

    const afterConsent = await state.browser.walk(state.base + '/oauth2/consent', {
      form: { _csrf: consentCsrf, request_id: requestId, decision: 'allow' },
    });
    assert.equal(afterConsent.status, 200, '最终应回到 RP 资料页: ' + JSON.stringify(afterConsent.chain));
    assert.ok(afterConsent.finalUrl.startsWith(state.rpBase + '/'), '最终地址应在 RP 上: ' + afterConsent.finalUrl);
    assert.ok(afterConsent.text.includes('e2e@example.com'), 'RP 资料页应展示邮箱');
    assert.ok(afterConsent.text.includes('端到端用户'), 'RP 资料页应展示姓名');
    assert.ok(afterConsent.text.includes('验证结果'), 'RP 资料页应展示验证结果');
    assert.ok(afterConsent.text.includes('RS256'), 'RP 资料页应展示 RS256 验签结果');
    assert.ok(state.browser.cookies.has('rp_session'), 'RP 应建立自己的会话');
    assert.ok(afterConsent.chain.some((step) => step.url.includes('/callback') && step.status === 302), '应经过 RP 回调');

    // 授权码、state、PKCE 等敏感值不落库明文
    const codes = state.aurora.store.collection('authCodes');
    assert.ok(codes.length >= 1 && codes.every((item) => !item.code && item.codeHash), '授权码只保存哈希');
    state.userAgent = afterConsent.text;
  });

  test('SSO：仅持有认证中心会话（无 RP 会话）时，RP 无需再次登录与同意', { timeout: 30000 }, async () => {
    const second = new Browser();
    // 复制认证中心会话 Cookie，模拟另一个没有 RP 会话的浏览器上下文（如同源另一台设备已完成认证）
    for (const name of ['aurora_session', 'aurora_csrf']) {
      if (state.browser.cookies.has(name)) second.cookies.set(name, state.browser.cookies.get(name));
    }
    assert.ok(second.cookies.has('aurora_session'));
    assert.ok(!second.cookies.has('rp_session'));
    const flow = await second.walk(state.rpBase + '/login');
    assert.equal(flow.status, 200, '应直接进入 RP 资料页: ' + JSON.stringify(flow.chain));
    assert.ok(flow.finalUrl.startsWith(state.rpBase + '/'), '最终地址应在 RP 上: ' + flow.finalUrl);
    const authLoginVisited = flow.chain.some((step) => step.url.startsWith(state.base + '/login') || step.url.includes('/login?continue='));
    assert.equal(authLoginVisited, false, '不应再次访问认证中心登录页: ' + JSON.stringify(flow.chain.map((s) => s.url)));
    const consentVisited = flow.chain.some((step) => step.status === 200 && step.url.startsWith(state.base + '/oauth2/auth'));
    assert.ok(flow.text.includes('e2e@example.com'), '免登录后 RP 资料页应展示用户邮箱');
    assert.ok(second.cookies.has('rp_session'), 'RP 应自动建立会话');
    assert.ok(consentVisited === false, '已同意过且无 prompt=consent 时不应展示同意页');
  });

  test('单点登出：RP 退出跳转认证中心 /logout，清除两端会话，之后需重新登录', { timeout: 30000 }, async () => {
    const flow = await state.browser.walk(state.rpBase + '/logout');
    assert.ok(flow.chain.some((step) => step.url.startsWith(state.base + '/logout')), '应经过认证中心 /logout: ' + JSON.stringify(flow.chain.map((s) => s.url)));
    const logoutStep = flow.chain.find((step) => step.url.startsWith(state.base + '/logout'));
    assert.ok(logoutStep.url.includes('id_token_hint='), '登出请求应携带 id_token_hint');
    assert.ok(logoutStep.url.includes('post_logout_redirect_uri='), '登出请求应携带 post_logout_redirect_uri');
    assert.equal(flow.status, 200);
    assert.ok(flow.finalUrl.startsWith(state.rpBase), '应跳回 RP: ' + flow.finalUrl);
    assert.ok(!flow.text.includes('e2e@example.com'), '登出后 RP 首页不应再展示用户资料');
    assert.equal(state.browser.cookies.has('aurora_session'), false, '认证中心会话 Cookie 应被清除');
    assert.equal(state.browser.cookies.has('rp_session'), false, 'RP 会话 Cookie 应被清除');

    // 认证中心会话确已失效：prompt=none 返回 login_required
    const verifier = crypto.randomBytes(32).toString('base64url');
    const challenge = crypto.createHash('sha256').update(verifier, 'ascii').digest('base64url');
    const url = state.base + '/oauth2/auth?' + new URLSearchParams({
      response_type: 'code',
      client_id: state.clientId,
      redirect_uri: state.rpBase + '/callback',
      scope: 'openid email profile',
      state: 'after-logout',
      nonce: 'n-after-logout',
      code_challenge: challenge,
      code_challenge_method: 'S256',
      prompt: 'none',
    }).toString();
    const response = await fetch(url, { redirect: 'manual' });
    assert.equal(response.status, 302);
    const location = new URL(response.headers.get('location'));
    assert.equal(location.searchParams.get('error'), 'login_required');
    assert.equal(location.searchParams.get('state'), 'after-logout');
    assert.equal(location.searchParams.get('code'), null);
  });
});
