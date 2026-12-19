/**
 * examples/rp-demo 的端到端测试（node:test，无第三方依赖）。
 *
 * 启动一个最小 mock 认证服务器 + 真实的 examples/rp-demo/server.js 子进程，
 * 用 fetch 手动管理 cookie 走完 授权码 + PKCE 流程，并覆盖各种失败场景。
 *
 * 运行：node --test examples/rp-demo/test/rp-flow.test.mjs
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { decodeJwt } from '../../../src/crypto/jwt.js';
import { formatUtc } from '../lib/format.js';
import { createMockOAuthServer } from './mock-oauth-server.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const RP_ENTRY = path.resolve(__dirname, '..', 'server.js');
const CLIENT_ID = 'demo-web-app';
const CLIENT_SECRET = 'mock-client-secret';
const USER = {
  sub: 'user-0001',
  email: 'alice@aurora.dev',
  email_verified: true,
  name: 'Alice Aurora',
  picture: 'http://127.0.0.1/avatar.svg',
  updated_at: 1766000000,
};

let mock;
let rpProcess;
let rpBase = '';
let rpOutput = '';

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const port = server.address().port;
      server.close(() => resolve(port));
    });
  });
}

/** 极简 cookie jar：只处理 name=value 与 Max-Age=0 删除。 */
function cookieJar() {
  const jar = new Map();
  return {
    apply(response) {
      const setCookies = typeof response.headers.getSetCookie === 'function' ? response.headers.getSetCookie() : [];
      for (const raw of setCookies) {
        const [pair, ...attrParts] = raw.split(';');
        const index = pair.indexOf('=');
        if (index < 0) continue;
        const name = pair.slice(0, index).trim();
        const value = pair.slice(index + 1).trim();
        const attrs = attrParts.map((part) => part.trim().toLowerCase());
        const maxAge = attrs.find((part) => part.startsWith('max-age='));
        if (maxAge && Number(maxAge.slice(8)) <= 0) jar.delete(name);
        else jar.set(name, decodeURIComponent(value));
      }
    },
    header() {
      return [...jar.entries()].map(([name, value]) => name + '=' + value).join('; ');
    },
    get(name) {
      return jar.get(name);
    },
    set(name, value) {
      jar.set(name, value);
    },
  };
}

async function request(url, options = {}) {
  const { method = 'GET', jar, redirect = 'manual', headers = {} } = options;
  const finalHeaders = { ...headers };
  if (jar && jar.header()) finalHeaders.Cookie = jar.header();
  const response = await fetch(url, { method, redirect, headers: finalHeaders });
  if (jar) jar.apply(response);
  return response;
}

const get = (url, options = {}) => request(url, { ...options, method: 'GET' });
const post = (url, options = {}) => request(url, { ...options, method: 'POST' });

/** 发起一次登录：访问 /login，跟随到 mock 授权端点，返回回调 URL 与参数。 */
async function startLogin(jar) {
  const loginResponse = await get(rpBase + '/login', { jar });
  assert.equal(loginResponse.status, 302, '/login 应 302 跳转授权端点');
  const authUrl = new URL(loginResponse.headers.get('location'));
  const authResponse = await get(authUrl.toString());
  assert.equal(authResponse.status, 302, 'mock 授权端点应 302 跳回 redirect_uri');
  const callbackUrl = new URL(authResponse.headers.get('location'));
  return {
    authUrl,
    callbackUrl,
    auth: Object.fromEntries(authUrl.searchParams.entries()),
    code: callbackUrl.searchParams.get('code'),
    state: callbackUrl.searchParams.get('state'),
  };
}

/** 发起登录并完成回调，返回回调响应。 */
async function completeLogin(jar) {
  const started = await startLogin(jar);
  const callbackResponse = await get(started.callbackUrl.toString(), { jar });
  return { ...started, callbackResponse };
}

/** 从 /login 的 Set-Cookie 中取出指定名字的原始 cookie 头。 */
function rawSetCookie(response, name) {
  const list = response.headers.getSetCookie();
  return list.find((item) => item.startsWith(name + '=')) ?? '';
}

test.before(async () => {
  mock = await createMockOAuthServer({ clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, user: USER });
  const port = await getFreePort();
  rpBase = 'http://127.0.0.1:' + port;
  rpProcess = spawn(process.execPath, [RP_ENTRY], {
    cwd: path.resolve(__dirname, '..', '..', '..'),
    env: {
      ...process.env,
      RP_PORT: String(port),
      RP_HOST: '127.0.0.1',
      RP_BASE_URL: rpBase,
      AURORA_ISSUER: mock.issuer,
      RP_CLIENT_ID: CLIENT_ID,
      RP_CLIENT_SECRET: CLIENT_SECRET,
      // 指向不存在的 seed 文件：确保测试只依赖环境变量。
      RP_SEED_FILE: path.join(__dirname, 'no-such-seed.json'),
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  rpProcess.stdout.on('data', (chunk) => { rpOutput += chunk.toString(); });
  rpProcess.stderr.on('data', (chunk) => { rpOutput += chunk.toString(); });

  const deadline = Date.now() + 15000;
  while (Date.now() < deadline) {
    if (rpProcess.exitCode !== null) throw new Error('RP 进程提前退出：\n' + rpOutput);
    try {
      const response = await fetch(rpBase + '/');
      if (response.ok) return;
    } catch {
      // 尚未监听，继续等待
    }
    await sleep(100);
  }
  throw new Error('RP 未在 15 秒内就绪：\n' + rpOutput);
});

test.after(async () => {
  if (rpProcess && rpProcess.exitCode === null) {
    rpProcess.kill('SIGTERM');
    await Promise.race([
      new Promise((resolve) => rpProcess.once('exit', resolve)),
      sleep(2000),
    ]);
  }
  if (mock) await mock.close();
});

test.beforeEach(() => {
  mock.state.toggles.rejectNextCode = false;
  mock.state.toggles.tamperIdToken = false;
  mock.state.toggles.claimOverrides = {};
  mock.state.toggles.userinfoFail = false;
});

test('完整授权码 + PKCE 登录：/login → 授权端点 → /callback → 资料页', async () => {
  const jar = cookieJar();
  const tokenCountBefore = mock.state.tokenRequests.length;

  // 1) /login：检查授权请求参数与 rp_tx cookie
  const loginResponse = await get(rpBase + '/login', { jar });
  assert.equal(loginResponse.status, 302);
  const txCookie = rawSetCookie(loginResponse, 'rp_tx');
  assert.ok(txCookie, '应设置 rp_tx cookie');
  assert.match(txCookie, /Path=\/callback/);
  assert.match(txCookie, /HttpOnly/);
  assert.match(txCookie, /SameSite=Lax/);
  assert.match(txCookie, /Max-Age=600/);

  const authUrl = new URL(loginResponse.headers.get('location'));
  assert.equal(authUrl.origin + authUrl.pathname, mock.issuer + '/oauth2/auth');
  const auth = authUrl.searchParams;
  assert.equal(auth.get('response_type'), 'code');
  assert.equal(auth.get('client_id'), CLIENT_ID);
  assert.equal(auth.get('redirect_uri'), rpBase + '/callback');
  assert.equal(auth.get('scope'), 'openid email profile offline_access');
  assert.equal(auth.get('code_challenge_method'), 'S256');
  assert.match(auth.get('code_challenge') ?? '', /^[A-Za-z0-9_-]{43}$/);
  const state = auth.get('state') ?? '';
  const nonce = auth.get('nonce') ?? '';
  assert.ok(state.length >= 32, 'state 应至少有 32 个字符');
  assert.ok(nonce.length >= 20, 'nonce 应至少有 20 个字符');
  assert.notEqual(state, nonce);
  assert.equal(jar.get('rp_tx'), state);

  // 2) mock 授权端点：自动同意并跳回
  const authResponse = await get(authUrl.toString());
  assert.equal(authResponse.status, 302);
  const callbackUrl = new URL(authResponse.headers.get('location'));
  assert.equal(callbackUrl.origin + callbackUrl.pathname, rpBase + '/callback');
  assert.equal(callbackUrl.searchParams.get('state'), state);
  const code = callbackUrl.searchParams.get('code') ?? '';
  assert.ok(code.startsWith('code_'));

  const authRecord = mock.state.authRequests.at(-1);
  assert.equal(authRecord.codeChallenge, auth.get('code_challenge'));
  assert.equal(authRecord.nonce, nonce);

  // 3) /callback：换取令牌、验签、userinfo、建立会话
  const callbackResponse = await get(callbackUrl.toString(), { jar });
  assert.equal(callbackResponse.status, 302, '成功回调应 302 到 /：' + (await callbackResponse.text().catch(() => '')));
  assert.equal(callbackResponse.headers.get('location'), '/');
  assert.equal(callbackResponse.headers.get('cache-control'), 'no-store');

  const sessionSetCookie = rawSetCookie(callbackResponse, 'rp_session');
  assert.ok(sessionSetCookie, '应设置 rp_session cookie');
  assert.match(sessionSetCookie, /Path=\//);
  assert.match(sessionSetCookie, /HttpOnly/);
  assert.match(sessionSetCookie, /SameSite=Lax/);
  assert.match(sessionSetCookie, /Max-Age=28800/);
  const clearedTx = rawSetCookie(callbackResponse, 'rp_tx');
  assert.match(clearedTx, /Max-Age=0/);
  assert.match(clearedTx, /Path=\/callback/);
  assert.ok(jar.get('rp_session'), 'cookie jar 应保留 rp_session');
  assert.equal(jar.get('rp_tx'), undefined, 'rp_tx 应被清除');

  // 令牌请求：只调用一次、client_secret_basic、授权码 + PKCE code_verifier
  assert.equal(mock.state.tokenRequests.length, tokenCountBefore + 1, '令牌端点应只被调用一次');
  const tokenRequest = mock.state.tokenRequests.at(-1);
  assert.equal(tokenRequest.grantType, 'authorization_code');
  assert.equal(tokenRequest.hasBasic, true);
  assert.equal(tokenRequest.authenticated, true);
  assert.equal(tokenRequest.params.code, code);
  assert.equal(tokenRequest.params.redirect_uri, rpBase + '/callback');
  const verifier = tokenRequest.params.code_verifier ?? '';
  assert.match(verifier, /^[A-Za-z0-9_-]{43,128}$/);
  const { createHash } = await import('node:crypto');
  assert.equal(createHash('sha256').update(verifier).digest('base64url'), auth.get('code_challenge'), 'code_verifier 必须与 code_challenge 匹配');

  // 4) 资料页
  const profileResponse = await get(rpBase + '/', { jar });
  assert.equal(profileResponse.status, 200);
  assert.match(profileResponse.headers.get('content-type') ?? '', /text\/html/);
  const csp = profileResponse.headers.get('content-security-policy') ?? '';
  assert.match(csp, /style-src 'self'/);
  assert.match(csp, /script-src 'self'/);
  const html = await profileResponse.text();

  // 身份与资料
  assert.match(html, /Alice Aurora/);
  assert.match(html, /alice@aurora.dev/);
  assert.match(html, /user-0001/);
  assert.match(html, /userinfo 已合并/);
  // 声明表格与可读时间
  for (const claim of ['iss', 'aud', 'sub', 'iat', 'exp', 'auth_time', 'nonce', 'email', 'email_verified', 'name']) {
    assert.ok(html.includes('<code>' + claim + '</code>'), '声明表格应包含 ' + claim);
  }
  const lastClaims = decodeJwt(mock.state.lastIdToken).payload;
  assert.ok(html.includes(formatUtc(lastClaims.iat)), 'iat 应转为可读 UTC 时间');
  assert.ok(html.includes(formatUtc(lastClaims.exp)), 'exp 应转为可读 UTC 时间');
  assert.ok(html.includes(formatUtc(lastClaims.auth_time)), 'auth_time 应转为可读 UTC 时间');
  assert.ok(html.includes(nonce), '声明表格应展示 nonce');
  // 验证结果清单
  for (const text of ['state 校验', 'PKCE 校验（S256）', 'ID Token RS256 验签', 'iss 校验', 'aud 校验', 'exp 校验', 'nonce 校验', 'userinfo 获取']) {
    assert.ok(html.includes(text), '验证结果清单应包含：' + text);
  }
  assert.match(html, /最近一次令牌交换诊断/);
  assert.match(html, /openid email profile offline_access/);
  assert.match(html, /offline_access 生效/);
  // 原始 ID Token 折叠展示
  assert.match(html, /<details/);
  assert.match(html, /原始 ID Token/);
  assert.ok(html.includes(lastClaims.iss), '页面应展示 iss');
  assert.ok(html.includes(mock.state.lastIdToken), '原始 ID Token 应出现在 <details> 中');
  // 不展示 access_token 原文
  const accessToken = [...mock.state.accessTokens.keys()].at(-1);
  assert.ok(accessToken && accessToken.split('.').length === 3, 'mock 的 access_token 应为 JWT');
  assert.ok(!html.includes(accessToken), '页面不得展示 access_token 原文');
  // 模板会对 JSON 中的引号做 HTML 转义（&quot;），这里断言转义后的展示内容
  assert.ok(html.includes('&quot;jti&quot;'), 'access_token 的 payload 可解码展示');
  // CSP：不得有内联脚本或 style 属性
  assert.ok(!/<script/i.test(html), '页面不得包含内联脚本');
  assert.ok(!/\sstyle=/.test(html), '页面不得包含内联 style 属性');

  // 5) 已登录时 /login 直接回首页
  const again = await get(rpBase + '/login', { jar });
  assert.equal(again.status, 302);
  assert.equal(again.headers.get('location'), '/');

  // 6) 静态样式表可访问
  const cssResponse = await fetch(rpBase + '/assets/style.css');
  assert.equal(cssResponse.status, 200);
  assert.match(cssResponse.headers.get('content-type') ?? '', /text\/css/);
});

test('落地页、无效会话与 404 错误页', async () => {
  const landing = await fetch(rpBase + '/');
  assert.equal(landing.status, 200);
  const html = await landing.text();
  assert.match(html, /<title>Aurora 示例应用 · Aurora ID 演示依赖方<\/title>/);
  assert.match(html, /<h1>Aurora 示例应用<\/h1>/);
  assert.match(html, /使用 Aurora ID 登录/);
  assert.match(html, /href="\/login"/);
  assert.match(html, /PKCE/);
  assert.match(html, /ID Token/);
  assert.match(html, /授权码/);
  assert.ok(html.includes(mock.issuer), '落地页应展示 issuer');
  assert.ok(html.includes(CLIENT_ID), '落地页应展示 clientId');
  assert.ok(!/\sstyle=/.test(html));

  // 无效会话 cookie：回落到落地页并清除 cookie
  const jar = cookieJar();
  jar.set('rp_session', 'invalid-session-id');
  const fallback = await get(rpBase + '/', { jar });
  assert.equal(fallback.status, 200);
  assert.match(rawSetCookie(fallback, 'rp_session'), /Max-Age=0/);
  const fallbackHtml = await fallback.text();
  assert.match(fallbackHtml, /使用 Aurora ID 登录/);

  // 未知路径：框架错误页
  const missing = await fetch(rpBase + '/no-such-page');
  assert.equal(missing.status, 404);
  const missingHtml = await missing.text();
  assert.match(missingHtml, /页面不存在/);
  assert.match(missingHtml, /not_found/);

  // 未登录访问 /logout：清 cookie 后回首页
  const logout = await get(rpBase + '/logout', { jar: cookieJar() });
  assert.equal(logout.status, 302);
  assert.equal(logout.headers.get('location'), '/');
});

test('回调 error 参数：显示错误页并透传 error_description', async () => {
  const jar = cookieJar();
  const loginResponse = await get(rpBase + '/login', { jar });
  const state = new URL(loginResponse.headers.get('location')).searchParams.get('state') ?? '';
  const tokenCountBefore = mock.state.tokenRequests.length;

  const query = new URLSearchParams({ error: 'access_denied', error_description: '用户拒绝了授权', state });
  const response = await get(rpBase + '/callback?' + query.toString(), { jar });
  assert.equal(response.status, 400);
  const html = await response.text();
  assert.match(html, /授权未完成/);
  assert.match(html, /access_denied/);
  assert.match(html, /用户拒绝了授权/);
  assert.equal(jar.get('rp_session'), undefined);
  assert.equal(jar.get('rp_tx'), undefined, 'rp_tx 应被清除');
  assert.equal(mock.state.tokenRequests.length, tokenCountBefore, '授权错误不应触发令牌请求');
});

test('state 与 rp_tx cookie 不一致：拒绝回调', async () => {
  const jar = cookieJar();
  const loginResponse = await get(rpBase + '/login', { jar });
  const state = new URL(loginResponse.headers.get('location')).searchParams.get('state') ?? '';
  const tokenCountBefore = mock.state.tokenRequests.length;

  const forgedState = state.slice(0, -2) + 'xx';
  const response = await get(rpBase + '/callback?' + new URLSearchParams({ code: 'code_forged', state: forgedState }).toString(), { jar });
  assert.equal(response.status, 400);
  const html = await response.text();
  assert.match(html, /state 校验失败/);
  assert.match(html, /invalid_state/);
  assert.equal(jar.get('rp_session'), undefined);
  assert.equal(mock.state.tokenRequests.length, tokenCountBefore, 'state 校验失败不应触发令牌请求');

  // 缺少 rp_tx cookie 但 query 带 state：同样拒绝
  const noCookie = await get(rpBase + '/callback?' + new URLSearchParams({ code: 'code_x', state }).toString());
  assert.equal(noCookie.status, 400);
  assert.match(await noCookie.text(), /state 校验失败/);
});

test('缺少 code 参数：显示“缺少授权码”错误页', async () => {
  const jar = cookieJar();
  const loginResponse = await get(rpBase + '/login', { jar });
  const state = new URL(loginResponse.headers.get('location')).searchParams.get('state') ?? '';
  const response = await get(rpBase + '/callback?' + new URLSearchParams({ state }).toString(), { jar });
  assert.equal(response.status, 400);
  const html = await response.text();
  assert.match(html, /缺少授权码/);
  assert.match(html, /missing_code/);
  assert.equal(jar.get('rp_session'), undefined);
});

test('登录事务与授权码只能使用一次：重放回调被拒绝且不再调用令牌端点', async () => {
  const jar = cookieJar();
  const started = await startLogin(jar);
  const savedTxCookie = jar.get('rp_tx');
  const first = await get(started.callbackUrl.toString(), { jar });
  assert.equal(first.status, 302);
  assert.equal(mock.state.tokenRequests.filter((item) => item.params.code === started.code).length, 1);

  // 用同一 state 重放回调（手工恢复旧 rp_tx cookie）：pending 已消费 → 拒绝
  const replayJar = cookieJar();
  replayJar.set('rp_tx', savedTxCookie);
  const tokenCountBefore = mock.state.tokenRequests.length;
  const replay = await get(started.callbackUrl.toString(), { jar: replayJar });
  assert.equal(replay.status, 400);
  const html = await replay.text();
  assert.match(html, /登录事务无效/);
  assert.match(html, /transaction_not_found/);
  assert.equal(mock.state.tokenRequests.length, tokenCountBefore, '重放回调不应再次请求令牌端点');
});

test('令牌端点返回错误：展示错误页、不重试授权码、不建立会话', async () => {
  mock.state.toggles.rejectNextCode = true;
  const jar = cookieJar();
  const tokenCountBefore = mock.state.tokenRequests.length;
  const { callbackResponse, code } = await completeLogin(jar);
  assert.equal(callbackResponse.status, 502);
  const html = await callbackResponse.text();
  assert.match(html, /令牌交换失败/);
  assert.match(html, /invalid_grant/);
  assert.match(html, /mock 模拟/);
  assert.equal(mock.state.tokenRequests.length, tokenCountBefore + 1, '授权码只能尝试一次');
  assert.equal(mock.state.tokenRequests.filter((item) => item.params.code === code).length, 1);
  assert.equal(jar.get('rp_session'), undefined);
  assert.equal(jar.get('rp_tx'), undefined);
});

test('ID Token 声明（nonce / aud / iss）校验失败：拒绝建立会话', async () => {
  const scenarios = [
    { name: 'nonce 不一致', overrides: () => ({ nonce: 'attacker-nonce' }), expect: /nonce 不匹配/ },
    { name: 'aud 不匹配', overrides: () => ({ aud: 'another-client' }), expect: /aud 不匹配/ },
    { name: 'iss 不匹配', overrides: () => ({ iss: 'http://evil.example' }), expect: /iss 不匹配/ },
  ];
  for (const scenario of scenarios) {
    mock.state.toggles.claimOverrides = scenario.overrides();
    const jar = cookieJar();
    const { callbackResponse } = await completeLogin(jar);
    assert.equal(callbackResponse.status, 502, scenario.name + '：应返回 502');
    const html = await callbackResponse.text();
    assert.match(html, /ID Token 验证失败/, scenario.name);
    assert.match(html, /id_token_claims_invalid/, scenario.name);
    assert.match(html, scenario.expect, scenario.name);
    assert.equal(jar.get('rp_session'), undefined, scenario.name + '：不得设置 rp_session');
  }
});

test('ID Token 签名被篡改：RS256 验签失败并提示原因', async () => {
  mock.state.toggles.tamperIdToken = true;
  const jar = cookieJar();
  const { callbackResponse } = await completeLogin(jar);
  assert.equal(callbackResponse.status, 502);
  const html = await callbackResponse.text();
  assert.match(html, /ID Token 验证失败/);
  assert.match(html, /id_token_signature_invalid/);
  assert.match(html, /JWT 签名校验失败/);
  // 错误页应说明验签所用 kid / 公钥
  assert.match(html, /header\.kid = mock-key-1/);
  assert.equal(jar.get('rp_session'), undefined);
});

test('userinfo 失败：降级为仅使用 ID Token 声明，并在资料页标注', async () => {
  mock.state.toggles.userinfoFail = true;
  const jar = cookieJar();
  const { callbackResponse } = await completeLogin(jar);
  assert.equal(callbackResponse.status, 302, 'userinfo 失败不应阻止建立会话');
  const profile = await get(rpBase + '/', { jar });
  assert.equal(profile.status, 200);
  const html = await profile.text();
  assert.match(html, /userinfo 获取失败，已降级/);
  assert.match(html, /仅来自 ID Token 声明/);
  assert.match(html, /userinfo 已降级/);
  assert.match(html, /已降级为仅使用 ID Token 声明/);
  assert.match(html, /Alice Aurora/);
  assert.match(html, /alice@aurora.dev/);
  // 来源标签应标明资料来自 ID Token
  assert.match(html, /来源：ID Token/);
  let hasFailureReason = false;
  try {
    hasFailureReason = html.includes('userinfo 返回 HTTP 500');
  } catch {
    hasFailureReason = false;
  }
  assert.ok(hasFailureReason, '应展示 userinfo 失败原因');
});

test('POST /refresh：使用 refresh_token 刷新令牌并写回轮换后的 refresh_token', async () => {
  // 未登录时刷新 → 401 错误页
  const anonymous = await post(rpBase + '/refresh', { jar: cookieJar() });
  assert.equal(anonymous.status, 401);
  assert.match(await anonymous.text(), /尚未登录/);

  const jar = cookieJar();
  const { callbackResponse } = await completeLogin(jar);
  assert.equal(callbackResponse.status, 302);

  const accessTokenBefore = [...mock.state.accessTokens.keys()].at(-1);
  const refreshTokensBefore = new Set(mock.state.refreshTokens.keys());
  const profileBefore = await (await get(rpBase + '/', { jar })).text();
  assert.ok(!profileBefore.includes('最近一次刷新令牌'));

  const tokenCountBefore = mock.state.tokenRequests.length;
  const refreshResponse = await post(rpBase + '/refresh', { jar });
  assert.equal(refreshResponse.status, 302);
  assert.equal(refreshResponse.headers.get('location'), '/');

  assert.equal(mock.state.tokenRequests.length, tokenCountBefore + 1);
  const refreshRequest = mock.state.tokenRequests.at(-1);
  assert.equal(refreshRequest.grantType, 'refresh_token');
  assert.equal(refreshRequest.authenticated, true);
  assert.ok(refreshRequest.params.refresh_token, '应提交 refresh_token');

  // mock 做 refresh_token 轮换：旧值失效、发放新值
  const newRefreshTokens = [...mock.state.refreshTokens.keys()].filter((token) => !refreshTokensBefore.has(token));
  assert.equal(newRefreshTokens.length, 1);
  assert.notEqual(refreshRequest.params.refresh_token, newRefreshTokens[0], '应使用旧 refresh_token 换取新 refresh_token');

  const accessTokenAfter = [...mock.state.accessTokens.keys()].at(-1);
  assert.notEqual(accessTokenAfter, accessTokenBefore, '应获得新的 access_token');
  const accessClaimsAfter = decodeJwt(accessTokenAfter).payload;

  const profileAfter = await (await get(rpBase + '/', { jar })).text();
  assert.match(profileAfter, /最近一次刷新令牌/);
  assert.match(profileAfter, /refresh_token 已轮换/);
  assert.match(profileAfter, /返回新 id_token/);
  assert.ok(profileAfter.includes(mock.state.lastIdToken), '资料页应展示刷新后的新 ID Token');
  assert.ok(profileAfter.includes('&quot;gen&quot;: ' + accessClaimsAfter.gen), '资料页应展示新的 access_token payload');

  // 第二次刷新应使用轮换后的新 refresh_token（旧值已被 mock 删除）
  const secondRefresh = await post(rpBase + '/refresh', { jar });
  assert.equal(secondRefresh.status, 302);
  const secondRequest = mock.state.tokenRequests.at(-1);
  assert.equal(secondRequest.params.refresh_token, newRefreshTokens[0]);
});

test('GET /logout：清除 RP 会话并跳转 Aurora ID 单点登出端点', async () => {
  const jar = cookieJar();
  const { callbackResponse } = await completeLogin(jar);
  assert.equal(callbackResponse.status, 302);
  const sessionId = jar.get('rp_session');
  assert.ok(sessionId);
  const idToken = mock.state.lastIdToken;

  const logoutResponse = await get(rpBase + '/logout', { jar });
  assert.equal(logoutResponse.status, 302);
  const location = new URL(logoutResponse.headers.get('location') ?? '');
  assert.equal(location.origin + location.pathname, mock.issuer + '/logout');
  assert.equal(location.searchParams.get('id_token_hint'), idToken);
  assert.equal(location.searchParams.get('post_logout_redirect_uri'), rpBase + '/');
  assert.equal(location.searchParams.get('client_id'), CLIENT_ID);

  // 本地会话与 cookie 已清除
  const cleared = rawSetCookie(logoutResponse, 'rp_session');
  assert.match(cleared, /Max-Age=0/);
  assert.equal(jar.get('rp_session'), undefined);
  const staleJar = cookieJar();
  staleJar.set('rp_session', sessionId);
  const stale = await get(rpBase + '/', { jar: staleJar });
  assert.equal(stale.status, 200);
  assert.match(await stale.text(), /使用 Aurora ID 登录/, '旧会话 ID 在登出后应失效');

  // 跟随到 mock 登出端点：应 302 回 RP 根地址
  const mockLogout = await get(location.toString());
  assert.equal(mockLogout.status, 302);
  assert.equal(mockLogout.headers.get('location'), rpBase + '/');
  const lastLogout = mock.state.logoutRequests.at(-1);
  assert.equal(lastLogout.idTokenHint, idToken);
  assert.equal(lastLogout.postLogoutRedirectUri, rpBase + '/');
  assert.equal(lastLogout.clientId, CLIENT_ID);
});
