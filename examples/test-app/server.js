/**
 * Aurora 测试应用（examples/test-app）
 *
 * 一个"普通业务系统"样子的测试应用，用来验证两种登录方式：
 *   1. 本应用自己的账号密码登录（本地会话）
 *   2. "其他登录方式"：使用 Aurora ID 登录（OAuth 2.0 授权码 + PKCE + OIDC ID Token 验签）
 *
 * 访问路径：
 *   GET  /              主页（含登录入口）
 *   GET  /login         登录页（本地账号密码表单 + 其他登录方式）
 *   POST /login         本地账号密码登录
 *   GET  /auth/aurora   发起 Aurora ID 授权（生成 state / nonce / PKCE）
 *   GET  /callback      Aurora ID 回调：换令牌、验签 ID Token、建立会话
 *   GET  /console       控制台：展示登录时间与退出登录按钮
 *   POST /logout        退出登录（Aurora 登录的会话会同时退出 Aurora ID）
 *
 * 复用自研框架（src/framework）与示例 RP 的 OIDC 客户端模块（examples/rp-demo/lib/oauth.js）。
 * 会话保存在内存中，进程重启后需要重新登录；零 npm 依赖。
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createApp, HttpError, CSP_FORM_ACTION_REDIRECTS } from '../../src/framework/index.js';
import { createOAuthClient, OAuthClientError } from '../rp-demo/lib/oauth.js';
import { randomToken, safeEqualText, pkceChallenge } from '../rp-demo/lib/security.js';

const DIR = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(DIR, '..', '..');

/* ------------------------------------------------------------------ *
 * 配置
 * ------------------------------------------------------------------ */

function readSeed() {
  try {
    return JSON.parse(fs.readFileSync(path.join(ROOT, 'data', 'seed.json'), 'utf8'));
  } catch {
    return null;
  }
}

const seed = readSeed();
const env = process.env;
const PORT = Number(env.TEST_APP_PORT || 4200);
const HOST = String(env.TEST_APP_HOST || '127.0.0.1');
const BASE_URL = String(env.TEST_APP_BASE_URL || 'http://localhost:' + PORT).replace(/\/+$/, '');
const ISSUER = String(env.AURORA_ISSUER || seed?.issuer || 'http://localhost:4000').replace(/\/+$/, '');
const CLIENT_ID = String(env.TEST_APP_CLIENT_ID || seed?.testAppClient?.clientId || 'test-app');
const CLIENT_SECRET = String(env.TEST_APP_CLIENT_SECRET || seed?.testAppClient?.clientSecret || '');
const SCOPE = String(env.TEST_APP_SCOPE || 'openid email profile');
// 滑块验证码凭据（由 seed 写入 data/seed.json；前端不接触 keySecret）
const CAPTCHA_DISABLED = env.CAPTCHA_DISABLED === '1';
const CAPTCHA_KEY_ID = CAPTCHA_DISABLED ? '' : String(env.CAPTCHA_KEY_ID || seed?.testAppCaptcha?.keyId || '');
const CAPTCHA_KEY_SECRET = CAPTCHA_DISABLED ? '' : String(env.CAPTCHA_KEY_SECRET || seed?.testAppCaptcha?.keySecret || '');
const CAPTCHA_ENABLED = Boolean(CAPTCHA_KEY_ID && CAPTCHA_KEY_SECRET);
const COOKIE_SECURE = BASE_URL.startsWith('https://');
// 开源署名（二改与分发须保留，见 LICENSE / NOTICE；发布前用 scripts/set-attribution.sh 替换占位符）
const AUTHOR_NAME = String(env.AUTHOR_NAME || 'YSD-build');
const REPO_URL = String(env.REPO_URL || 'https://github.com/YSD-build/aurora-id');

if (!CLIENT_SECRET) {
  console.error('[test-app] 缺少客户端密钥（testAppClient.clientSecret）。');
  console.error('[test-app] 请先在项目根目录执行 npm run seed 生成 data/seed.json，或设置环境变量 TEST_APP_CLIENT_SECRET。');
  process.exit(1);
}

const oauth = createOAuthClient({
  issuer: ISSUER,
  clientId: CLIENT_ID,
  clientSecret: CLIENT_SECRET,
  redirectUri: BASE_URL + '/callback',
  postLogoutRedirectUri: BASE_URL + '/',
  scope: SCOPE,
});

/** 本应用自己的测试账号（本地账号密码登录，与 Aurora ID 账户无关）。 */
const LOCAL_USERS = [
  { email: 'tester@test.local', password: 'Test#2026', name: '测试用户' },
  { email: 'admin@test.local', password: 'Admin#2026', name: '管理员' },
];

/* ------------------------------------------------------------------ *
 * 会话与状态（内存）
 * ------------------------------------------------------------------ */

const SESSION_COOKIE = 'testapp_session';
const CSRF_COOKIE = 'testapp_csrf';
const TX_COOKIE = 'testapp_tx';
const SESSION_TTL_MS = 8 * 60 * 60 * 1000;
const PENDING_TTL_MS = 10 * 60 * 1000;

/** sessionId -> { id, method: 'local'|'aurora', name, email, subject?, loginAt, expiresAt, idToken?, accessToken?, refreshToken? } */
const sessions = new Map();
/** state -> { nonce, codeVerifier, createdAt } */
const pending = new Map();

const DATE_TIME_FORMATTER = new Intl.DateTimeFormat('zh-CN', {
  timeZone: 'Asia/Shanghai',
  year: 'numeric',
  month: '2-digit',
  day: '2-digit',
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
  hour12: false,
});

/** 格式化为 2026-12-20 04:56:12（北京时间，便于展示"登录时间"）。 */
function formatDateTime(value) {
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) return '';
  const parts = Object.fromEntries(DATE_TIME_FORMATTER.formatToParts(date).map((part) => [part.type, part.value]));
  return parts.year + '-' + parts.month + '-' + parts.day + ' ' + parts.hour + ':' + parts.minute + ':' + parts.second;
}

function prunePending() {
  const now = Date.now();
  for (const [state, tx] of pending) {
    if (now - tx.createdAt > PENDING_TTL_MS) pending.delete(state);
  }
}

function createSession(input) {
  const session = {
    id: randomToken(24),
    method: input.method,
    name: input.name,
    email: input.email,
    subject: input.subject ?? null,
    loginAt: new Date().toISOString(),
    expiresAt: Date.now() + SESSION_TTL_MS,
    idToken: input.idToken ?? null,
    accessToken: input.accessToken ?? null,
    refreshToken: input.refreshToken ?? null,
  };
  sessions.set(session.id, session);
  if (sessions.size > 5000) {
    const now = Date.now();
    for (const [id, item] of sessions) if (item.expiresAt <= now) sessions.delete(id);
  }
  return session;
}

function destroySession(ctx) {
  const sessionId = ctx.cookies.get(SESSION_COOKIE);
  if (sessionId) sessions.delete(sessionId);
  ctx.cookies.clear(SESSION_COOKIE, { httpOnly: true, sameSite: 'Lax', path: '/', secure: COOKIE_SECURE });
}

function setSessionCookie(ctx, sessionId) {
  ctx.cookies.set(SESSION_COOKIE, sessionId, { httpOnly: true, sameSite: 'Lax', path: '/', maxAge: SESSION_TTL_MS / 1000, secure: COOKIE_SECURE });
}

function clearTxCookie(ctx) {
  ctx.cookies.clear(TX_COOKIE, { httpOnly: true, sameSite: 'Lax', path: '/callback', secure: COOKIE_SECURE });
}

/** 读取当前会话；过期或不存在返回 null。 */
function readSession(ctx) {
  const sessionId = ctx.cookies.get(SESSION_COOKIE);
  if (!sessionId) return null;
  const session = sessions.get(sessionId);
  if (!session) return null;
  if (session.expiresAt <= Date.now()) {
    sessions.delete(sessionId);
    return null;
  }
  return session;
}

function sessionViewModel(session) {
  const isAurora = session.method === 'aurora';
  return {
    name: session.name,
    email: session.email,
    subject: session.subject ?? '',
    methodLabel: isAurora ? 'Aurora ID 单点登录' : '本应用账号密码',
    methodClass: isAurora ? 'badge-aurora' : 'badge-local',
    loginAtText: formatDateTime(session.loginAt),
    loginAtIso: session.loginAt,
    expiresAtText: formatDateTime(session.expiresAt),
    logoutHint: isAurora
      ? '你通过 Aurora ID 登录：退出登录会同时结束本应用会话与 Aurora ID 的单点登录会话。'
      : '你通过本应用账号密码登录：退出登录会结束本应用会话并返回首页。',
  };
}

/* ------------------------------------------------------------------ *
 * 应用与中间件
 * ------------------------------------------------------------------ */

const app = createApp({
  name: 'aurora-test-app',
  viewsDir: path.join(DIR, 'views'),
  layout: 'layout',
  errorView: 'error',
});

app.static('/assets', path.join(DIR, 'public'));

// 会话、CSRF 与公共模板变量
app.use(async (ctx, next) => {
  const session = readSession(ctx);
  ctx.state.session = session;
  ctx.state.user = session ? { name: session.name, email: session.email, method: session.method } : null;

  let csrfToken = ctx.cookies.get(CSRF_COOKIE);
  if (!csrfToken || csrfToken.length < 16) {
    csrfToken = randomToken(24);
    ctx.cookies.set(CSRF_COOKIE, csrfToken, { httpOnly: true, sameSite: 'Lax', path: '/', secure: COOKIE_SECURE, maxAge: 7 * 24 * 3600 });
  }
  ctx.state.csrfToken = csrfToken;
  ctx.locals = {
    brand: 'Aurora 测试应用',
    user: ctx.state.user,
    csrfToken,
    currentPath: ctx.path,
    year: new Date().getFullYear(),
    author: AUTHOR_NAME,
    repoUrl: REPO_URL,
  };
  await next();
});

/** 主页/控制台的"退出登录"表单在 Aurora 会话下会 302 到 sso.tokenr.xyz/logout（跨域），form-action 需允许 http(s) 跳转。 */
const FORM_REDIRECT_VIEWS = new Set(['home', 'console', 'error']);

function renderPage(ctx, view, data = {}, options = {}) {
  if (FORM_REDIRECT_VIEWS.has(view)) ctx.set('Content-Security-Policy', CSP_FORM_ACTION_REDIRECTS);
  ctx.render(view, { ...ctx.locals, ...data }, { status: options.status ?? 200, layout: options.layout });
  return ctx;
}

function renderError(ctx, status, title, message, extra = {}) {
  return renderPage(ctx, 'error', { title, status, message, ...extra }, { status });
}

function verifyCsrf(ctx, submitted) {
  const cookieToken = ctx.cookies.get(CSRF_COOKIE);
  const value = Array.isArray(submitted) ? submitted[0] : submitted;
  if (!cookieToken || !value || !safeEqualText(cookieToken, String(value))) {
    throw new HttpError(403, '表单已过期或校验失败，请刷新页面后重试', { code: 'csrf_failed' });
  }
}

/* ------------------------------------------------------------------ *
 * 路由
 * ------------------------------------------------------------------ */

app.get('/', async (ctx) => {
  renderPage(ctx, 'home', { title: '首页' });
});

app.get('/healthz', async (ctx) => {
  ctx.json({ status: 'ok', service: 'aurora-test-app', issuer: ISSUER, clientId: CLIENT_ID, baseUrl: BASE_URL });
});

// ---------- 滑块验证码代理（服务端持有 secret，前端不接触） ----------
app.get('/captcha/challenge', async (ctx) => {
  if (!CAPTCHA_ENABLED) return ctx.json({ error: 'captcha_not_configured', error_description: '验证码未配置' }, 503);
  try {
    const url = new URL(ISSUER + '/captcha/challenge');
    url.searchParams.set('keyId', CAPTCHA_KEY_ID);
    url.searchParams.set('keySecret', CAPTCHA_KEY_SECRET);
    url.searchParams.set('clientId', CLIENT_ID);
    const res = await fetch(url, { signal: AbortSignal.timeout(5000) });
    const data = await res.json();
    ctx.set('Cache-Control', 'no-store');
    return ctx.json(data, res.status);
  } catch (error) {
    return ctx.json({ error: 'captcha_unavailable', error_description: error.message }, 502);
  }
});

app.post('/captcha/verify', async (ctx) => {
  if (!CAPTCHA_ENABLED) return ctx.json({ ok: false }, 200);
  try {
    const body = await ctx.body();
    const res = await fetch(ISSUER + '/captcha/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        keyId: CAPTCHA_KEY_ID,
        keySecret: CAPTCHA_KEY_SECRET,
        id: String(body.id ?? ''),
        answer: body.answer,
        purpose: body.purpose ?? '',
      }),
      signal: AbortSignal.timeout(5000),
    });
    const data = await res.json();
    ctx.set('Cache-Control', 'no-store');
    return ctx.json(data, res.status);
  } catch (error) {
    return ctx.json({ ok: false }, 200);
  }
});

// ---------- 登录页（本地账号密码 + 其他登录方式） ----------
app.get('/login', async (ctx) => {
  if (ctx.state.session) return ctx.redirect('/console', 302);
  const error = ctx.query.get('error') === 'aurora_failed' ? (ctx.query.get('message') || 'Aurora ID 登录未完成，请重试。') : null;
  renderPage(ctx, 'login', {
    title: '登录',
    email: '',
    error,
    hintAccount: LOCAL_USERS[0],
    captchaEnabled: Boolean(CAPTCHA_ENABLED),
  });
});

app.post('/login', async (ctx) => {
  const body = await ctx.body();
  verifyCsrf(ctx, body._csrf);
  const email = String(body.email ?? '').trim().toLowerCase();
  const password = String(body.password ?? '');

  // 滑块验证码校验（通过认证中心公共 API，服务端持有 secret）
  if (CAPTCHA_ENABLED) {
    const captchaId = String(body.captcha_id ?? '');
    const captchaAnswer = String(body.captcha_answer ?? '');
    let passed = false;
    if (captchaId && captchaAnswer) {
      try {
        const res = await fetch(ISSUER + '/captcha/verify', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ keyId: CAPTCHA_KEY_ID, keySecret: CAPTCHA_KEY_SECRET, id: captchaId, answer: captchaAnswer, purpose: 'login' }),
          signal: AbortSignal.timeout(5000),
        });
        passed = (await res.json()).ok === true;
      } catch { passed = false; }
    }
    if (!passed) {
      return renderPage(ctx, 'login', {
        title: '登录', email, error: '安全验证失败，请拖动滑块完成验证。',
        hintAccount: LOCAL_USERS[0], captchaEnabled: true,
      });
    }
  }

  const account = LOCAL_USERS.find((item) => item.email === email);
  if (!account || !safeEqualText(account.password, password)) {
    return renderPage(ctx, 'login', {
      title: '登录',
      email,
      error: '邮箱或密码不正确，请重试。',
      hintAccount: LOCAL_USERS[0],
      captchaEnabled: Boolean(CAPTCHA_ENABLED),
    });
  }
  if (ctx.state.session) destroySession(ctx);
  const session = createSession({ method: 'local', name: account.name, email: account.email });
  setSessionCookie(ctx, session.id);
  return ctx.redirect('/console', 303);
});

// ---------- Aurora ID 登录（其他登录方式） ----------
app.get('/auth/aurora', async (ctx) => {
  if (ctx.state.session) return ctx.redirect('/console', 302);
  prunePending();
  try {
    const discovery = await oauth.getDiscovery();
    const state = randomToken(24);
    const nonce = randomToken(16);
    const codeVerifier = randomToken(32);
    pending.set(state, { nonce, codeVerifier, createdAt: Date.now() });
    ctx.cookies.set(TX_COOKIE, state, { httpOnly: true, sameSite: 'Lax', path: '/callback', maxAge: PENDING_TTL_MS / 1000, secure: COOKIE_SECURE });

    const authorizationUrl = new URL(discovery.authorization_endpoint);
    authorizationUrl.searchParams.set('response_type', 'code');
    authorizationUrl.searchParams.set('client_id', CLIENT_ID);
    authorizationUrl.searchParams.set('redirect_uri', BASE_URL + '/callback');
    authorizationUrl.searchParams.set('scope', SCOPE);
    authorizationUrl.searchParams.set('state', state);
    authorizationUrl.searchParams.set('nonce', nonce);
    authorizationUrl.searchParams.set('code_challenge', pkceChallenge(codeVerifier));
    authorizationUrl.searchParams.set('code_challenge_method', 'S256');
    return ctx.redirect(authorizationUrl.toString(), 302);
  } catch (error) {
    console.error('[test-app] 发起 Aurora ID 授权失败:', error?.message ?? error);
    return renderError(ctx, 502, '无法连接 Aurora ID', '无法获取 Aurora ID 的授权端点，请稍后重试。', { detail: error?.message ?? String(error) });
  }
});

app.get('/callback', async (ctx) => {
  const query = ctx.query;
  const state = query.get('state') ?? '';
  const code = query.get('code') ?? '';
  const txCookie = ctx.cookies.get(TX_COOKIE) ?? '';
  const tx = state ? pending.get(state) : null;
  if (state) pending.delete(state);
  clearTxCookie(ctx);

  const fail = (message, detail = '', status = 400) => {
    console.error('[test-app] Aurora 回调失败:', message, detail || '');
    return renderError(ctx, status, 'Aurora ID 登录失败', message, { detail, backLogin: true });
  };

  const oauthError = query.get('error');
  if (oauthError) {
    return fail(query.get('error_description') || ('Aurora ID 返回错误：' + oauthError), 'error=' + oauthError);
  }
  if (!state || !txCookie || !safeEqualText(state, txCookie)) {
    return fail('登录状态校验失败（state 不匹配），请返回登录页重新发起。');
  }
  if (!tx || Date.now() - tx.createdAt > PENDING_TTL_MS) {
    return fail('登录请求已过期或已被使用，请返回登录页重新发起。');
  }
  if (!code) return fail('回调中缺少授权码（code）。');

  let tokenData;
  try {
    const exchanged = await oauth.exchangeCode({ code, codeVerifier: tx.codeVerifier });
    tokenData = exchanged.data;
  } catch (error) {
    const detail = error instanceof OAuthClientError ? [error.description, ...(error.details ?? [])].filter(Boolean).join('；') : (error?.message ?? String(error));
    return fail('使用授权码换取令牌失败，请返回登录页重试。', detail, 502);
  }

  let claims;
  try {
    const verified = await oauth.verifyIdToken(tokenData.id_token, { expectedNonce: tx.nonce });
    claims = verified.claims;
  } catch (error) {
    const detail = error instanceof OAuthClientError ? [error.description, ...(error.details ?? [])].filter(Boolean).join('；') : (error?.message ?? String(error));
    return fail('ID Token 校验失败，登录已中止。', detail, 502);
  }

  // userinfo 为可选增强：失败时降级只用 ID Token 声明
  const userinfo = await oauth.fetchUserinfo(tokenData.access_token);
  const profile = userinfo.ok && userinfo.data ? userinfo.data : {};
  const name = String(profile.name || claims.name || (claims.email ? String(claims.email).split('@')[0] : '') || 'Aurora 用户');
  const email = String(profile.email || claims.email || '');
  if (profile.sub && claims.sub && profile.sub !== claims.sub) {
    return fail('用户信息校验失败（userinfo 与 ID Token 的 sub 不一致），登录已中止。', '', 502);
  }

  if (ctx.state.session) destroySession(ctx);
  const session = createSession({
    method: 'aurora',
    name,
    email,
    subject: claims.sub,
    idToken: tokenData.id_token,
    accessToken: tokenData.access_token,
    refreshToken: tokenData.refresh_token ?? null,
  });
  setSessionCookie(ctx, session.id);
  return ctx.redirect('/console', 303);
});

// ---------- 控制台（登录时间 + 退出登录） ----------
app.get('/console', async (ctx) => {
  const session = ctx.state.session;
  if (!session) return ctx.redirect('/login', 302);
  renderPage(ctx, 'console', { title: '控制台', session: sessionViewModel(session) });
});

app.post('/logout', async (ctx) => {
  const body = await ctx.body();
  verifyCsrf(ctx, body._csrf);
  const session = ctx.state.session;
  destroySession(ctx);
  if (session && session.method === 'aurora' && session.idToken) {
    // 单点登出：同时结束 Aurora ID 的登录会话，并跳回本应用首页
    const logoutUrl = new URL(oauth.getEndSessionEndpoint());
    logoutUrl.searchParams.set('id_token_hint', session.idToken);
    logoutUrl.searchParams.set('post_logout_redirect_uri', BASE_URL + '/');
    logoutUrl.searchParams.set('client_id', CLIENT_ID);
    return ctx.redirect(logoutUrl.toString(), 302);
  }
  return ctx.redirect('/', 303);
});

/* ------------------------------------------------------------------ *
 * 启动
 * ------------------------------------------------------------------ */

const server = await app.listen(PORT, HOST);
const address = server.address();
const actualPort = typeof address === 'object' && address ? address.port : PORT;
console.log('');
console.log('  Aurora 测试应用已启动');
console.log('  访问地址  : ' + BASE_URL + (actualPort === PORT ? '' : '（实际监听端口 ' + actualPort + '）'));
console.log('  Aurora ID : ' + ISSUER);
console.log('  Client ID : ' + CLIENT_ID);
console.log('  回调地址  : ' + BASE_URL + '/callback');
console.log('  本地测试账号: ' + LOCAL_USERS.map((item) => item.email + ' / ' + item.password).join('，'));
console.log('');

let closing = false;
async function shutdown(signal) {
  if (closing) return;
  closing = true;
  console.log('[test-app] 收到 ' + signal + '，正在关闭…');
  await new Promise((resolve) => server.close(() => resolve()));
  process.exit(0);
}
process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
