/**
 * Aurora 示例应用（依赖方 / Relying Party）
 * ------------------------------------------------------------------
 * 演示接入 Aurora ID 的 OAuth 2.0 / OpenID Connect 授权码 + PKCE 流程：
 *
 *   GET /login     生成 state / nonce / PKCE，302 到 Aurora ID 授权端点
 *   GET /callback  校验 state → 服务端换取令牌 → 验证 ID Token → 调用 userinfo → 建立 RP 会话
 *   GET /          未登录显示落地页；已登录显示资料页（声明、验证结果、诊断信息）
 *   POST /refresh  使用 refresh_token 刷新令牌（可选加分项）
 *   GET /logout    清除 RP 会话，跳转 Aurora ID 完成单点登出
 *
 * 只依赖 Node 内置模块、自研框架 src/framework 与项目内 src/crypto/jwt.js。
 * 不包含任何 npm 依赖。
 */
import path from 'node:path';
import { createApp } from '../../src/framework/index.js';
import { decodeJwt } from '../../src/crypto/jwt.js';
import { loadConfig, RP_DIR } from './lib/config.js';
import { createOAuthClient, OAuthClientError } from './lib/oauth.js';
import { createStore, SESSION_COOKIE, TX_COOKIE, SESSION_TTL_SECONDS, PENDING_TTL_SECONDS } from './lib/store.js';
import { randomToken, pkceChallenge, safeEqualText } from './lib/security.js';
import { buildHomeView, buildProfileView } from './lib/view.js';

// ---------------------------------------------------------------------------
// 1. 配置与依赖
// ---------------------------------------------------------------------------
const config = loadConfig();

if (!config.clientSecret) {
  console.error('[rp-demo] 缺少客户端密钥（client_secret）。');
  console.error('[rp-demo] 请先在项目根目录执行 npm run seed 生成 data/seed.json，或设置环境变量 RP_CLIENT_SECRET。');
  process.exit(1);
}

const oauth = createOAuthClient(config);
const store = createStore();

/** 对外地址为 HTTPS 时，Cookie 附加 Secure 属性（仅经 HTTPS 传输）。 */
const COOKIE_SECURE = String(config.baseUrl).startsWith('https://');
/** rp_session cookie：HttpOnly、SameSite=Lax、Path=/、maxAge 8 小时。 */
const SESSION_COOKIE_OPTIONS = { httpOnly: true, sameSite: 'Lax', path: '/', maxAge: SESSION_TTL_SECONDS, secure: COOKIE_SECURE };
/** rp_tx cookie：只发给 /callback，10 分钟有效，用于把回调与发起登录的浏览器绑定。 */
const TX_COOKIE_OPTIONS = { httpOnly: true, sameSite: 'Lax', path: '/callback', maxAge: PENDING_TTL_SECONDS, secure: COOKIE_SECURE };

const app = createApp({
  name: 'rp-demo',
  viewsDir: path.join(RP_DIR, 'views'),
  layout: 'layout',
  errorView: 'error',
});

// 静态资源：/assets/style.css、/assets/favicon.svg
app.static('/assets', path.join(RP_DIR, 'public'));

// ---------------------------------------------------------------------------
// 2. 公共中间件：解析 RP 会话，填充模板公共局部变量
// ---------------------------------------------------------------------------
app.use(async (ctx, next) => {
  const sessionId = ctx.cookies.get(SESSION_COOKIE);
  let session = null;
  if (sessionId) {
    session = store.getSession(sessionId);
    // cookie 指向不存在/已过期的会话时顺手清除，避免浏览器一直带着无效 cookie。
    if (!session) ctx.cookies.clear(SESSION_COOKIE, SESSION_COOKIE_OPTIONS);
  }
  ctx.state.sessionId = session ? sessionId : null;
  ctx.state.session = session;

  const user = session ? session.user : null;
  const displayName = user && (user.name || user.email) ? String(user.name || user.email).trim() : '';

  ctx.locals = {
    ...ctx.locals,
    brand: 'Aurora 示例应用',
    issuer: config.issuer,
    clientId: config.clientId,
    loggedIn: Boolean(session),
    user,
    userInitial: displayName ? displayName.charAt(0).toUpperCase() : '',
    // 开源署名（二改与分发须保留，见 LICENSE / NOTICE）
    author: process.env.AUTHOR_NAME || 'YSD-build',
    repoUrl: process.env.REPO_URL || 'https://github.com/YSD-build/aurora-id',
  };

  await next();
});

// ---------------------------------------------------------------------------
// 3. 渲染辅助
// ---------------------------------------------------------------------------
/** 渲染页面：把公共局部变量与页面数据合并后交给自研模板引擎。 */
function renderPage(ctx, view, data = {}, status = 200) {
  return ctx.render(view, { ...ctx.locals, ...data }, { status });
}

/**
 * 渲染错误页（views/error.html）。
 * 字段与框架内置错误处理保持兼容：title / message / code。
 */
function renderError(ctx, options = {}) {
  const status = options.status ?? 400;
  const title = options.title || '登录未完成';
  const message = options.message || '登录过程中出现了错误。';
  const details = Array.isArray(options.details) ? options.details.filter(Boolean) : [];
  return renderPage(ctx, 'error', {
    title,
    documentTitle: title + ' · Aurora 示例应用',
    message,
    code: options.code || '',
    description: options.description || '',
    details,
    hasDetails: details.length > 0,
    hint: options.hint || '',
  }, status);
}

/** 把 OAuthClientError 转成错误页；未知异常继续上抛，由框架输出 500 错误页。 */
function handleOAuthError(ctx, error, fallbackTitle, hint) {
  if (!(error instanceof OAuthClientError)) throw error;
  console.warn('[rp-demo] ' + (error.code || 'oauth_error') + '：' + error.message + (error.description ? '（' + error.description + '）' : ''));
  return renderError(ctx, {
    status: error.httpStatus,
    title: error.title || fallbackTitle || '登录未完成',
    message: error.message,
    code: error.code,
    description: error.description,
    details: error.details,
    hint: error.hint || hint || '',
  });
}

/** 把 ID Token 声明与 userinfo 资料合并成会话里的用户对象（userinfo 优先）。 */
function mergeUser(claims, userinfo) {
  const merged = {
    sub: claims.sub,
    name: claims.name,
    email: claims.email,
    email_verified: claims.email_verified,
    picture: claims.picture,
    updated_at: claims.updated_at,
  };
  if (userinfo && userinfo.ok && userinfo.data) {
    for (const key of ['name', 'email', 'email_verified', 'picture', 'updated_at', 'preferred_username', 'locale']) {
      const value = userinfo.data[key];
      if (value !== undefined && value !== null && value !== '') merged[key] = value;
    }
  }
  // sub 永远以（已验签的）ID Token 为准；userinfo.sub 在建立会话前已核对一致。
  merged.sub = claims.sub;
  return merged;
}

/**
 * 仅用于页面展示：尝试把 access_token 当作 JWT 解码出 header / payload。
 * 不校验签名，也绝不用于任何授权判断；不透明令牌返回 null。
 */
function tryDecodeJwtForDisplay(token) {
  if (typeof token !== 'string' || token.split('.').length !== 3) return null;
  try {
    const decoded = decodeJwt(token);
    return { header: decoded.header, payload: decoded.payload };
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// 4. 路由
// ---------------------------------------------------------------------------

/** 首页：未登录显示落地页，已登录显示资料页。 */
app.get('/', async (ctx) => {
  const session = ctx.state.session;
  if (!session) {
    return renderPage(ctx, 'home', buildHomeView(config));
  }
  return renderPage(ctx, 'profile', buildProfileView(session, config));
});

/** 发起登录：GET /login。 */
app.get('/login', async (ctx) => {
  // 已有有效会话时直接回首页，避免重复授权。
  if (ctx.state.session) return ctx.redirect('/', 302);

  try {
    store.sweep();
    const discovery = await oauth.getDiscovery();

    // 每次登录都生成全新的 state / nonce / code_verifier。
    const state = randomToken(24); // base64url(24 字节) → 32 字符
    const nonce = randomToken(16); // base64url(16 字节) → 22 字符
    const codeVerifier = randomToken(32); // base64url(32 字节) → 43 字符（满足 RFC 7636 的 43~128 要求）
    const codeChallenge = pkceChallenge(codeVerifier); // base64url(sha256(code_verifier))

    // pending 事务以 state 为 key，10 分钟过期；回调时一次性取出并删除。
    store.createPending({ state, nonce, codeVerifier });

    // rp_tx cookie 只发给 /callback：把回调与发起登录的浏览器绑定，防止登录 CSRF。
    ctx.cookies.set(TX_COOKIE, state, TX_COOKIE_OPTIONS);

    const authUrl = new URL(discovery.authorization_endpoint);
    authUrl.searchParams.set('response_type', 'code');
    authUrl.searchParams.set('client_id', config.clientId);
    authUrl.searchParams.set('redirect_uri', config.redirectUri);
    authUrl.searchParams.set('scope', config.scope);
    authUrl.searchParams.set('state', state);
    authUrl.searchParams.set('nonce', nonce);
    authUrl.searchParams.set('code_challenge', codeChallenge);
    authUrl.searchParams.set('code_challenge_method', 'S256');

    console.log('[rp-demo] 发起授权请求（state=' + state.slice(0, 8) + '…，PKCE=S256）→ ' + discovery.authorization_endpoint);
    return ctx.redirect(authUrl.toString(), 302);
  } catch (error) {
    return handleOAuthError(ctx, error, '无法发起登录', '请确认 Aurora ID 认证服务器已启动，且 AURORA_ISSUER 配置正确。');
  }
});

/** 授权回调：GET /callback?code=...&state=...（或 ?error=...）。 */
app.get('/callback', async (ctx) => {
  const startedAt = Date.now();
  const clearTxCookie = () => ctx.cookies.clear(TX_COOKIE, { httpOnly: true, sameSite: 'Lax', path: '/callback', secure: COOKIE_SECURE });

  // ---- 1) 认证服务器直接返回错误（用户拒绝授权、请求参数非法等）----
  const queryError = ctx.query.get('error');
  if (queryError) {
    const errorState = ctx.query.get('state');
    if (errorState) store.consumePending(errorState); // 若 state 对应到未完成的登录事务，一并作废
    clearTxCookie();
    console.warn('[rp-demo] 授权端点返回错误：' + queryError);
    return renderError(ctx, {
      status: 400,
      title: '授权未完成',
      message: 'Aurora ID 返回了授权错误，登录未完成。',
      code: queryError,
      description: ctx.query.get('error_description') ?? '',
      hint: '如果刚刚在授权页取消了授权，可以返回首页重新点击“使用 Aurora ID 登录”。',
    });
  }

  // ---- 2) state 与 rp_tx cookie 双向核对（登录 CSRF 防护）----
  const state = ctx.query.get('state') ?? '';
  const txCookie = ctx.cookies.get(TX_COOKIE) ?? '';
  if (!state || !txCookie || !safeEqualText(state, txCookie)) {
    clearTxCookie();
    console.warn('[rp-demo] 回调 state 校验失败');
    return renderError(ctx, {
      status: 400,
      title: 'state 校验失败',
      message: '回调请求中的 state 与浏览器里的 rp_tx cookie 不一致，已拒绝本次登录。',
      code: 'invalid_state',
      hint: '这可能是重复打开的回调链接、过期的登录请求，或跨站请求伪造（CSRF）尝试。请返回首页重新发起登录。',
    });
  }

  // ---- 3) 取出并删除 pending 事务：无论后续成败，本次 state 都只能用一次 ----
  const consumed = store.consumePending(state);
  clearTxCookie();
  if (!consumed.ok) {
    console.warn('[rp-demo] 登录事务无效：' + consumed.reason);
    return renderError(ctx, {
      status: 400,
      title: '登录事务无效',
      message: consumed.reason === 'expired'
        ? '本次登录事务已超过 10 分钟有效期，已失效。'
        : '没有找到与 state 对应的登录事务：它可能已经被使用过，或者 RP 进程重启后内存中的事务已丢失。',
      code: consumed.reason === 'expired' ? 'transaction_expired' : 'transaction_not_found',
      hint: '每次登录只能使用一次授权码和事务；请返回首页重新发起登录。',
    });
  }
  const tx = consumed.tx;

  // ---- 4) 授权码 ----
  const code = ctx.query.get('code') ?? '';
  if (!code) {
    return renderError(ctx, {
      status: 400,
      title: '缺少授权码',
      message: '回调请求中没有 code 参数，无法在服务端换取令牌。',
      code: 'missing_code',
      hint: '请返回首页重新发起登录。',
    });
  }

  try {
    // ---- 5) 服务端用授权码 + code_verifier 交换令牌 ----
    // 授权码一次性：这里只调用一次 exchangeCode，失败后绝不重试同一个 code。
    const tokenResult = await oauth.exchangeCode({ code, codeVerifier: tx.codeVerifier });
    const tokenData = tokenResult.data;

    if (typeof tokenData.access_token !== 'string' || !tokenData.access_token) {
      throw new OAuthClientError('令牌端点未返回 access_token。', {
        code: 'missing_access_token', title: '令牌交换失败', httpStatus: 502, description: '响应中缺少 access_token 字段。',
      });
    }
    if (typeof tokenData.id_token !== 'string' || !tokenData.id_token) {
      throw new OAuthClientError('令牌端点未返回 id_token，无法完成 OIDC 登录。', {
        code: 'missing_id_token', title: '令牌交换失败', httpStatus: 502, description: '请确认授权请求的 scope 包含 openid。',
      });
    }
    if (typeof tokenData.token_type === 'string' && tokenData.token_type.toLowerCase() !== 'bearer') {
      throw new OAuthClientError('令牌端点返回了不支持的 token_type。', {
        code: 'unsupported_token_type', title: '令牌交换失败', httpStatus: 502, description: 'token_type = ' + tokenData.token_type + '，仅支持 Bearer。',
      });
    }

    // ---- 6) 验证 id_token：RS256 验签 + iss / aud / exp / nonce ----
    const verified = await oauth.verifyIdToken(tokenData.id_token, { expectedNonce: tx.nonce });

    // ---- 7) 调用 userinfo；失败时降级为仅使用 ID Token 声明 ----
    const userinfoResult = await oauth.fetchUserinfo(tokenData.access_token);
    let userinfo;
    if (!userinfoResult.ok) {
      userinfo = { ok: false, status: userinfoResult.status ?? 0, reason: userinfoResult.reason ?? '未知原因', data: null };
      console.warn('[rp-demo] userinfo 获取失败，已降级为仅使用 ID Token 声明：' + userinfo.reason);
    } else if (userinfoResult.data.sub !== verified.claims.sub) {
      // sub 不一致属于完整性问题（不能确定 access_token 属于同一个用户），不降级、直接拒绝建立会话。
      throw new OAuthClientError('userinfo 返回的 sub 与 ID Token 中的 sub 不一致，已中止登录。', {
        code: 'userinfo_sub_mismatch',
        title: 'userinfo 校验失败',
        httpStatus: 502,
        details: [
          'ID Token 的 sub：' + String(verified.claims.sub),
          'userinfo 的 sub：' + String(userinfoResult.data.sub ?? '(缺失)'),
          '为避免把会话绑定到错误的用户，RP 在 sub 不一致时不会建立会话。',
        ],
        hint: '请重新登录；若问题持续出现，请检查认证服务器的 userinfo 实现。',
      });
    } else {
      userinfo = { ok: true, status: userinfoResult.status, reason: '', data: userinfoResult.data };
    }

    // ---- 8) 合并资料、提取展示用摘要 ----
    const user = mergeUser(verified.claims, userinfo);
    const accessTokenJwt = tryDecodeJwtForDisplay(tokenData.access_token);
    const expiresIn = Number.isFinite(Number(tokenData.expires_in)) ? Number(tokenData.expires_in) : null;
    const refreshToken = typeof tokenData.refresh_token === 'string' && tokenData.refresh_token ? tokenData.refresh_token : null;
    const tokenType = typeof tokenData.token_type === 'string' && tokenData.token_type ? tokenData.token_type : 'Bearer';
    const scope = typeof tokenData.scope === 'string' && tokenData.scope ? tokenData.scope : config.scope;
    const audText = Array.isArray(verified.claims.aud) ? verified.claims.aud.join(', ') : String(verified.claims.aud ?? '');

    // ---- 9) 建立 RP 自己的会话 ----
    // 若浏览器原本带着旧会话（例如重新登录），先销毁旧会话，避免遗留。
    if (ctx.state.sessionId) store.destroySession(ctx.state.sessionId);
    const { id: sessionId, session } = store.createSession({
      user,
      idToken: tokenData.id_token,
      idTokenClaims: verified.claims,
      accessToken: tokenData.access_token,
      accessTokenClaims: accessTokenJwt ? accessTokenJwt.payload : null,
      accessTokenJwt,
      tokenType,
      scope,
      expiresIn,
      refreshToken,
      userinfo,
      diagnostics: {
        at: new Date().toISOString(),
        totalMs: Date.now() - startedAt,
        tokenEndpoint: {
          url: tokenResult.endpoint,
          status: tokenResult.status,
          elapsedMs: tokenResult.elapsedMs,
          tokenType,
          expiresIn,
          scope,
          hasRefreshToken: Boolean(refreshToken),
        },
        state: { cookieMatched: true, pendingConsumed: true },
        pkce: { method: 'S256', codeVerifierLength: tx.codeVerifier.length },
        idToken: {
          alg: verified.header.alg,
          kid: String(verified.header.kid ?? ''),
          iss: verified.claims.iss,
          aud: audText,
          exp: verified.claims.exp,
          nonce: verified.claims.nonce,
        },
        userinfo: { ok: userinfo.ok, status: userinfo.status, reason: userinfo.reason },
        refresh: null,
      },
    });

    // 设置 rp_session，同时 rp_tx 已在上面清除（两个 Set-Cookie 会一起写出）。
    ctx.cookies.set(SESSION_COOKIE, sessionId, SESSION_COOKIE_OPTIONS);
    console.log('[rp-demo] 登录成功：' + String(user.email || user.sub) + '（userinfo ' + (userinfo.ok ? '成功' : '降级') + '，会话有效至 ' + new Date(session.expiresAt).toISOString() + '）');
    return ctx.redirect('/', 302);
  } catch (error) {
    return handleOAuthError(
      ctx,
      error,
      '登录未完成',
      '授权码只能使用一次；每次失败后请返回首页重新发起登录，不要重复使用同一个回调地址或授权码。',
    );
  }
});

/** 刷新令牌（可选加分项）：POST /refresh，使用当前会话的 refresh_token 换取新令牌。 */
app.post('/refresh', async (ctx) => {
  const session = ctx.state.session;
  if (!session) {
    return renderError(ctx, {
      status: 401,
      title: '尚未登录',
      message: '当前浏览器没有有效的 RP 会话，无法刷新令牌。',
      code: 'not_authenticated',
      hint: '请返回首页重新登录。',
    });
  }
  if (!session.refreshToken) {
    return renderError(ctx, {
      status: 400,
      title: '无法刷新令牌',
      message: '当前会话没有 refresh_token，无法刷新令牌。',
      code: 'no_refresh_token',
      hint: '授权请求需要包含 offline_access scope，且用户在授权时同意；请返回首页重新登录。',
    });
  }

  try {
    const result = await oauth.refreshTokenGrant({ refreshToken: session.refreshToken });
    const data = result.data;
    if (typeof data.access_token !== 'string' || !data.access_token) {
      throw new OAuthClientError('刷新响应缺少 access_token。', { code: 'missing_access_token', title: '刷新令牌失败', httpStatus: 502 });
    }

    // 刷新时若返回新的 ID Token：仍然要验签并校验 iss / aud / exp；
    // 按 OIDC Core 12.2，刷新返回的 ID Token 不要求包含 nonce，因此这里跳过 nonce。
    let verified = null;
    if (typeof data.id_token === 'string' && data.id_token) {
      verified = await oauth.verifyIdToken(data.id_token, { expectedNonce: undefined });
    }

    const accessTokenJwt = tryDecodeJwtForDisplay(data.access_token);
    session.accessToken = data.access_token;
    session.accessTokenClaims = accessTokenJwt ? accessTokenJwt.payload : null;
    session.accessTokenJwt = accessTokenJwt;
    if (typeof data.scope === 'string' && data.scope) session.scope = data.scope;
    if (Number.isFinite(Number(data.expires_in))) session.expiresIn = Number(data.expires_in);
    if (verified) {
      session.idToken = data.id_token;
      session.idTokenClaims = verified.claims;
      // 用新的 ID Token 声明 + 已缓存的 userinfo 资料重新合并用户信息。
      session.user = mergeUser(verified.claims, session.userinfo ?? { ok: false });
    }
    // 写回新 refresh_token（若认证服务器做了轮换）；未返回时保留旧值。
    const rotated = typeof data.refresh_token === 'string' && Boolean(data.refresh_token);
    if (rotated) session.refreshToken = data.refresh_token;

    session.diagnostics.refresh = {
      at: new Date().toISOString(),
      status: result.status,
      elapsedMs: result.elapsedMs,
      newAccessToken: true,
      newIdToken: Boolean(verified),
      newRefreshToken: rotated,
    };
    console.log('[rp-demo] 令牌刷新成功' + (rotated ? '（refresh_token 已轮换）' : '') + '，sub=' + String(session.user.sub ?? ''));
    return ctx.redirect('/', 302);
  } catch (error) {
    return handleOAuthError(ctx, error, '刷新令牌失败', '当前会话在到期前仍然有效；如需继续使用，请返回首页重新登录。');
  }
});

/** 退出登录：清除 RP 会话，并跳转 Aurora ID 的单点登出端点。 */
app.get('/logout', async (ctx) => {
  const session = ctx.state.session;
  const sessionId = ctx.state.sessionId;

  // 先清除 RP 自己的会话与 cookie（无论后续跳转是否成功）。
  ctx.cookies.clear(SESSION_COOKIE, { httpOnly: true, sameSite: 'Lax', path: '/', secure: COOKIE_SECURE });
  ctx.cookies.clear(TX_COOKIE, { httpOnly: true, sameSite: 'Lax', path: '/callback', secure: COOKIE_SECURE });
  if (sessionId) store.destroySession(sessionId);

  if (!session || !session.idToken) return ctx.redirect('/', 302);

  // 带 id_token_hint 跳转认证服务器 /logout，由 Aurora ID 清除其会话后跳回 RP 根地址。
  const endSessionEndpoint = oauth.getEndSessionEndpoint();
  const logoutUrl = new URL(endSessionEndpoint);
  logoutUrl.searchParams.set('id_token_hint', session.idToken);
  logoutUrl.searchParams.set('post_logout_redirect_uri', config.postLogoutRedirectUri);
  logoutUrl.searchParams.set('client_id', config.clientId);

  console.log('[rp-demo] RP 会话已清除，跳转 Aurora ID 单点登出：' + endSessionEndpoint);
  return ctx.redirect(logoutUrl.toString(), 302);
});

// ---------------------------------------------------------------------------
// 5. 启动
// ---------------------------------------------------------------------------
let server;
try {
  server = await app.listen(config.port, config.host);
} catch (error) {
  if (error && error.code === 'EADDRINUSE') {
    console.error('[rp-demo] 端口 ' + config.port + ' 已被占用。请设置 RP_PORT 使用其他端口，并同步设置 RP_BASE_URL（以及在开发者控制台注册新的回调地址）。');
  } else {
    console.error('[rp-demo] 启动失败：' + (error && error.message ? error.message : String(error)));
  }
  process.exit(1);
}

console.log('');
console.log('  Aurora 示例应用（演示 RP）已启动');
console.log('  访问地址  : ' + config.baseUrl + '/');
console.log('  Issuer    : ' + config.issuer);
console.log('  Client ID : ' + config.clientId);
console.log('  回调地址  : ' + config.redirectUri);
console.log('  监听      : http://' + config.host + ':' + config.port);
console.log('  凭据来源  : ' + (process.env.RP_CLIENT_SECRET ? '环境变量 RP_CLIENT_SECRET' : (config.seedFound ? config.seedFile : '环境变量 RP_CLIENT_SECRET')));
console.log('');

// 优雅退出：关闭 HTTP 服务器。
for (const signal of ['SIGINT', 'SIGTERM']) {
  process.on(signal, () => {
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 1000).unref();
  });
}
