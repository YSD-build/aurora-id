import { createApp, createLogger, CSP_FORM_ACTION_REDIRECTS, CSP_LOGOUT_FRAMES } from './framework/index.js';

/** 这些页面的表单提交成功后会被 303/302 重定向到客户端已注册的外部回调地址，CSP 的 form-action 需要放行 http(s)。 */
const FORM_REDIRECT_VIEWS = new Set(['login', 'register', 'consent']);
/** 使用控制台侧边栏布局的页面。 */
const DASHBOARD_VIEWS = new Set(['console-overview', 'apps', 'app-form', 'app-detail', 'app-claim', 'account', 'activity', 'docs', 'verifiers', 'verifier-form', 'verifier-usage', 'mfa', 'mfa-setup', 'mfa-recovery', 'admin-overview', 'admin-users', 'admin-user', 'admin-clients', 'admin-audit']);

/** 仅允许站内路径，防止开放重定向（用于 /lang 的 next 参数）。 */
function sanitizeContinueLocal(value, fallback = '/') {
  const text = String(value ?? '').trim();
  if (!text.startsWith('/') || text.startsWith('//') || text.startsWith('/\\')) return fallback;
  if (text.includes('\r') || text.includes('\n') || text.length > 2048) return fallback;
  return text;
}

/** 根据当前路径计算控制台侧边栏的导航高亮状态。 */
function sidebarNav(path) {
  return {
    navOverview: path === '/console' || path === '/',
    navApps: path.startsWith('/apps'),
    navAccount: path === '/account',
    navActivity: path === '/activity',
    navDocs: path === '/docs',
    navCaptcha: path.startsWith('/captcha'),
    navAdmin: path.startsWith('/admin'),
    navAdminOverview: path === '/admin',
    navAdminUsers: path.startsWith('/admin/users'),
    navAdminClients: path.startsWith('/admin/clients'),
    navAdminAudit: path.startsWith('/admin/audit'),
    navAdminSettings: path.startsWith('/admin/settings'),
  };
}
import { loadConfig, VIEWS_DIR, PUBLIC_DIR } from './config.js';
import { openStore } from './store/db.js';
import { loadOrCreateKeys } from './crypto/keys.js';
import { ensureCsrfToken } from './auth/csrf.js';
import { SESSION_COOKIE, findSession, destroySession, clearSessionCookie, sessionUaHash } from './auth/sessions.js';
import { cleanupExpired } from './maintenance.js';
import { registerPageRoutes } from './routes/pages.js';
import { registerAccountRoutes } from './routes/account.js';
import { registerMfaRoutes } from './routes/mfa.js';
import { registerAdminRoutes } from './routes/admin.js';
import { getDictionary, normalizeLocale } from './i18n/index.js';
import { getSettings } from './auth/settings.js';
import { registerAppsRoutes } from './routes/apps.js';
import { registerConsoleRoutes } from './routes/console.js';
import { registerDocsRoute } from './routes/docs.js';
import { registerAuthExtraRoutes } from './routes/auth-extra.js';
import { registerOAuthExtraRoutes } from './routes/oauth-extra.js';
import { registerAuditRoutes } from './routes/audit.js';
import { registerCaptchaRoutes } from './routes/captcha.js';
import { registerCaptchaApiDocsRoute } from './routes/captcha-api.js';
import { registerMetricsRoutes } from './routes/metrics.js';
import { registerWebauthnRoutes } from './routes/webauthn.js';
import { buildOpenApiDocument } from './docs/openapi.js';
import { registerCaptchaAdminRoutes } from './routes/captcha-admin.js';
import { createConsoleMailer, createSmtpMailer } from './auth/mailer.js';
import { createRateLimiter, createStoreRateStore, byIp, byClientId } from './middleware/rate-limit.js';
import { openSqliteStore } from './store/sqlite-store.js';
import { createCors } from './middleware/cors.js';
import { createKeyRing } from './crypto/keyring.js';
import { loadOrCreateMfaKey, createSecretBox, migrateMfaSecrets } from './crypto/secret-box.js';
import { cleanupExpiredOneTimeTokens } from './auth/one-time-tokens.js';
import { createAuthorizeHandler, createConsentHandler } from './oauth/authorize.js';
import { createTokenHandler } from './oauth/token.js';
import { createUserinfoHandler } from './oauth/userinfo.js';
import { createRevokeHandler } from './oauth/revoke.js';
import { createDiscoveryHandler, createJwksHandler } from './oauth/discovery.js';
import { createLogoutGetHandler, createLogoutPostHandler } from './oauth/logout.js';

/**
 * 组装 Aurora ID 应用：框架 + 中间件 + 路由 + OAuth 2.0 / OIDC 端点。
 */
export function createAuroraApp(options = {}) {
  const config = options.config ?? loadConfig();
  // 存储后端：json（默认，单文件 JSON）| sqlite（node:sqlite，需 Node 22.5+）
  const store = options.store ?? (config.storage === 'sqlite' ? openSqliteStore(config.dataDir) : openStore(config.dataDir));
  const keys = options.keys ?? loadOrCreateKeys(config.dataDir);
  const logger = options.logger ?? createLogger({ service: 'aurora-id' }, { level: config.logLevel });

  // 限流计数持久化到 Store（data/rate-limits 随数据文件落盘），重启不清零、多实例可共享
  const rateStore = options.rateStore ?? createStoreRateStore(store);
  const tokenRateLimit = createRateLimiter({ max: 120, windowMs: 60_000, keyFn: byIp, message: '请求过于频繁，请稍后再试', store: rateStore });
  const captchaRateLimit = createRateLimiter({ max: 120, windowMs: 60_000, keyFn: byIp, message: '验证码请求过于频繁，请稍后再试', store: rateStore });
  const authActionRateLimit = createRateLimiter({ max: 40, windowMs: 60_000, keyFn: byIp, message: '请求过于频繁，请稍后再试', store: rateStore });
  const authActionPaths = new Set(['/register', '/forgot-password', '/reset-password', '/verify-email', '/account/email/verify-send']);
  const app = createApp({
    viewsDir: VIEWS_DIR,
    name: 'aurora-id',
    logger: options.requestLog === false ? null : logger,
    layout: 'layout',
    errorView: 'error',
    bodyLimit: 64 * 1024,
    trustProxy: config.trustProxy,
  });

  // 静态资源（/assets/*）
  app.static('/assets', PUBLIC_DIR, { cacheControl: 'public, max-age=0, must-revalidate' });

  // 可选 CORS（仅白名单 Origin；默认无白名单时不生效）
  if (config.corsOrigins?.length) {
    app.use(createCors({ origins: config.corsOrigins }));
  }

  // 按 IP 的基础限流：令牌端点、验证码服务、注册/找回密码等敏感表单
  app.use(async (ctx, next) => {
    if (ctx.path === '/oauth2/token' || ctx.path === '/oauth2/introspect' || ctx.path === '/oauth2/register') {
      return tokenRateLimit(ctx, next);
    }
    if (ctx.path === '/captcha/challenge' || ctx.path === '/captcha/verify' || ctx.path === '/login/captcha/challenge' || ctx.path === '/login/captcha/verify') {
      return captchaRateLimit(ctx, next);
    }
    if (authActionPaths.has(ctx.path)) return authActionRateLimit(ctx, next);
    await next();
  });

  // 请求上下文中间件：解析会话、准备 CSRF token、公共模板变量、页面渲染辅助
  app.use(async (ctx, next) => {
    const sid = ctx.cookies.get(SESSION_COOKIE);
    if (sid) {
      let session = findSession(store, sid);
      // 会话绑定校验：UA 指纹不一致说明 Cookie 可能被窃取 / 复制，直接作废该会话
      if (session && session.uaHash && config.sessionBindUserAgent !== false) {
        if (sessionUaHash(ctx.header('user-agent')) !== session.uaHash) {
          destroySession(store, sid);
          ctx.state.sessionUaMismatch = true;
          session = null;
        }
      }
      if (session) {
        const user = store.get('users', session.userId);
        if (user && !user.disabled) {
          ctx.state.session = session;
          ctx.state.sessionId = sid;
          ctx.state.user = user;
        } else {
          destroySession(store, sid);
          clearSessionCookie(ctx, config);
        }
      } else {
        clearSessionCookie(ctx, config);
      }
    }

    // 强制 MFA 策略：管理员开启后，未绑定 MFA 的用户登录后只能访问 MFA 设置相关页面
    if (ctx.state.user && !ctx.state.user.mfa?.enabled) {
      const settings = getSettings(store);
      if (settings.requireMfa) {
        const allowed = ctx.path === '/account/mfa'
          || ctx.path.startsWith('/account/mfa/')
          || ctx.path === '/logout'
          || ctx.path === '/lang'
          || ctx.path === '/login'
          || ctx.path.startsWith('/login/')
          || ctx.path === '/favicon.ico'
          || ctx.path.startsWith('/assets/');
        if (!allowed) return ctx.redirect('/account/mfa?force=1', 302);
      }
    }

    const csrfToken = ensureCsrfToken(ctx, config);
    const user = ctx.state.user;
    // 管理后台主题：classic（经典 OA）/ vivid（炫彩），持久化在 Cookie 中
    const adminTheme = ctx.cookies.get('aurora_admin_theme') === 'vivid' ? 'vivid' : 'classic';
    // 界面语言：Cookie 优先，未设置时默认中文
    const lang = normalizeLocale(ctx.cookies.get('aurora_lang'));
    const t = getDictionary(lang);
    ctx.locals = {
      brand: config.brand,
      issuer: config.issuer,
      csrfToken,
      lang,
      langIsEn: lang === 'en',
      langIsZh: lang !== 'en',
      t,
      adminTheme,
      adminThemeIsVivid: adminTheme === 'vivid',
      adminThemeIsClassic: adminTheme !== 'vivid',
      user: user ? { id: user.id, name: user.name, email: user.email, picture: user.picture ?? null, role: user.role ?? 'user', isAdmin: user.role === 'admin' } : null,
      currentPath: ctx.path,
      year: new Date().getFullYear(),
      author: config.author,
      repoUrl: config.repoUrl,
    };
    /** 渲染页面：自动合并公共变量。 */
    ctx.renderPage = (view, data = {}, renderOptions = {}) => {
      if (FORM_REDIRECT_VIEWS.has(view)) ctx.set('Content-Security-Policy', CSP_FORM_ACTION_REDIRECTS);
      // 已退出页可能以隐藏 iframe 加载 RP 的 front-channel logout 地址
      if (view === 'logged-out') ctx.set('Content-Security-Policy', CSP_LOGOUT_FRAMES);
      const dashboard = DASHBOARD_VIEWS.has(view);
      const nav = dashboard ? sidebarNav(ctx.path) : {};
      ctx.render(
        view,
        { ...ctx.locals, dashboard, ...nav, ...data },
        { status: renderOptions.status ?? 200, layout: renderOptions.layout },
      );
      return ctx;
    };
    await next();
  });

  const keyring = options.keyring ?? createKeyRing(config.dataDir);
  const mailer = options.mailer ?? (config.smtp?.host
    ? createSmtpMailer({ ...config.smtp, logger })
    : createConsoleMailer({ logger }));
  const secretBox = options.secretBox ?? createSecretBox(loadOrCreateMfaKey(config.dataDir, config.mfaEncryptionKey));
  const deps = { config, store, keys, keyring, logger, mailer, secretBox };
  // 启动时把历史明文的 MFA 密钥加密（幂等），避免密钥继续以明文落盘
  try {
    const migration = migrateMfaSecrets(store, secretBox);
    if (migration.migrated > 0) logger.info?.('mfa_secrets_migrated', migration);
  } catch (error) {
    logger.warn?.('mfa_secret_migration_failed', { error: error.message });
  }

  // ---------- OIDC 发现 / JWKS ----------
  const discovery = createDiscoveryHandler(deps);
  const jwks = createJwksHandler(deps);
  app.get('/.well-known/openid-configuration', discovery);
  app.get('/.well-known/oauth-authorization-server', discovery);
  app.get('/oauth2/jwks', jwks);
  app.get('/oauth2/v3/certs', jwks);

  // ---------- OAuth 2.0 / OIDC 核心端点 ----------
  const authorize = createAuthorizeHandler(deps);
  const consent = createConsentHandler(deps);
  const token = createTokenHandler(deps);
  const userinfo = createUserinfoHandler(deps);
  const revoke = createRevokeHandler(deps);
  app.get('/oauth2/auth', authorize);
  app.get('/oauth2/v2/auth', authorize);
  app.post('/oauth2/consent', consent);
  app.post('/oauth2/token', token);
  app.post('/oauth2/v4/token', token);
  app.get('/oauth2/userinfo', userinfo);
  app.post('/oauth2/userinfo', userinfo);
  app.get('/oauth2/v2/userinfo', userinfo);
  app.post('/oauth2/v2/userinfo', userinfo);
  app.post('/oauth2/revoke', revoke);

  // ---------- 登出（RP 发起 / 站内表单） ----------
  app.get('/logout', createLogoutGetHandler(deps));
  app.post('/logout', createLogoutPostHandler(deps));

  // ---------- 页面路由 ----------
  // 语言切换：写 Cookie 后回到原页面（无需登录）
  app.post('/lang', async (ctx) => {
    const body = await ctx.body();
    const next = sanitizeContinueLocal(body.next, '/');
    const lang = body.lang === 'en' ? 'en' : 'zh';
    ctx.cookies.set('aurora_lang', lang, {
      maxAge: 365 * 24 * 3600,
      httpOnly: true,
      sameSite: 'Lax',
      secure: config.cookieSecure,
      path: '/',
    });
    return ctx.redirect(next, 303);
  });

  registerPageRoutes(app, deps);
  registerAccountRoutes(app, deps);
  registerMfaRoutes(app, deps);
  registerAdminRoutes(app, deps);
  registerAppsRoutes(app, deps);
  registerConsoleRoutes(app, deps);
  registerDocsRoute(app, deps);
  registerAuthExtraRoutes(app, deps);
  registerOAuthExtraRoutes(app, deps);
  registerAuditRoutes(app, deps);
  registerCaptchaRoutes(app, deps);
  registerCaptchaApiDocsRoute(app, deps);
  registerMetricsRoutes(app, deps);
  registerWebauthnRoutes(app, deps);

  // 机器可读的 OpenAPI 3.0 文档
  app.get('/openapi.json', async (ctx) => {
    ctx.set('Cache-Control', 'no-store');
    return ctx.json(buildOpenApiDocument({ issuer: config.issuer, brand: config.brand }));
  });
  registerCaptchaAdminRoutes(app, deps);

  // 定期清理过期数据
  const cleanupTimer = setInterval(() => {
    try {
      cleanupExpired(store);
      cleanupExpiredOneTimeTokens(store);
    } catch (error) {
      logger.warn('cleanup_failed', { error: error.message });
    }
  }, 10 * 60 * 1000);
  if (typeof cleanupTimer.unref === 'function') cleanupTimer.unref();

  let server = null;

  async function listen(port = config.port, host = config.host) {
    server = await app.listen(port, host);
    return server;
  }

  async function close() {
    clearInterval(cleanupTimer);
    if (server) {
      await new Promise((resolve) => {
        server.close(() => resolve());
        if (typeof server.closeIdleConnections === 'function') server.closeIdleConnections();
      });
      server = null;
    }
    await store.close();
  }

  return {
    app,
    config,
    store,
    keys,
    logger,
    deps,
    listen,
    close,
    get server() {
      return server;
    },
  };
}
