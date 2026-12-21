import { verifyCsrf } from '../auth/csrf.js';
import { createUser, verifyUserCredentials, UserError } from '../auth/users.js';
import { createSession, destroySession, setSessionCookie, sanitizeContinue, extractClientIdFromContinue, MFA_COOKIE, MFA_PENDING_TTL_SECONDS, setMfaCookie, clearMfaCookie } from '../auth/sessions.js';
import { recordAudit } from '../auth/audit.js';
import { findClientByClientId } from '../oauth/clients.js';
import { randomToken } from '../crypto/tokens.js';
import { verifyTotp, consumeRecoveryCode } from '../auth/totp.js';
import { issueSystemCaptcha, verifySystemCaptcha, verifySystemCaptchaForLogin } from '../captcha/captcha.js';

/**
 * 公共页面路由：首页、登录、注册、已退出页、健康检查。
 */
export function registerPageRoutes(app, deps) {
  const { config, store } = deps;

  // 登录失败限流（内存滑动窗口）：同一 IP 在时间窗内失败次数达到阈值后暂时拒绝尝试
  const loginFailures = new Map();
  const loginWindowMs = config.loginWindowSeconds * 1000;
  const loginMaxFailures = config.loginMaxFailures;
  const activeFailure = (ip) => {
    const entry = loginFailures.get(ip);
    if (!entry) return null;
    if (Date.now() - entry.firstAt > loginWindowMs) {
      loginFailures.delete(ip);
      return null;
    }
    return entry;
  };
  const isLoginLimited = (ip) => {
    const entry = activeFailure(ip);
    return entry !== null && entry.count >= loginMaxFailures;
  };
  const noteLoginFailure = (ip) => {
    const now = Date.now();
    const entry = activeFailure(ip) ?? { count: 0, firstAt: now };
    entry.count += 1;
    loginFailures.set(ip, entry);
    if (loginFailures.size > 5000) {
      for (const [key, value] of loginFailures) {
        if (now - value.firstAt > loginWindowMs) loginFailures.delete(key);
      }
    }
  };
  const clearLoginFailures = (ip) => {
    loginFailures.delete(ip);
  };
  const loginCaptchaAfter = Number.isFinite(config.loginCaptchaAfter) ? config.loginCaptchaAfter : 3;
  const captchaRequiredFor = (ip) => {
    if (!(loginCaptchaAfter > 0)) return false;
    const entry = activeFailure(ip);
    return entry !== null && entry.count >= loginCaptchaAfter;
  };

  app.get('/', async (ctx) => {
    const endpoints = [
      { label: '发现文档', url: config.issuer + '/.well-known/openid-configuration' },
      { label: '授权端点', url: config.issuer + '/oauth2/auth' },
      { label: '令牌端点', url: config.issuer + '/oauth2/token' },
      { label: 'UserInfo', url: config.issuer + '/oauth2/userinfo' },
      { label: 'JWKS', url: config.issuer + '/oauth2/jwks' },
    ];
    ctx.renderPage('home', {
      title: '一个账户，畅享所有应用',
      endpoints,
      stats: { users: store.collection('users').length, apps: store.collection('clients').length },
    });
  });

  app.get('/healthz', async (ctx) => {
    ctx.json({ status: 'ok', service: 'aurora-id', issuer: config.issuer, time: new Date().toISOString() });
  });

  app.get('/favicon.ico', async (ctx) => {
    ctx.redirect('/assets/favicon.svg', 302);
  });

  // ---------- 登录 ----------
  app.get('/login', async (ctx) => {
    const reauth = ctx.query.get('reauth') === '1';
    const continuePath = sanitizeContinue(ctx.query.get('continue'), '/account');
    const hint = ctx.query.get('login_hint') ?? '';
    if (ctx.state.user && !reauth) return ctx.redirect(continuePath, 302);

    const clientId = extractClientIdFromContinue(continuePath);
    const client = clientId ? findClientByClientId(store, clientId) : null;
    const notice = ctx.query.get('registered') === '1'
      ? '账户已创建，请登录。'
      : ctx.query.get('mfa_failed') === '1'
        ? '两步验证失败次数过多，请重新登录。'
        : null;
    ctx.renderPage('login', {
      title: '登录',
      email: hint || (ctx.state.user?.email ?? ''),
      error: null,
      notice,
      continue: continuePath,
      appName: client?.name ?? null,
      registerUrl: '/register?continue=' + encodeURIComponent(continuePath),
      hideHeader: true,
      captchaRequired: captchaRequiredFor(ctx.ip),
    });
  });

  app.post('/login', async (ctx) => {
    const body = await ctx.body();
    verifyCsrf(ctx, body._csrf);
    const continuePath = sanitizeContinue(body.continue, '/account');
    const email = String(body.email ?? '').trim();
    const password = String(body.password ?? '');
    const clientId = extractClientIdFromContinue(continuePath);
    const client = clientId ? findClientByClientId(store, clientId) : null;
    const renderLogin = (error, status = 200) => {
      ctx.renderPage(
        'login',
        {
          title: '登录',
          email,
          error,
          notice: null,
          continue: continuePath,
          appName: client?.name ?? null,
          registerUrl: '/register?continue=' + encodeURIComponent(continuePath),
          hideHeader: true,
          captchaRequired: captchaRequiredFor(ctx.ip),
        },
        { status },
      );
    };

    if (isLoginLimited(ctx.ip)) {
      recordAudit(store, { type: 'user.login_failed', ip: ctx.ip, detail: 'rate_limited:' + email.slice(0, 80) });
      return renderLogin('尝试次数过多，请稍后再试（' + Math.ceil(loginWindowMs / 60000) + ' 分钟内最多失败 ' + loginMaxFailures + ' 次）', 429);
    }
    // 连续失败达到阈值：要求先完成滑块安全验证（服务端内部验证器，不暴露密钥）
    if (captchaRequiredFor(ctx.ip)) {
      const captchaOk = verifySystemCaptchaForLogin(store, {
        id: String(body.captcha_id ?? ''),
        answer: body.captcha_answer,
        ip: ctx.ip,
      });
      if (!captchaOk) {
        noteLoginFailure(ctx.ip);
        recordAudit(store, { type: 'user.login_failed', ip: ctx.ip, detail: 'captcha_failed:' + email.slice(0, 80) });
        return renderLogin('请先完成下方的安全验证，再继续登录。');
      }
    }
    if (!email || !password) return renderLogin('请输入邮箱和密码');
    const user = await verifyUserCredentials(store, email, password);
    if (!user) {
      noteLoginFailure(ctx.ip);
      recordAudit(store, { type: 'user.login_failed', ip: ctx.ip, detail: email.slice(0, 120) });
      return renderLogin('邮箱或密码不正确，请重试');
    }
    clearLoginFailures(ctx.ip);
    // 已开启二次验证：先创建短期待验证记录，密码通过不等于登录完成
    if (user.mfa?.enabled) {
      store.removeWhere('mfaLogins', (item) => item.userId === user.id);
      const pending = store.insert('mfaLogins', {
        id: 'mfal_' + randomToken(24),
        userId: user.id,
        continue: continuePath,
        attempts: 0,
        ip: ctx.ip,
        userAgent: String(ctx.header('user-agent') ?? '').slice(0, 300),
        expiresAt: new Date(Date.now() + MFA_PENDING_TTL_SECONDS * 1000).toISOString(),
      });
      setMfaCookie(ctx, pending.id, config);
      recordAudit(store, { type: 'user.mfa_challenge', userId: user.id, ip: ctx.ip });
      return ctx.redirect('/login/mfa', 303);
    }
    // 防止会话固定：登录成功后总是换发新的会话 ID
    if (ctx.state.sessionId) destroySession(store, ctx.state.sessionId);
    const { sessionId } = createSession(store, user.id, {
      ttlSeconds: config.sessionTtlSeconds,
      userAgent: ctx.header('user-agent'),
      ip: ctx.ip,
    });
    setSessionCookie(ctx, sessionId, config);
    recordAudit(store, { type: 'user.login', userId: user.id, ip: ctx.ip });
    return ctx.redirect(continuePath, 303);
  });

  // ---------- 登录安全验证（连续失败后触发的滑块验证码） ----------
  app.get('/login/captcha/challenge', async (ctx) => {
    try {
      const challenge = issueSystemCaptcha(store, { ip: ctx.ip });
      ctx.set('Cache-Control', 'no-store');
      return ctx.json(challenge, 200);
    } catch (error) {
      ctx.set('Cache-Control', 'no-store');
      return ctx.json({ error: error.code ?? 'captcha_error', error_description: error.message }, 400);
    }
  });

  app.post('/login/captcha/verify', async (ctx) => {
    const body = await ctx.body();
    const id = String(body.id ?? '');
    const ok = verifySystemCaptcha(store, { id, answer: body.answer, ip: ctx.ip });
    let targetX;
    if (ok) {
      const record = store.get('captchaChallenges', id);
      if (record) targetX = record.x;
    }
    ctx.set('Cache-Control', 'no-store');
    return ctx.json(ok ? { ok: true, targetX } : { ok: false }, 200);
  });

  // ---------- 两步验证（登录流程） ----------
  const findPendingMfa = (storeRef, pendingId) => {
    if (!pendingId) return null;
    const record = storeRef.get('mfaLogins', pendingId);
    if (!record) return null;
    if (Date.parse(record.expiresAt) <= Date.now()) {
      storeRef.remove('mfaLogins', pendingId);
      return null;
    }
    return record;
  };

  app.get('/login/mfa', async (ctx) => {
    const pending = findPendingMfa(store, ctx.cookies.get(MFA_COOKIE));
    if (!pending) return ctx.redirect('/login', 302);
    const user = store.get('users', pending.userId);
    if (!user || !user.mfa?.enabled) {
      clearMfaCookie(ctx, config);
      return ctx.redirect('/login', 302);
    }
    ctx.renderPage('mfa-login', {
      title: '两步验证',
      email: user.email,
      error: null,
      hideHeader: true,
    });
  });

  app.post('/login/mfa', async (ctx) => {
    const body = await ctx.body();
    verifyCsrf(ctx, body._csrf);
    const pending = findPendingMfa(store, ctx.cookies.get(MFA_COOKIE));
    if (!pending) return ctx.redirect('/login', 302);
    const user = store.get('users', pending.userId);
    if (!user || !user.mfa?.enabled) {
      clearMfaCookie(ctx, config);
      return ctx.redirect('/login', 302);
    }
    const renderMfaLogin = (error, status = 200) => ctx.renderPage('mfa-login', {
      title: '两步验证',
      email: user.email,
      error,
      hideHeader: true,
    }, { status });

    if (isLoginLimited(ctx.ip)) {
      recordAudit(store, { type: 'user.mfa_failed', userId: user.id, ip: ctx.ip, detail: 'rate_limited' });
      return renderMfaLogin('尝试次数过多，请稍后再试（' + Math.ceil(loginWindowMs / 60000) + ' 分钟内最多失败 ' + loginMaxFailures + ' 次）', 429);
    }

    const code = String(body.code ?? '').trim();
    let verified = false;
    let usedRecovery = false;
    if (/^\d{6}$/.test(code.replace(/\s+/g, ''))) {
      verified = verifyTotp(user.mfa.secret, code);
    } else if (code) {
      const updated = consumeRecoveryCode(user.mfa, code);
      if (updated) {
        verified = true;
        usedRecovery = true;
        store.update('users', user.id, { mfa: updated });
      }
    }

    if (!verified) {
      noteLoginFailure(ctx.ip);
      const attempts = (pending.attempts ?? 0) + 1;
      store.update('mfaLogins', pending.id, { attempts });
      recordAudit(store, { type: 'user.mfa_failed', userId: user.id, ip: ctx.ip });
      if (attempts >= 5) {
        store.remove('mfaLogins', pending.id);
        clearMfaCookie(ctx, config);
        return ctx.redirect('/login?mfa_failed=1', 303);
      }
      return renderMfaLogin('验证码不正确，请重试。', 400);
    }

    store.remove('mfaLogins', pending.id);
    clearMfaCookie(ctx, config);
    clearLoginFailures(ctx.ip);
    if (ctx.state.sessionId) destroySession(store, ctx.state.sessionId);
    const { sessionId } = createSession(store, user.id, {
      ttlSeconds: config.sessionTtlSeconds,
      userAgent: ctx.header('user-agent'),
      ip: ctx.ip,
      // 两步验证完成后标记认证方法，ID Token 将据此写入 amr / acr
      amr: ['pwd', usedRecovery ? 'recovery-code' : 'otp'],
    });
    setSessionCookie(ctx, sessionId, config);
    recordAudit(store, { type: 'user.mfa_verified', userId: user.id, ip: ctx.ip, detail: usedRecovery ? 'recovery_code' : 'totp' });
    recordAudit(store, { type: 'user.login', userId: user.id, ip: ctx.ip });
    return ctx.redirect(sanitizeContinue(pending.continue, '/account'), 303);
  });

  app.post('/login/mfa/cancel', async (ctx) => {
    const body = await ctx.body();
    verifyCsrf(ctx, body._csrf);
    const pendingId = ctx.cookies.get(MFA_COOKIE);
    if (pendingId) store.remove('mfaLogins', pendingId);
    clearMfaCookie(ctx, config);
    return ctx.redirect('/login', 303);
  });

  // ---------- 注册 ----------
  app.get('/register', async (ctx) => {
    const continuePath = sanitizeContinue(ctx.query.get('continue'), '/account');
    if (ctx.state.user) return ctx.redirect(continuePath, 302);
    ctx.renderPage('register', {
      title: '创建账户',
      name: '',
      email: '',
      error: null,
      notice: null,
      continue: continuePath,
      loginUrl: '/login?continue=' + encodeURIComponent(continuePath),
      hideHeader: true,
    });
  });

  app.post('/register', async (ctx) => {
    const body = await ctx.body();
    verifyCsrf(ctx, body._csrf);
    const continuePath = sanitizeContinue(body.continue, '/account');
    const name = String(body.name ?? '').trim();
    const email = String(body.email ?? '').trim();
    const password = String(body.password ?? '');
    const password2 = String(body.password2 ?? '');
    const renderRegister = (error) => {
      ctx.renderPage('register', {
        title: '创建账户',
        name,
        email,
        error,
        notice: null,
        continue: continuePath,
        loginUrl: '/login?continue=' + encodeURIComponent(continuePath),
        hideHeader: true,
      });
    };
    if (!name) return renderRegister('请输入姓名');
    if (!email) return renderRegister('请输入邮箱地址');
    if (password !== password2) return renderRegister('两次输入的密码不一致');

    let user;
    try {
      user = await createUser(store, { name, email, password });
    } catch (error) {
      if (error instanceof UserError) return renderRegister(error.message);
      throw error;
    }
    if (ctx.state.sessionId) destroySession(store, ctx.state.sessionId);
    const { sessionId } = createSession(store, user.id, {
      ttlSeconds: config.sessionTtlSeconds,
      userAgent: ctx.header('user-agent'),
      ip: ctx.ip,
    });
    setSessionCookie(ctx, sessionId, config);
    recordAudit(store, { type: 'user.registered', userId: user.id, ip: ctx.ip });
    recordAudit(store, { type: 'user.login', userId: user.id, ip: ctx.ip });
    return ctx.redirect(continuePath, 303);
  });

  app.get('/logged-out', async (ctx) => {
    ctx.renderPage('logged-out', { title: '已退出登录', hideHeader: true });
  });
}