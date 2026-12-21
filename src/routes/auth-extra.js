import { HttpError } from '../framework/errors.js';
import { verifyCsrf } from '../auth/csrf.js';
import { findUserByEmail, normalizeEmail } from '../auth/users.js';
import { hashPassword, checkPasswordPolicy } from '../crypto/password.js';
import { recordAudit } from '../auth/audit.js';
import { issueOneTimeToken, consumeOneTimeToken, invalidateOneTimeTokens, EMAIL_VERIFY_TTL_SECONDS, PASSWORD_RESET_TTL_SECONDS } from '../auth/one-time-tokens.js';
import { destroySession } from '../auth/sessions.js';
import { createClient, parseUriList, findClientByClientId } from '../oauth/clients.js';
import { rotateWithGrace, clientSecretExpiresAt } from '../auth/client-secret.js';
import { redirectWithParams } from '../oauth/errors.js';

/**
 * 账户扩展路由：邮箱验证、找回密码、会话撤销、动态客户端注册（RFC 7591）。
 */
export function registerAuthExtraRoutes(app, deps) {
  const { config, store, logger, mailer } = deps;
  const sendMail = mailer?.sendMail?.bind(mailer) ?? (async (message) => {
    logger?.info('mail.outbox', { to: message.to, subject: message.subject, text: message.text });
  });

  function loginRedirect(ctx) {
    return ctx.redirect('/login', 302);
  }

  // ---------- 邮箱验证 ----------
  app.post('/account/email/verify-send', async (ctx) => {
    const body = await ctx.body();
    verifyCsrf(ctx, body._csrf);
    const user = ctx.state.user;
    if (!user) return loginRedirect(ctx);
    if (user.emailVerified) return ctx.redirect('/account', 303);

    const { token } = issueOneTimeToken(store, 'emailTokens', { userId: user.id, email: user.email, ttlSeconds: EMAIL_VERIFY_TTL_SECONDS });
    const url = config.issuer + '/verify-email?token=' + encodeURIComponent(token);
    await sendMail({ to: user.email, subject: '验证你的 Aurora ID 邮箱', text: '请在 30 分钟内打开以下链接完成验证：' + url, html: null });
    recordAudit(store, { type: 'account.email_verify_sent', userId: user.id, ip: ctx.ip });
    return ctx.redirect('/account', 303);
  });

  app.get('/verify-email', async (ctx) => {
    const token = ctx.query.get('token');
    const record = consumeOneTimeToken(store, 'emailTokens', token);
    if (!record) {
      return ctx.renderPage('error', { title: '验证失败', status: 400, message: '验证链接无效或已过期，请重新发送。', code: 'invalid_token' }, { status: 400 });
    }
    const user = store.get('users', record.userId);
    if (!user) {
      return ctx.renderPage('error', { title: '验证失败', status: 400, message: '账户不存在。', code: 'invalid_token' }, { status: 400 });
    }
    store.update('users', user.id, { emailVerified: true });
    recordAudit(store, { type: 'account.email_verified', userId: user.id, ip: ctx.ip });
    return ctx.renderPage('logged-out', { title: '邮箱验证成功', message: '你的邮箱已验证成功，现在可以正常使用了。', hideHeader: true });
  });

  // ---------- 找回密码 ----------
  app.get('/forgot-password', async (ctx) => {
    ctx.renderPage('forgot-password', { title: '找回密码', email: '', error: null, notice: null });
  });

  app.post('/forgot-password', async (ctx) => {
    const body = await ctx.body();
    verifyCsrf(ctx, body._csrf);
    const email = normalizeEmail(body.email);
    const user = findUserByEmail(store, email);
    if (user) {
      invalidateOneTimeTokens(store, 'resetTokens', user.id);
      const { token } = issueOneTimeToken(store, 'resetTokens', { userId: user.id, email: user.email, ttlSeconds: PASSWORD_RESET_TTL_SECONDS });
      const url = config.issuer + '/reset-password?token=' + encodeURIComponent(token);
      await sendMail({ to: user.email, subject: '重置你的 Aurora ID 密码', text: '请在 15 分钟内打开以下链接重置密码：' + url, html: null });
      recordAudit(store, { type: 'account.password_reset_sent', userId: user.id, ip: ctx.ip });
    }
    // 无论邮箱是否存在都返回相同提示，防枚举
    return ctx.renderPage('forgot-password', {
      title: '找回密码',
      email: '',
      error: null,
      notice: '如果该邮箱已注册，我们已发送一封重置密码邮件，请查收（15 分钟内有效）。',
    });
  });

  app.get('/reset-password', async (ctx) => {
    const token = ctx.query.get('token');
    ctx.renderPage('reset-password', { title: '重置密码', token: token ?? '', error: null });
  });

  app.post('/reset-password', async (ctx) => {
    const body = await ctx.body();
    verifyCsrf(ctx, body._csrf);
    const token = String(body.token ?? '');
    const record = consumeOneTimeToken(store, 'resetTokens', token);
    if (!record) {
      return ctx.renderPage('reset-password', { title: '重置密码', token: '', error: '重置链接无效或已过期，请重新申请。' }, { status: 400 });
    }
    const password = String(body.password ?? '');
    const password2 = String(body.password2 ?? '');
    if (password !== password2) {
      // 令牌已消费，失败需重新申请（简单可靠）
      return ctx.renderPage('reset-password', { title: '重置密码', token: '', error: '两次输入的密码不一致，请重新申请重置链接。' }, { status: 400 });
    }
    const policyError = checkPasswordPolicy(password);
    if (policyError) {
      return ctx.renderPage('reset-password', { title: '重置密码', token: '', error: policyError + '，请重新申请重置链接。' }, { status: 400 });
    }
    const user = store.get('users', record.userId);
    if (!user) {
      return ctx.renderPage('reset-password', { title: '重置密码', token: '', error: '账户不存在。' }, { status: 400 });
    }
    store.update('users', user.id, { passwordHash: await hashPassword(password) });
    store.removeWhere('sessions', (session) => session.userId === user.id);
    recordAudit(store, { type: 'account.password_reset', userId: user.id, ip: ctx.ip });
    return ctx.redirect('/login?registered=1', 303);
  });

  // ---------- 会话撤销 ----------
  app.post('/account/sessions/:id/revoke', async (ctx) => {
    const body = await ctx.body();
    verifyCsrf(ctx, body._csrf);
    const user = ctx.state.user;
    if (!user) return loginRedirect(ctx);
    const session = store.get('sessions', ctx.params.id);
    if (!session || session.userId !== user.id) throw new HttpError(404, '会话不存在', { code: 'session_not_found' });
    destroySession(store, ctx.params.id);
    recordAudit(store, { type: 'account.session_revoked', userId: user.id, ip: ctx.ip });
    return ctx.redirect('/activity', 303);
  });

  app.post('/account/sessions/revoke-all', async (ctx) => {
    const body = await ctx.body();
    verifyCsrf(ctx, body._csrf);
    const user = ctx.state.user;
    if (!user) return loginRedirect(ctx);
    const count = store.removeWhere('sessions', (session) => session.userId === user.id && session.id !== ctx.state.sessionId);
    recordAudit(store, { type: 'account.sessions_revoked_all', userId: user.id, detail: '撤销 ' + count + ' 个其他会话', ip: ctx.ip });
    return ctx.redirect('/activity', 303);
  });

  // ---------- 动态客户端注册 RFC 7591 ----------
  app.post('/oauth2/register', async (ctx) => {
    const contentType = String(ctx.header('content-type') ?? '').toLowerCase();
    if (!contentType.startsWith('application/json')) {
      return ctx.json({ error: 'invalid_request', error_description: 'Content-Type 必须为 application/json' }, 400);
    }
    let body;
    try { body = await ctx.body(); } catch { return ctx.json({ error: 'invalid_request', error_description: '请求体不是合法 JSON' }, 400); }
    const redirectUris = Array.isArray(body.redirect_uris) ? body.redirect_uris : [];
    if (redirectUris.length === 0) return ctx.json({ error: 'invalid_client_metadata', error_description: 'redirect_uris 至少需要一个' }, 400);
    const bad = redirectUris.find((uri) => {
      try {
        const url = new URL(String(uri));
        return !['http:', 'https:'].includes(url.protocol) || Boolean(url.hash);
      } catch { return true; }
    });
    if (bad) return ctx.json({ error: 'invalid_redirect_uri', error_description: '回调地址必须为 http(s) 绝对地址且不含 # 片段' }, 400);

    const { client, clientSecret } = createClient(store, {
      name: String(body.client_name ?? '动态注册应用').slice(0, 100),
      description: String(body.client_description ?? '').slice(0, 500),
      homepageUrl: String(body.client_uri ?? '').slice(0, 500),
      redirectUris: redirectUris.map((uri) => String(uri)),
      postLogoutRedirectUris: Array.isArray(body.post_logout_redirect_uris) ? body.post_logout_redirect_uris.map(String) : [],
      scopes: typeof body.scope === 'string' ? body.scope.split(/\s+/).filter(Boolean) : ['openid', 'email', 'profile'],
      ownerUserId: null,
      source: 'dcr',
      registeredIp: ctx.ip,
    });
    const response = {
      client_id: client.clientId,
      client_secret: clientSecret,
      client_secret_expires_at: clientSecretExpiresAt(),
      client_id_issued_at: Math.floor(Date.parse(client.createdAt) / 1000),
      client_name: client.name,
      redirect_uris: client.redirectUris,
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: 'client_secret_basic',
      scope: (client.scopes ?? []).join(' '),
      // 非标准扩展：提示注册方后续如何把该客户端绑定到自己的账户
      owner_claim_url: config.issuer + '/apps/claim',
    };
    recordAudit(store, { type: 'client.registered_dynamically', clientId: client.clientId, ip: ctx.ip });
    ctx.set('Cache-Control', 'no-store');
    return ctx.json(response, 201);
  });
}
