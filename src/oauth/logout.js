import { verifyJwt } from '../crypto/jwt.js';
import { destroySession, clearSessionCookie, sanitizeContinue } from '../auth/sessions.js';
import { verifyCsrf } from '../auth/csrf.js';
import { recordAudit } from '../auth/audit.js';
import { findClientByClientId } from './clients.js';
import { readSingleParams } from './params.js';
import { redirectWithParams } from './errors.js';
import { sendBackchannelLogout, frontchannelTargets } from './logout-notify.js';

/**
 * GET /logout —— 支持 RP 发起的登出（OIDC RP-Initiated Logout）：
 *   /logout?id_token_hint=...&post_logout_redirect_uri=...&state=...
 * 清除认证中心会话后，若 post_logout_redirect_uri 已注册则跳回 RP；否则展示已退出页面。
 */
export function createLogoutGetHandler(deps) {
  const { config, store, keys } = deps;

  return async function handleLogoutGet(ctx) {
    const parsed = readSingleParams(ctx.query, ['id_token_hint', 'post_logout_redirect_uri', 'client_id', 'state']);
    const params = parsed.error ? {} : parsed.values;
    const user = ctx.state.user;

    if (ctx.state.sessionId) destroySession(store, ctx.state.sessionId);
    clearSessionCookie(ctx, config);
    if (user) recordAudit(store, { type: 'user.logout', userId: user.id, ip: ctx.ip });

    let client = params.client_id ? findClientByClientId(store, params.client_id) : null;
    if (params.id_token_hint) {
      try {
        const payload = verifyJwt(params.id_token_hint, { publicKey: keys.publicKey });
        if (payload.iss === config.issuer && typeof payload.aud === 'string') {
          const audClient = findClientByClientId(store, payload.aud);
          if (audClient) client = audClient;
        }
      } catch {
        /* id_token_hint 无效时忽略，不影响本地登出 */
      }
    }
    let target = null;
    if (params.post_logout_redirect_uri && client && (client.postLogoutRedirectUris ?? []).includes(params.post_logout_redirect_uri)) {
      target = params.post_logout_redirect_uri;
    }

    // 登出联合：通知所有相关客户端（Back-Channel 服务端通知 + Front-Channel 隐藏 iframe）
    let frontchannel = [];
    if (user) {
      try {
        await sendBackchannelLogout({ config, store, keys, userId: user.id, sid: ctx.state.sessionId ?? null, logger: deps.logger });
      } catch {
        /* 通知失败不影响本地登出 */
      }
      try {
        frontchannel = frontchannelTargets(store, user.id).map((item) => ({
          clientName: item.name,
          url: item.frontchannelLogoutUri,
        }));
      } catch {
        frontchannel = [];
      }
    }
    ctx.locals.frontchannelLogout = frontchannel;
    if (target) return redirectWithParams(ctx, target, { state: params.state });
    return ctx.renderPage('logged-out', {
      title: '已退出登录',
      hideHeader: true,
      frontchannelLogout: frontchannel,
    });
  };
}

/**
 * POST /logout —— 站内导航与账户页的退出表单（需要 CSRF 校验）。
 */
export function createLogoutPostHandler(deps) {
  const { config, store, keys } = deps;

  return async function handleLogoutPost(ctx) {
    const body = await ctx.body();
    verifyCsrf(ctx, body._csrf);
    const user = ctx.state.user;
    if (ctx.state.sessionId) destroySession(store, ctx.state.sessionId);
    clearSessionCookie(ctx, config);
    if (user) {
      recordAudit(store, { type: 'user.logout', userId: user.id, ip: ctx.ip });
      try {
        await sendBackchannelLogout({ config, store, keys, userId: user.id, sid: ctx.state.sessionId ?? null, logger: deps.logger });
      } catch {
        /* 通知失败不影响本地登出 */
      }
    }
    const next = body.next !== undefined ? sanitizeContinue(body.next, '/logged-out') : '/logged-out';
    return ctx.redirect(next, 303);
  };
}