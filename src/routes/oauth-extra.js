import { HttpError } from '../framework/errors.js';
import { verifyCsrf } from '../auth/csrf.js';
import { authenticateClient } from '../oauth/clients.js';
import { verifyAccessToken } from '../oauth/tokens.js';
import { sha256Base64Url } from '../crypto/tokens.js';
import { issueAccessToken } from '../oauth/tokens.js';
import { findClientByClientId } from '../oauth/clients.js';
import { recordAudit } from '../auth/audit.js';
import { parseScopes } from '../oauth/constants.js';
import { redirectWithParams } from '../oauth/errors.js';
import { issueAuthorizationCode } from '../oauth/codes.js';
import { grantConsent } from '../auth/consents.js';

/**
 * OAuth 扩展端点：令牌自省（RFC 7662）、select_account 继续。
 * client_credentials 已集成在 src/oauth/token.js。
 */
export function registerOAuthExtraRoutes(app, deps) {
  const { config, store, keys } = deps;
  const depsForTokens = { config, store, keys };

  // ---------- 令牌自省 ----------
  app.post('/oauth2/introspect', async (ctx) => {
    const contentType = String(ctx.header('content-type') ?? '').toLowerCase();
    if (!contentType.startsWith('application/x-www-form-urlencoded')) {
      return ctx.json({ error: 'invalid_request', error_description: 'Content-Type 必须为 application/x-www-form-urlencoded' }, 400);
    }
    try {
      const client = authenticateClient(ctx, store, {});
      const body = await ctx.body();
      const token = String(body.token ?? '');
      if (!token) return ctx.json({ active: false }, 200);
      let payload = null;
      try { payload = verifyAccessToken(depsForTokens, token); } catch { payload = null; }
      if (payload) {
        recordAudit(store, { type: 'oauth.introspect', clientId: client.clientId, ip: ctx.ip });
        return ctx.json({
          active: true,
          scope: payload.scope ?? '',
          client_id: payload.client_id ?? client.clientId,
          username: payload.sub ?? null,
          token_type: 'Bearer',
          exp: payload.exp,
          iat: payload.iat,
          sub: payload.sub,
        }, 200);
      }
      // refresh_token 自省
      const hash = sha256Base64Url(token);
      const record = store.findOne('refreshTokens', (item) => item.tokenHash === hash && !item.revokedAt && Date.parse(item.expiresAt) > Date.now());
      if (record && record.clientId === client.clientId) {
        return ctx.json({
          active: true,
          scope: (record.scopes ?? []).join(' '),
          client_id: record.clientId,
          username: record.userId,
          token_type: 'refresh_token',
          exp: Math.floor(Date.parse(record.expiresAt) / 1000),
          iat: Math.floor(Date.parse(record.createdAt) / 1000),
          sub: record.userId,
        }, 200);
      }
      return ctx.json({ active: false }, 200);
    } catch (error) {
      if (error?.error === 'invalid_client') {
        return ctx.json({ error: 'invalid_client', error_description: error.description }, 401, { 'WWW-Authenticate': 'Basic realm="Aurora ID"' });
      }
      return ctx.json({ active: false }, 200);
    }
  });

  // ---------- select_account：以当前账户继续 ----------
  app.post('/oauth2/select-account', async (ctx) => {
    const body = await ctx.body();
    verifyCsrf(ctx, body._csrf);
    const user = ctx.state.user;
    if (!user) return ctx.redirect('/login', 302);
    const requestId = String(body.request_id ?? '');
    const authRequest = store.get('authRequests', requestId);
    if (!authRequest || authRequest.userId !== user.id || Date.parse(authRequest.expiresAt) <= Date.now()) {
      throw new HttpError(400, '授权请求无效或已过期', { code: 'invalid_request' });
    }
    const client = findClientByClientId(store, authRequest.clientId);
    if (!client || client.disabled || !client.redirectUris.includes(authRequest.redirectUri)) {
      store.remove('authRequests', authRequest.id);
      throw new HttpError(400, '应用配置已变更，请重新发起授权', { code: 'invalid_request' });
    }
    const scopes = (authRequest.scopes ?? []).filter((scope) => client.scopes.includes(scope));
    grantConsent(store, user.id, client.clientId, scopes);
    const { code } = issueAuthorizationCode(store, config, {
      clientId: client.clientId,
      userId: user.id,
      redirectUri: authRequest.redirectUri,
      scopes,
      codeChallenge: authRequest.codeChallenge,
      codeChallengeMethod: authRequest.codeChallengeMethod,
      nonce: authRequest.nonce,
      authTime: ctx.state.session?.authTime,
    });
    store.remove('authRequests', authRequest.id);
    return redirectWithParams(ctx, authRequest.redirectUri, { code, state: authRequest.state, iss: config.issuer });
  });
}
