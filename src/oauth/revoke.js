import { sha256Base64Url } from '../crypto/tokens.js';
import { OAuthError, sendTokenError } from './errors.js';
import { readSingleParams } from './params.js';
import { authenticateClient } from './clients.js';
import { revokeGrantFamily, decodeJwt, revokeJti } from './tokens.js';
import { recordAudit } from '../auth/audit.js';

/**
 * POST /oauth2/revoke —— 令牌撤销端点（RFC 7009）。
 * 撤销 refresh_token 时会撤销整个授权家族；也可以撤销单个 access token（加入 jti 黑名单）。
 * 对无效/未知令牌同样返回 200，避免泄露令牌是否存在。
 */
export function createRevokeHandler(deps) {
  const { config, store } = deps;

  return async function handleRevoke(ctx) {
    const contentType = String(ctx.header('content-type') ?? '').toLowerCase();
    if (!contentType.startsWith('application/x-www-form-urlencoded')) {
      return sendTokenError(ctx, 'invalid_request', 'Content-Type 必须为 application/x-www-form-urlencoded');
    }
    let body;
    try {
      body = await ctx.body();
    } catch {
      return sendTokenError(ctx, 'invalid_request', '无法解析请求体');
    }
    const parsed = readSingleParams(body, ['token', 'token_type_hint', 'client_id', 'client_secret']);
    if (parsed.error) return sendTokenError(ctx, 'invalid_request', parsed.error);
    const params = parsed.values;

    try {
      const client = authenticateClient(ctx, store, params);
      if (!params.token) throw new OAuthError('invalid_request', '缺少 token');
      const tokenHash = sha256Base64Url(params.token);
      const record = store.findOne('refreshTokens', (item) => item.tokenHash === tokenHash);
      if (record && record.clientId === client.clientId) {
        revokeGrantFamily(store, record.grantId, 'revoked_by_client');
        recordAudit(store, { type: 'oauth.revoke', userId: record.userId, clientId: client.clientId, ip: ctx.ip });
      } else {
        // 尝试按 access token 处理
        try {
          const decoded = decodeJwt(params.token);
          const payload = decoded.payload;
          if (
            payload &&
            payload.token_use === 'access' &&
            payload.client_id === client.clientId &&
            payload.iss === config.issuer &&
            payload.jti
          ) {
            revokeJti(store, payload.jti, payload.exp);
            recordAudit(store, { type: 'oauth.revoke', userId: payload.sub ?? null, clientId: client.clientId, ip: ctx.ip });
          }
        } catch {
          /* 无法解析的令牌按 RFC 7009 静默忽略 */
        }
      }
      ctx.set('Pragma', 'no-cache');
      return ctx.empty(200);
    } catch (error) {
      if (error instanceof OAuthError) {
        return sendTokenError(ctx, error.error, error.description, error.status, error.headers);
      }
      deps.logger?.error('revoke_endpoint_error', { error: error?.stack ?? String(error) });
      return sendTokenError(ctx, 'server_error', '服务器内部错误', 500);
    }
  };
}
