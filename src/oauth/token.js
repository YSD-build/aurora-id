import { HttpError } from '../framework/errors.js';
import { sha256Base64Url } from '../crypto/tokens.js';
import { OAuthError, sendTokenError } from './errors.js';
import { readSingleParams } from './params.js';
import { parseScopes, isValidScopeToken } from './constants.js';
import { authenticateClient } from './clients.js';
import { hashAuthorizationCode } from './codes.js';
import { verifyPkce } from './pkce.js';
import { issueTokenResponse, revokeGrantFamily } from './tokens.js';
import { recordAudit } from '../auth/audit.js';

const TOKEN_PARAMS = ['grant_type', 'code', 'redirect_uri', 'code_verifier', 'client_id', 'client_secret', 'refresh_token', 'scope'];

/**
 * POST /oauth2/token —— 令牌端点，支持 authorization_code 与 refresh_token 两种授权类型。
 */
export function createTokenHandler(deps) {
  const { config, store, keys } = deps;

  return async function handleToken(ctx) {
    const contentType = String(ctx.header('content-type') ?? '').toLowerCase();
    if (!contentType.startsWith('application/x-www-form-urlencoded')) {
      return sendTokenError(ctx, 'invalid_request', 'Content-Type 必须为 application/x-www-form-urlencoded');
    }
    let body;
    try {
      body = await ctx.body();
    } catch (error) {
      if (error instanceof HttpError && error.status === 413) return sendTokenError(ctx, 'invalid_request', '请求体过大', 413);
      return sendTokenError(ctx, 'invalid_request', '无法解析请求体');
    }
    const parsed = readSingleParams(body, TOKEN_PARAMS);
    if (parsed.error) return sendTokenError(ctx, 'invalid_request', parsed.error);
    const params = parsed.values;

    try {
      if (!params.grant_type) throw new OAuthError('invalid_request', '缺少 grant_type');
      if (params.grant_type === 'authorization_code') {
        return await handleAuthorizationCodeGrant(ctx, { config, store, keys }, params);
      }
      if (params.grant_type === 'refresh_token') {
        return await handleRefreshTokenGrant(ctx, { config, store, keys }, params);
      }
      if (params.grant_type === 'client_credentials') {
        return await handleClientCredentialsGrant(ctx, { config, store, keys }, params);
      }
      throw new OAuthError('unsupported_grant_type', '不支持的 grant_type: ' + params.grant_type);
    } catch (error) {
      if (error instanceof OAuthError) {
        return sendTokenError(ctx, error.error, error.description, error.status, error.headers);
      }
      deps.logger?.error('token_endpoint_error', { error: error?.stack ?? String(error) });
      return sendTokenError(ctx, 'server_error', '服务器内部错误', 500);
    }
  };
}

/**
 * client_credentials：机器对机器授权。签发 access_token，不签发 id_token / refresh_token。
 */
async function handleClientCredentialsGrant(ctx, deps, params) {
  const { config, store, keys } = deps;
  const { authenticateClient } = await import('./clients.js');
  const { issueAccessToken } = await import('./tokens.js');
  const { parseScopes, isValidScopeToken } = await import('./constants.js');
  const { recordAudit } = await import('../auth/audit.js');
  const client = authenticateClient(ctx, store, params);
  if (client.isPublic) throw new OAuthError('invalid_client', '公共客户端不能使用 client_credentials', 401);

  let scopes = client.scopes ?? [];
  if (params.scope !== undefined) {
    const requested = parseScopes(params.scope);
    if (requested.length === 0 || requested.some((scope) => !isValidScopeToken(scope))) {
      throw new OAuthError('invalid_scope', '请求的 scope 无效');
    }
    const notAllowed = requested.filter((scope) => !(client.scopes ?? []).includes(scope));
    if (notAllowed.length > 0) throw new OAuthError('invalid_scope', '不能扩大客户端的授权范围: ' + notAllowed.join(', '));
    scopes = requested;
  }
  const access = issueAccessToken({ config, keys, clientId: client.clientId, userId: client.clientId, scopes });
  recordAudit(store, { type: 'oauth.client_credentials', clientId: client.clientId, ip: ctx.ip, detail: scopes.join(' ') });
  ctx.set('Pragma', 'no-cache');
  return ctx.json({
    access_token: access.token,
    token_type: 'Bearer',
    expires_in: config.accessTokenTtlSeconds,
    scope: scopes.join(' '),
  }, 200);
}

async function handleAuthorizationCodeGrant(ctx, deps, params) {
  const { config, store, keys } = deps;
  const client = authenticateClient(ctx, store, params);
  if (!params.code) throw new OAuthError('invalid_request', '缺少 code');

  const codeHash = hashAuthorizationCode(params.code);
  let record = store.findOne('authCodes', (item) => item.codeHash === codeHash);
  if (!record) throw new OAuthError('invalid_grant', '授权码无效');
  if (record.usedAt) throw new OAuthError('invalid_grant', '授权码已被使用');
  if (Date.parse(record.expiresAt) <= Date.now()) throw new OAuthError('invalid_grant', '授权码已过期');
  if (record.clientId !== client.clientId) throw new OAuthError('invalid_grant', '授权码不属于该客户端');
  if (!params.redirect_uri || params.redirect_uri !== record.redirectUri) {
    throw new OAuthError('invalid_grant', 'redirect_uri 与授权请求不一致');
  }

  if (record.codeChallenge) {
    if (!params.code_verifier) throw new OAuthError('invalid_grant', '缺少 code_verifier');
    if (!verifyPkce(params.code_verifier, record.codeChallenge, record.codeChallengeMethod ?? 'S256')) {
      throw new OAuthError('invalid_grant', 'code_verifier 校验失败');
    }
  } else if (client.isPublic) {
    throw new OAuthError('invalid_grant', '公共客户端必须使用 PKCE');
  }

  // 重新读取并原子认领（防止并发重复消费）
  record = store.get('authCodes', record.id);
  if (!record || record.usedAt) throw new OAuthError('invalid_grant', '授权码已被使用');
  store.update('authCodes', record.id, { usedAt: new Date().toISOString() });

  const user = store.get('users', record.userId);
  if (!user || user.disabled) throw new OAuthError('invalid_grant', '用户不存在或已被禁用');

  const includeRefreshToken = record.scopes.includes('offline_access');
  const response = issueTokenResponse({
    config,
    store,
    keys,
    client,
    user,
    scopes: record.scopes,
    nonce: record.nonce,
    authTime: record.authTime,
    amr: record.amr,
    acr: record.acr,
    includeRefreshToken,
  });
  recordAudit(store, { type: 'oauth.token_issued', userId: user.id, clientId: client.clientId, ip: ctx.ip, detail: record.scopes.join(' ') });
  ctx.set('Pragma', 'no-cache');
  return ctx.json(response, 200);
}

async function handleRefreshTokenGrant(ctx, deps, params) {
  const { config, store, keys } = deps;
  const client = authenticateClient(ctx, store, params);
  if (!params.refresh_token) throw new OAuthError('invalid_request', '缺少 refresh_token');

  const tokenHash = sha256Base64Url(params.refresh_token);
  const record = store.findOne('refreshTokens', (item) => item.tokenHash === tokenHash);
  if (!record) throw new OAuthError('invalid_grant', 'refresh_token 无效');
  if (record.clientId !== client.clientId) throw new OAuthError('invalid_grant', 'refresh_token 不属于该客户端');

  if (record.revokedAt) {
    // 已轮换的 refresh token 被再次使用：视为令牌泄露，撤销整个授权家族
    if (record.rotatedAt || record.revokedReason === 'rotated') {
      revokeGrantFamily(store, record.grantId, 'refresh_token_reuse');
      recordAudit(store, { type: 'oauth.refresh_reuse_detected', userId: record.userId, clientId: client.clientId, ip: ctx.ip });
    }
    throw new OAuthError('invalid_grant', 'refresh_token 已失效，请重新登录');
  }
  if (Date.parse(record.expiresAt) <= Date.now()) throw new OAuthError('invalid_grant', 'refresh_token 已过期');

  const user = store.get('users', record.userId);
  if (!user || user.disabled) throw new OAuthError('invalid_grant', '用户不存在或已被禁用');

  let scopes = record.scopes;
  if (params.scope !== undefined) {
    const requested = parseScopes(params.scope);
    if (requested.length === 0 || requested.some((scope) => !isValidScopeToken(scope))) {
      throw new OAuthError('invalid_scope', '请求的 scope 无效');
    }
    const notGranted = requested.filter((scope) => !record.scopes.includes(scope));
    if (notGranted.length > 0) throw new OAuthError('invalid_scope', '不能扩大 refresh_token 的授权范围: ' + notGranted.join(', '));
    scopes = requested;
  }

  // 轮换：旧 refresh token 立即失效，签发同家族的新 refresh token
  store.update('refreshTokens', record.id, {
    revokedAt: new Date().toISOString(),
    revokedReason: 'rotated',
    rotatedAt: new Date().toISOString(),
  });

  const response = issueTokenResponse({
    config,
    store,
    keys,
    client,
    user,
    scopes,
    nonce: null,
    authTime: record.authTime,
    amr: record.amr,
    acr: record.acr,
    includeRefreshToken: true,
    grantId: record.grantId,
    parentRefreshId: record.id,
  });
  recordAudit(store, { type: 'oauth.refresh', userId: user.id, clientId: client.clientId, ip: ctx.ip });
  ctx.set('Pragma', 'no-cache');
  return ctx.json(response, 200);
}
