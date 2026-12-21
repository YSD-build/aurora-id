import { randomToken, sha256Base64Url } from '../crypto/tokens.js';
import { signJwt, verifyJwt, decodeJwt } from '../crypto/jwt.js';
import { unixSeconds } from '../util/format.js';
import { normalizeAmr, acrForAmr } from './acr.js';

/** 依据 scope 生成用户声明（email / profile）。 */
export function userClaimsForScopes(user, scopes) {
  /** @type {Record<string, any>} */
  const claims = {};
  if (scopes.includes('email')) {
    claims.email = user.email;
    claims.email_verified = Boolean(user.emailVerified);
  }
  if (scopes.includes('profile')) {
    claims.name = user.name;
    if (user.picture) claims.picture = user.picture;
  }
  return claims;
}

export function issueAccessToken({ config, keys, clientId, userId, scopes }) {
  const now = unixSeconds();
  const jti = randomToken(16);
  const payload = {
    iss: config.issuer,
    sub: userId,
    aud: clientId,
    client_id: clientId,
    scope: scopes.join(' '),
    token_use: 'access',
    iat: now,
    exp: now + config.accessTokenTtlSeconds,
    jti,
  };
  return { token: signJwt(payload, { privateKey: keys.privateKey, kid: keys.kid, typ: 'at+jwt' }), claims: payload };
}

export function issueIdToken({ config, keys, clientId, user, scopes, nonce, authTime, amr, acr }) {
  const now = unixSeconds();
  const payload = {
    iss: config.issuer,
    sub: user.id,
    aud: clientId,
    azp: clientId,
    iat: now,
    exp: now + config.idTokenTtlSeconds,
    auth_time: unixSeconds(authTime ?? Date.now()),
    // amr / acr 描述本次登录使用的认证方法，RP 可据此要求敏感操作必须经过多因素认证
    amr: normalizeAmr(amr && amr.length ? amr : ['pwd']),
    acr: acr ?? acrForAmr(amr),
    ...userClaimsForScopes(user, scopes),
  };
  if (nonce) payload.nonce = nonce;
  return { token: signJwt(payload, { privateKey: keys.privateKey, kid: keys.kid, typ: 'JWT' }), claims: payload };
}

/**
 * 签发完整令牌响应。需要刷新令牌时，同时创建 refresh token 记录并关联本次 access token 的 jti。
 */
export function issueTokenResponse({ config, store, keys, client, user, scopes, nonce = null, authTime = null, amr = null, acr = null, includeRefreshToken = false, grantId = null, parentRefreshId = null }) {
  const access = issueAccessToken({ config, keys, clientId: client.clientId, userId: user.id, scopes });
  /** @type {Record<string, any>} */
  const response = {
    access_token: access.token,
    token_type: 'Bearer',
    expires_in: config.accessTokenTtlSeconds,
    scope: scopes.join(' '),
  };
  if (scopes.includes('openid')) {
    response.id_token = issueIdToken({ config, keys, clientId: client.clientId, user, scopes, nonce, authTime, amr, acr }).token;
  }
  if (includeRefreshToken && scopes.includes('offline_access')) {
    const family = grantId ?? randomToken(16);
    const refreshToken = randomToken(32);
    store.insert('refreshTokens', {
      tokenHash: sha256Base64Url(refreshToken),
      grantId: family,
      clientId: client.clientId,
      userId: user.id,
      scopes,
      authTime: authTime ?? new Date().toISOString(),
      amr: normalizeAmr(amr && amr.length ? amr : ['pwd']),
      acr: acr ?? acrForAmr(amr),
      expiresAt: new Date(Date.now() + config.refreshTokenTtlSeconds * 1000).toISOString(),
      accessJtis: [access.claims.jti],
      rotatedFrom: parentRefreshId ?? null,
      revokedAt: null,
      revokedReason: null,
    });
    response.refresh_token = refreshToken;
  }
  return response;
}

export function revokeJti(store, jti, expiresAt) {
  if (!jti) return;
  if (store.findOne('revokedJtis', (record) => record.jti === jti)) return;
  const exp = typeof expiresAt === 'number' ? expiresAt : unixSeconds(expiresAt ?? Date.now());
  store.insert('revokedJtis', { id: 'jti_' + jti, jti, exp });
}

export function isJtiRevoked(store, jti) {
  if (!jti) return false;
  return Boolean(store.findOne('revokedJtis', (record) => record.jti === jti));
}

/**
 * 撤销整个授权家族（同一 grantId 下所有 refresh token）并拉黑关联的 access token。
 * 用于刷新令牌重放检测与用户撤销授权。
 */
export function revokeGrantFamily(store, grantId, reason = 'revoked') {
  const now = new Date().toISOString();
  let count = 0;
  for (const record of store.find('refreshTokens', (item) => item.grantId === grantId && !item.revokedAt)) {
    store.update('refreshTokens', record.id, { revokedAt: now, revokedReason: reason });
    count += 1;
    for (const jti of record.accessJtis ?? []) revokeJti(store, jti, record.expiresAt);
  }
  return count;
}

/** 撤销某用户对某客户端的全部 refresh token 家族（撤销授权时使用）。 */
export function revokeGrantsForUserClient(store, userId, clientId, reason = 'revoked') {
  const grantIds = new Set(store.find('refreshTokens', (item) => item.userId === userId && item.clientId === clientId && !item.revokedAt).map((item) => item.grantId));
  let count = 0;
  for (const grantId of grantIds) count += revokeGrantFamily(store, grantId, reason);
  return count;
}

export function revokeGrantsForClient(store, clientId, reason = 'client_deleted') {
  const grantIds = new Set(store.find('refreshTokens', (item) => item.clientId === clientId && !item.revokedAt).map((item) => item.grantId));
  let count = 0;
  for (const grantId of grantIds) count += revokeGrantFamily(store, grantId, reason);
  return count;
}

/**
 * 校验 access token（用于 userinfo）。只接受本服务签发的 RS256 access token。
 * @returns {object} payload
 */
export function verifyAccessToken({ config, keys, store }, token) {
  if (!token) throw new Error('缺少 access token');
  let payload;
  try {
    payload = verifyJwt(token, { publicKey: keys.publicKey });
  } catch (error) {
    throw new Error('access token 无效: ' + error.message);
  }
  if (payload.token_use !== 'access') throw new Error('令牌类型不正确');
  if (payload.iss !== config.issuer) throw new Error('令牌签发者不匹配');
  const now = unixSeconds();
  if (typeof payload.exp !== 'number' || payload.exp <= now) throw new Error('access token 已过期');
  if (!payload.sub || !payload.client_id) throw new Error('令牌缺少必要声明');
  if (isJtiRevoked(store, payload.jti)) throw new Error('access token 已被撤销');
  return payload;
}

export { decodeJwt };
