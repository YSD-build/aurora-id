import { verifyAccessToken, userClaimsForScopes } from './tokens.js';
import { parseScopes } from './constants.js';
import { single } from './params.js';
import { unixSeconds } from '../util/format.js';

function bearerError(ctx, status, error, description, extra = '') {
  ctx.set('WWW-Authenticate', 'Bearer error="' + error + '"' + (extra ? ', ' + extra : ''));
  return ctx.json({ error, error_description: description }, status);
}

/**
 * GET/POST /oauth2/userinfo —— 依据 access token 的 scope 返回用户声明。
 */
export function createUserinfoHandler(deps) {
  const { config, store, keys } = deps;

  return async function handleUserinfo(ctx) {
    let token = null;
    const auth = ctx.header('authorization');
    if (auth && /^bearer\s+/i.test(auth)) token = auth.replace(/^bearer\s+/i, '').trim();
    if (!token && ctx.method === 'POST') {
      try {
        const body = await ctx.body();
        token = single(body.access_token) ?? null;
      } catch {
        token = null;
      }
    }
    if (!token) return bearerError(ctx, 401, 'invalid_token', '缺少 access token');

    let payload;
    try {
      payload = verifyAccessToken({ config, keys, store }, token);
    } catch (error) {
      return bearerError(ctx, 401, 'invalid_token', error.message);
    }
    const user = store.get('users', payload.sub);
    if (!user || user.disabled) return bearerError(ctx, 401, 'invalid_token', '用户不存在或已被禁用');

    const scopes = parseScopes(payload.scope ?? '');
    if (!scopes.includes('openid')) {
      return bearerError(ctx, 403, 'insufficient_scope', '该 access token 缺少 openid scope', 'scope="openid"');
    }
    const claims = { sub: user.id, ...userClaimsForScopes(user, scopes) };
    if (user.updatedAt) claims.updated_at = unixSeconds(user.updatedAt);
    ctx.set('Pragma', 'no-cache');
    return ctx.json(claims, 200);
  };
}
