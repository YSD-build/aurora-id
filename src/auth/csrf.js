import { randomToken, timingSafeEqualStr } from '../crypto/tokens.js';
import { CSRF_COOKIE } from './sessions.js';
import { HttpError } from '../framework/errors.js';

/**
 * 确保 CSRF Cookie 存在，并返回该请求应使用的 CSRF token。
 * 采用双提交（double-submit）模式：Cookie 中的值与表单隐藏字段 _csrf 必须一致。
 */
export function ensureCsrfToken(ctx, config) {
  let token = ctx.cookies.get(CSRF_COOKIE);
  if (!token || token.length < 16) {
    token = randomToken(24);
    ctx.cookies.set(CSRF_COOKIE, token, {
      httpOnly: true,
      sameSite: 'Lax',
      secure: config.cookieSecure,
      path: '/',
      maxAge: 7 * 24 * 3600,
    });
  }
  return token;
}

/** 校验表单或请求体中的 CSRF token，失败抛出 403。 */
export function verifyCsrf(ctx, submitted) {
  const cookieToken = ctx.cookies.get(CSRF_COOKIE);
  const value = Array.isArray(submitted) ? submitted[0] : submitted;
  if (!cookieToken || !value || !timingSafeEqualStr(cookieToken, String(value))) {
    throw new HttpError(403, '表单已过期或校验失败，请刷新页面后重试', { code: 'csrf_failed' });
  }
}
