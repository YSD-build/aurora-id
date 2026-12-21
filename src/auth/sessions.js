import crypto from 'node:crypto';
import { randomToken } from '../crypto/tokens.js';
import { normalizeAmr } from '../oauth/acr.js';

/** 会话绑定的 User-Agent 指纹（只存哈希，不存原始 UA 之外的新信息）。 */
export function sessionUaHash(userAgent) {
  const text = String(userAgent ?? '').slice(0, 300);
  if (!text) return null;
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex').slice(0, 32);
}

export const SESSION_COOKIE = 'aurora_session';
export const CSRF_COOKIE = 'aurora_csrf';
/** 两步验证（MFA）待完成登录的短期 Cookie。 */
export const MFA_COOKIE = 'aurora_mfa';
export const MFA_PENDING_TTL_SECONDS = 5 * 60;

export function setMfaCookie(ctx, pendingId, config) {
  ctx.cookies.set(MFA_COOKIE, pendingId, {
    maxAge: MFA_PENDING_TTL_SECONDS,
    httpOnly: true,
    sameSite: 'Lax',
    secure: config.cookieSecure,
    path: '/',
  });
}

export function clearMfaCookie(ctx, config) {
  ctx.cookies.set(MFA_COOKIE, '', {
    maxAge: 0,
    httpOnly: true,
    sameSite: 'Lax',
    secure: config.cookieSecure,
    path: '/',
  });
}

export class SessionError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'SessionError';
    this.code = code;
  }
}

export function createSession(store, userId, options = {}) {
  const sessionId = randomToken(32);
  const ttlSeconds = options.ttlSeconds ?? 30 * 24 * 3600;
  const now = Date.now();
  const session = store.insert('sessions', {
    id: sessionId,
    userId,
    expiresAt: new Date(now + ttlSeconds * 1000).toISOString(),
    authTime: new Date(now).toISOString(),
    // 认证方法（amr）与认证上下文（acr）：密码登录为 ['pwd']，两步验证为 ['pwd','otp'] 或含 'recovery-code'
    amr: normalizeAmr(options.amr && options.amr.length ? options.amr : ['pwd']),
    userAgent: String(options.userAgent ?? '').slice(0, 300),
    // 会话绑定：记录 UA 指纹，防止 Cookie 被复制到其他客户端后长期复用
    uaHash: sessionUaHash(options.userAgent),
    ip: options.ip ?? null,
    flash: null,
  });
  return { sessionId, session };
}

export function findSession(store, sessionId) {
  if (!sessionId) return null;
  const session = store.get('sessions', sessionId);
  if (!session) return null;
  if (Date.parse(session.expiresAt) <= Date.now()) {
    store.remove('sessions', sessionId);
    return null;
  }
  return session;
}

export function destroySession(store, sessionId) {
  return store.remove('sessions', sessionId);
}

export function destroyUserSessions(store, userId) {
  return store.removeWhere('sessions', (session) => session.userId === userId);
}

export function setSessionCookie(ctx, sessionId, config) {
  ctx.cookies.set(SESSION_COOKIE, sessionId, {
    maxAge: config.sessionTtlSeconds,
    httpOnly: true,
    sameSite: 'Lax',
    secure: config.cookieSecure,
    path: '/',
  });
}

export function clearSessionCookie(ctx, config) {
  ctx.cookies.set(SESSION_COOKIE, '', {
    maxAge: 0,
    httpOnly: true,
    sameSite: 'Lax',
    secure: config.cookieSecure,
    path: '/',
  });
}

/** 写入一次性提示（仅存在服务端会话中，读取后清除）。 */
export function setFlash(store, sessionId, flash) {
  if (!sessionId) return;
  if (store.get('sessions', sessionId)) store.update('sessions', sessionId, { flash: { ...flash, at: Date.now() } });
}

export function takeFlash(store, sessionId) {
  if (!sessionId) return null;
  const session = store.get('sessions', sessionId);
  if (!session || !session.flash) return null;
  if (Date.now() - (session.flash.at ?? 0) > 5 * 60 * 1000) {
    store.update('sessions', sessionId, { flash: null });
    return null;
  }
  const flash = session.flash;
  store.update('sessions', sessionId, { flash: null });
  return flash;
}

/** 读取一次性提示但不清除（用于先判断是否属于当前页面）。 */
export function peekFlash(store, sessionId) {
  if (!sessionId) return null;
  const session = store.get('sessions', sessionId);
  if (!session || !session.flash) return null;
  if (Date.now() - (session.flash.at ?? 0) > 5 * 60 * 1000) return null;
  return session.flash;
}

export function clearFlash(store, sessionId) {
  if (!sessionId) return;
  if (store.get('sessions', sessionId)) store.update('sessions', sessionId, { flash: null });
}

/** 校验表单 continue 参数：只允许站内路径，防止开放重定向。 */
export function sanitizeContinue(value, fallback = '/account') {
  const text = String(value ?? '').trim();
  if (!text.startsWith('/') || text.startsWith('//') || text.startsWith('/\\')) return fallback;
  if (text.includes('\r') || text.includes('\n') || text.length > 2048) return fallback;
  return text;
}

/** 解析 continue 中的 OAuth 授权请求，供登录页展示应用名称。 */
export function extractClientIdFromContinue(continuePath) {
  try {
    const url = new URL(continuePath, 'http://internal.local');
    if (url.pathname !== '/oauth2/auth' && url.pathname !== '/oauth2/v2/auth') return null;
    return url.searchParams.get('client_id');
  } catch {
    return null;
  }
}
