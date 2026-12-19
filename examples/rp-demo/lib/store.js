/**
 * RP 自己的内存存储：待完成的登录事务（pending）与已登录会话（sessions）。
 * 演示应用不落盘：RP 进程重启后会话失效是预期行为。
 */
import crypto from 'node:crypto';

export const SESSION_COOKIE = 'rp_session';
export const TX_COOKIE = 'rp_tx';
/** RP 会话有效期：8 小时（与 rp_session cookie 的 maxAge 一致）。 */
export const SESSION_TTL_SECONDS = 8 * 60 * 60;
/** 一次登录事务（state/nonce/code_verifier）的有效期：10 分钟。 */
export const PENDING_TTL_SECONDS = 10 * 60;

export function createStore() {
  /** state → { state, nonce, codeVerifier, createdAt, expiresAt } */
  const pending = new Map();
  /** sessionId → { user, idToken, idTokenClaims, accessToken, accessTokenClaims, scope, refreshToken?, createdAt, expiresAt, ... } */
  const sessions = new Map();

  function sweepPending(now = Date.now()) {
    for (const [key, tx] of pending) {
      if (tx.expiresAt <= now) pending.delete(key);
    }
  }

  function sweepSessions(now = Date.now()) {
    for (const [key, session] of sessions) {
      if (session.expiresAt <= now) sessions.delete(key);
    }
  }

  return {
    pending,
    sessions,

    /** 清理已过期的登录事务与会话（机会式调用，避免 Map 无限增长）。 */
    sweep(now = Date.now()) {
      sweepPending(now);
      sweepSessions(now);
    },

    /** 记录一次新的登录事务（key = state）。 */
    createPending({ state, nonce, codeVerifier }, now = Date.now()) {
      pending.set(state, {
        state,
        nonce,
        codeVerifier,
        createdAt: now,
        expiresAt: now + PENDING_TTL_SECONDS * 1000,
      });
    },

    /**
     * 取出并删除登录事务（一次性消费，无论是否过期）。
     * @returns {{ ok: true, tx: object } | { ok: false, reason: 'not_found' | 'expired' }}
     */
    consumePending(state, now = Date.now()) {
      const tx = pending.get(state);
      if (!tx) return { ok: false, reason: 'not_found' };
      pending.delete(state);
      if (tx.expiresAt <= now) return { ok: false, reason: 'expired' };
      return { ok: true, tx };
    },

    /** 新建 RP 会话，返回随机会话 ID（写入 rp_session cookie）。 */
    createSession(data, now = Date.now()) {
      const id = crypto.randomBytes(32).toString('base64url');
      const session = {
        ...data,
        createdAt: now,
        expiresAt: now + SESSION_TTL_SECONDS * 1000,
      };
      sessions.set(id, session);
      sweepSessions(now);
      return { id, session };
    },

    /** 按会话 ID 读取会话；不存在或已过期返回 null。 */
    getSession(id, now = Date.now()) {
      if (!id) return null;
      const session = sessions.get(id);
      if (!session) return null;
      if (session.expiresAt <= now) {
        sessions.delete(id);
        return null;
      }
      return session;
    },

    destroySession(id) {
      if (id) sessions.delete(id);
    },
  };
}
