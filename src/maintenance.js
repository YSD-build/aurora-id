/**
 * 清理过期数据：会话、授权码、待确认的授权请求、已撤销/过期的刷新令牌、过期 jti 黑名单。
 */
export function cleanupExpired(store, now = Date.now()) {
  const removed = {};
  removed.sessions = store.removeWhere('sessions', (item) => Date.parse(item.expiresAt) <= now);
  removed.authCodes = store.removeWhere('authCodes', (item) => Date.parse(item.expiresAt) <= now);
  removed.authRequests = store.removeWhere('authRequests', (item) => Date.parse(item.expiresAt) <= now);
  removed.refreshTokens = store.removeWhere('refreshTokens', (item) => {
    if (Date.parse(item.expiresAt) <= now) return true;
    if (item.revokedAt && Date.parse(item.revokedAt) + 24 * 3600 * 1000 <= now) return true;
    return false;
  });
  removed.revokedJtis = store.removeWhere('revokedJtis', (item) => item.exp <= Math.floor(now / 1000) - 3600);
  // 验证码用量明细保留 30 天
  removed.captchaUsages = store.removeWhere('captchaUsages', (item) => Date.parse(item.at) + 30 * 24 * 3600 * 1000 <= now);
  removed.captchaChallenges = store.removeWhere('captchaChallenges', (item) => Date.parse(item.expiresAt) <= now);
  removed.mfaSetups = store.removeWhere('mfaSetups', (item) => Date.parse(item.expiresAt) <= now);
  removed.mfaLogins = store.removeWhere('mfaLogins', (item) => Date.parse(item.expiresAt) <= now);
  return removed;
}
