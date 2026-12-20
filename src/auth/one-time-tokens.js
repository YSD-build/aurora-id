import { randomToken, sha256Base64Url, timingSafeEqualStr } from '../crypto/tokens.js';

export const EMAIL_VERIFY_TTL_SECONDS = 30 * 60;
export const PASSWORD_RESET_TTL_SECONDS = 15 * 60;

/** 签发一次性令牌：返回明文（给链接）与哈希（入库）。 */
export function issueOneTimeToken(store, collectionName, input) {
  const token = randomToken(32);
  const record = store.insert(collectionName, {
    tokenHash: sha256Base64Url(token),
    userId: input.userId,
    email: input.email ?? null,
    scopes: input.scopes ?? null,
    expiresAt: new Date(Date.now() + input.ttlSeconds * 1000).toISOString(),
    usedAt: null,
  });
  return { token, record };
}

/** 校验一次性令牌：有效返回记录，否则 null；用完即焚（标记 usedAt）。 */
export function consumeOneTimeToken(store, collectionName, token) {
  if (!token) return null;
  const hash = sha256Base64Url(token);
  const record = store.findOne(collectionName, (item) => timingSafeEqualStr(item.tokenHash, hash));
  if (!record || record.usedAt || Date.parse(record.expiresAt) <= Date.now()) return null;
  store.update(collectionName, record.id, { usedAt: new Date().toISOString() });
  return record;
}

/** 清除某用户某类型的全部未用令牌（如重置成功后使其它链接失效）。 */
export function invalidateOneTimeTokens(store, collectionName, userId) {
  return store.removeWhere(collectionName, (item) => item.userId === userId && !item.usedAt);
}

/** 清理过期令牌（供 maintenance 调用）。 */
export function cleanupExpiredOneTimeTokens(store, now = Date.now()) {
  const a = store.removeWhere('emailTokens', (item) => Date.parse(item.expiresAt) <= now);
  const b = store.removeWhere('resetTokens', (item) => Date.parse(item.expiresAt) <= now);
  return { emailTokens: a, resetTokens: b };
}
