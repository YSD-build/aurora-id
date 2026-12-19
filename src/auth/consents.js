/** 返回用户对某客户端的授权记录。 */
export function getConsent(store, userId, clientId) {
  return store.findOne('consents', (consent) => consent.userId === userId && consent.clientId === clientId);
}

/** 判断已记录的授权是否覆盖本次请求的全部 scope。 */
export function hasConsent(store, userId, clientId, scopes) {
  const consent = getConsent(store, userId, clientId);
  if (!consent) return false;
  const granted = new Set(consent.scopes ?? []);
  return scopes.every((scope) => granted.has(scope));
}

/** 记录或合并授权同意。 */
export function grantConsent(store, userId, clientId, scopes) {
  const existing = getConsent(store, userId, clientId);
  if (existing) {
    const merged = [...new Set([...(existing.scopes ?? []), ...scopes])];
    return store.update('consents', existing.id, { scopes: merged });
  }
  return store.insert('consents', { userId, clientId, scopes: [...new Set(scopes)], grantedAt: new Date().toISOString() });
}

export function revokeConsent(store, userId, clientId) {
  return store.removeWhere('consents', (consent) => consent.userId === userId && consent.clientId === clientId);
}

export function revokeConsentsForClient(store, clientId) {
  return store.removeWhere('consents', (consent) => consent.clientId === clientId);
}

export function listConsents(store, userId) {
  return store.find('consents', (consent) => consent.userId === userId);
}

