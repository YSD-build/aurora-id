import { listAudits } from './audit.js';
import { listConsents } from './consents.js';
import { listVerifiers } from '../captcha/verifiers.js';

/** 导出用户的个人数据（JSON）：不包含密码哈希、MFA 密钥与恢复码哈希。 */
export function exportUserData(store, user) {
  const sessions = store.find('sessions', (s) => s.userId === user.id).map((s) => ({
    id: s.id.slice(0, 8) + '…',
    createdAt: s.createdAt,
    expiresAt: s.expiresAt,
    ip: s.ip ?? null,
    amr: s.amr ?? null,
  }));
  const consents = listConsents(store, user.id).map((c) => ({
    clientId: c.clientId,
    scopes: c.scopes ?? [],
    grantedAt: c.grantedAt ?? c.createdAt,
  }));
  const clients = store.find('clients', (c) => c.ownerUserId === user.id).map((c) => ({
    clientId: c.clientId,
    name: c.name,
    createdAt: c.createdAt,
  }));
  const verifiers = listVerifiers(store, user.id).map((v) => ({
    keyId: v.keyId,
    name: v.name,
    type: v.settings?.type ?? 'slider',
    createdAt: v.createdAt,
  }));
  const audits = listAudits(store, { userId: user.id, limit: 1000 }).map((item) => ({
    at: item.at ?? item.createdAt,
    type: item.type,
    clientId: item.clientId ?? null,
    ip: item.ip ?? null,
    detail: item.detail ?? null,
  }));
  return {
    exportedAt: new Date().toISOString(),
    user: {
      id: user.id,
      name: user.name,
      email: user.email,
      role: user.role ?? 'user',
      createdAt: user.createdAt,
      emailVerified: Boolean(user.emailVerified),
      disabled: Boolean(user.disabled),
      mfaEnabled: Boolean(user.mfa?.enabled),
      recoveryCodesRemaining: (user.mfa?.recoveryCodes ?? []).filter((c) => !c.usedAt).length,
    },
    sessions,
    consents,
    clients,
    captchaVerifiers: verifiers,
    audits,
  };
}

/**
 * 删除账户并级联清理：用户、会话、授权同意、令牌、验证码验证器、客户端（及其令牌/同意）、MFA 临时记录。
 * 审计日志保留（用于安全追溯），其中 userId 指向已删除用户。
 */
export function deleteUserAccount(store, user) {
  const counts = {};
  const clients = store.find('clients', (c) => c.ownerUserId === user.id);
  for (const client of clients) {
    store.removeWhere('consents', (c) => c.clientId === client.clientId);
    store.removeWhere('refreshTokens', (t) => t.clientId === client.clientId);
    store.removeWhere('authCodes', (c) => c.clientId === client.clientId);
    store.removeWhere('authRequests', (r) => r.clientId === client.clientId);
    store.remove('clients', client.id);
  }
  counts.clients = clients.length;
  counts.sessions = store.removeWhere('sessions', (s) => s.userId === user.id);
  counts.consents = store.removeWhere('consents', (c) => c.userId === user.id);
  counts.refreshTokens = store.removeWhere('refreshTokens', (t) => t.userId === user.id);
  counts.authCodes = store.removeWhere('authCodes', (c) => c.userId === user.id);
  counts.authRequests = store.removeWhere('authRequests', (r) => r.userId === user.id);
  counts.emailTokens = store.removeWhere('emailTokens', (t) => t.userId === user.id);
  counts.resetTokens = store.removeWhere('resetTokens', (t) => t.userId === user.id);
  counts.mfaSetups = store.removeWhere('mfaSetups', (m) => m.userId === user.id);
  counts.mfaLogins = store.removeWhere('mfaLogins', (m) => m.userId === user.id);
  counts.captchaVerifiers = store.removeWhere('captchaVerifiers', (v) => v.ownerUserId === user.id);
  counts.user = store.remove('users', user.id) ? 1 : 0;
  return counts;
}
