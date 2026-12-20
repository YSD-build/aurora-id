import { generateClientSecret, hashClientSecret } from '../oauth/clients.js';
import { sha256Base64Url } from '../crypto/tokens.js';
import { timingSafeEqualStr } from '../crypto/tokens.js';

export const DEFAULT_SECRET_GRACE_SECONDS = 10 * 60;

/**
 * 轮换客户端密钥，旧密钥在宽限期内仍可用于认证（避免接入方服务中断）。
 * 返回明文新密钥（仅展示一次）。
 */
export function rotateWithGrace(store, client, ttlSeconds = DEFAULT_SECRET_GRACE_SECONDS) {
  const now = Date.now();
  const existing = Array.isArray(client.clientSecrets) ? client.clientSecrets.slice() : [];
  if (client.clientSecretHash) {
    existing.push({ hash: client.clientSecretHash, issuedAt: client.secretIssuedAt ?? client.createdAt ?? new Date(now).toISOString(), expiresAt: new Date(now + ttlSeconds * 1000).toISOString() });
  }
  const newSecret = generateClientSecret();
  store.update('clients', client.id, {
    clientSecretHash: hashClientSecret(newSecret),
    secretIssuedAt: new Date(now).toISOString(),
    clientSecrets: existing.slice(-5),
  });
  return newSecret;
}

/** 校验客户端密钥：当前密钥或宽限期内的旧密钥均通过。 */
export function verifyWithGrace(client, secret) {
  if (!secret) return false;
  const hash = hashClientSecret(secret);
  if (client.clientSecretHash && timingSafeEqualStr(hash, client.clientSecretHash)) return true;
  const now = Date.now();
  for (const item of client.clientSecrets ?? []) {
    if (item.hash && Date.parse(item.expiresAt) > now && timingSafeEqualStr(hash, item.hash)) return true;
  }
  return false;
}

/** RFC 7591 client_secret_expires_at：0 表示永不过期（本项目当前密钥长期有效）。 */
export function clientSecretExpiresAt() {
  return 0;
}
