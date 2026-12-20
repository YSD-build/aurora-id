import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

/**
 * 多密钥环：兼容现有 signing-keys.json（单 key 文件），支持 kid 轮换。
 * 新密钥立即用于签名；旧密钥保留 24 小时用于验签（JWKS 中仍发布）。
 */
const RETENTION_MS = 24 * 60 * 60 * 1000;

function normalize(record) {
  if (!record) return null;
  if (Array.isArray(record.keys)) return record.keys;
  if (record.privateKey && record.publicKey && record.kid) return [{ kid: record.kid, alg: record.alg ?? 'RS256', privateKey: record.privateKey, publicKey: record.publicKey, createdAt: record.createdAt ?? new Date().toISOString(), retiredAt: null }];
  return null;
}

export function createKeyRing(dataDir, options = {}) {
  const file = options.file ?? path.join(dataDir, 'signing-keys.json');
  const retentionMs = options.retentionMs ?? RETENTION_MS;

  function loadKeys() {
    if (!fs.existsSync(file)) return [];
    const record = JSON.parse(fs.readFileSync(file, 'utf8'));
    return normalize(record) ?? [];
  }

  function saveKeys(keys) {
    const tmp = file + '.tmp-' + crypto.randomBytes(4).toString('hex');
    fs.writeFileSync(tmp, JSON.stringify({ version: 2, keys }, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, file);
  }

  function currentSigningKey() {
    const keys = loadKeys();
    const active = keys.filter((k) => !k.retiredAt);
    if (active.length === 0) throw new Error('没有可用的签名密钥');
    return active[active.length - 1];
  }

  function verifyKeys() {
    const cutoff = Date.now() - retentionMs;
    return loadKeys().filter((k) => !k.retiredAt || Date.parse(k.retiredAt) > cutoff);
  }

  function jwksDocument() {
    return {
      keys: verifyKeys().map((k) => {
        const jwk = crypto.createPublicKey(k.publicKey).export({ format: 'jwk' });
        return { kty: jwk.kty, n: jwk.n, e: jwk.e, use: 'sig', alg: k.alg ?? 'RS256', kid: k.kid };
      }),
    };
  }

  function rotateKey() {
    const keys = loadKeys();
    const now = new Date().toISOString();
    for (const k of keys) if (!k.retiredAt) k.retiredAt = now;
    const pair = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const fresh = {
      kid: 'aurora-' + crypto.randomBytes(8).toString('hex'),
      alg: 'RS256',
      privateKey: pair.privateKey.export({ type: 'pkcs8', format: 'pem' }),
      publicKey: pair.publicKey.export({ type: 'spki', format: 'pem' }),
      createdAt: now,
      retiredAt: null,
    };
    keys.push(fresh);
    saveKeys(keys);
    return fresh;
  }

  return { loadKeys, currentSigningKey, verifyKeys, jwksDocument, rotateKey };
}
