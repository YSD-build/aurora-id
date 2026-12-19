import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const KEY_FILE = 'signing-keys.json';

/**
 * 加载或生成 RS256 签名密钥（持久化到 dataDir/signing-keys.json，权限 0600）。
 */
export function loadOrCreateKeys(dataDir, options = {}) {
  fs.mkdirSync(dataDir, { recursive: true });
  const file = path.join(dataDir, KEY_FILE);
  if (!options.forceNew && fs.existsSync(file)) {
    const record = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (!record.kid || !record.privateKey || !record.publicKey) {
      throw new Error('签名密钥文件格式不正确: ' + file);
    }
    return { kid: record.kid, alg: record.alg ?? 'RS256', privateKey: record.privateKey, publicKey: record.publicKey, createdAt: record.createdAt ?? null, file };
  }
  const pair = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const record = {
    kid: 'aurora-' + crypto.randomBytes(6).toString('hex'),
    alg: 'RS256',
    privateKey: pair.privateKey.export({ type: 'pkcs8', format: 'pem' }),
    publicKey: pair.publicKey.export({ type: 'spki', format: 'pem' }),
    createdAt: new Date().toISOString(),
  };
  fs.writeFileSync(file, JSON.stringify(record, null, 2), { mode: 0o600 });
  return { ...record, file };
}

/** 导出单个公钥 JWK，用于 JWKS 端点。 */
export function publicJwk(keys) {
  const jwk = crypto.createPublicKey(keys.publicKey).export({ format: 'jwk' });
  return { kty: jwk.kty, n: jwk.n, e: jwk.e, use: 'sig', alg: keys.alg ?? 'RS256', kid: keys.kid };
}

export function jwksDocument(keys) {
  return { keys: [publicJwk(keys)] };
}
