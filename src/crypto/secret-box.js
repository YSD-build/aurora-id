import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const PREFIX = 'enc:v1:';

/** 由主密钥派生 AES-256 密钥。 */
function deriveKey(secret) {
  return crypto.createHash('sha256').update(String(secret), 'utf8').digest();
}

/** 读取或生成 MFA 加密主密钥（data/.mfa-key，权限 600）；可用 MFA_ENCRYPTION_KEY 覆盖。 */
export function loadOrCreateMfaKey(dataDir, explicitKey = '') {
  const fromEnv = String(explicitKey ?? '').trim();
  if (fromEnv) return fromEnv;
  const file = path.join(dataDir, '.mfa-key');
  try {
    const existing = fs.readFileSync(file, 'utf8').trim();
    if (existing) return existing;
  } catch {
    /* 不存在则生成 */
  }
  const key = crypto.randomBytes(32).toString('base64');
  try {
    fs.mkdirSync(dataDir, { recursive: true });
    fs.writeFileSync(file, key, { mode: 0o600 });
  } catch {
    /* 无法写文件时仍使用内存密钥（重启后已加密数据不可解密，需要重新绑定 MFA） */
  }
  return key;
}

/**
 * 把历史明文的 MFA 密钥就地加密迁移（可重复执行、幂等）。
 * 返回 { migrated, total }，便于日志与运维确认。
 */
export function migrateMfaSecrets(store, secretBox) {
  let migrated = 0;
  let total = 0;
  for (const user of store.collection('users')) {
    const secret = user.mfa?.secret;
    if (!secret) continue;
    total += 1;
    if (secretBox.isEncrypted(secret)) continue;
    store.update('users', user.id, { mfa: { ...user.mfa, secret: secretBox.encrypt(secret) } });
    migrated += 1;
  }
  return { migrated, total };
}

/**
 * 对称加密器：AES-256-GCM，密文格式 enc:v1:<base64(iv|tag|ciphertext)>。
 * decrypt 对未加密的历史明文原样返回（软迁移，不破坏已有数据）。
 */
export function createSecretBox(masterKey) {
  const key = deriveKey(masterKey);
  return {
    encrypt(plain) {
      if (plain === null || plain === undefined || plain === '') return plain;
      const text = String(plain);
      if (text.startsWith(PREFIX)) return text;
      const iv = crypto.randomBytes(12);
      const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
      const ciphertext = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);
      return PREFIX + Buffer.concat([iv, cipher.getAuthTag(), ciphertext]).toString('base64');
    },
    decrypt(value) {
      const text = String(value ?? '');
      if (!text.startsWith(PREFIX)) return text;
      const raw = Buffer.from(text.slice(PREFIX.length), 'base64');
      const iv = raw.subarray(0, 12);
      const tag = raw.subarray(12, 28);
      const ciphertext = raw.subarray(28);
      const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
      decipher.setAuthTag(tag);
      return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
    },
    isEncrypted(value) {
      return String(value ?? '').startsWith(PREFIX);
    },
  };
}
