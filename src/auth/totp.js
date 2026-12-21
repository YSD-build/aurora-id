import crypto from 'node:crypto';
import { sha256Base64Url, timingSafeEqualStr } from '../crypto/tokens.js';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const RECOVERY_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

export const TOTP_STEP_SECONDS = 30;
export const TOTP_DIGITS = 6;
export const TOTP_ISSUER = 'Aurora ID';

/** RFC 4648 base32 编码（无填充）。 */
export function base32Encode(buffer) {
  let bits = 0;
  let value = 0;
  let output = '';
  for (const byte of buffer) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  return output;
}

/** RFC 4648 base32 解码（忽略空格、连字符、等号与大小写）。 */
export function base32Decode(input) {
  const cleaned = String(input ?? '').toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0;
  let value = 0;
  const bytes = [];
  for (const char of cleaned) {
    const index = BASE32_ALPHABET.indexOf(char);
    if (index < 0) continue;
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

export function generateTotpSecret(bytes = 20) {
  return base32Encode(crypto.randomBytes(bytes));
}

/** RFC 4226 HOTP。 */
export function hotp(secret, counter, digits = TOTP_DIGITS) {
  const key = Buffer.isBuffer(secret) ? secret : base32Decode(secret);
  const counterBuf = Buffer.alloc(8);
  const high = Math.floor(counter / 0x100000000);
  counterBuf.writeUInt32BE(high >>> 0, 0);
  counterBuf.writeUInt32BE(counter >>> 0, 4);
  const digest = crypto.createHmac('sha1', key).update(counterBuf).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const binary = ((digest[offset] & 0x7f) << 24) | (digest[offset + 1] << 16) | (digest[offset + 2] << 8) | digest[offset + 3];
  return String(binary % 10 ** digits).padStart(digits, '0');
}

/** RFC 6238 TOTP。 */
export function totpCode(secret, time = Date.now(), options = {}) {
  const step = options.step ?? TOTP_STEP_SECONDS;
  const digits = options.digits ?? TOTP_DIGITS;
  return hotp(secret, Math.floor(time / 1000 / step), digits);
}

/** 校验 TOTP，允许前后各 window 个时间步（默认 ±1，即 ±30 秒）。 */
export function verifyTotp(secret, code, options = {}) {
  const digits = options.digits ?? TOTP_DIGITS;
  const step = options.step ?? TOTP_STEP_SECONDS;
  const window = options.window ?? 1;
  const normalized = String(code ?? '').replace(/\s+/g, '');
  if (!new RegExp('^\\d{' + digits + '}$').test(normalized)) return false;
  const counter = Math.floor((options.now ?? Date.now()) / 1000 / step);
  for (let delta = -window; delta <= window; delta += 1) {
    const expected = hotp(secret, counter + delta, digits);
    if (timingSafeEqualStr(expected, normalized)) return true;
  }
  return false;
}

export function formatTotpSecret(secret) {
  return String(secret ?? '').replace(/(.{4})/g, '$1 ').trim();
}

export function otpauthUri({ secret, account, issuer = TOTP_ISSUER }) {
  const label = encodeURIComponent(issuer) + ':' + encodeURIComponent(account);
  return 'otpauth://totp/' + label + '?secret=' + encodeURIComponent(secret) + '&issuer=' + encodeURIComponent(issuer) + '&algorithm=SHA1&digits=' + TOTP_DIGITS + '&period=' + TOTP_STEP_SECONDS;
}

/** 生成一次性恢复码（形如 ABCD-EFGH）。 */
export function generateRecoveryCodes(count = 8) {
  const codes = [];
  while (codes.length < count) {
    let raw = '';
    for (const byte of crypto.randomBytes(8)) raw += RECOVERY_ALPHABET[byte % RECOVERY_ALPHABET.length];
    const code = raw.slice(0, 4) + '-' + raw.slice(4);
    if (!codes.includes(code)) codes.push(code);
  }
  return codes;
}

export function normalizeRecoveryCode(code) {
  return String(code ?? '').toUpperCase().replace(/[^A-Z0-9]/g, '');
}

export function hashRecoveryCode(code) {
  return sha256Base64Url(normalizeRecoveryCode(code));
}

/** 把明文恢复码转为入库结构（只存哈希）。 */
export function buildRecoveryCodes(codes) {
  return codes.map((code) => ({ hash: hashRecoveryCode(code), usedAt: null }));
}

/** 消费一个恢复码：匹配成功返回更新后的 mfa 对象（含 usedAt），否则返回 null。 */
export function consumeRecoveryCode(mfa, code) {
  const normalized = normalizeRecoveryCode(code);
  if (normalized.length < 8) return null;
  const hash = sha256Base64Url(normalized);
  const codes = mfa?.recoveryCodes ?? [];
  const index = codes.findIndex((item) => !item.usedAt && timingSafeEqualStr(item.hash, hash));
  if (index < 0) return null;
  return {
    ...mfa,
    recoveryCodes: codes.map((item, i) => (i === index ? { ...item, usedAt: new Date().toISOString() } : item)),
  };
}

export function unusedRecoveryCodeCount(mfa) {
  return (mfa?.recoveryCodes ?? []).filter((item) => !item.usedAt).length;
}
