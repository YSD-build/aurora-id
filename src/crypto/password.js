import crypto from 'node:crypto';
import { promisify } from 'node:util';

const scryptAsync = promisify(crypto.scrypt);

export const PASSWORD_MIN_LENGTH = 8;
export const PASSWORD_MAX_LENGTH = 128;

const SCRYPT = { N: 16384, r: 8, p: 1, keylen: 64 };

let dummyHashPromise = null;

/** 返回面向用户的密码策略错误信息；合法时返回 null。 */
export function checkPasswordPolicy(password) {
  const value = String(password ?? '');
  if (value.length < PASSWORD_MIN_LENGTH) return '密码至少需要 8 位';
  if (value.length > PASSWORD_MAX_LENGTH) return '密码不能超过 128 位';
  if (!/[A-Za-z]/.test(value) || !/[0-9]/.test(value)) return '密码需要同时包含字母和数字';
  return null;
}

/**
 * 使用 scrypt 哈希密码，输出格式：scrypt$N$r$p$saltB64$hashB64
 */
export async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const derived = await scryptAsync(String(password), salt, SCRYPT.keylen, { N: SCRYPT.N, r: SCRYPT.r, p: SCRYPT.p });
  return ['scrypt', SCRYPT.N, SCRYPT.r, SCRYPT.p, salt.toString('base64'), derived.toString('base64')].join('$');
}

export async function verifyPassword(password, stored) {
  try {
    const parts = String(stored ?? '').split('$');
    if (parts.length !== 6 || parts[0] !== 'scrypt') return false;
    const N = Number(parts[1]);
    const r = Number(parts[2]);
    const p = Number(parts[3]);
    const salt = Buffer.from(parts[4], 'base64');
    const expected = Buffer.from(parts[5], 'base64');
    if (!Number.isFinite(N) || !Number.isFinite(r) || !Number.isFinite(p) || expected.length === 0) return false;
    const derived = await scryptAsync(String(password), salt, expected.length, { N, r, p });
    return derived.length === expected.length && crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

/**
 * 用户不存在时也执行一次等价耗时的校验，降低邮箱枚举的时序差异。
 */
export async function burnPasswordCheck(password) {
  if (!dummyHashPromise) dummyHashPromise = hashPassword('Aurora-Dummy-Password-1');
  const dummy = await dummyHashPromise;
  await verifyPassword(password, dummy);
}
