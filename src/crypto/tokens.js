import crypto from 'node:crypto';

/** 生成 URL 安全的随机令牌。 */
export function randomToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString('base64url');
}

export function sha256Base64Url(value) {
  return crypto.createHash('sha256').update(String(value)).digest('base64url');
}

export function sha256Hex(value) {
  return crypto.createHash('sha256').update(String(value)).digest('hex');
}

/** 常数时间字符串比较。 */
export function timingSafeEqualStr(a, b) {
  const left = Buffer.from(String(a ?? ''), 'utf8');
  const right = Buffer.from(String(b ?? ''), 'utf8');
  if (left.length !== right.length) return false;
  return crypto.timingSafeEqual(left, right);
}

// 为保持 API 完整而保留的别名
export { timingSafeEqualStr as safeEqual };
