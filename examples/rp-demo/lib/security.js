/**
 * 与安全相关的极小工具集：随机令牌、PKCE 派生、常量时间比较。
 * 只依赖 node:crypto。
 */
import crypto from 'node:crypto';

/** 生成 URL 安全的随机令牌（base64url）。bytes 为 32 时得到 43 个字符。 */
export function randomToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString('base64url');
}

/**
 * 常量时间比较两个字符串，用于 state / nonce 这类敏感值的比对。
 * 长度不同或任一为空时直接返回 false。
 */
export function safeEqualText(a, b) {
  const left = Buffer.from(String(a ?? ''), 'utf8');
  const right = Buffer.from(String(b ?? ''), 'utf8');
  if (left.length === 0 || left.length !== right.length) return false;
  return crypto.timingSafeEqual(left, right);
}

/** PKCE（RFC 7636）S256：code_challenge = base64url(sha256(code_verifier))。 */
export function pkceChallenge(codeVerifier) {
  return crypto.createHash('sha256').update(String(codeVerifier), 'utf8').digest('base64url');
}
