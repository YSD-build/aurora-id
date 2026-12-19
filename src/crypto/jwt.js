import crypto from 'node:crypto';

/**
 * 自研 JWS / JWT 实现（仅 RS256）。
 * 不依赖任何第三方库，签名与验签均使用 node:crypto。
 */

export function base64UrlEncode(input) {
  return Buffer.from(input).toString('base64url');
}

export function base64UrlDecode(input) {
  return Buffer.from(String(input), 'base64url').toString('utf8');
}

/**
 * @param {object} payload
 * @param {{ privateKey: string|import('node:crypto').KeyObject, kid: string, alg?: string, typ?: string }} options
 */
export function signJwt(payload, options) {
  const { privateKey, kid, alg = 'RS256', typ = 'JWT' } = options;
  const header = { alg, typ, kid };
  const encodedHeader = base64UrlEncode(JSON.stringify(header));
  const encodedPayload = base64UrlEncode(JSON.stringify(payload));
  const signingInput = encodedHeader + '.' + encodedPayload;
  const signature = crypto.sign('RSA-SHA256', Buffer.from(signingInput, 'utf8'), privateKey).toString('base64url');
  return signingInput + '.' + signature;
}

/**
 * 解析 JWT 但不校验签名。错误输入会抛出异常。
 */
export function decodeJwt(token) {
  const parts = String(token ?? '').split('.');
  if (parts.length !== 3) throw new Error('无效的 JWT 格式');
  let header;
  let payload;
  try {
    header = JSON.parse(base64UrlDecode(parts[0]));
    payload = JSON.parse(base64UrlDecode(parts[1]));
  } catch {
    throw new Error('无效的 JWT 编码');
  }
  if (!header || typeof header !== 'object' || !payload || typeof payload !== 'object') throw new Error('无效的 JWT 内容');
  return { header, payload, signature: parts[2], signingInput: parts[0] + '.' + parts[1] };
}

/**
 * 校验 RS256 签名并返回 payload；签名或算法不合法时抛出异常。
 * @param {string} token
 * @param {{ publicKey: string|import('node:crypto').KeyObject, algorithms?: string[] }} options
 */
export function verifyJwt(token, options) {
  const { publicKey, algorithms = ['RS256'] } = options ?? {};
  if (!publicKey) throw new Error('缺少用于验签的公钥');
  const { header, payload, signature, signingInput } = decodeJwt(token);
  if (!algorithms.includes(header.alg)) throw new Error('不支持的 JWT 算法: ' + header.alg);
  if (header.alg !== 'RS256') throw new Error('仅支持 RS256');
  let valid = false;
  try {
    valid = crypto.verify('RSA-SHA256', Buffer.from(signingInput, 'utf8'), publicKey, Buffer.from(signature, 'base64url'));
  } catch {
    valid = false;
  }
  if (!valid) throw new Error('JWT 签名校验失败');
  return payload;
}

/**
 * 校验标准声明：iss、aud、exp、nbf。clockTolerance 单位秒。
 */
export function verifyJwtClaims(payload, options = {}) {
  const { issuer, audience, clockTolerance = 60, now = Date.now() } = options;
  const nowSeconds = Math.floor(now / 1000);
  if (issuer !== undefined && payload.iss !== issuer) throw new Error('iss 不匹配');
  if (audience !== undefined) {
    const aud = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
    if (!aud.includes(audience)) throw new Error('aud 不匹配');
  }
  if (typeof payload.exp !== 'number' || payload.exp + clockTolerance < nowSeconds) throw new Error('令牌已过期');
  if (typeof payload.nbf === 'number' && payload.nbf - clockTolerance > nowSeconds) throw new Error('令牌尚未生效');
  if (typeof payload.iat === 'number' && payload.iat - clockTolerance > nowSeconds) throw new Error('令牌签发时间异常');
  return payload;
}
