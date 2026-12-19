/**
 * Cookie 解析与序列化（自研实现）。
 */

export function parseCookies(header) {
  /** @type {Record<string, string>} */
  const out = {};
  if (!header) return out;
  for (const part of String(header).split(';')) {
    const index = part.indexOf('=');
    if (index === -1) continue;
    const name = part.slice(0, index).trim();
    if (!name || name in out) continue;
    let value = part.slice(index + 1).trim();
    if (value.length >= 2 && value.startsWith('"') && value.endsWith('"')) value = value.slice(1, -1);
    try {
      out[name] = decodeURIComponent(value);
    } catch {
      out[name] = value;
    }
  }
  return out;
}

/**
 * @param {string} name
 * @param {string} value
 * @param {{ maxAge?: number, expires?: Date|string, path?: string, domain?: string, httpOnly?: boolean, secure?: boolean, sameSite?: 'Lax'|'Strict'|'None'|false }} [options]
 */
export function serializeCookie(name, value, options = {}) {
  if (!/^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/.test(name)) {
    throw new TypeError(`非法的 Cookie 名称: ${name}`);
  }
  const { maxAge, expires, path = '/', domain, httpOnly = true, secure = false, sameSite = 'Lax' } = options;
  let cookie = `${name}=${encodeURIComponent(value)}`;
  if (maxAge !== undefined && maxAge !== null) cookie += `; Max-Age=${Math.max(0, Math.floor(maxAge))}`;
  if (expires) cookie += `; Expires=${new Date(expires).toUTCString()}`;
  cookie += `; Path=${path}`;
  if (domain) cookie += `; Domain=${domain}`;
  if (httpOnly) cookie += '; HttpOnly';
  if (secure) cookie += '; Secure';
  if (sameSite) cookie += `; SameSite=${sameSite}`;
  return cookie;
}
