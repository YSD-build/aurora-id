import { HttpError } from './errors.js';

export const DEFAULT_BODY_LIMIT = 64 * 1024;

/**
 * 读取原始请求体，超过大小限制时抛出 413。
 * @returns {Promise<Buffer>}
 */
export function readRequestBody(req, limit = DEFAULT_BODY_LIMIT) {
  const declared = Number(req.headers['content-length']);
  if (Number.isFinite(declared) && declared > limit) {
    return Promise.reject(new HttpError(413, '请求体过大', { code: 'payload_too_large' }));
  }
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    let settled = false;
    const fail = (error) => {
      if (settled) return;
      settled = true;
      reject(error);
    };
    req.on('data', (chunk) => {
      if (settled) return;
      size += chunk.length;
      if (size > limit) {
        fail(new HttpError(413, '请求体过大', { code: 'payload_too_large' }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks));
    });
    req.on('error', (error) => fail(error));
    req.on('aborted', () => fail(new HttpError(400, '请求被中断', { code: 'request_aborted' })));
  });
}

export function parseFormBody(text) {
  /** @type {Record<string, string | string[]>} */
  const out = {};
  for (const [key, value] of new URLSearchParams(text)) {
    if (key in out) {
      out[key] = Array.isArray(out[key]) ? [...out[key], value] : [out[key], value];
    } else {
      out[key] = value;
    }
  }
  return out;
}

/**
 * 依据 Content-Type 解析请求体。
 * - application/json → 对象
 * - application/x-www-form-urlencoded → 对象（重复键变成数组）
 * - 其它 → { _raw: string }
 */
export function parseBody(raw, contentType = '') {
  const text = raw.toString('utf8');
  if (!text) return {};
  const type = String(contentType).split(';')[0].trim().toLowerCase();
  if (type === 'application/json' || type.endsWith('+json')) {
    try {
      const parsed = JSON.parse(text);
      return parsed && typeof parsed === 'object' ? parsed : { _value: parsed };
    } catch {
      throw new HttpError(400, '请求体不是合法的 JSON', { code: 'invalid_json' });
    }
  }
  if (type === 'application/x-www-form-urlencoded') {
    return parseFormBody(text);
  }
  return { _raw: text };
}
