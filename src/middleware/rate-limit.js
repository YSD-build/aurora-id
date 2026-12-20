import { wantsJsonResponse } from '../framework/index.js';

/**
 * 通用滑动窗口限流中间件：createRateLimiter({max, windowMs, keyFn, message})
 * keyFn(ctx) 返回限流键；超限返回 429。
 */
export function createRateLimiter(options = {}) {
  const max = options.max ?? 60;
  const windowMs = options.windowMs ?? 60_000;
  const keyFn = options.keyFn ?? ((ctx) => ctx.ip || 'unknown');
  const message = options.message ?? '请求过于频繁，请稍后再试';
  const buckets = new Map();

  return async function rateLimit(ctx, next) {
    const key = String(keyFn(ctx) ?? 'unknown');
    const now = Date.now();
    let entry = buckets.get(key);
    if (!entry || now - entry.start > windowMs) {
      entry = { start: now, count: 0 };
      buckets.set(key, entry);
    }
    entry.count += 1;
    if (buckets.size > 10000) {
      for (const [k, v] of buckets) if (now - v.start > windowMs) buckets.delete(k);
    }
    if (entry.count > max) {
      ctx.set('Retry-After', String(Math.ceil((windowMs - (now - entry.start)) / 1000)));
      if (wantsJsonResponse(ctx)) return ctx.json({ error: 'too_many_requests', error_description: message }, 429);
      return ctx.text(message, 429);
    }
    await next();
  };
}

export const byIp = (ctx) => ctx.ip || 'unknown';
export const byClientId = (ctx) => {
  const auth = ctx.header('authorization');
  if (auth) {
    try { return Buffer.from(auth.replace(/^basic\s+/i, ''), 'base64').toString().split(':')[0] || 'unknown'; } catch { /* ignore */ }
  }
  return 'anonymous';
};
