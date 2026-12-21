import { wantsJsonResponse } from '../framework/index.js';

/**
 * 限流计数存储：默认内存；可注入持久化存储（例如基于 Store 的 JsonRateStore），
 * 使限流在进程重启后保留、并可在多实例间共享同一数据文件。
 */
export function createMemoryRateStore() {
  const buckets = new Map();
  return {
    hit(key, now, windowMs) {
      let entry = buckets.get(key);
      if (!entry || now - entry.start > windowMs) {
        entry = { start: now, count: 0 };
        buckets.set(key, entry);
      }
      entry.count += 1;
      if (buckets.size > 10000) {
        for (const [k, v] of buckets) if (now - v.start > windowMs) buckets.delete(k);
      }
      return entry;
    },
    sweep(now, windowMs) {
      for (const [k, v] of buckets) if (now - v.start > windowMs) buckets.delete(k);
    },
  };
}

/**
 * 基于 Store 的限流计数存储：写入 store 的 `rateLimits` 集合，从而随数据文件持久化，
 * 多实例共享同一数据目录时也能共享计数（重启不清零）。
 */
export function createStoreRateStore(store, options = {}) {
  const collection = options.collection ?? 'rateLimits';
  const flushEvery = options.flushEvery ?? 200;
  let hits = 0;
  const repo = {
    hit(key, now, windowMs) {
      const id = 'rl_' + encodeURIComponent(key);
      let record = store.get(collection, id);
      if (!record || now - record.start > windowMs) {
        record = { id, key, start: now, count: 0 };
      }
      record.count += 1;
      record.updatedAt = now;
      if (store.get(collection, id)) store.update(collection, id, { start: record.start, count: record.count, updatedAt: now });
      else store.insert(collection, record);
      hits += 1;
      if (hits % flushEvery === 0) {
        store.removeWhere(collection, (item) => now - item.start > windowMs * 2);
      }
      return record;
    },
    sweep(now, windowMs) {
      store.removeWhere(collection, (item) => now - item.start > windowMs * 2);
    },
  };
  return repo;
}

/**
 * 通用滑动窗口限流中间件：createRateLimiter({max, windowMs, keyFn, message, store})
 * store 为计数存储（默认内存）；注入 createStoreRateStore(...) 即可持久化 / 共享。
 */
export function createRateLimiter(options = {}) {
  const max = options.max ?? 60;
  const windowMs = options.windowMs ?? 60_000;
  const keyFn = options.keyFn ?? ((ctx) => ctx.ip || 'unknown');
  const message = options.message ?? '请求过于频繁，请稍后再试';
  const store = options.store ?? createMemoryRateStore();
  const sweepEvery = options.sweepEvery ?? 1000;
  let calls = 0;

  return async function rateLimit(ctx, next) {
    const key = String(keyFn(ctx) ?? 'unknown');
    const now = Date.now();
    const entry = store.hit(key, now, windowMs);
    calls += 1;
    if (calls % sweepEvery === 0) store.sweep(now, windowMs);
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

/** 登录验证码触发维度的复合键：IP + 账号（避免同一 NAT 下互相连累）。 */
export const byIpAndAccount = (ctx, account) => byIp(ctx) + '|' + String(account ?? '').trim().toLowerCase();
