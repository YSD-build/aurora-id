/**
 * CORS 中间件：仅允许白名单 Origin，默认不允许 *。
 * createCors({origins:['https://app.example.com'], methods:['GET','POST'], headers:['Authorization','Content-Type']})
 */
export function createCors(options = {}) {
  const origins = new Set(options.origins ?? []);
  const methods = (options.methods ?? ['GET', 'POST', 'OPTIONS']).join(', ');
  const headers = (options.headers ?? ['Authorization', 'Content-Type']).join(', ');
  return async function corsMiddleware(ctx, next) {
    const origin = ctx.header('origin');
    const allowed = origin && origins.has(origin);
    if (allowed) {
      ctx.set('Access-Control-Allow-Origin', origin);
      ctx.set('Vary', 'Origin');
      ctx.set('Access-Control-Allow-Credentials', 'true');
      ctx.set('Access-Control-Allow-Methods', methods);
      ctx.set('Access-Control-Allow-Headers', headers);
    }
    if (ctx.method === 'OPTIONS' && allowed) {
      ctx.empty(204);
      return;
    }
    await next();
  };
}
