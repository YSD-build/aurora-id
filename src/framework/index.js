import http from 'node:http';
import crypto from 'node:crypto';
import { Context } from './context.js';
import { Router } from './router.js';
import { HttpError } from './errors.js';
import { createRenderer } from './templates.js';
import { createStaticHandler } from './static.js';
import { createLogger } from './logger.js';

export { HttpError } from './errors.js';
export { Context } from './context.js';
export { Router } from './router.js';
export { createRenderer, compileTemplate, escapeHtml, TemplateError } from './templates.js';
export { createLogger } from './logger.js';
export { createStaticHandler } from './static.js';

/**
 * 内容安全策略（CSP）。
 * 注意 form-action 会校验"表单提交 + 后续 303/302 重定向"的整条链：
 *  - 普通页面：form-action 'self'（表单结果只允许回到本站）
 *  - 登录 / 注册 / 同意 等 OAuth 流程页面：成功后服务器会 303 到授权端点、再 302 到客户端已注册的外部回调地址，
 *    若仍限制为 'self'，浏览器会拦截跨域跳转（表现为"点了按钮没反应、刷新后状态才更新"）。
 *    这些页面使用 form-action 'self' http: https:，仍会拦截 javascript:/data: 等危险 scheme。
 */
const CSP_DIRECTIVES = [
  "default-src 'self'",
  "img-src 'self' data:",
  "style-src 'self'",
  "script-src 'self'",
  "connect-src 'self'",
  "frame-ancestors 'none'",
  "base-uri 'self'",
];
export const CSP_FORM_ACTION_SELF = [...CSP_DIRECTIVES, "form-action 'self'"].join('; ');
export const CSP_FORM_ACTION_REDIRECTS = [...CSP_DIRECTIVES, "form-action 'self' http: https:"].join('; ');
/** 登出页：需要以隐藏 iframe 加载各 RP 的 front-channel logout 地址，放宽 frame-src。 */
export const CSP_LOGOUT_FRAMES = [...CSP_DIRECTIVES, "form-action 'self'", "frame-src http: https:"].join('; ');
const CONTENT_SECURITY_POLICY = CSP_FORM_ACTION_SELF;

export function wantsJsonResponse(ctx) {
  if (ctx.path.startsWith('/api/') || ctx.path.startsWith('/oauth2/') || ctx.path.startsWith('/.well-known/') || ctx.path === '/healthz') {
    if (ctx.path.startsWith('/oauth2/auth')) return String(ctx.header('accept') ?? '').includes('application/json');
    return true;
  }
  const accept = String(ctx.header('accept') ?? '');
  return accept.includes('application/json') && !accept.includes('text/html');
}

/**
 * 应用对象：中间件、路由、静态资源、错误处理、HTTP 服务器。
 */
export function createApp(options = {}) {
  const {
    viewsDir = null,
    name = 'app',
    bodyLimit = 64 * 1024,
    logger = null,
    layout = 'layout',
    errorView = 'error',
    views = null,
    trustProxy = false,
  } = options;
  const renderer = viewsDir ? createRenderer({ viewsDir, layout }) : null;
  const middlewares = [];
  const staticHandlers = [];
  const router = new Router();

  const app = {
    name,
    renderer,
    logger,
    bodyLimit,
    trustProxy: Boolean(trustProxy),
    router,

    use(middleware) {
      if (typeof middleware !== 'function') throw new TypeError('中间件必须是函数');
      middlewares.push(middleware);
      return app;
    },

    get(pattern, handler) { router.add('GET', pattern, handler); return app; },
    post(pattern, handler) { router.add('POST', pattern, handler); return app; },
    put(pattern, handler) { router.add('PUT', pattern, handler); return app; },
    patch(pattern, handler) { router.add('PATCH', pattern, handler); return app; },
    delete(pattern, handler) { router.add('DELETE', pattern, handler); return app; },
    head(pattern, handler) { router.add('HEAD', pattern, handler); return app; },
    options(pattern, handler) { router.add('OPTIONS', pattern, handler); return app; },
    all(pattern, handler) { router.add('ALL', pattern, handler); return app; },

    /** 挂载静态资源目录。 */
    static(mount, directory, staticOptions = {}) {
      staticHandlers.push(createStaticHandler(mount, directory, staticOptions));
      return app;
    },

    async handle(req, res) {
      const startedAt = process.hrtime.bigint();
      const ctx = new Context(req, res, app);
      if (!ctx.requestId) {
        ctx.requestId = crypto.randomUUID();
        ctx.set('X-Request-Id', ctx.requestId);
      }
      // 基础安全响应头
      ctx.set('X-Content-Type-Options', 'nosniff');
      ctx.set('X-Frame-Options', 'DENY');
      ctx.set('Referrer-Policy', 'no-referrer');
      ctx.set('Content-Security-Policy', CONTENT_SECURITY_POLICY);

      let caught = null;
      try {
        let handled = false;
        for (const handler of staticHandlers) {
          handled = await handler(ctx);
          if (handled) break;
        }
        if (!handled) {
          await runChain(ctx, middlewares, 0, (c) => router.dispatch(c));
        }
      } catch (error) {
        caught = error;
      }

      if (!ctx.finished) {
        await respondWithError(ctx, caught ?? new HttpError(500, '处理器未返回响应', { expose: false }));
      }

      if (logger) {
        const durationMs = Number(process.hrtime.bigint() - startedAt) / 1e6;
        const meta = {
          requestId: ctx.requestId,
          method: ctx.method,
          path: ctx.path,
          status: ctx.statusCode,
          durationMs: Math.round(durationMs * 10) / 10,
          ip: ctx.ip,
        };
        if (caught && (!(caught instanceof HttpError) || caught.status >= 500)) {
          logger.error('request_failed', { ...meta, error: caught.stack ?? String(caught) });
        } else if (ctx.path !== '/healthz' && !ctx.path.startsWith('/assets/')) {
          logger.info('request', meta);
        }
      }
    },

    /** 启动 HTTP 服务器（端口 0 表示随机端口）。 */
    listen(port = 0, host = '127.0.0.1') {
      return new Promise((resolve, reject) => {
        const server = http.createServer((req, res) => {
          app.handle(req, res).catch((error) => {
            logger?.error('fatal_handler_error', { error: error.stack ?? String(error) });
            if (!res.headersSent) res.statusCode = 500;
            if (!res.writableEnded) res.end();
          });
        });
        server.once('error', reject);
        server.listen(port, host, () => {
          server.removeListener('error', reject);
          resolve(server);
        });
      });
    },
  };

  async function runChain(ctx, list, index, final) {
    if (index >= list.length) {
      await final(ctx);
      return;
    }
    let nextCalled = false;
    await list[index](ctx, async () => {
      if (nextCalled) throw new Error('next() 被同一中间件多次调用');
      nextCalled = true;
      await runChain(ctx, list, index + 1, final);
    });
  }

  async function respondWithError(ctx, error) {
    if (ctx.finished || ctx.res.writableEnded) {
      ctx.finished = true;
      return;
    }
    const isHttpError = error instanceof HttpError;
    const status = isHttpError ? error.status : 500;
    if (!isHttpError || status >= 500) {
      logger?.error('unhandled_error', { requestId: ctx.requestId, path: ctx.path, error: error?.stack ?? String(error) });
    }
    if (isHttpError && error.headers) {
      for (const [key, value] of Object.entries(error.headers)) ctx.set(key, value);
    }
    const expose = isHttpError ? error.expose !== false : false;
    const message = expose ? error.message : '服务器内部错误';
    const code = isHttpError && error.code ? error.code : status === 404 ? 'not_found' : status >= 500 ? 'server_error' : 'bad_request';

    if (wantsJsonResponse(ctx)) {
      const body = { error: code, error_description: message };
      const payload = JSON.stringify(body);
      if (!ctx.res.headersSent) {
        ctx.set('Content-Type', 'application/json; charset=utf-8');
        ctx.set('Cache-Control', 'no-store');
        ctx.flushCookies();
        ctx.res.statusCode = status;
        ctx.res.setHeader('Content-Length', String(Buffer.byteLength(payload)));
        ctx.res.end(ctx.method === 'HEAD' ? undefined : payload);
      }
      ctx.finished = true;
      ctx.statusCode = status;
      return;
    }

    if (renderer) {
      try {
        const locals = ctx.locals && typeof ctx.locals === 'object' ? ctx.locals : {};
        const markup = renderer.render(errorView, {
          ...locals,
          title: String(status),
          status,
          message,
          code,
        });
        ctx.html(markup, status);
        return;
      } catch (renderError) {
        logger?.error('error_view_failed', { error: renderError.message });
      }
    }
    ctx.text(status + ' ' + message, status);
  }

  return app;
}
