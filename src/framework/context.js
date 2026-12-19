import { parseCookies, serializeCookie } from './cookies.js';
import { parseBody, readRequestBody, DEFAULT_BODY_LIMIT } from './body.js';
import { normalizePath } from './router.js';
import { escapeHtml } from './templates.js';

/**
 * 解析客户端 IP。默认取 TCP 对端地址；仅在显式开启 trustProxy（应用位于受信反向代理之后）时，
 * 才采信反向代理覆盖写入的 X-Real-IP / X-Forwarded-For，避免被客户端伪造。
 */
function resolveClientIp(req, app) {
  const socketIp = req.socket?.remoteAddress ?? '';
  if (!app || !app.trustProxy) return socketIp;
  const realIp = req.headers['x-real-ip'];
  if (typeof realIp === 'string' && realIp.trim()) return realIp.trim().slice(0, 64);
  const forwarded = req.headers['x-forwarded-for'];
  if (typeof forwarded === 'string' && forwarded.trim()) return forwarded.split(',')[0].trim().slice(0, 64);
  return socketIp;
}

/**
 * 请求上下文。每个请求创建一个实例，封装请求读取与响应辅助方法。
 */
export class Context {
  constructor(req, res, app) {
    this.req = req;
    this.res = res;
    this.app = app;
    this.method = String(req.method ?? 'GET').toUpperCase();
    // 手动拼接再解析：避免以 "//" 开头的原始 request-target 被 new URL 当作协议相对 URL（误解析 host）
    const rawUrl = String(req.url ?? '/');
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(rawUrl)) {
      this.url = new URL(rawUrl);
    } else {
      this.url = new URL('http://internal.local' + (rawUrl.startsWith('/') ? rawUrl : '/' + rawUrl));
    }
    this.path = normalizePath(this.url.pathname);
    this.query = this.url.searchParams;
    /** @type {Record<string,string>} */
    this.params = {};
    this.route = null;
    /** 中间件之间共享的状态 */
    this.state = {};
    this.locals = {};
    this.finished = false;
    this.statusCode = 200;
    this._cookies = parseCookies(req.headers.cookie);
    this._pendingCookies = [];
    this._bodyPromise = null;
    this._rawBody = null;
    this.ip = resolveClientIp(req, app);
    this.requestId = req.headers['x-request-id'] ? String(req.headers['x-request-id']).slice(0, 100) : null;
  }

  header(name) {
    const value = this.req.headers[String(name).toLowerCase()];
    if (Array.isArray(value)) return value.join(', ');
    return value === undefined ? undefined : String(value);
  }

  get headersSent() {
    return this.res.headersSent || this.res.writableEnded;
  }

  get cookies() {
    const ctx = this;
    return {
      get(name) {
        return ctx._cookies[name];
      },
      set(name, value, options = {}) {
        const cookie = serializeCookie(name, value, options);
        ctx._pendingCookies.push(cookie);
        ctx._cookies[name] = value;
      },
      clear(name, options = {}) {
        const cookie = serializeCookie(name, '', { ...options, maxAge: 0 });
        ctx._pendingCookies.push(cookie);
        delete ctx._cookies[name];
      },
    };
  }

  flushCookies() {
    if (this._pendingCookies.length === 0) return;
    const existing = this.res.getHeader('Set-Cookie');
    const current = existing === undefined ? [] : Array.isArray(existing) ? existing : [String(existing)];
    this.res.setHeader('Set-Cookie', [...current, ...this._pendingCookies]);
    this._pendingCookies = [];
  }

  set(name, value) {
    if (!this.headersSent) this.res.setHeader(name, value);
    return this;
  }

  status(code) {
    this.statusCode = code;
    return this;
  }

  /** 读取并解析请求体（带缓存与大小限制）。 */
  async body() {
    if (!this._bodyPromise) {
      this._bodyPromise = (async () => {
        const raw = await readRequestBody(this.req, this.app.bodyLimit ?? DEFAULT_BODY_LIMIT);
        this._rawBody = raw;
        return parseBody(raw, this.header('content-type') ?? '');
      })();
    }
    return this._bodyPromise;
  }

  /** 响应：内部统一出口。 */
  _respond(status, headers, body) {
    if (this.finished) return this;
    if (this.headersSent) {
      this.finished = true;
      return this;
    }
    for (const [key, value] of Object.entries(headers)) {
      if (value !== undefined && value !== null && !this.res.hasHeader(key)) this.res.setHeader(key, value);
    }
    if (!this.res.hasHeader('Cache-Control')) this.res.setHeader('Cache-Control', 'no-store');
    this.flushCookies();
    const buffer = Buffer.isBuffer(body) ? body : Buffer.from(body ?? '', 'utf8');
    this.statusCode = status;
    this.res.statusCode = status;
    if (this.method === 'HEAD' || status === 204 || status === 304) {
      if (status !== 204 && status !== 304) this.res.setHeader('Content-Length', String(buffer.length));
      this.res.end();
    } else {
      this.res.setHeader('Content-Length', String(buffer.length));
      this.res.end(buffer);
    }
    this.finished = true;
    return this;
  }

  json(data, status = 200) {
    const payload = JSON.stringify(data);
    return this._respond(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }, payload);
  }

  html(markup, status = 200) {
    return this._respond(status, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' }, String(markup ?? ''));
  }

  text(content, status = 200) {
    return this._respond(status, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' }, String(content ?? ''));
  }

  empty(status = 204) {
    return this._respond(status, {}, '');
  }

  redirect(location, status = 302) {
    const safe = String(location);
    return this._respond(status, { Location: safe, 'Content-Type': 'text/html; charset=utf-8' }, '<a href="' + escapeHtml(safe) + '">跳转</a>');
  }

  render(view, data = {}, options = {}) {
    if (!this.app.renderer) throw new Error('应用未配置模板渲染器');
    const markup = this.app.renderer.render(view, data, options);
    this.html(markup, options.status ?? 200);
    return this;
  }
}
