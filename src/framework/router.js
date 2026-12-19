/**
 * 极简路由：支持静态路径、:param 参数与 * 通配符。
 */

export function normalizePath(pathname) {
  if (!pathname) return '/';
  let path = String(pathname);
  if (!path.startsWith('/')) path = '/' + path;
  path = path.replace(/\/{2,}/g, '/');
  if (path.length > 1) path = path.replace(/\/+$/, '') || '/';
  return path;
}

const PARAM_PATTERN = /^:[A-Za-z_][A-Za-z0-9_]*$/;

export function compileRoute(pattern) {
  const normalized = normalizePath(pattern);
  if (normalized === '/') return { keys: [], regex: /^\/$/ };
  const segments = normalized.split('/').slice(1);
  const keys = [];
  const regexParts = [];
  for (const segment of segments) {
    if (segment === '*') {
      keys.push('wildcard');
      regexParts.push('(.*)');
    } else if (PARAM_PATTERN.test(segment)) {
      keys.push(segment.slice(1));
      regexParts.push('([^/]+)');
    } else {
      const escaped = segment.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      regexParts.push(escaped);
    }
  }
  return { keys, regex: new RegExp('^/' + regexParts.join('/') + '$') };
}

function decodeParam(value) {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

export class Router {
  constructor() {
    /** @type {{ method: string, pattern: string, regex: RegExp, keys: string[], handler: Function }[]} */
    this.routes = [];
  }

  add(method, pattern, handler) {
    if (typeof handler !== 'function') throw new TypeError('路由处理器必须是函数');
    const compiled = compileRoute(pattern);
    this.routes.push({ method: String(method).toUpperCase(), pattern: normalizePath(pattern), regex: compiled.regex, keys: compiled.keys, handler });
    return this;
  }

  /**
   * @returns {{ route: object, params: Record<string,string> } | { allowed: string[] } | { allowed: null, matched: boolean } | null}
   */
  match(method, pathname) {
    const path = normalizePath(pathname);
    const allowed = new Set();
    for (const route of this.routes) {
      const match = route.regex.exec(path);
      if (!match) continue;
      if (route.method === method || (method === 'HEAD' && route.method === 'GET')) {
        /** @type {Record<string,string>} */
        const params = {};
        route.keys.forEach((key, index) => {
          params[key] = decodeParam(match[index + 1] ?? '');
        });
        return { route, params };
      }
      allowed.add(route.method);
      if (route.method === 'GET') allowed.add('HEAD');
    }
    if (allowed.size > 0) return { allowed: [...allowed].sort() };
    return null;
  }

  async dispatch(ctx) {
    const result = this.match(ctx.method, ctx.path);
    if (!result) {
      const { HttpError } = await import('./errors.js');
      throw new HttpError(404, '页面不存在', { code: 'not_found' });
    }
    if (result.allowed) {
      ctx.set('Allow', result.allowed.join(', '));
      if (ctx.method === 'OPTIONS') {
        ctx.empty(204);
        return;
      }
      const { HttpError } = await import('./errors.js');
      throw new HttpError(405, '请求方法不被允许', { code: 'method_not_allowed' });
    }
    ctx.params = result.params;
    ctx.route = result.route;
    await result.route.handler(ctx);
  }
}
