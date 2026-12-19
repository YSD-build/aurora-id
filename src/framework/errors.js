/**
 * HTTP 错误基类。路由处理器可抛出它来产生受控的错误响应。
 */
export class HttpError extends Error {
  /**
   * @param {number} status HTTP 状态码
   * @param {string} message 面向用户的错误信息
   * @param {{ code?: string, headers?: Record<string,string>, expose?: boolean }} [options]
   */
  constructor(status, message, options = {}) {
    super(message);
    this.name = 'HttpError';
    this.status = status;
    this.code = options.code ?? null;
    this.headers = options.headers ?? null;
    this.expose = options.expose ?? status < 500;
  }
}

export function badRequest(message, code = 'bad_request') {
  return new HttpError(400, message, { code });
}

export function unauthorized(message = '请先登录', code = 'unauthorized') {
  return new HttpError(401, message, { code });
}

export function forbidden(message = '无权访问', code = 'forbidden') {
  return new HttpError(403, message, { code });
}

export function notFound(message = '页面不存在', code = 'not_found') {
  return new HttpError(404, message, { code });
}
