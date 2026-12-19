/**
 * OAuth 协议级错误：会被令牌/撤销端点序列化为 { error, error_description } JSON。
 */
export class OAuthError extends Error {
  constructor(error, description, status = 400, headers = null) {
    super(description || error);
    this.name = 'OAuthError';
    this.error = error;
    this.description = description || '';
    this.status = status;
    this.headers = headers;
  }
}

export function sendTokenError(ctx, error, description, status = 400, headers = null) {
  if (headers) {
    for (const [key, value] of Object.entries(headers)) ctx.set(key, value);
  }
  return ctx.json({ error, error_description: description || error }, status);
}

/**
 * 在 redirect_uri 上附加查询参数并 302 跳转。redirect_uri 中已有的查询参数会保留。
 */
export function redirectWithParams(ctx, redirectUri, params, status = 302) {
  let url;
  try {
    url = new URL(redirectUri);
  } catch {
    return ctx.text('invalid redirect_uri', 400);
  }
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === '') continue;
    url.searchParams.set(key, String(value));
  }
  return ctx.redirect(url.toString(), status);
}

export function redirectError(ctx, redirectUri, state, error, description) {
  return redirectWithParams(ctx, redirectUri, { error, error_description: description, state });
}
