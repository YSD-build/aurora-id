import { randomToken, sha256Hex, timingSafeEqualStr } from '../crypto/tokens.js';
import { OAuthError } from './errors.js';
import { SUPPORTED_SCOPES, DEFAULT_SCOPES } from './constants.js';

export const MAX_REDIRECT_URIS = 10;

export function generateClientId() {
  return 'aurora-' + randomToken(15);
}

export function generateClientSecret() {
  return 'aurora_secret_' + randomToken(32);
}

export function hashClientSecret(secret) {
  return sha256Hex(secret);
}

export function findClientByClientId(store, clientId) {
  if (!clientId) return null;
  return store.findOne('clients', (client) => client.clientId === clientId);
}

export function findClientById(store, id) {
  return store.get('clients', id);
}

export function isValidRedirectUri(uri) {
  if (typeof uri !== 'string' || uri.length === 0 || uri.length > 2048) return false;
  let url;
  try {
    url = new URL(uri);
  } catch {
    return false;
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return false;
  if (url.hash) return false;
  return true;
}

/** 把多行文本解析为去重后的 URI 列表。 */
export function parseUriList(text) {
  const seen = new Set();
  const list = [];
  for (const raw of String(text ?? '').split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || seen.has(line)) continue;
    seen.add(line);
    list.push(line);
  }
  return list;
}

/**
 * 校验应用表单输入。返回 { error（首个错误或 null）, errors（字段错误映射）, values }。
 */
export function validateClientInput(input) {
  const errors = {};
  const name = String(input.name ?? '').trim();
  if (!name) errors.name = '请输入应用名称';
  else if (name.length > 100) errors.name = '应用名称不能超过 100 个字符';

  const description = String(input.description ?? '').trim();
  if (description.length > 500) errors.description = '应用描述不能超过 500 个字符';

  const homepageUrl = String(input.homepageUrl ?? '').trim();
  if (homepageUrl) {
    try {
      const url = new URL(homepageUrl);
      if (url.protocol !== 'http:' && url.protocol !== 'https:') errors.homepageUrl = '主页地址必须是 http(s) 地址';
    } catch {
      errors.homepageUrl = '主页地址格式不正确';
    }
  }

  const redirectUris = Array.isArray(input.redirectUris) ? input.redirectUris : parseUriList(input.redirectUris);
  if (redirectUris.length === 0) errors.redirectUris = '至少需要一个授权回调地址';
  else if (redirectUris.length > MAX_REDIRECT_URIS) errors.redirectUris = '回调地址最多 ' + MAX_REDIRECT_URIS + ' 个';
  else {
    const bad = redirectUris.find((uri) => !isValidRedirectUri(uri));
    if (bad) errors.redirectUris = '回调地址不合法（需为不含 # 片段的 http(s) 绝对地址）：' + bad;
  }

  const postLogoutRedirectUris = Array.isArray(input.postLogoutRedirectUris) ? input.postLogoutRedirectUris : parseUriList(input.postLogoutRedirectUris);
  if (postLogoutRedirectUris.length > MAX_REDIRECT_URIS) errors.postLogoutRedirectUris = '退出后跳转地址最多 ' + MAX_REDIRECT_URIS + ' 个';
  else {
    const bad = postLogoutRedirectUris.find((uri) => !isValidRedirectUri(uri));
    if (bad) errors.postLogoutRedirectUris = '退出后跳转地址不合法（需为不含 # 片段的 http(s) 绝对地址）：' + bad;
  }

  const backchannelLogoutUri = String(input.backchannelLogoutUri ?? '').trim();
  if (backchannelLogoutUri && !isValidRedirectUri(backchannelLogoutUri)) {
    errors.backchannelLogoutUri = 'Back-Channel 登出通知地址不合法（需为不含 # 片段的 http(s) 绝对地址）';
  }
  const frontchannelLogoutUri = String(input.frontchannelLogoutUri ?? '').trim();
  if (frontchannelLogoutUri && !isValidRedirectUri(frontchannelLogoutUri)) {
    errors.frontchannelLogoutUri = 'Front-Channel 登出地址不合法（需为不含 # 片段的 http(s) 绝对地址）';
  }

  const firstError = Object.values(errors)[0] ?? null;
  return {
    errors,
    error: firstError,
    values: { name, description, homepageUrl, redirectUris, postLogoutRedirectUris, backchannelLogoutUri, frontchannelLogoutUri },
  };
}

/**
 * 创建客户端。返回 { client, clientSecret }，clientSecret 仅此一次以明文返回。
 */
export function createClient(store, input) {
  const isPublic = Boolean(input.isPublic);
  const clientSecret = isPublic ? null : generateClientSecret();
  const scopes = (input.scopes ?? ['openid', 'email', 'profile', 'offline_access']).filter((scope) => SUPPORTED_SCOPES.includes(scope));
  const client = store.insert('clients', {
    clientId: input.clientId ?? generateClientId(),
    clientSecretHash: clientSecret ? hashClientSecret(clientSecret) : null,
    secretIssuedAt: new Date().toISOString(),
    name: input.name,
    description: input.description ?? '',
    homepageUrl: input.homepageUrl ?? '',
    redirectUris: input.redirectUris ?? [],
    postLogoutRedirectUris: input.postLogoutRedirectUris ?? [],
    // 登出联合（OIDC Session Management）：Back-Channel 用服务端通知，Front-Channel 用 iframe 渲染
    backchannelLogoutUri: input.backchannelLogoutUri || null,
    frontchannelLogoutUri: input.frontchannelLogoutUri || null,
    scopes: scopes.length ? scopes : DEFAULT_SCOPES,
    isPublic,
    ownerUserId: input.ownerUserId ?? null,
    // 来源：console（控制台创建）或 dcr（RFC 7591 动态注册）。DCR 客户端初始无归属，
    // 注册方可凭 client_id + client_secret 在 /apps/claim 认领。
    source: input.source ?? 'console',
    registeredIp: input.registeredIp ?? null,
    disabled: false,
  });
  return { client, clientSecret };
}

/**
 * 从请求中提取客户端凭证（HTTP Basic 或请求体）。
 * @returns {{ clientId: string, clientSecret: string|null, method: string }}
 */
export function extractClientAuth(ctx, params = {}) {
  let clientId;
  let clientSecret = null;
  let method = 'none';
  const auth = ctx.header('authorization');
  if (auth && /^basic\s+/i.test(auth)) {
    method = 'client_secret_basic';
    let decoded = '';
    try {
      decoded = Buffer.from(auth.replace(/^basic\s+/i, '').trim(), 'base64').toString('utf8');
    } catch {
      decoded = '';
    }
    const index = decoded.indexOf(':');
    if (index === -1) {
      throw new OAuthError('invalid_client', 'Basic 认证头格式错误', 401, { 'WWW-Authenticate': 'Basic realm="Aurora ID"' });
    }
    let rawId = decoded.slice(0, index);
    let rawSecret = decoded.slice(index + 1);
    try {
      clientId = decodeURIComponent(rawId);
      clientSecret = decodeURIComponent(rawSecret);
    } catch {
      clientId = rawId;
      clientSecret = rawSecret;
    }
  } else if (params.client_id !== undefined || params.client_secret !== undefined) {
    method = params.client_secret !== undefined ? 'client_secret_post' : 'none';
    clientId = params.client_id;
    clientSecret = params.client_secret ?? null;
  }
  if (!clientId) {
    throw new OAuthError('invalid_client', '缺少客户端认证信息', 401, { 'WWW-Authenticate': 'Basic realm="Aurora ID"' });
  }
  return { clientId, clientSecret, method };
}

/**
 * 认证客户端。confidential 客户端必须提供正确的 client_secret；public 客户端只需 client_id。
 */
export function authenticateClient(ctx, store, params = {}) {
  const { clientId, clientSecret } = extractClientAuth(ctx, params);
  const client = findClientByClientId(store, clientId);
  const challenge = { 'WWW-Authenticate': 'Basic realm="Aurora ID"' };
  if (!client || client.disabled) throw new OAuthError('invalid_client', '客户端认证失败', 401, challenge);
  if (client.isPublic) return client;
  if (!clientSecret) throw new OAuthError('invalid_client', '缺少 client_secret', 401, challenge);
  if (!client.clientSecretHash || !timingSafeEqualStr(hashClientSecret(clientSecret), client.clientSecretHash)) {
    throw new OAuthError('invalid_client', '客户端认证失败', 401, challenge);
  }
  return client;
}
