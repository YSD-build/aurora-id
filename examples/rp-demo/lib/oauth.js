/**
 * Aurora ID 的 OAuth 2.0 / OpenID Connect 客户端逻辑。
 *
 * 只使用 Node 内置 fetch（超时统一 AbortSignal.timeout(5000)）与项目内自研模块：
 *   - src/crypto/jwt.js 的 decodeJwt / verifyJwt 用于 ID Token 验签；
 *   - node:crypto 的 createPublicKey({ key: jwk, format: 'jwk' }) 从 JWKS 还原 RSA 公钥。
 *
 * 可预期错误统一抛出 OAuthClientError，由 server.js 渲染成错误页；
 * 未知异常继续向上抛，由框架的 500 错误页兜底。
 */
import crypto from 'node:crypto';
import { decodeJwt, verifyJwt } from '../../../src/crypto/jwt.js';
import { formatUtc } from './format.js';
import { safeEqualText } from './security.js';

/** 所有对外网络调用的超时时间（毫秒）。 */
const REQUEST_TIMEOUT_MS = 5000;
/** 发现文档缓存时间。 */
const DISCOVERY_TTL_MS = 5 * 60 * 1000;
/** JWKS 缓存时间；遇到未知 kid 时会强制刷新一次。 */
const JWKS_TTL_MS = 5 * 60 * 1000;

/** OAuth / OIDC 流程中的可预期错误。 */
export class OAuthClientError extends Error {
  /**
   * @param {string} message 面向用户的中文说明（错误页主文案）
   * @param {{ code?: string, description?: string, httpStatus?: number, title?: string|null, details?: string[], hint?: string|null }} [options]
   */
  constructor(message, options = {}) {
    super(message);
    this.name = 'OAuthClientError';
    this.code = options.code ?? 'oauth_error';
    this.description = options.description ?? '';
    this.httpStatus = options.httpStatus ?? 502;
    this.title = options.title ?? null;
    this.details = Array.isArray(options.details) ? options.details.filter(Boolean) : [];
    this.hint = options.hint ?? null;
  }
}

/** 把 fetch 抛出的异常翻译成一句可读的原因。 */
function describeFetchError(error) {
  if (error && (error.name === 'TimeoutError' || error.name === 'AbortError')) {
    return '请求超时（超过 ' + REQUEST_TIMEOUT_MS + ' ms）';
  }
  const cause = error && error.cause;
  if (cause && cause.code) return String(cause.code) + (cause.message ? '（' + cause.message + '）' : '');
  return error && error.message ? String(error.message) : String(error);
}

/**
 * 发起一次 JSON 请求。网络错误（含超时）不抛异常，而是以 networkError 返回，
 * 以便调用方决定是整体失败还是降级处理。
 */
async function requestJson(url, init = {}) {
  let response;
  let rawText = '';
  try {
    response = await fetch(url, { ...init, signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS) });
    rawText = await response.text();
  } catch (error) {
    return { ok: false, status: 0, data: null, rawText: '', networkError: describeFetchError(error) };
  }
  let data = null;
  if (rawText) {
    try {
      data = JSON.parse(rawText);
    } catch {
      data = null;
    }
  }
  return { ok: response.ok, status: response.status, data, rawText, networkError: null };
}

export function createOAuthClient(config) {
  /** 发现文档缓存：{ value, expiresAt } */
  let discoveryCache = null;
  /** JWKS 缓存：{ keys, fetchedAt, expiresAt } */
  let jwksCache = null;

  /** client_secret_basic：base64(encodeURIComponent(client_id) + ':' + encodeURIComponent(client_secret))。 */
  function basicAuthHeader() {
    const raw = encodeURIComponent(config.clientId) + ':' + encodeURIComponent(config.clientSecret);
    return 'Basic ' + Buffer.from(raw, 'utf8').toString('base64');
  }

  /** 获取并校验发现文档（带 5 分钟缓存）。 */
  async function getDiscovery(options = {}) {
    const force = options.force === true;
    if (!force && discoveryCache && discoveryCache.expiresAt > Date.now()) return discoveryCache.value;

    const url = config.issuer + '/.well-known/openid-configuration';
    const result = await requestJson(url, { headers: { Accept: 'application/json' } });

    if (result.networkError) {
      throw new OAuthClientError('无法获取 Aurora ID 的发现文档。', {
        code: 'discovery_unreachable',
        description: 'GET ' + url + ' 失败：' + result.networkError,
        httpStatus: 502,
        details: ['配置的 issuer：' + config.issuer, '请确认 Aurora ID 认证服务器已启动，且 AURORA_ISSUER 配置正确。'],
        hint: '检查认证服务器是否运行在 ' + config.issuer + '，或通过环境变量 AURORA_ISSUER 指向正确的 issuer。',
      });
    }
    if (!result.ok || !result.data || typeof result.data !== 'object' || Array.isArray(result.data)) {
      const description = result.data && typeof result.data.error_description === 'string'
        ? result.data.error_description
        : (result.data ? 'HTTP ' + result.status : 'HTTP ' + result.status + '，响应不是合法 JSON');
      throw new OAuthClientError('获取 Aurora ID 的发现文档失败。', {
        code: (result.data && typeof result.data.error === 'string' && result.data.error) || 'discovery_failed',
        description,
        httpStatus: 502,
        details: ['GET ' + url + ' → HTTP ' + result.status],
      });
    }

    const doc = result.data;
    const required = ['issuer', 'authorization_endpoint', 'token_endpoint', 'userinfo_endpoint', 'jwks_uri'];
    const missing = required.filter((key) => typeof doc[key] !== 'string' || !doc[key]);
    if (missing.length > 0) {
      throw new OAuthClientError('发现文档缺少必要字段，无法继续登录。', {
        code: 'invalid_discovery',
        description: '缺少字段：' + missing.join(', '),
        httpStatus: 502,
        details: ['GET ' + url + ' 返回的 JSON 必须包含 issuer、authorization_endpoint、token_endpoint、userinfo_endpoint、jwks_uri。'],
      });
    }

    // OIDC Discovery 要求发现文档的 issuer 与配置的 issuer 完全一致。
    const discoveredIssuer = String(doc.issuer).replace(/\/+$/, '');
    if (discoveredIssuer !== config.issuer) {
      throw new OAuthClientError('发现文档中的 issuer 与 RP 配置不一致，已中止。', {
        code: 'issuer_mismatch',
        description: 'RP 配置：' + config.issuer + '；发现文档：' + String(doc.issuer),
        httpStatus: 502,
        details: ['OIDC 规范要求发现文档的 issuer 与配置的 issuer 完全一致，否则可能指向了伪造的认证服务器。'],
      });
    }

    for (const key of ['authorization_endpoint', 'token_endpoint', 'userinfo_endpoint', 'jwks_uri', 'end_session_endpoint']) {
      if (doc[key] === undefined) continue;
      let valid = false;
      try {
        const parsed = new URL(String(doc[key]));
        valid = parsed.protocol === 'http:' || parsed.protocol === 'https:';
      } catch {
        valid = false;
      }
      if (!valid) {
        throw new OAuthClientError('发现文档中的端点地址不是合法的 http(s) URL。', {
          code: 'invalid_discovery',
          description: key + ' = ' + String(doc[key]),
          httpStatus: 502,
        });
      }
    }

    const value = {
      ...doc,
      issuer: discoveredIssuer,
      // 契约中给出 end_session_endpoint；若缺失则按契约回退到 {issuer}/logout。
      end_session_endpoint: typeof doc.end_session_endpoint === 'string' && doc.end_session_endpoint
        ? doc.end_session_endpoint
        : config.issuer + '/logout',
    };
    discoveryCache = { value, expiresAt: Date.now() + DISCOVERY_TTL_MS };
    return value;
  }

  /** 拉取 JWKS（带缓存；force=true 时强制刷新，用于密钥轮换）。 */
  async function loadJwks(force) {
    if (!force && jwksCache && jwksCache.expiresAt > Date.now()) return jwksCache;
    const discovery = await getDiscovery();
    const result = await requestJson(discovery.jwks_uri, { headers: { Accept: 'application/json' } });
    if (result.networkError) {
      throw new OAuthClientError('无法获取 JWKS 公钥集合，无法验证 ID Token 签名。', {
        code: 'jwks_unreachable',
        title: 'ID Token 验证失败',
        description: 'GET ' + discovery.jwks_uri + ' 失败：' + result.networkError,
        httpStatus: 502,
        details: ['jwks_uri：' + discovery.jwks_uri],
      });
    }
    if (!result.ok || !result.data || !Array.isArray(result.data.keys)) {
      throw new OAuthClientError('JWKS 响应格式不正确，无法验证 ID Token 签名。', {
        code: 'jwks_invalid',
        title: 'ID Token 验证失败',
        description: result.data ? 'HTTP ' + result.status + '，响应缺少 keys 数组' : 'HTTP ' + result.status + '，响应不是合法 JSON',
        httpStatus: 502,
        details: ['jwks_uri：' + discovery.jwks_uri],
      });
    }
    jwksCache = {
      keys: result.data.keys,
      fetchedAt: Date.now(),
      expiresAt: Date.now() + JWKS_TTL_MS,
    };
    return jwksCache;
  }

  /** 判断一个 JWK 是否是可用于 RS256 验签的 RSA 公钥。 */
  function isUsableSigningJwk(jwk) {
    if (!jwk || typeof jwk !== 'object') return false;
    if (jwk.kty !== 'RSA') return false;
    if (jwk.use !== undefined && jwk.use !== 'sig') return false;
    if (jwk.alg !== undefined && jwk.alg !== 'RS256') return false;
    return typeof jwk.n === 'string' && jwk.n.length > 0 && typeof jwk.e === 'string' && jwk.e.length > 0;
  }

  /**
   * 按 ID Token header.kid 从 JWKS 选出公钥并还原为 KeyObject。
   * 找不到时强制刷新 JWKS 重试一次（应对密钥轮换）。
   */
  async function getSigningKey(kid) {
    let cache = await loadJwks(false);
    const pick = (keys) => {
      const usable = keys.filter(isUsableSigningJwk);
      if (kid) return usable.find((key) => key.kid === kid) ?? null;
      // header 未带 kid 时，仅当 JWKS 中恰好只有一把可用 RSA 公钥才接受。
      return usable.length === 1 ? usable[0] : null;
    };

    let jwk = pick(cache.keys);
    if (!jwk) {
      cache = await loadJwks(true);
      jwk = pick(cache.keys);
    }
    if (!jwk) {
      const usableKids = cache.keys.filter(isUsableSigningJwk).map((key) => String(key.kid ?? '(无 kid)'));
      throw new OAuthClientError('JWKS 中没有与 ID Token header.kid 匹配的 RS256 公钥。', {
        code: 'signing_key_not_found',
        title: 'ID Token 验证失败',
        httpStatus: 502,
        description: 'ID Token header.kid = ' + (kid || '(缺失)'),
        details: [
          'JWKS 中的可用公钥 kid：' + (usableKids.length > 0 ? usableKids.join(', ') : '(无)'),
          '已强制刷新 JWKS 并重试一次。',
        ],
      });
    }

    let publicKey;
    try {
      // 只取 RSA 公钥必需字段 kty/n/e 构造 JWK，再交给 node:crypto 还原公钥。
      publicKey = crypto.createPublicKey({ key: { kty: jwk.kty, n: jwk.n, e: jwk.e }, format: 'jwk' });
    } catch (error) {
      throw new OAuthClientError('无法把 JWKS 中的公钥转换为可用的 RSA 公钥。', {
        code: 'invalid_public_key',
        title: 'ID Token 验证失败',
        httpStatus: 502,
        description: error && error.message ? error.message : String(error),
        details: ['JWKS 公钥 kid：' + String(jwk.kid ?? '(无)')],
      });
    }
    return { publicKey, jwk };
  }

  /**
   * 验证 ID Token：RS256 验签 + iss/aud/exp/nonce 声明确认。
   * 注意：这里只做验证，不调用 userinfo，也不建立会话。
   *
   * @param {string} idToken
   * @param {{ expectedNonce?: string }} [options] expectedNonce 为字符串时强制比对 nonce；刷新令牌场景不传（跳过 nonce）。
   * @returns {Promise<{ header: object, claims: object }>}
   */
  async function verifyIdToken(idToken, options = {}) {
    const expectedNonce = options.expectedNonce;
    const verifyNonce = typeof expectedNonce === 'string' && expectedNonce.length > 0;

    if (typeof idToken !== 'string' || !idToken) {
      throw new OAuthClientError('ID Token 缺失或格式不正确。', {
        code: 'id_token_malformed',
        title: 'ID Token 验证失败',
        httpStatus: 502,
      });
    }

    // 先用自研 decodeJwt 读取未校验的 header，仅用于选公钥与算法检查；随后必须通过 verifyJwt 验签。
    let decoded;
    try {
      decoded = decodeJwt(idToken);
    } catch (error) {
      throw new OAuthClientError('ID Token 不是合法的 JWT，无法验证。', {
        code: 'id_token_malformed',
        title: 'ID Token 验证失败',
        httpStatus: 502,
        description: error && error.message ? error.message : String(error),
        details: ['ID Token 应为 header.payload.signature 三段式 Base64URL 字符串。'],
      });
    }
    const header = decoded.header;

    // 显式只接受 RS256，拒绝 none / HS256 等算法混淆。
    if (header.alg !== 'RS256') {
      throw new OAuthClientError('ID Token 的签名算法不是预期的 RS256。', {
        code: 'id_token_alg_invalid',
        title: 'ID Token 验证失败',
        httpStatus: 502,
        description: 'header.alg = ' + String(header.alg) + '，仅接受 RS256。',
        details: ['已拒绝非 RS256 的 ID Token，防止算法混淆攻击。'],
      });
    }
    const kid = typeof header.kid === 'string' ? header.kid : '';

    const { publicKey, jwk } = await getSigningKey(kid);

    let payload;
    try {
      payload = verifyJwt(idToken, { publicKey, algorithms: ['RS256'] });
    } catch (error) {
      throw new OAuthClientError('ID Token 签名校验失败。', {
        code: 'id_token_signature_invalid',
        title: 'ID Token 验证失败',
        httpStatus: 502,
        description: error && error.message ? error.message : String(error),
        details: [
          'header.alg = ' + String(header.alg) + '，header.kid = ' + (kid || '(缺失)'),
          'JWKS 公钥 kid = ' + String(jwk.kid ?? '(无 kid)'),
          '请确认 ID Token 由 Aurora ID 签发且未被篡改。',
        ],
      });
    }

    // 声明校验：逐项检查并收集全部失败原因，便于错误页明确提示。
    const nowSec = Math.floor(Date.now() / 1000);
    const failures = [];

    if (payload.iss !== config.issuer) {
      failures.push('iss 不匹配：期望 ' + config.issuer + '，实际 ' + String(payload.iss));
    }

    const audList = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
    if (!audList.includes(config.clientId)) {
      failures.push('aud 不匹配：期望包含 ' + config.clientId + '，实际 ' + (Array.isArray(payload.aud) ? payload.aud.join(', ') : String(payload.aud)));
    } else if (audList.length > 1 && payload.azp !== undefined && payload.azp !== config.clientId) {
      failures.push('azp 不匹配：多受众令牌的 azp 应为 ' + config.clientId + '，实际 ' + String(payload.azp));
    }

    if (typeof payload.sub !== 'string' || !payload.sub) {
      failures.push('sub 缺失：ID Token 必须包含非空的 sub');
    }

    // 严格要求 exp > now（不设时钟容差：RP 与认证服务器通常在同一台主机上）。
    if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp) || payload.exp <= nowSec) {
      failures.push('exp 校验失败：令牌已过期或缺少 exp（exp = ' + (typeof payload.exp === 'number' ? formatUtc(payload.exp) + '，' + payload.exp : String(payload.exp)) + '；当前时间 = ' + nowSec + '）');
    }

    if (verifyNonce) {
      if (typeof payload.nonce !== 'string' || !payload.nonce) {
        failures.push('nonce 缺失：ID Token 中不包含 nonce，无法与授权请求对应');
      } else if (!safeEqualText(payload.nonce, expectedNonce)) {
        failures.push('nonce 不匹配：ID Token 中的 nonce 与本次授权请求生成的 nonce 不一致');
      }
    }

    if (failures.length > 0) {
      throw new OAuthClientError('ID Token 声明校验未通过，已拒绝建立会话。', {
        code: 'id_token_claims_invalid',
        title: 'ID Token 验证失败',
        httpStatus: 502,
        details: failures,
        hint: '以上声明必须全部通过校验才会建立会话；请返回首页重新发起登录。',
      });
    }

    return { header, claims: payload };
  }

  /** 调用令牌端点（client_secret_basic + application/x-www-form-urlencoded）。 */
  async function postToken(params) {
    const discovery = await getDiscovery();
    const isRefresh = params.grant_type === 'refresh_token';
    const title = isRefresh ? '刷新令牌失败' : '令牌交换失败';
    const startedAt = Date.now();
    const result = await requestJson(discovery.token_endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json',
        Authorization: basicAuthHeader(),
      },
      body: new URLSearchParams(params).toString(),
    });
    const elapsedMs = Date.now() - startedAt;

    if (result.networkError) {
      throw new OAuthClientError('无法连接令牌端点，令牌请求未完成。', {
        code: 'token_endpoint_unreachable',
        title,
        description: 'POST ' + discovery.token_endpoint + ' 失败：' + result.networkError,
        httpStatus: 502,
        details: [
          '令牌端点：' + discovery.token_endpoint,
          isRefresh ? 'RP 会话未更新。' : '授权码只能使用一次，RP 不会用同一个 code 重试。',
        ],
        hint: '请确认 Aurora ID 认证服务器已启动，然后重新发起登录。',
      });
    }

    const data = result.data;
    if (!result.ok || !data || typeof data !== 'object' || Array.isArray(data) || data.error) {
      const errorCode = typeof data?.error === 'string' && data.error ? data.error : 'token_request_failed';
      let description;
      if (typeof data?.error_description === 'string' && data.error_description) description = data.error_description;
      else if (data) description = 'HTTP ' + result.status;
      else description = 'HTTP ' + result.status + '，响应不是合法 JSON';
      throw new OAuthClientError('令牌端点拒绝了本次令牌请求。', {
        code: errorCode,
        title,
        description,
        httpStatus: 502,
        details: [
          '令牌端点：' + discovery.token_endpoint,
          'HTTP 状态码：' + result.status,
          isRefresh ? 'RP 会话未更新。' : '授权码只能使用一次，RP 不会用同一个 code 重试。',
        ],
        hint: isRefresh
          ? '当前会话在到期前仍然有效；如果 refresh_token 已失效，请返回首页重新登录。'
          : '如果使用了非默认端口，请确认回调地址已在开发者控制台为 demo-web-app 注册；授权码失效后请重新发起登录。',
      });
    }

    return { data, status: result.status, elapsedMs, endpoint: discovery.token_endpoint };
  }

  /** 授权码模式：grant_type=authorization_code，body 携带 grant_type、code、redirect_uri、code_verifier。 */
  async function exchangeCode({ code, codeVerifier }) {
    return postToken({
      grant_type: 'authorization_code',
      code,
      redirect_uri: config.redirectUri,
      code_verifier: codeVerifier,
    });
  }

  /** 刷新令牌模式：grant_type=refresh_token。 */
  async function refreshTokenGrant({ refreshToken }) {
    return postToken({
      grant_type: 'refresh_token',
      refresh_token: refreshToken,
    });
  }

  /**
   * 调用 userinfo。失败不抛异常，返回 { ok: false, reason }，由调用方决定降级。
   * 成功返回 { ok: true, status, data }。
   */
  async function fetchUserinfo(accessToken) {
    let discovery;
    try {
      discovery = await getDiscovery();
    } catch (error) {
      return { ok: false, status: 0, reason: error && error.message ? error.message : String(error), data: null };
    }
    const result = await requestJson(discovery.userinfo_endpoint, {
      headers: {
        Authorization: 'Bearer ' + accessToken,
        Accept: 'application/json',
      },
    });
    if (result.networkError) {
      return { ok: false, status: 0, reason: '无法连接 userinfo 端点：' + result.networkError, data: null };
    }
    if (!result.ok) {
      const detail = result.data && typeof result.data.error_description === 'string' ? '（' + result.data.error_description + '）' : '';
      return { ok: false, status: result.status, reason: 'userinfo 返回 HTTP ' + result.status + detail, data: null };
    }
    if (!result.data || typeof result.data !== 'object' || Array.isArray(result.data)) {
      return { ok: false, status: result.status, reason: 'userinfo 响应不是合法的 JSON 对象', data: null };
    }
    return { ok: true, status: result.status, reason: '', data: result.data };
  }

  /**
   * 单点登出端点：优先使用发现文档中的 end_session_endpoint（缓存中有就用），
   * 否则按契约回退到 {issuer}/logout。这里不发起同步网络请求，避免登出被上游阻塞。
   */
  function getEndSessionEndpoint() {
    const cached = discoveryCache && discoveryCache.value && discoveryCache.value.end_session_endpoint;
    return typeof cached === 'string' && cached ? cached : config.issuer + '/logout';
  }

  return {
    getDiscovery,
    verifyIdToken,
    exchangeCode,
    refreshTokenGrant,
    fetchUserinfo,
    getEndSessionEndpoint,
  };
}
