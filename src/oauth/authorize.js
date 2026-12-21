import { randomToken } from '../crypto/tokens.js';
import { redirectWithParams } from './errors.js';
import { readSingleParams, single } from './params.js';
import { parseScopes, describeScopes, DEFAULT_SCOPES } from './constants.js';
import { findClientByClientId } from './clients.js';
import { isValidCodeChallenge } from './pkce.js';
import { hasConsent, grantConsent } from '../auth/consents.js';
import { issueAuthorizationCode } from './codes.js';
import { acrForAmr, ACR_MFA } from './acr.js';
import { verifyCsrf } from '../auth/csrf.js';
import { recordAudit } from '../auth/audit.js';

const SUPPORTED_PROMPTS = new Set(['none', 'login', 'consent', 'select_account']);

/** 去掉 prompt 中的 login / select_account，避免登录完成后再次被要求登录。 */
export function stripLoginPrompts(searchParams) {
  const copy = new URLSearchParams(searchParams);
  if (copy.has('prompt')) {
    const remaining = copy
      .get('prompt')
      .split(/\s+/)
      .filter((value) => value && value !== 'login' && value !== 'select_account');
    if (remaining.length > 0) copy.set('prompt', remaining.join(' '));
    else copy.delete('prompt');
  }
  return copy.toString();
}

function renderAuthError(ctx, status, title, message, code = 'invalid_request') {
  if (typeof ctx.renderPage === 'function') {
    return ctx.renderPage('error', { title, status, message, code }, { status });
  }
  return ctx.text(status + ' ' + message, status);
}

/**
 * GET /oauth2/auth —— 授权端点（授权码 + PKCE，带登录与同意流程）。
 */
export function createAuthorizeHandler(deps) {
  const { config, store } = deps;

  return async function handleAuthorize(ctx) {
    const parsed = readSingleParams(ctx.query, [
      'response_type',
      'client_id',
      'redirect_uri',
      'scope',
      'state',
      'nonce',
      'code_challenge',
      'code_challenge_method',
      'prompt',
      'login_hint',
      'acr_values',
    ]);
    if (parsed.error) return renderAuthError(ctx, 400, '无效的授权请求', parsed.error);
    const params = parsed.values;

    const client = params.client_id ? findClientByClientId(store, params.client_id) : null;
    if (!client || client.disabled) {
      return renderAuthError(ctx, 400, '无效的授权请求', 'client_id 缺失或对应的应用不存在，请返回应用检查配置。');
    }
    if (!params.redirect_uri || !client.redirectUris.includes(params.redirect_uri)) {
      return renderAuthError(ctx, 400, '无效的授权请求', 'redirect_uri 未在应用控制台中注册，或与注册地址不完全一致。');
    }

    const redirectUri = params.redirect_uri;
    const state = params.state ?? null;
    const fail = (error, description) => redirectWithParams(ctx, redirectUri, { error, error_description: description, state });

    if (!params.response_type) return fail('invalid_request', '缺少 response_type');
    if (params.response_type !== 'code') return fail('unsupported_response_type', '仅支持 response_type=code');

    // scope
    let scopes;
    if (params.scope === undefined || params.scope.trim() === '') {
      scopes = DEFAULT_SCOPES.filter((scope) => client.scopes.includes(scope));
    } else {
      scopes = parseScopes(params.scope);
    }
    if (scopes.length === 0) return fail('invalid_scope', '请求的 scope 为空或无效');
    const notAllowed = scopes.filter((scope) => !client.scopes.includes(scope));
    if (notAllowed.length > 0) return fail('invalid_scope', '应用未被允许请求以下 scope: ' + notAllowed.join(', '));

    // PKCE
    if (params.code_challenge !== undefined) {
      if (params.code_challenge_method !== 'S256') return fail('invalid_request', '仅支持 code_challenge_method=S256，且必须显式提供');
      if (!isValidCodeChallenge(params.code_challenge)) return fail('invalid_request', 'code_challenge 格式不正确');
    } else {
      if (params.code_challenge_method !== undefined) return fail('invalid_request', '提供了 code_challenge_method 但缺少 code_challenge');
      if (client.isPublic) return fail('invalid_request', '公共客户端必须使用 PKCE（code_challenge + code_challenge_method=S256）');
    }

    // prompt
    let prompts = [];
    if (params.prompt !== undefined) {
      prompts = [...new Set(params.prompt.split(/\s+/).filter(Boolean))];
      const unknown = prompts.find((value) => !SUPPORTED_PROMPTS.has(value));
      if (unknown) return fail('invalid_request', '不支持的 prompt 值: ' + unknown);
      if (prompts.includes('none') && prompts.length > 1) return fail('invalid_request', 'prompt=none 不能与其他值同时使用');
    }

    // acr_values：RP 要求的最低认证上下文（例如 urn:aurora-id:acr:mfa 要求多因素认证）
    const requestedAcr = params.acr_values
      ? [...new Set(params.acr_values.split(/\s+/).filter(Boolean))]
      : [];

    const loopFreeQuery = stripLoginPrompts(ctx.query);
    const loopFreePath = '/oauth2/auth' + (loopFreeQuery ? '?' + loopFreeQuery : '');
    const user = ctx.state.user;
    const session = ctx.state.session;

    if (requestedAcr.includes(ACR_MFA)) {
      const currentAmr = session?.amr ?? [];
      const satisfied = currentAmr.includes('otp') || currentAmr.includes('recovery-code');
      if (!satisfied) {
        if (prompts.includes('none')) return fail('unmet_authentication_requirements', '当前会话未经过多因素认证');
        if (!user) {
          // 未登录：先登录，登录后会因账户已开启二次验证而进入两步验证
          return ctx.redirect('/login?continue=' + encodeURIComponent(loopFreePath), 302);
        }
        if (!user.mfa?.enabled) {
          return fail('unmet_authentication_requirements', '该账户未启用二次验证，无法满足 acr_values 要求');
        }
        return ctx.redirect('/login?reauth=1&continue=' + encodeURIComponent(loopFreePath), 302);
      }
    }
    const wantsFreshLogin = prompts.includes('login');
    const wantsSelectAccount = prompts.includes('select_account');

    if (wantsSelectAccount && user) {
      // 已登录：展示账户选择页；"以当前账户继续"由 POST /oauth2/select-account 处理
      if (prompts.includes('none')) return fail('account_selection_required', '需要选择账户');
      const authRequest = store.insert('authRequests', {
        id: 'req_' + randomToken(16),
        clientId: client.clientId,
        redirectUri,
        scopes,
        state,
        nonce: params.nonce ?? null,
        codeChallenge: params.code_challenge ?? null,
        codeChallengeMethod: params.code_challenge_method ?? null,
        prompt: prompts,
        loginHint: params.login_hint ?? null,
        originalQuery: loopFreeQuery,
        userId: user.id,
        expiresAt: new Date(Date.now() + config.authRequestTtlSeconds * 1000).toISOString(),
      });
      return ctx.renderPage('select-account', {
        title: '选择账户',
        client: { name: client.name },
        requestId: authRequest.id,
        switchUrl: '/login?reauth=1&continue=' + encodeURIComponent(loopFreePath),
      });
    }

    if (!user || wantsFreshLogin) {
      if (prompts.includes('none')) return fail('login_required', '用户尚未登录');
      let loginUrl = '/login?continue=' + encodeURIComponent(loopFreePath);
      if (wantsFreshLogin || wantsSelectAccount) loginUrl += '&reauth=1';
      if (params.login_hint) loginUrl += '&login_hint=' + encodeURIComponent(params.login_hint);
      return ctx.redirect(loginUrl, 302);
    }

    const needsConsent = prompts.includes('consent') || !hasConsent(store, user.id, client.clientId, scopes);
    if (needsConsent) {
      if (prompts.includes('none')) return fail('consent_required', '用户尚未授权该应用');
      const authRequest = store.insert('authRequests', {
        id: 'req_' + randomToken(16),
        clientId: client.clientId,
        redirectUri,
        scopes,
        state,
        nonce: params.nonce ?? null,
        codeChallenge: params.code_challenge ?? null,
        codeChallengeMethod: params.code_challenge_method ?? null,
        prompt: prompts,
        loginHint: params.login_hint ?? null,
        originalQuery: loopFreeQuery,
        userId: user.id,
        expiresAt: new Date(Date.now() + config.authRequestTtlSeconds * 1000).toISOString(),
      });
      return ctx.renderPage('consent', {
        title: '授权访问 ' + client.name,
        client: {
          name: client.name,
          description: client.description ?? '',
          homepageUrl: client.homepageUrl ?? '',
          initial: String(client.name || 'A').slice(0, 1).toUpperCase(),
        },
        scopes: describeScopes(scopes),
        requestId: authRequest.id,
        switchUrl: '/login?reauth=1&continue=' + encodeURIComponent(loopFreePath),
        error: null,
        hideHeader: true,
      });
    }

    const { code } = issueAuthorizationCode(store, config, {
      clientId: client.clientId,
      userId: user.id,
      redirectUri,
      scopes,
      codeChallenge: params.code_challenge ?? null,
      codeChallengeMethod: params.code_challenge_method ?? null,
      nonce: params.nonce ?? null,
      authTime: session?.authTime,
      amr: session?.amr,
      acr: acrForAmr(session?.amr),
    });
    recordAudit(store, { type: 'oauth.authorize_allowed', userId: user.id, clientId: client.clientId, ip: ctx.ip });
    return redirectWithParams(ctx, redirectUri, { code, state, iss: config.issuer });
  };
}

/**
 * POST /oauth2/consent —— 处理同意页表单（允许 / 拒绝）。
 */
export function createConsentHandler(deps) {
  const { config, store } = deps;

  return async function handleConsent(ctx) {
    const body = await ctx.body();
    verifyCsrf(ctx, body._csrf);
    const decision = single(body.decision);
    const requestId = single(body.request_id);
    const request = requestId ? store.get('authRequests', requestId) : null;
    const user = ctx.state.user;

    if (!request || Date.parse(request.expiresAt) <= Date.now()) {
      if (request) store.remove('authRequests', request.id);
      return renderAuthError(ctx, 400, '授权请求已过期', '这次授权请求已经过期，请返回应用重新发起登录。', 'expired');
    }
    if (!user) {
      const loopFreePath = '/oauth2/auth' + (request.originalQuery ? '?' + request.originalQuery : '');
      return ctx.redirect('/login?continue=' + encodeURIComponent(loopFreePath), 302);
    }
    if (request.userId !== user.id) {
      return renderAuthError(ctx, 403, '无法完成授权', '当前登录的账户与发起授权请求的账户不一致，请重新发起授权。', 'user_mismatch');
    }

    const client = findClientByClientId(store, request.clientId);
    if (!client || client.disabled || !client.redirectUris.includes(request.redirectUri)) {
      store.remove('authRequests', request.id);
      return renderAuthError(ctx, 400, '授权失败', '应用配置已变更，请返回应用重新发起登录。', 'invalid_request');
    }

    if (decision !== 'allow') {
      store.remove('authRequests', request.id);
      recordAudit(store, { type: 'oauth.authorize_denied', userId: user.id, clientId: client.clientId, ip: ctx.ip });
      return redirectWithParams(ctx, request.redirectUri, { error: 'access_denied', error_description: '用户拒绝了授权', state: request.state });
    }

    const scopes = (request.scopes ?? []).filter((scope) => client.scopes.includes(scope));
    if (scopes.length === 0) {
      store.remove('authRequests', request.id);
      return redirectWithParams(ctx, request.redirectUri, { error: 'invalid_scope', error_description: '没有可授予的有效 scope', state: request.state });
    }

    grantConsent(store, user.id, client.clientId, scopes);
    const { code } = issueAuthorizationCode(store, config, {
      clientId: client.clientId,
      userId: user.id,
      redirectUri: request.redirectUri,
      scopes,
      codeChallenge: request.codeChallenge,
      codeChallengeMethod: request.codeChallengeMethod,
      nonce: request.nonce,
      authTime: ctx.state.session?.authTime,
      amr: ctx.state.session?.amr,
      acr: acrForAmr(ctx.state.session?.amr),
    });
    store.remove('authRequests', request.id);
    recordAudit(store, { type: 'oauth.authorize_allowed', userId: user.id, clientId: client.clientId, ip: ctx.ip });
    return redirectWithParams(ctx, request.redirectUri, { code, state: request.state, iss: config.issuer });
  };
}
