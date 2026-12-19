import { SCOPE_DEFINITIONS } from './constants.js';
import { jwksDocument } from '../crypto/keys.js';

/**
 * GET /.well-known/openid-configuration —— OpenID Provider 元数据（发现文档）。
 */
export function createDiscoveryHandler(deps) {
  const { config, keys } = deps;

  return async function handleDiscovery(ctx) {
    const issuer = config.issuer;
    ctx.set('Cache-Control', 'public, max-age=300');
    return ctx.json(
      {
        issuer,
        authorization_endpoint: issuer + '/oauth2/auth',
        token_endpoint: issuer + '/oauth2/token',
        userinfo_endpoint: issuer + '/oauth2/userinfo',
        jwks_uri: issuer + '/oauth2/jwks',
        revocation_endpoint: issuer + '/oauth2/revoke',
        end_session_endpoint: issuer + '/logout',
        response_types_supported: ['code'],
        response_modes_supported: ['query'],
        grant_types_supported: ['authorization_code', 'refresh_token'],
        subject_types_supported: ['public'],
        id_token_signing_alg_values_supported: [keys.alg ?? 'RS256'],
        scopes_supported: SCOPE_DEFINITIONS.map((item) => item.key),
        token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post', 'none'],
        revocation_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post', 'none'],
        code_challenge_methods_supported: ['S256'],
        prompt_values_supported: ['none', 'login', 'consent', 'select_account'],
        claims_supported: ['sub', 'iss', 'aud', 'exp', 'iat', 'auth_time', 'nonce', 'azp', 'email', 'email_verified', 'name', 'picture', 'updated_at'],
        service_documentation: issuer + '/',
      },
      200,
    );
  };
}

/**
 * GET /oauth2/jwks —— 公钥集合（供 RP 验证 ID Token 签名）。
 */
export function createJwksHandler(deps) {
  const { keys } = deps;
  return async function handleJwks(ctx) {
    ctx.set('Cache-Control', 'public, max-age=300');
    return ctx.json(jwksDocument(keys), 200);
  };
}
