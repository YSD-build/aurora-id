import { SCOPE_DEFINITIONS } from './constants.js';
import { jwksDocument } from '../crypto/keys.js';
import { ACR_VALUES_SUPPORTED } from './acr.js';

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
        introspection_endpoint: issuer + '/oauth2/introspect',
        userinfo_endpoint: issuer + '/oauth2/userinfo',
        jwks_uri: issuer + '/oauth2/jwks',
        revocation_endpoint: issuer + '/oauth2/revoke',
        end_session_endpoint: issuer + '/logout',
        response_types_supported: ['code'],
        response_modes_supported: ['query'],
        grant_types_supported: ['authorization_code', 'refresh_token', 'client_credentials'],
        subject_types_supported: ['public'],
        id_token_signing_alg_values_supported: [keys.alg ?? 'RS256'],
        scopes_supported: SCOPE_DEFINITIONS.map((item) => item.key),
        token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post', 'none'],
        revocation_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post', 'none'],
        code_challenge_methods_supported: ['S256'],
        prompt_values_supported: ['none', 'login', 'consent', 'select_account'],
        introspection_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post'],
        claims_supported: ['sub', 'iss', 'aud', 'exp', 'iat', 'auth_time', 'nonce', 'azp', 'amr', 'acr', 'email', 'email_verified', 'name', 'picture', 'updated_at'],
        acr_values_supported: ACR_VALUES_SUPPORTED,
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
  const { keys, keyring } = deps;
  return async function handleJwks(ctx) {
    ctx.set('Cache-Control', 'public, max-age=300');
    // 优先使用 keyring（支持轮换后的多 key）；未注入时回退到单 key
    return ctx.json(keyring ? keyring.jwksDocument() : jwksDocument(keys), 200);
  };
}
