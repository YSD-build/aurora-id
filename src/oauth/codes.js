import { randomToken, sha256Base64Url } from '../crypto/tokens.js';

export function hashAuthorizationCode(code) {
  return sha256Base64Url(code);
}

/** 签发一次性授权码；库中只保存其 SHA-256。 */
export function issueAuthorizationCode(store, config, input) {
  const code = randomToken(32);
  const record = store.insert('authCodes', {
    codeHash: hashAuthorizationCode(code),
    clientId: input.clientId,
    userId: input.userId,
    redirectUri: input.redirectUri,
    scopes: input.scopes,
    codeChallenge: input.codeChallenge ?? null,
    codeChallengeMethod: input.codeChallengeMethod ?? null,
    nonce: input.nonce ?? null,
    authTime: input.authTime ?? new Date().toISOString(),
    amr: input.amr ?? null,
    acr: input.acr ?? null,
    expiresAt: new Date(Date.now() + config.authCodeTtlSeconds * 1000).toISOString(),
    usedAt: null,
  });
  return { code, record };
}
