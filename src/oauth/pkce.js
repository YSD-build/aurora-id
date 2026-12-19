import crypto from 'node:crypto';
import { timingSafeEqualStr } from '../crypto/tokens.js';

const VERIFIER_PATTERN = /^[A-Za-z0-9\-._~]{43,128}$/;
const CHALLENGE_PATTERN = /^[A-Za-z0-9\-_]{43}$/;

export function isValidCodeVerifier(verifier) {
  return typeof verifier === 'string' && VERIFIER_PATTERN.test(verifier);
}

export function isValidCodeChallenge(challenge) {
  return typeof challenge === 'string' && CHALLENGE_PATTERN.test(challenge);
}

/** S256 变换：BASE64URL(SHA256(ASCII(code_verifier)))。 */
export function deriveCodeChallengeS256(verifier) {
  return crypto.createHash('sha256').update(verifier, 'ascii').digest('base64url');
}

export function verifyPkce(verifier, challenge, method = 'S256') {
  if (!isValidCodeVerifier(verifier) || typeof challenge !== 'string') return false;
  if (method === 'S256') return timingSafeEqualStr(deriveCodeChallengeS256(verifier), challenge);
  if (method === 'plain') return timingSafeEqualStr(verifier, challenge);
  return false;
}
