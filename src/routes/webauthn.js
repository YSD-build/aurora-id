import { verifyCsrf } from '../auth/csrf.js';
import { createSession, setSessionCookie, destroySession } from '../auth/sessions.js';
import { recordAudit } from '../auth/audit.js';
import { findUserByEmail } from '../auth/users.js';
import { randomToken } from '../crypto/tokens.js';
import { sanitizeContinue } from '../auth/sessions.js';
import {
  registrationOptions,
  authenticationOptions,
  verifyRegistration,
  verifyAuthentication,
  b64urlEncode,
} from '../auth/webauthn.js';

const CHALLENGE_TTL_MS = 120_000;

function challengeRecord(store, id, type, userId = null) {
  const record = store.get('webauthnChallenges', String(id ?? ''));
  if (!record || record.usedAt || record.type !== type) return null;
  if (Date.parse(record.expiresAt) <= Date.now()) return null;
  if (userId && record.userId !== userId) return null;
  return record;
}

/**
 * Passkey（WebAuthn）路由：
 *  - 已登录用户：/account/passkeys/challenge → /account/passkeys（注册）→ /account/passkeys/:id/delete
 *  - 未登录用户：/login/passkey/challenge?email= → /login/passkey（登录）
 */
export function registerWebauthnRoutes(app, deps) {
  const { config, store } = deps;

  // ---------- 注册 ----------
  app.get('/account/passkeys/challenge', async (ctx) => {
    const user = ctx.state.user;
    if (!user) return ctx.json({ ok: false, error: 'unauthorized' }, 401);
    const existing = store.find('webauthnCredentials', (c) => c.userId === user.id);
    const options = registrationOptions(config.issuer, user, existing);
    const id = 'wch_' + randomToken(16);
    store.insert('webauthnChallenges', {
      id,
      userId: user.id,
      challenge: options.challenge,
      type: 'register',
      expiresAt: new Date(Date.now() + CHALLENGE_TTL_MS).toISOString(),
      usedAt: null,
    });
    ctx.set('Cache-Control', 'no-store');
    return ctx.json({ ok: true, challengeId: id, options });
  });

  app.post('/account/passkeys', async (ctx) => {
    const user = ctx.state.user;
    if (!user) return ctx.json({ ok: false, error: 'unauthorized' }, 401);
    const body = await ctx.body();
    verifyCsrf(ctx, body._csrf);
    const record = challengeRecord(store, body.challengeId, 'register', user.id);
    if (!record) return ctx.json({ ok: false, error: '挑战已过期，请重试' }, 400);
    try {
      const result = verifyRegistration(config.issuer, record.challenge, body);
      store.update('webauthnChallenges', record.id, { usedAt: new Date().toISOString() });
      if (store.findOne('webauthnCredentials', (c) => c.credentialId === result.credentialId)) {
        return ctx.json({ ok: false, error: '该通行密钥已注册' }, 400);
      }
      const credential = store.insert('webauthnCredentials', {
        userId: user.id,
        credentialId: result.credentialId,
        publicKeyJwk: result.publicKeyJwk,
        signCount: result.signCount,
        name: String(body.name ?? '通行密钥').slice(0, 60),
        createdAt: new Date().toISOString(),
        lastUsedAt: null,
      });
      recordAudit(store, { type: 'user.passkey_registered', userId: user.id, ip: ctx.ip, detail: credential.name });
      return ctx.json({ ok: true, id: credential.id, name: credential.name });
    } catch (error) {
      return ctx.json({ ok: false, error: error.message }, 400);
    }
  });

  app.post('/account/passkeys/:id/delete', async (ctx) => {
    const user = ctx.state.user;
    if (!user) return ctx.json({ ok: false, error: 'unauthorized' }, 401);
    const body = await ctx.body();
    verifyCsrf(ctx, body._csrf);
    const credential = store.get('webauthnCredentials', ctx.params.id);
    if (!credential || credential.userId !== user.id) return ctx.json({ ok: false, error: '通行密钥不存在' }, 404);
    store.remove('webauthnCredentials', credential.id);
    recordAudit(store, { type: 'user.passkey_removed', userId: user.id, ip: ctx.ip, detail: credential.name });
    return ctx.json({ ok: true });
  });

  // ---------- 登录 ----------
  app.get('/login/passkey/challenge', async (ctx) => {
    const email = String(ctx.query.get('email') ?? '').trim().toLowerCase();
    const user = email ? findUserByEmail(store, email) : null;
    if (!user || user.disabled) return ctx.json({ ok: false, error: '该邮箱没有可用的通行密钥' }, 404);
    const credentials = store.find('webauthnCredentials', (c) => c.userId === user.id);
    if (credentials.length === 0) return ctx.json({ ok: false, error: '该邮箱尚未注册通行密钥' }, 404);
    const options = authenticationOptions(config.issuer, credentials);
    const id = 'wch_' + randomToken(16);
    store.insert('webauthnChallenges', {
      id,
      userId: user.id,
      challenge: options.challenge,
      type: 'login',
      expiresAt: new Date(Date.now() + CHALLENGE_TTL_MS).toISOString(),
      usedAt: null,
    });
    ctx.set('Cache-Control', 'no-store');
    return ctx.json({ ok: true, challengeId: id, options });
  });

  app.post('/login/passkey', async (ctx) => {
    const body = await ctx.body();
    verifyCsrf(ctx, body._csrf);
    const record = challengeRecord(store, body.challengeId, 'login');
    if (!record) return ctx.json({ ok: false, error: '挑战已过期，请重试' }, 400);
    const credential = store.findOne('webauthnCredentials', (c) => c.credentialId === String(body.credentialId ?? ''));
    if (!credential || credential.userId !== record.userId) return ctx.json({ ok: false, error: '通行密钥无效' }, 400);
    const user = store.get('users', credential.userId);
    if (!user || user.disabled) return ctx.json({ ok: false, error: '账户不可用' }, 400);
    try {
      const result = await verifyAuthentication(config.issuer, record.challenge, credential, body);
      store.update('webauthnChallenges', record.id, { usedAt: new Date().toISOString() });
      store.update('webauthnCredentials', credential.id, { signCount: result.signCount, lastUsedAt: new Date().toISOString() });
      if (ctx.state.sessionId) destroySession(store, ctx.state.sessionId);
      const { sessionId } = createSession(store, user.id, {
        ttlSeconds: config.sessionTtlSeconds,
        userAgent: ctx.header('user-agent'),
        ip: ctx.ip,
        amr: ['passkey'],
      });
      setSessionCookie(ctx, sessionId, config);
      recordAudit(store, { type: 'user.login', userId: user.id, ip: ctx.ip, detail: 'passkey' });
      return ctx.json({ ok: true, redirect: sanitizeContinue(body.continue, '/account') });
    } catch (error) {
      return ctx.json({ ok: false, error: error.message }, 400);
    }
  });
}
