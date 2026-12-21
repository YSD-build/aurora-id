import { randomToken } from '../crypto/tokens.js';
import { signJwt } from '../crypto/jwt.js';
import { unixSeconds } from '../util/format.js';
import { recordAudit } from '../auth/audit.js';
import { findClientByClientId } from './clients.js';

export const BACKCHANNEL_LOGOUT_EVENT = 'http://schemas.openid.net/event/backchannel-logout';

/**
 * 构造 OIDC Back-Channel Logout 的 logout_token（RS256 签名 JWT）。
 * 规范要求：iss、aud、iat、jti、events 必须存在；不得包含 nonce。
 */
export function buildLogoutToken({ config, keys, clientId, userId, sid = null }) {
  const now = unixSeconds();
  const payload = {
    iss: config.issuer,
    aud: clientId,
    iat: now,
    exp: now + 120,
    jti: randomToken(16),
    sub: userId,
    events: { [BACKCHANNEL_LOGOUT_EVENT]: {} },
  };
  if (sid) payload.sid = sid;
  return signJwt(payload, { privateKey: keys.privateKey, kid: keys.kid, typ: 'logout+jwt' });
}

/** 该用户已授权、且登记了 Back-Channel 登出地址的客户端列表。 */
export function backchannelTargets(store, userId) {
  const consented = new Set(store.find('consents', (c) => c.userId === userId).map((c) => c.clientId));
  return store
    .find('clients', (client) => Boolean(client.backchannelLogoutUri) && !client.disabled && consented.has(client.clientId));
}

/** 前端通道目标：已授权且登记了 frontchannelLogoutUri 的客户端。 */
export function frontchannelTargets(store, userId) {
  const consented = new Set(store.find('consents', (c) => c.userId === userId).map((c) => c.clientId));
  return store
    .find('clients', (client) => Boolean(client.frontchannelLogoutUri) && !client.disabled && consented.has(client.clientId));
}

async function postLogoutToken(url, logoutToken, timeoutMs = 2500) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ logout_token: logoutToken }).toString(),
      signal: controller.signal,
      redirect: 'manual',
    });
    return { ok: res.status >= 200 && res.status < 300, status: res.status, error: null };
  } catch (error) {
    return { ok: false, status: null, error: error?.name === 'AbortError' ? 'timeout' : String(error?.message ?? error) };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * 向该用户所有相关客户端发送 Back-Channel Logout 通知。
 * 逐个失败重试一次；结果写入审计（不抛错，避免影响登出主流程）。
 */
export async function sendBackchannelLogout({ config, store, keys, userId, sid = null, logger = null }) {
  const targets = backchannelTargets(store, userId);
  const results = [];
  for (const client of targets) {
    const logoutToken = buildLogoutToken({ config, keys, clientId: client.clientId, userId, sid });
    let result = await postLogoutToken(client.backchannelLogoutUri, logoutToken);
    if (!result.ok) {
      await new Promise((resolve) => setTimeout(resolve, 200));
      result = await postLogoutToken(client.backchannelLogoutUri, logoutToken);
    }
    results.push({ clientId: client.clientId, ...result });
    recordAudit(store, {
      type: result.ok ? 'logout.backchannel_sent' : 'logout.backchannel_failed',
      userId,
      clientId: client.clientId,
      detail: result.ok ? 'status:' + result.status : (result.error ?? 'status:' + result.status),
    });
    if (!result.ok) logger?.warn?.('backchannel_logout_failed', { clientId: client.clientId, error: result.error, status: result.status });
  }
  return results;
}
