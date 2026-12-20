import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { randomToken } from '../crypto/tokens.js';
import { findVerifierByKeyId, verifyKeySecret, ipStatus } from './verifiers.js';
import { recordCaptchaUsage } from './usage.js';

export const CAPTCHA_WIDTH = 320;
export const CAPTCHA_HEIGHT = 160;
export const SLIDER_WIDTH = 56;

function imageDir(options = {}) {
  return options.imageDir ?? process.env.CAPTCHA_IMAGE_DIR ?? path.resolve('public', 'captcha');
}

export function listImages(options = {}) {
  try {
    return fs.readdirSync(imageDir(options)).filter((name) => /\.(png|jpg|jpeg|webp)$/i.test(name)).sort();
  } catch {
    return [];
  }
}

/**
 * 签发挑战（公共服务）：校验 keyId/keySecret，按验证器配置生成缺口与图片。
 * 缺口坐标只存服务端；白名单 IP 直接返回 bypass；黑名单返回拒绝。
 */
export function issueCaptcha(store, input = {}, options = {}) {
  const { keyId, keySecret, clientId } = input;
  const verifier = findVerifierByKeyId(store, keyId);
  if (!verifier || !verifyKeySecret(verifier, keySecret)) {
    throw Object.assign(new Error('验证器凭证无效'), { code: 'invalid_key' });
  }
  if (!verifier.settings?.enabled) throw Object.assign(new Error('验证器已停用'), { code: 'disabled' });
  if (clientId && verifier.clientId !== clientId) {
    throw Object.assign(new Error('验证器绑定的客户端不匹配'), { code: 'client_mismatch' });
  }

  const ip = input.ip ?? '';
  const status = ipStatus(verifier, ip);
  if (status === 'blacklist') throw Object.assign(new Error('IP 已被禁止访问'), { code: 'ip_blacklisted' });
  if (status === 'whitelist') {
    recordCaptchaUsage(store, { verifierId: verifier.id, clientId: verifier.clientId, keyId: verifier.keyId, ip, type: 'bypass' });
    return { bypass: true, reason: 'ip_whitelisted' };
  }

  const settings = verifier.settings ?? {};
  const ttl = settings.ttlSeconds ?? 300;
  const difficulty = settings.difficulty ?? 3;
  // 难度越高，缺口可选范围越窄、位置越靠边
  const margin = 40 + difficulty * 8;
  const x = margin + crypto.randomInt(Math.max(20, CAPTCHA_WIDTH - SLIDER_WIDTH - margin * 2));
  const y = 20 + crypto.randomInt(Math.max(10, CAPTCHA_HEIGHT - 80));
  const id = randomToken(24);

  const images = listImages(options);
  let imageUrl = verifier.imageUrl;
  if (!imageUrl && images.length > 0) imageUrl = '/assets/captcha/' + images[crypto.randomInt(images.length)];
  if (!imageUrl) imageUrl = '/assets/captcha-placeholder.svg';

  store.insert('captchaChallenges', {
    id,
    verifierId: verifier.id,
    imageUrl,
    x,
    y,
    tolerance: settings.tolerance ?? 8,
    expiresAt: new Date(Date.now() + ttl * 1000).toISOString(),
    usedAt: null,
  });
  recordCaptchaUsage(store, { verifierId: verifier.id, clientId: verifier.clientId, keyId: verifier.keyId, ip, type: 'issue', challengeId: id });
  return {
    bypass: false,
    id,
    imageUrl,
    width: CAPTCHA_WIDTH,
    height: CAPTCHA_HEIGHT,
    sliderWidth: SLIDER_WIDTH,
    puzzleX: x,
    puzzleY: y,
    tolerance: settings.tolerance ?? 8,
  };
}

/** 校验挑战：按验证器容差比对位置；一次性消费。 */
export function verifyCaptcha(store, input = {}) {
  const { id, answer, keyId, keySecret, ip } = input;
  const verifier = findVerifierByKeyId(store, keyId);
  if (!verifier || !verifyKeySecret(verifier, keySecret)) return false;
  const usage = (type) => recordCaptchaUsage(store, { verifierId: verifier.id, clientId: verifier.clientId, keyId: verifier.keyId, ip: ip ?? null, type, challengeId: id ?? null });
  const record = store.get('captchaChallenges', id);
  if (!record || record.usedAt || Date.parse(record.expiresAt) <= Date.now()) { usage('fail'); return false; }
  if (record.verifierId !== verifier.id) { usage('fail'); return false; }
  const value = Number(answer);
  if (!Number.isFinite(value)) { usage('fail'); return false; }
  const ok = Math.abs(value - record.x) <= (record.tolerance ?? 8);
  if (ok) {
    store.update('captchaChallenges', record.id, { preVerifiedAt: new Date().toISOString(), preVerifiedAnswer: value });
    usage('pass');
  } else {
    usage('fail');
  }
  return ok;
}

/** 登录提交时的一次性消费：接受前端已预校验的挑战，标记 usedAt。 */
export function verifyCaptchaForLogin(store, input = {}) {
  const { id, answer, keyId, keySecret, ip } = input;
  const verifier = findVerifierByKeyId(store, keyId);
  if (!verifier || !verifyKeySecret(verifier, keySecret)) return false;
  const usage = (type) => recordCaptchaUsage(store, { verifierId: verifier.id, clientId: verifier.clientId, keyId: verifier.keyId, ip: ip ?? null, type, challengeId: id ?? null });
  const record = store.get('captchaChallenges', id);
  if (!record || record.usedAt || Date.parse(record.expiresAt) <= Date.now()) { usage('fail'); return false; }
  if (record.verifierId !== verifier.id) { usage('fail'); return false; }
  if (!record.preVerifiedAt) {
    const value = Number(answer);
    if (!Number.isFinite(value) || Math.abs(value - record.x) > (record.tolerance ?? 8)) { usage('fail'); return false; }
    usage('pass');
  }
  store.update('captchaChallenges', record.id, { usedAt: new Date().toISOString() });
  return true;
}

/** 服务端取缺口坐标（仅内部使用）。 */
export function captchaAnswer(store, id) {
  const record = store.get('captchaChallenges', id);
  return record ? { x: record.x, y: record.y, imageUrl: record.imageUrl } : null;
}