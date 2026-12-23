import crypto from 'node:crypto';
import { randomToken, sha256Base64Url } from '../crypto/tokens.js';
import { getSettings } from '../auth/settings.js';

export const MAX_VERIFIERS_PER_USER = 5;

/** 默认验证器设置（可在创建/编辑时覆盖）。 */
export const DEFAULT_VERIFIER_SETTINGS = {
  type: 'slider',        // 题型：slider 滑块拼图 | click 文字点选 | rotate 旋转 | math 算术 | icon 图标点选
  tolerance: 8,          // 滑块位置容差（像素）
  ttlSeconds: 300,       // 挑战有效期（秒）
  difficulty: 3,         // 难度 1-5：影响缺口位置范围
  whitelistIPs: [],      // IP 白名单：命中则免验证
  blacklistIPs: [],      // IP 黑名单：命中则直接拒绝
  allowedOrigins: [],    // 允许的浏览器来源（Origin）：用于 CORS 与免 secret 直连模式
  requireHttpsImage: true,
  enabled: true,
};

/** 支持的验证码题型。 */
export const VERIFIER_TYPES = ['slider', 'click', 'rotate', 'math', 'icon'];

/** 生成验证器 keyId 与 keySecret（secret 只存哈希，明文仅创建时展示一次）。 */
export function generateVerifierCredentials() {
  const keyId = 'cvk_' + randomToken(16);
  const keySecret = 'cvs_' + randomToken(32);
  return { keyId, keySecret, keySecretHash: sha256Base64Url(keySecret) };
}

/** 校验自定义图片 URL：必须为 http(s) 绝对地址。 */
export function normalizeImageUrl(value) {
  const text = String(value ?? '').trim();
  if (!text) return '';
  let url;
  try { url = new URL(text); } catch { throw new Error('图片 URL 格式不正确'); }
  if (!['http:', 'https:'].includes(url.protocol)) throw new Error('图片 URL 必须使用 http 或 https');
  return text;
}

/** 规范化设置项（数值范围、数组去重）。 */
export function normalizeSettings(input = {}) {
  const clamp = (value, min, max, fallback) => {
    const n = Number(value);
    return Number.isFinite(n) ? Math.min(max, Math.max(min, Math.floor(n))) : fallback;
  };
  const ipList = (value) => [...new Set(
    (Array.isArray(value) ? value : String(value ?? '').split(/[\r\n,]/))
      .map((s) => String(s).trim())
      .filter(Boolean),
  )].slice(0, 100);
  // 浏览器来源：只接受 http(s)://host[:port]，规范化为 origin（去掉路径/尾部斜杠），去重并限制 20 条
  const originList = (value) => {
    const raw = Array.isArray(value) ? value : String(value ?? '').split(/[\r\n,]/);
    const out = [];
    for (const item of raw) {
      const text = String(item ?? '').trim();
      if (!text) continue;
      try {
        const url = new URL(text);
        if (url.protocol !== 'http:' && url.protocol !== 'https:') continue;
        const origin = url.origin;
        if (origin === 'null' || out.includes(origin)) continue;
        out.push(origin);
        if (out.length >= 20) break;
      } catch {
        /* 忽略非法 URL */
      }
    }
    return out;
  };
  return {
    type: VERIFIER_TYPES.includes(input.type) ? input.type : DEFAULT_VERIFIER_SETTINGS.type,
    tolerance: clamp(input.tolerance, 2, 40, DEFAULT_VERIFIER_SETTINGS.tolerance),
    ttlSeconds: clamp(input.ttlSeconds, 60, 3600, DEFAULT_VERIFIER_SETTINGS.ttlSeconds),
    difficulty: clamp(input.difficulty, 1, 5, DEFAULT_VERIFIER_SETTINGS.difficulty),
    whitelistIPs: ipList(input.whitelistIPs),
    blacklistIPs: ipList(input.blacklistIPs),
    allowedOrigins: originList(input.allowedOrigins),
    requireHttpsImage: input.requireHttpsImage !== false,
    enabled: input.enabled !== false,
  };
}

/** 列出某用户的验证器。 */
export function listVerifiers(store, userId) {
  return store.find('captchaVerifiers', (v) => v.ownerUserId === userId);
}

/** 检查配额（每用户最多 5 个）。 */
export function checkVerifierQuota(store, userId) {
  return listVerifiers(store, userId).length < MAX_VERIFIERS_PER_USER;
}

/** 按 keyId 查找验证器。 */
export function findVerifierByKeyId(store, keyId) {
  return store.findOne('captchaVerifiers', (v) => v.keyId === keyId);
}

/** 校验 keySecret（常数时间）。 */
export function verifyKeySecret(verifier, keySecret) {
  if (!verifier?.keySecretHash || !keySecret) return false;
  return sha256Base64Url(String(keySecret)) === verifier.keySecretHash;
}

/** 创建新验证器。返回 { verifier, keySecret }（keySecret 仅展示一次）。 */
export function createVerifier(store, { ownerUserId, clientId, name, imageUrl, settings }) {
  if (!checkVerifierQuota(store, ownerUserId)) {
    throw new Error('每个账户最多创建 ' + MAX_VERIFIERS_PER_USER + ' 个验证器');
  }
  const existing = store.findOne('captchaVerifiers', (v) => v.ownerUserId === ownerUserId && v.clientId === clientId);
  if (existing) throw new Error('该客户端已绑定验证器，一个客户端只能有一个验证器');
  const { keyId, keySecret, keySecretHash } = generateVerifierCredentials();
  const verifier = store.insert('captchaVerifiers', {
    keyId,
    keySecretHash,
    ownerUserId,
    clientId,
    name: String(name ?? '').trim().slice(0, 100) || '默认验证器',
    imageUrl: normalizeImageUrl(imageUrl),
    settings: normalizeSettings(settings),
  });
  return { verifier, keySecret };
}

/** 更新验证器配置（不允许改 keyId / 绑定客户端）。 */
export function updateVerifier(store, verifier, patch) {
  const changes = {};
  if (patch.name !== undefined) changes.name = String(patch.name).trim().slice(0, 100) || verifier.name;
  if (patch.imageUrl !== undefined) changes.imageUrl = normalizeImageUrl(patch.imageUrl);
  if (patch.settings !== undefined) changes.settings = normalizeSettings({ ...verifier.settings, ...patch.settings });
  return store.update('captchaVerifiers', verifier.id, changes);
}

/** 轮换 keySecret（旧 secret 立即失效）。 */
export function rotateKeySecret(store, verifier) {
  const keySecret = 'cvs_' + randomToken(32);
  store.update('captchaVerifiers', verifier.id, { keySecretHash: sha256Base64Url(keySecret) });
  return keySecret;
}

/** IP CIDR 简化匹配：支持精确 IP 与 * 前缀通配。 */
export function ipMatches(ip, pattern) {
  const target = String(ip ?? '').trim();
  const rule = String(pattern ?? '').trim();
  if (!target || !rule) return false;
  if (rule === '*') return true;
  if (rule.endsWith('.*')) return target.startsWith(rule.slice(0, -1));
  return target === rule;
}

/** 判断某 IP 在白名单/黑名单中的状态：'blacklist' | 'whitelist' | 'normal'。 */
export function ipStatus(verifier, ip) {
  const s = verifier.settings ?? {};
  if ((s.blacklistIPs ?? []).some((rule) => ipMatches(ip, rule))) return 'blacklist';
  if ((s.whitelistIPs ?? []).some((rule) => ipMatches(ip, rule))) return 'whitelist';
  return 'normal';
}

/** 主站登录专用系统验证器的 keyId（不占用用户配额，也不在用户控制台展示）。 */
export const SYSTEM_VERIFIER_KEY_ID = 'cvk_aurora_login';

/**
 * 确保主站登录验证码的系统验证器存在并返回。
 * 该验证器固定绑定到内部客户端 aurora-id-login，不暴露 keySecret（服务端内部调用）。
 * 题型与难度取自系统设置（systemVerifierType / systemVerifierDifficulty），缺省为滑块拼图、难度 2。
 */
export function ensureLoginVerifier(store) {
  let verifier = store.findOne('captchaVerifiers', (item) => item.keyId === SYSTEM_VERIFIER_KEY_ID);
  if (verifier) return verifier;
  const system = getSettings(store);
  verifier = store.insert('captchaVerifiers', {
    keyId: SYSTEM_VERIFIER_KEY_ID,
    keySecretHash: null,
    ownerUserId: 'system',
    clientId: 'aurora-id-login',
    name: 'Aurora ID 登录安全验证',
    imageUrl: '',
    system: true,
    settings: normalizeSettings({
      tolerance: 10,
      ttlSeconds: 300,
      difficulty: system.systemVerifierDifficulty ?? 2,
      type: system.systemVerifierType ?? 'slider',
      whitelistIPs: [],
      blacklistIPs: [],
      requireHttpsImage: true,
      enabled: true,
    }),
  });
  return verifier;
}
