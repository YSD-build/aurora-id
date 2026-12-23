import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { randomToken } from '../crypto/tokens.js';
import { findVerifierByKeyId, verifyKeySecret, ipStatus, ensureLoginVerifier } from './verifiers.js';
import { getSettings } from '../auth/settings.js';
import { recordCaptchaUsage } from './usage.js';
import {
  CAPTCHA_WIDTH,
  CAPTCHA_HEIGHT,
  PIECE_SIZE,
  loadRawForImage,
  randomPiecePosition,
  renderCaptchaImages,
  toDataUrl,
} from './image.js';

export { CAPTCHA_WIDTH, CAPTCHA_HEIGHT } from './image.js';
export const SLIDER_WIDTH = 56;
/** 文字点选 / 图标点选：点选框尺寸与字符集（去掉易混淆的 I/O/Q/0/1） */
export const CLICK_CHAR_W = 44;
export const CLICK_CHAR_H = 48;
export const CLICK_CHARS = 'ABCDEFGHJKLMNPRSTUVWXYZ23456789'.split('');
export const CLICK_TOLERANCE = 28;
/** 旋转验证：用户需把图片旋转到正立，角度容差（度） */
export const ROTATE_TOLERANCE = 10;
/** 图标点选：图标集与中文名称 */
export const ICON_KEYS = ['triangle', 'circle', 'square', 'star', 'heart', 'diamond'];
export const ICON_LABELS = {
  triangle: '三角形',
  circle: '圆形',
  square: '方形',
  star: '星形',
  heart: '心形',
  diamond: '菱形',
};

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
 * 生成挑战记录与响应：
 *  - 内置底图（有 raw 像素数据）：服务端裁剪出带缺口的遮罩图与拼图块，响应【不包含】缺口坐标（mode=image）；
 *  - 自定义图片 URL / 缺少 raw：回退兼容模式（mode=legacy），返回 puzzleX/puzzleY 供前端遮罩渲染。
 */
function createChallenge(store, verifier, input = {}, options = {}) {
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
  const tolerance = settings.tolerance ?? 8;
  const id = randomToken(24);

  const images = listImages(options);
  let imageUrl = verifier.imageUrl;
  if (!imageUrl && images.length > 0) imageUrl = '/assets/captcha/' + images[crypto.randomInt(images.length)];
  if (!imageUrl) imageUrl = '/assets/captcha-placeholder.svg';

  // 算术验证：给出算式，用户输入计算结果
  if (settings.type === 'math') {
    const operators = ['+', '-', '×'];
    const operator = operators[crypto.randomInt(operators.length)];
    let a;
    let b;
    let answer;
    if (operator === '×') {
      a = 2 + crypto.randomInt(8);
      b = 2 + crypto.randomInt(8);
      answer = a * b;
    } else {
      a = 2 + crypto.randomInt(18);
      b = 2 + crypto.randomInt(18);
      if (operator === '-' && b > a) [a, b] = [b, a];
      answer = operator === '+' ? a + b : a - b;
    }
    const question = a + ' ' + operator + ' ' + b;
    store.insert('captchaChallenges', {
      id,
      verifierId: verifier.id,
      imageUrl: null,
      type: 'math',
      question,
      answer,
      expiresAt: new Date(Date.now() + ttl * 1000).toISOString(),
      usedAt: null,
    });
    recordCaptchaUsage(store, { verifierId: verifier.id, clientId: verifier.clientId, keyId: verifier.keyId, ip, type: 'issue', challengeId: id });
    return { bypass: false, id, type: 'math', question, width: CAPTCHA_WIDTH, height: CAPTCHA_HEIGHT };
  }

  // 旋转验证：图片随机旋转一个角度，用户拖动滑块把图片转正
  if (settings.type === 'rotate') {
    const angle = 45 + crypto.randomInt(271); // 45-315 度，避开正立位置
    store.insert('captchaChallenges', {
      id,
      verifierId: verifier.id,
      imageUrl,
      type: 'rotate',
      angle,
      tolerance: ROTATE_TOLERANCE,
      expiresAt: new Date(Date.now() + ttl * 1000).toISOString(),
      usedAt: null,
    });
    recordCaptchaUsage(store, { verifierId: verifier.id, clientId: verifier.clientId, keyId: verifier.keyId, ip, type: 'issue', challengeId: id });
    return {
      bypass: false,
      id,
      type: 'rotate',
      imageUrl,
      width: CAPTCHA_WIDTH,
      height: CAPTCHA_HEIGHT,
      angle,
      tolerance: ROTATE_TOLERANCE,
    };
  }

  // 文字点选 / 图标点选：图片上随机放置 3 个目标 + 若干干扰，用户按提示顺序点击目标
  if (settings.type === 'click' || settings.type === 'icon') {
    const isIcon = settings.type === 'icon';
    const shuffle = (list) => {
      for (let i = list.length - 1; i > 0; i -= 1) {
        const j = crypto.randomInt(i + 1);
        [list[i], list[j]] = [list[j], list[i]];
      }
      return list;
    };
    const targetCount = 3;
    // 干扰项数量随难度增加：难度 1→3 个、3→5 个、5→6 个（总数 6-9，图片网格最多 10 个）
    const noiseCount = Math.min(6, 2 + difficulty);
    // 目标互不相同；干扰项从剩余池取（不含目标），可重复
    const pool = shuffle((isIcon ? ICON_KEYS : CLICK_CHARS).slice());
    const targets = pool.slice(0, targetCount);
    const noisePool = pool.slice(targetCount);
    // 5 列 × 2 行网格 + 随机偏移，保证任意两个点选框不重叠
    const slots = [];
    for (let row = 0; row < 2; row += 1) {
      for (let col = 0; col < 5; col += 1) {
        slots.push({
          x: col * 64 + 2 + crypto.randomInt(10),
          y: row * 80 + 8 + crypto.randomInt(16),
        });
      }
    }
    shuffle(slots);
    const colours = isIcon
      ? ['#ffe082', '#ff8a80', '#80d8ff', '#b9f6ca', '#f8bbd0', '#fff59d', '#c5e1a5', '#ffffff']
      : ['#ffffff', '#ffe082', '#ff8a80', '#80d8ff', '#b9f6ca', '#f8bbd0', '#fff59d', '#c5e1a5'];
    const items = [];
    for (const target of targets) items.push(isIcon ? { icon: target, target: true } : { char: target, target: true });
    for (let i = 0; i < noiseCount; i += 1) {
      const value = noisePool[crypto.randomInt(noisePool.length)];
      items.push(isIcon ? { icon: value, target: false } : { char: value, target: false });
    }
    shuffle(items);
    // 不保存 target 标记，只保存内容、位置与视觉样式；目标索引顺序放到 sequence（独立打乱）
    const chars = items.map((item, index) => {
      const slot = slots[index];
      return {
        [isIcon ? 'icon' : 'char']: isIcon ? item.icon : item.char,
        x: slot.x,
        y: slot.y,
        color: colours[crypto.randomInt(colours.length)],
        size: isIcon ? 26 + crypto.randomInt(9) : 24 + crypto.randomInt(9),
        rotate: isIcon ? -16 + crypto.randomInt(33) : -22 + crypto.randomInt(45),
      };
    });
    const sequence = shuffle(items.map((item, index) => (item.target ? index : -1)).filter((index) => index >= 0));
    store.insert('captchaChallenges', {
      id,
      verifierId: verifier.id,
      imageUrl,
      type: settings.type,
      chars,
      sequence,
      tolerance: CLICK_TOLERANCE,
      expiresAt: new Date(Date.now() + ttl * 1000).toISOString(),
      usedAt: null,
    });
    recordCaptchaUsage(store, { verifierId: verifier.id, clientId: verifier.clientId, keyId: verifier.keyId, ip, type: 'issue', challengeId: id });
    return {
      bypass: false,
      id,
      type: settings.type,
      imageUrl,
      width: CAPTCHA_WIDTH,
      height: CAPTCHA_HEIGHT,
      ...(isIcon ? { icons: chars } : { chars }),
      sequence,
      charWidth: CLICK_CHAR_W,
      charHeight: CLICK_CHAR_H,
      tolerance: CLICK_TOLERANCE,
    };
  }

  let mode;
  let x;
  let y;
  let response;

  if (!verifier.imageUrl) {
    const raw = loadRawForImage(imageUrl);
    if (raw) {
      mode = 'image';
      ({ x, y } = randomPiecePosition(difficulty));
      const { holePng, piecePng } = renderCaptchaImages(raw, x, y);
      response = {
        bypass: false,
        id,
        type: 'slider',
        imageUrl,
        mode,
        width: CAPTCHA_WIDTH,
        height: CAPTCHA_HEIGHT,
        sliderWidth: SLIDER_WIDTH,
        pieceY: y,
        pieceWidth: PIECE_SIZE,
        pieceHeight: PIECE_SIZE,
        holeImage: toDataUrl(holePng),
        pieceImage: toDataUrl(piecePng),
      };
    }
  }

  if (!mode) {
    mode = 'legacy';
    const margin = 40 + difficulty * 8;
    x = margin + crypto.randomInt(Math.max(20, CAPTCHA_WIDTH - SLIDER_WIDTH - margin * 2));
    y = 20 + crypto.randomInt(Math.max(10, CAPTCHA_HEIGHT - 80));
    response = {
      bypass: false,
      id,
      type: 'slider',
      imageUrl,
      mode,
      width: CAPTCHA_WIDTH,
      height: CAPTCHA_HEIGHT,
      sliderWidth: SLIDER_WIDTH,
      puzzleX: x,
      puzzleY: y,
      tolerance,
    };
  }

  store.insert('captchaChallenges', {
    id,
    verifierId: verifier.id,
    type: 'slider',
    imageUrl,
    mode,
    x,
    y,
    tolerance,
    expiresAt: new Date(Date.now() + ttl * 1000).toISOString(),
    usedAt: null,
  });
  recordCaptchaUsage(store, { verifierId: verifier.id, clientId: verifier.clientId, keyId: verifier.keyId, ip, type: 'issue', challengeId: id });
  return response;
}

/**
 * 签发挑战（公共服务）：校验 keyId/keySecret，按验证器配置生成缺口与图片。
 */
export function issueCaptcha(store, input = {}, options = {}) {
  const { keyId, keySecret, clientId, origin } = input;
  const verifier = findVerifierByKeyId(store, keyId);
  // 鉴权：服务端调用用 keySecret；浏览器直连模式（无 keySecret）要求 Origin 在验证器的 allowedOrigins 白名单内
  const secretOk = Boolean(verifier) && verifyKeySecret(verifier, keySecret);
  const originOk = Boolean(verifier) && !keySecret && Boolean(origin) && (verifier.settings?.allowedOrigins ?? []).includes(origin);
  if (!verifier || (!secretOk && !originOk)) {
    throw Object.assign(new Error('验证器凭证无效'), { code: 'invalid_key' });
  }
  if (!verifier.settings?.enabled) throw Object.assign(new Error('验证器已停用'), { code: 'disabled' });
  if (clientId && verifier.clientId !== clientId) {
    throw Object.assign(new Error('验证器绑定的客户端不匹配'), { code: 'client_mismatch' });
  }
  return createChallenge(store, verifier, input, options);
}

/** 主站登录内置验证码：使用系统验证器，不暴露 keySecret。 */
export function issueSystemCaptcha(store, input = {}, options = {}) {
  let verifier = ensureLoginVerifier(store);
  if (!verifier.settings?.enabled) throw Object.assign(new Error('登录验证码已停用'), { code: 'disabled' });
  // 同步系统设置里的题型与难度：管理员在「系统设置」切换后立即生效
  const system = getSettings(store);
  const wantedType = system.systemVerifierType ?? 'slider';
  const wantedDifficulty = system.systemVerifierDifficulty ?? 2;
  if (verifier.settings?.type !== wantedType || verifier.settings?.difficulty !== wantedDifficulty) {
    verifier = store.update('captchaVerifiers', verifier.id, {
      settings: { ...verifier.settings, type: wantedType, difficulty: wantedDifficulty },
    });
  }
  return createChallenge(store, verifier, input, options);
}

function findAuthVerifier(store, input) {
  const verifier = findVerifierByKeyId(store, input.keyId);
  if (!verifier) return null;
  if (verifyKeySecret(verifier, input.keySecret)) return verifier;
  // 浏览器直连模式：未提供 keySecret，但 Origin 在 allowedOrigins 白名单中
  if (!input.keySecret && input.origin && (verifier.settings?.allowedOrigins ?? []).includes(input.origin)) return verifier;
  return null;
}

function verifyAgainst(store, verifier, input = {}, consume = false) {
  const { id, answer, ip } = input;
  const usage = (type) => recordCaptchaUsage(store, { verifierId: verifier.id, clientId: verifier.clientId, keyId: verifier.keyId, ip: ip ?? null, type, challengeId: id ?? null });
  const record = store.get('captchaChallenges', id);
  if (!record || record.usedAt || Date.parse(record.expiresAt) <= Date.now()) { usage('fail'); return false; }
  if (record.verifierId !== verifier.id) { usage('fail'); return false; }
  if (!record.preVerifiedAt) {
    if (record.type === 'click' || record.type === 'icon') {
      // 文字点选 / 图标点选：按 sequence 顺序检查每个点击点是否落在对应点选框内
      let points = Array.isArray(answer) ? answer : null;
      if (!points && typeof answer === 'string' && answer.trim().startsWith('[')) {
        try { points = JSON.parse(answer); } catch { points = null; }
      }
      const seq = record.sequence ?? [];
      if (!points || points.length !== seq.length) { usage('fail'); return false; }
      const ok = seq.every((charIndex, i) => {
        const target = record.chars?.[charIndex];
        const point = points[i];
        if (!target || !Array.isArray(point)) return false;
        const cx = target.x + CLICK_CHAR_W / 2;
        const cy = target.y + CLICK_CHAR_H / 2;
        return Math.abs(Number(point[0]) - cx) <= (record.tolerance ?? CLICK_TOLERANCE)
          && Math.abs(Number(point[1]) - cy) <= (record.tolerance ?? CLICK_TOLERANCE);
      });
      if (!ok) { usage('fail'); return false; }
      usage('pass');
      if (!consume) store.update('captchaChallenges', record.id, { preVerifiedAt: new Date().toISOString(), preVerifiedAnswer: points });
    } else if (record.type === 'rotate') {
      // 旋转验证：前端顺时针旋转角度 answer；初始角度 + 旋转角度 ≈ 0（mod 360）即正立
      const value = Number(answer);
      if (!Number.isFinite(value)) { usage('fail'); return false; }
      const normalized = (((record.angle ?? 0) + value) % 360 + 360) % 360;
      const diff = Math.min(normalized, 360 - normalized);
      if (diff > (record.tolerance ?? ROTATE_TOLERANCE)) { usage('fail'); return false; }
      usage('pass');
      if (!consume) store.update('captchaChallenges', record.id, { preVerifiedAt: new Date().toISOString(), preVerifiedAnswer: value });
    } else if (record.type === 'math') {
      // 算术验证：答案必须与生成的算式结果完全相等
      const value = Number(answer);
      if (!Number.isFinite(value) || value !== Number(record.answer)) { usage('fail'); return false; }
      usage('pass');
      if (!consume) store.update('captchaChallenges', record.id, { preVerifiedAt: new Date().toISOString(), preVerifiedAnswer: value });
    } else {
      const value = Number(answer);
      if (!Number.isFinite(value) || Math.abs(value - record.x) > (record.tolerance ?? 8)) { usage('fail'); return false; }
      usage('pass');
      if (!consume) store.update('captchaChallenges', record.id, { preVerifiedAt: new Date().toISOString(), preVerifiedAnswer: value });
    }
  }
  if (consume) store.update('captchaChallenges', record.id, { usedAt: new Date().toISOString() });
  return true;
}

/** 前端预校验（不解锁挑战，供随后的登录提交一次性消费）。 */
export function verifyCaptcha(store, input = {}) {
  const verifier = findAuthVerifier(store, input);
  if (!verifier) return false;
  return verifyAgainst(store, verifier, input, false);
}

/** 登录提交时的一次性消费：接受前端已预校验的挑战，标记 usedAt。 */
export function verifyCaptchaForLogin(store, input = {}) {
  const verifier = findAuthVerifier(store, input);
  if (!verifier) return false;
  return verifyAgainst(store, verifier, input, true);
}

/** 主站登录验证码：前端预校验。 */
export function verifySystemCaptcha(store, input = {}) {
  return verifyAgainst(store, ensureLoginVerifier(store), input, false);
}

/** 主站登录验证码：登录提交时一次性消费。 */
export function verifySystemCaptchaForLogin(store, input = {}) {
  return verifyAgainst(store, ensureLoginVerifier(store), input, true);
}

/** 服务端取缺口坐标（仅内部使用，不返回前端）。 */
export function captchaAnswer(store, id) {
  const record = store.get('captchaChallenges', id);
  return record ? { x: record.x, y: record.y, imageUrl: record.imageUrl } : null;
}
