import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { loadConfig } from '../src/config.js';
import { createAuroraApp } from '../src/app.js';
import { createUser } from '../src/auth/users.js';
import { createClient } from '../src/oauth/clients.js';
import { createVerifier, normalizeSettings, ensureLoginVerifier } from '../src/captcha/verifiers.js';
import { issueCaptcha, issueSystemCaptcha, verifyCaptcha, verifyCaptchaForLogin } from '../src/captcha/captcha.js';
import { getSettings, updateSettings } from '../src/auth/settings.js';
import { ICON_KEYS } from '../src/captcha/captcha.js';

const state = { dir: null, aurora: null, server: null, base: null, store: null };

describe('更多验证码题型（旋转 / 算术 / 图标点选）', () => {
  before(async () => {
    state.dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aurora-types-'));
    const config = loadConfig({}, { dataDir: state.dir, port: 0, issuer: 'http://127.0.0.1:1', logLevel: 'silent', loginCaptchaMode: 'after_failures' });
    state.aurora = createAuroraApp({ config, requestLog: false });
    state.store = state.aurora.store;
    state.server = await state.aurora.listen(0, '127.0.0.1');
    state.base = 'http://127.0.0.1:' + state.server.address().port;
  });
  after(async () => {
    if (state.aurora) await state.aurora.close().catch(() => {});
    if (state.dir) fs.rmSync(state.dir, { recursive: true, force: true });
  });

  const makeVerifier = async (name, type) => {
    const user = await createUser(state.store, { email: name.toLowerCase() + '@example.test', password: 'Passw0rd!2026', name });
    const client = createClient(state.store, { name, redirectUris: ['http://127.0.0.1:4999/cb'], ownerUserId: user.id }).client;
    const { verifier, keySecret } = createVerifier(state.store, { ownerUserId: user.id, clientId: client.clientId, name, settings: { type } });
    return { verifier, keySecret, client, user };
  };

  test('normalizeSettings 接受 5 种题型，非法值回退滑块', () => {
    for (const type of ['slider', 'click', 'rotate', 'math', 'icon']) {
      assert.equal(normalizeSettings({ type }).type, type);
    }
    assert.equal(normalizeSettings({ type: 'unknown-type' }).type, 'slider');
  });

  test('旋转验证：签发随机角度；转正通过，角度偏差失败，一次性消费', async () => {
    const { verifier, keySecret } = await makeVerifier('RotateOne', 'rotate');
    const ch = issueCaptcha(state.store, { keyId: verifier.keyId, keySecret, ip: '8.8.8.8' });
    assert.equal(ch.type, 'rotate');
    assert.ok(ch.angle >= 45 && ch.angle <= 315, '初始角度应在 45-315 之间');
    assert.equal(ch.tolerance, 10);
    assert.ok(ch.imageUrl, '旋转验证需要图片');
    assert.equal(ch.puzzleX, undefined);
    assert.equal(ch.chars, undefined);
    // 顺时针旋转 (360 - angle) 度 → 正立
    const correct = 360 - ch.angle;
    // 偏差过大 → 失败
    assert.equal(verifyCaptcha(state.store, { keyId: verifier.keyId, keySecret, id: ch.id, answer: correct + 40, ip: '8.8.8.8' }), false);
    assert.equal(verifyCaptcha(state.store, { keyId: verifier.keyId, keySecret, id: ch.id, answer: 'abc', ip: '8.8.8.8' }), false);
    // 正立 → 通过
    assert.equal(verifyCaptcha(state.store, { keyId: verifier.keyId, keySecret, id: ch.id, answer: correct, ip: '8.8.8.8' }), true);
    // 一次性消费
    assert.equal(verifyCaptchaForLogin(state.store, { keyId: verifier.keyId, keySecret, id: ch.id, answer: correct, ip: '8.8.8.8' }), true);
    assert.equal(verifyCaptchaForLogin(state.store, { keyId: verifier.keyId, keySecret, id: ch.id, answer: correct, ip: '8.8.8.8' }), false);
    // 角度容差内（±8 度）也通过：新建挑战
    const ch2 = issueCaptcha(state.store, { keyId: verifier.keyId, keySecret, ip: '8.8.8.8' });
    assert.equal(verifyCaptcha(state.store, { keyId: verifier.keyId, keySecret, id: ch2.id, answer: 360 - ch2.angle + 8, ip: '8.8.8.8' }), true);
  });

  test('算术验证：签发算式且不泄露答案；错误答案失败，正确答案通过', async () => {
    const { verifier, keySecret } = await makeVerifier('MathOne', 'math');
    for (let i = 0; i < 5; i += 1) {
      const ch = issueCaptcha(state.store, { keyId: verifier.keyId, keySecret, ip: '8.8.8.8' });
      assert.equal(ch.type, 'math');
      assert.match(ch.question, /^\d+ [+\-×] \d+$/, '应为算式');
      assert.equal(ch.answer, undefined, '响应不应包含答案');
      assert.equal(ch.imageUrl, undefined);
      const record = state.store.get('captchaChallenges', ch.id);
      assert.equal(typeof record.answer, 'number');
      assert.ok(record.answer >= 0);
      // 错误答案
      assert.equal(verifyCaptcha(state.store, { keyId: verifier.keyId, keySecret, id: ch.id, answer: record.answer + 1, ip: '8.8.8.8' }), false);
      // 正确答案
      assert.equal(verifyCaptcha(state.store, { keyId: verifier.keyId, keySecret, id: ch.id, answer: record.answer, ip: '8.8.8.8' }), true);
      // 消费
      assert.equal(verifyCaptchaForLogin(state.store, { keyId: verifier.keyId, keySecret, id: ch.id, answer: record.answer, ip: '8.8.8.8' }), true);
    }
  });

  test('图标点选：3 个目标图标 + 干扰图标，按序点击通过', async () => {
    const { verifier, keySecret } = await makeVerifier('IconOne', 'icon');
    const ch = issueCaptcha(state.store, { keyId: verifier.keyId, keySecret, ip: '8.8.8.8' });
    assert.equal(ch.type, 'icon');
    assert.ok(Array.isArray(ch.icons));
    assert.ok(ch.icons.length >= 6, '应包含干扰图标');
    assert.equal(ch.sequence.length, 3);
    assert.equal(ch.chars, undefined);
    for (const item of ch.icons) {
      assert.ok(ICON_KEYS.includes(item.icon));
      assert.ok(item.color && typeof item.color === 'string');
      assert.ok(item.size >= 26 && item.size <= 34);
      assert.ok(item.rotate >= -16 && item.rotate <= 16);
      assert.ok(!('target' in item));
      assert.ok(item.x + 44 <= ch.width && item.y + 48 <= ch.height);
    }
    const targetIcons = ch.sequence.map((i) => ch.icons[i].icon);
    assert.equal(new Set(targetIcons).size, 3);
    const noise = ch.icons.filter((_, index) => !ch.sequence.includes(index));
    for (const item of noise) assert.ok(!targetIcons.includes(item.icon), '干扰图标不应与目标相同');
    const points = ch.sequence.map((i) => [ch.icons[i].x + 22, ch.icons[i].y + 24]);
    // 顺序错误 → 失败
    assert.equal(verifyCaptcha(state.store, { keyId: verifier.keyId, keySecret, id: ch.id, answer: points.slice().reverse(), ip: '8.8.8.8' }), false);
    // 按序通过
    assert.equal(verifyCaptcha(state.store, { keyId: verifier.keyId, keySecret, id: ch.id, answer: points, ip: '8.8.8.8' }), true);
    assert.equal(verifyCaptchaForLogin(state.store, { keyId: verifier.keyId, keySecret, id: ch.id, answer: points, ip: '8.8.8.8' }), true);
  });

  test('主站系统验证器支持新题型（通过系统设置切换）', async () => {
    updateSettings(state.store, { systemVerifierType: 'rotate', systemVerifierDifficulty: 2 });
    assert.equal(getSettings(state.store).systemVerifierType, 'rotate');
    const ch = issueSystemCaptcha(state.store, { ip: '8.8.8.8' });
    assert.equal(ch.type, 'rotate');
    const verifier = ensureLoginVerifier(state.store);
    assert.equal(verifier.settings.type, 'rotate');
    assert.equal(verifier.ownerUserId, 'system');
    // 切换回滑块
    updateSettings(state.store, { systemVerifierType: 'slider', systemVerifierDifficulty: 2 });
    const slider = issueSystemCaptcha(state.store, { ip: '8.8.8.8' });
    assert.notEqual(slider.type, 'rotate');
    assert.ok(slider.mode === 'image' || slider.mode === 'legacy');
  });
});
