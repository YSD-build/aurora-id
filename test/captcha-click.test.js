import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { loadConfig } from '../src/config.js';
import { createAuroraApp } from '../src/app.js';
import { createUser } from '../src/auth/users.js';
import { createClient } from '../src/oauth/clients.js';
import { createVerifier } from '../src/captcha/verifiers.js';
import { issueCaptcha, verifyCaptcha, verifyCaptchaForLogin } from '../src/captcha/captcha.js';

const state = { dir: null, aurora: null, server: null, base: null, store: null };

function clickPointsFor(challenge) {
  return challenge.sequence.map((index) => {
    const c = challenge.chars[index];
    return [c.x + challenge.charWidth / 2, c.y + challenge.charHeight / 2];
  });
}

describe('验证码题型：文字点选（click）', () => {
  before(async () => {
    state.dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aurora-click-'));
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

  const makeClickVerifier = async (name) => {
    const user = await createUser(state.store, { email: name.toLowerCase() + '@example.test', password: 'Passw0rd!2026', name });
    const client = createClient(state.store, { name, redirectUris: ['http://127.0.0.1:4999/cb'], ownerUserId: user.id }).client;
    const { verifier, keySecret } = createVerifier(state.store, { ownerUserId: user.id, clientId: client.clientId, name, settings: { type: 'click' } });
    return { verifier, keySecret, client, user };
  };

  test('签发文字点选挑战：3 个目标字符 + 干扰字符、随机顺序、无滑块坐标', async () => {
    const { verifier, keySecret, client } = await makeClickVerifier('ClickOne');
    const ch = issueCaptcha(state.store, { keyId: verifier.keyId, keySecret, clientId: client.clientId, ip: '8.8.8.8' });
    assert.equal(ch.type, 'click');
    // 3 个目标字符 + 若干干扰字符（难度 3 → 5 个干扰，共 8 个）
    assert.ok(ch.chars.length >= 6, '应包含干扰字符');
    assert.equal(ch.sequence.length, 3);
    // 目标索引互不相同且都在 chars 范围内
    assert.equal(new Set(ch.sequence).size, 3);
    for (const index of ch.sequence) assert.ok(index >= 0 && index < ch.chars.length);
    assert.equal(ch.puzzleX, undefined, '文字点选不应返回滑块坐标');
    assert.equal(ch.charWidth, 44);
    assert.equal(ch.charHeight, 48);
    // chars 中不暴露 target 标记
    assert.ok(ch.chars.every((c) => !('target' in c)));
    // 3 个目标字符互不相同；干扰字符不等于任何目标字符
    const targetChars = new Set(ch.sequence.map((index) => ch.chars[index].char));
    assert.equal(targetChars.size, 3);
    const noise = ch.chars.filter((c, index) => !ch.sequence.includes(index));
    assert.ok(noise.length >= 3);
    for (const c of noise) assert.ok(!targetChars.has(c.char), '干扰字符不应与目标字符相同');
    // 每个字符都有视觉干扰属性
    for (const c of ch.chars) {
      assert.ok(c.color && typeof c.color === 'string');
      assert.ok(c.size >= 24 && c.size <= 32);
      assert.ok(c.rotate >= -22 && c.rotate <= 22);
    }
    // 字符框在图片范围内且互不重叠
    for (const c of ch.chars) {
      assert.ok(c.x >= 0 && c.x + 44 <= ch.width);
      assert.ok(c.y >= 0 && c.y + 48 <= ch.height);
    }
    for (let i = 0; i < ch.chars.length; i += 1) {
      for (let j = i + 1; j < ch.chars.length; j += 1) {
        const a = ch.chars[i];
        const b = ch.chars[j];
        const overlapX = Math.abs(a.x - b.x) < 44;
        const overlapY = Math.abs(a.y - b.y) < 48;
        assert.ok(!(overlapX && overlapY), '字符框不应重叠');
      }
    }
  });

  test('按顺序点击正确位置通过；顺序错误或位置偏移失败', async () => {
    const { verifier, keySecret } = await makeClickVerifier('ClickTwo');
    const ch1 = issueCaptcha(state.store, { keyId: verifier.keyId, keySecret, ip: '8.8.8.8' });
    const points = clickPointsFor(ch1);
    // 顺序颠倒 → 失败
    assert.equal(verifyCaptcha(state.store, { keyId: verifier.keyId, keySecret, id: ch1.id, answer: points.slice().reverse(), ip: '8.8.8.8' }), false);
    // 位置偏移超出容差 → 失败
    const offset = points.map((p) => [p[0] + 60, p[1]]);
    assert.equal(verifyCaptcha(state.store, { keyId: verifier.keyId, keySecret, id: ch1.id, answer: offset, ip: '8.8.8.8' }), false);
    // 正确点击 → 通过
    assert.equal(verifyCaptcha(state.store, { keyId: verifier.keyId, keySecret, id: ch1.id, answer: points, ip: '8.8.8.8' }), true);
    // 登录时一次性消费
    assert.equal(verifyCaptchaForLogin(state.store, { keyId: verifier.keyId, keySecret, id: ch1.id, answer: points, ip: '8.8.8.8' }), true);
    // 已消费的挑战不能重放
    assert.equal(verifyCaptchaForLogin(state.store, { keyId: verifier.keyId, keySecret, id: ch1.id, answer: points, ip: '8.8.8.8' }), false);
  });

  test('点击数量不足或不是数组时失败', async () => {
    const { verifier, keySecret } = await makeClickVerifier('ClickThree');
    const ch = issueCaptcha(state.store, { keyId: verifier.keyId, keySecret, ip: '8.8.8.8' });
    const points = clickPointsFor(ch);
    assert.equal(verifyCaptcha(state.store, { keyId: verifier.keyId, keySecret, id: ch.id, answer: points.slice(0, 2), ip: '8.8.8.8' }), false);
    assert.equal(verifyCaptcha(state.store, { keyId: verifier.keyId, keySecret, id: ch.id, answer: '123', ip: '8.8.8.8' }), false);
    assert.equal(verifyCaptcha(state.store, { keyId: verifier.keyId, keySecret, id: ch.id, answer: points, ip: '8.8.8.8' }), true);
  });

  test('公共服务 API：click 挑战与校验', async () => {
    const { verifier, keySecret, client } = await makeClickVerifier('ClickApi');
    const chRes = await fetch(state.base + '/captcha/challenge?keyId=' + encodeURIComponent(verifier.keyId) + '&keySecret=' + encodeURIComponent(keySecret) + '&clientId=' + encodeURIComponent(client.clientId));
    assert.equal(chRes.status, 200);
    const ch = await chRes.json();
    assert.equal(ch.type, 'click');
    const points = clickPointsFor(ch);
    const vRes = await fetch(state.base + '/captcha/verify', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ keyId: verifier.keyId, keySecret, id: ch.id, answer: points }),
    });
    assert.equal(vRes.status, 200);
    assert.equal((await vRes.json()).ok, true);
  });

  test('默认题型仍为滑块拼图', async () => {
    const user = await createUser(state.store, { email: 'slider-default@example.test', password: 'Passw0rd!2026', name: 'Slider' });
    const client = createClient(state.store, { name: 'SliderDefault', redirectUris: ['http://127.0.0.1:4999/cb'], ownerUserId: user.id }).client;
    const { verifier, keySecret } = createVerifier(state.store, { ownerUserId: user.id, clientId: client.clientId, name: 'Slider' });
    const ch = issueCaptcha(state.store, { keyId: verifier.keyId, keySecret, ip: '8.8.8.8' });
    assert.notEqual(ch.type, 'click');
    assert.ok(ch.mode === 'image' || ch.mode === 'legacy');
  });
});
