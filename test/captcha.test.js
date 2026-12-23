import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { loadConfig } from '../src/config.js';
import { openStore } from '../src/store/db.js';
import { createAuroraApp } from '../src/app.js';
import { createUser } from '../src/auth/users.js';
import { createClient } from '../src/oauth/clients.js';
import { createSession } from '../src/auth/sessions.js';
import {
  createVerifier, listVerifiers, updateVerifier, rotateKeySecret,
  verifyKeySecret, ipStatus, normalizeSettings, MAX_VERIFIERS_PER_USER,
} from '../src/captcha/verifiers.js';
import { issueCaptcha, verifyCaptcha, verifyCaptchaForLogin, captchaAnswer } from '../src/captcha/captcha.js';
import { usageSummary, recentUsages } from '../src/captcha/usage.js';

const state = { dir: null, aurora: null, server: null, base: null, store: null, user: null, sessionId: null };

function extractHidden(html, name) {
  const m = new RegExp('name="' + name + '"[^>]*value="([^"]*)"').exec(html);
  return m ? m[1] : null;
}

describe('滑块验证码服务（多租户验证器）', () => {
  before(async () => {
    state.dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aurora-captcha-'));
    const config = loadConfig({}, { dataDir: state.dir, port: 0, issuer: 'http://127.0.0.1:1', logLevel: 'silent', loginCaptchaMode: 'after_failures' });
    state.aurora = createAuroraApp({ config, requestLog: false });
    state.store = state.aurora.store;
    state.server = await state.aurora.listen(0, '127.0.0.1');
    state.base = 'http://127.0.0.1:' + state.server.address().port;
    config.issuer = state.base;
    state.user = await createUser(state.store, { email: 'captcha@example.com', password: 'Password123', name: 'Captcha User' });
    const s = createSession(state.store, state.user.id);
    state.sessionId = s.sessionId;
  });
  after(async () => {
    if (state.aurora) await state.aurora.close().catch(() => {});
    if (state.dir) fs.rmSync(state.dir, { recursive: true, force: true });
  });

  let userSeq = 0;
  const freshUser = async () => {
    userSeq += 1;
    return createUser(state.store, { email: 'u' + userSeq + '_' + Date.now() + '@example.com', password: 'Password123', name: 'U' + userSeq });
  };
  const client = async (name) => {
    const u = await freshUser();
    return { client: createClient(state.store, { name, redirectUris: ['http://127.0.0.1:4999/cb'], ownerUserId: u.id }).client, user: u };
  };

  test('验证器创建与单客户端绑定', async () => {
    const { client: c1, user: u1 } = await client('C1');
    const { verifier, keySecret } = createVerifier(state.store, { ownerUserId: u1, clientId: c1.clientId, name: 'V1', imageUrl: 'https://example.com/a.png' });
    assert.ok(verifier.keyId.startsWith('cvk_'));
    assert.ok(verifyKeySecret(verifier, keySecret));
    assert.ok(!JSON.stringify(verifier).includes(keySecret), '密钥只存哈希');
    assert.throws(() => createVerifier(state.store, { ownerUserId: u1, clientId: c1.clientId, name: 'V2' }), /一个客户端只能有一个验证器/);
  });

  test('每用户最多 5 个验证器', async () => {
    const u = await freshUser();
    for (let i = 0; i < MAX_VERIFIERS_PER_USER; i++) {
      const c = createClient(state.store, { name: 'Q' + i, redirectUris: ['http://127.0.0.1:4999/cb'], ownerUserId: u.id }).client;
      createVerifier(state.store, { ownerUserId: u.id, clientId: c.clientId, name: 'Q' + i });
    }
    assert.equal(listVerifiers(state.store, u.id).length, MAX_VERIFIERS_PER_USER);
    const extra = createClient(state.store, { name: 'Extra', redirectUris: ['http://127.0.0.1:4999/cb'], ownerUserId: u.id }).client;
    assert.throws(() => createVerifier(state.store, { ownerUserId: u.id, clientId: extra.clientId, name: 'Extra' }), /最多创建 5 个/);
  });

  test('自定义图片 URL 必须为 http(s)', async () => {
    const { client: c, user: cu } = await client('IMG');
    assert.throws(() => createVerifier(state.store, { ownerUserId: cu, clientId: c.clientId, name: 'Bad', imageUrl: 'javascript:alert(1)' }), /http 或 https/);
    const { client: good, user: ug } = await client('IMG2');
    const { verifier } = createVerifier(state.store, { ownerUserId: ug, clientId: good.clientId, name: 'Good', imageUrl: 'https://example.com/x.jpg' });
    assert.equal(verifier.imageUrl, 'https://example.com/x.jpg');
  });

  test('IP 白名单免验证 / 黑名单拒绝', async () => {
    const { client: c, user: cu } = await client('IP');
    const { verifier } = createVerifier(state.store, {
      ownerUserId: cu, clientId: c.clientId, name: 'IP Rules',
      settings: { whitelistIPs: ['10.0.*'], blacklistIPs: ['192.168.1.1'] },
    });
    assert.equal(ipStatus(verifier, '192.168.1.1'), 'blacklist');
    assert.equal(ipStatus(verifier, '10.0.5.2'), 'whitelist');
    assert.equal(ipStatus(verifier, '8.8.8.8'), 'normal');
    const settings = normalizeSettings({ tolerance: 999, ttlSeconds: 1, difficulty: 99 });
    assert.ok(settings.tolerance <= 40 && settings.ttlSeconds >= 60 && settings.difficulty <= 5);
  });

  test('签发挑战：自定义图片、白名单 bypass、凭证错误', async () => {
    const { client: c, user: cu } = await client('CHG');
    const { verifier, keySecret } = createVerifier(state.store, {
      ownerUserId: cu, clientId: c.clientId, name: 'Challenge',
      imageUrl: 'https://example.com/captcha.png',
      settings: { whitelistIPs: ['203.0.113.*'] },
    });
    let bad = null;
    try { issueCaptcha(state.store, { keyId: verifier.keyId, keySecret: 'wrong', ip: '8.8.8.8' }); } catch (e) { bad = e; }
    assert.ok(bad && bad.code === 'invalid_key');
    const bypass = issueCaptcha(state.store, { keyId: verifier.keyId, keySecret, ip: '203.0.113.5' });
    assert.equal(bypass.bypass, true);
    const challenge = issueCaptcha(state.store, { keyId: verifier.keyId, keySecret, ip: '8.8.8.8' });
    assert.equal(challenge.bypass, false);
    assert.equal(challenge.imageUrl, 'https://example.com/captcha.png');
    assert.equal(typeof challenge.tolerance, 'number', '挑战应返回容差供前端高亮使用');
    const answer = captchaAnswer(state.store, challenge.id);
    assert.ok(answer && typeof answer.x === 'number');
  });

  test('前端组件静态资源可访问（AJ-Captcha 风格外观 + 动画）', async () => {
    const css = await fetch(state.base + '/assets/captcha.css');
    assert.equal(css.status, 200);
    const cssText = await css.text();
    assert.ok(cssText.includes('.captcha-piece') && cssText.includes('cap-confetti') && cssText.includes('cap-shake'), '样式应包含拼图与动画定义');
    const js = await fetch(state.base + '/assets/captcha.js');
    assert.equal(js.status, 200);
    const jsText = await js.text();
    assert.ok(jsText.includes('captcha-piece') && jsText.includes('验证成功') && jsText.includes('is-success'), '脚本应包含成功反馈逻辑');
  });

  test('校验挑战：容差内通过、一次性、错误答案拒绝', async () => {
    const { client: c, user: cu } = await client('VER');
    const { verifier, keySecret } = createVerifier(state.store, { ownerUserId: cu, clientId: c.clientId, name: 'Verify', settings: { tolerance: 8 } });
    const challenge = issueCaptcha(state.store, { keyId: verifier.keyId, keySecret, ip: '8.8.8.8' });
    const answer = captchaAnswer(state.store, challenge.id);
    // 前端实时预校验：容差内通过，但暂不消费（允许随后登录提交）
    assert.equal(verifyCaptcha(state.store, { keyId: verifier.keyId, keySecret, id: challenge.id, answer: answer.x + 2 }), true);
    // 登录提交一次性消费：成功后同一挑战不可再用
    assert.equal(verifyCaptchaForLogin(state.store, { keyId: verifier.keyId, keySecret, id: challenge.id, answer: answer.x + 2 }), true);
    assert.equal(verifyCaptchaForLogin(state.store, { keyId: verifier.keyId, keySecret, id: challenge.id, answer: answer.x }), false, '挑战应一次性');
    const c2 = issueCaptcha(state.store, { keyId: verifier.keyId, keySecret, ip: '8.8.8.8' });
    assert.equal(verifyCaptchaForLogin(state.store, { keyId: verifier.keyId, keySecret, id: c2.id, answer: 0 }), false);
  });

  test('keySecret 轮换后旧密钥失效', async () => {
    const { client: c, user: cu } = await client('ROT');
    const { verifier, keySecret } = createVerifier(state.store, { ownerUserId: cu, clientId: c.clientId, name: 'Rotate' });
    const fresh = rotateKeySecret(state.store, verifier);
    assert.notEqual(fresh, keySecret);
    const updated = state.store.get('captchaVerifiers', verifier.id);
    assert.ok(verifyKeySecret(updated, fresh));
    assert.ok(!verifyKeySecret(updated, keySecret));
    assert.throws(() => issueCaptcha(state.store, { keyId: verifier.keyId, keySecret, ip: '8.8.8.8' }), /凭证无效/);
  });

  test('管理页面：列表显示、创建、越权 404', async () => {
    // 为该用户创建一个验证器，确保列表能看到
    const uc = createClient(state.store, { name: 'PageClient', redirectUris: ['http://127.0.0.1:4999/cb'], ownerUserId: state.user.id }).client;
    createVerifier(state.store, { ownerUserId: state.user.id, clientId: uc.clientId, name: 'PageVerifier' });
    const cookie = 'aurora_session=' + state.sessionId;
    const page = await fetch(state.base + '/captcha/verifiers', { headers: { cookie } });
    assert.equal(page.status, 200);
    const html = await page.text();
    assert.ok(html.includes('验证码验证器') && html.includes('cvk_'));
    const csrf = extractHidden(html, '_csrf');
    // 创建第二个验证器（该用户还有配额）
    const c = createClient(state.store, { name: 'PAGE2', redirectUris: ['http://127.0.0.1:4999/cb'], ownerUserId: state.user.id }).client;
    const formCookie = (page.headers.get('set-cookie') || '').split(';')[0] || cookie;
    const res = await fetch(state.base + '/captcha/verifiers', {
      method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded', cookie: formCookie },
      body: new URLSearchParams({ _csrf: csrf, name: 'FromPage', clientId: c.clientId, imageUrl: '', settingsText: '' }),
      redirect: 'manual',
    });
    assert.ok(res.status < 500, '创建请求不应服务端错误，实际 ' + res.status);
    // 越权：其他用户会话访问不存在验证器
    const other = await createUser(state.store, { email: 'other@example.com', password: 'Password123', name: 'Other' });
    const s2 = createSession(state.store, other.id);
    const forbidden = await fetch(state.base + '/captcha/verifiers/nonexistent', { headers: { cookie: 'aurora_session=' + s2.sessionId } });
    assert.equal(forbidden.status, 404);
  });

  test('公共服务 API：challenge / verify', async () => {
    const { client: c, user: cu } = await client('API');
    const { verifier, keySecret } = createVerifier(state.store, { ownerUserId: cu, clientId: c.clientId, name: 'Api' });
    const chRes = await fetch(state.base + '/captcha/challenge?keyId=' + encodeURIComponent(verifier.keyId) + '&keySecret=' + encodeURIComponent(keySecret) + '&clientId=' + encodeURIComponent(c.clientId));
    assert.equal(chRes.status, 200);
    const ch = await chRes.json();
    assert.ok(ch.id && ch.imageUrl);
    const answer = captchaAnswer(state.store, ch.id);
    const vRes = await fetch(state.base + '/captcha/verify', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ keyId: verifier.keyId, keySecret, id: ch.id, answer: answer.x }),
    });
    assert.equal(vRes.status, 200);
    assert.equal((await vRes.json()).ok, true);
  });

  test('用量统计：签发 / 通过 / 失败与详情页面', async () => {
    const { client: c, user: cu } = await client('USAGE');
    const { verifier, keySecret } = createVerifier(state.store, { ownerUserId: cu.id, clientId: c.clientId, name: 'Usage' });
    const ch1 = issueCaptcha(state.store, { keyId: verifier.keyId, keySecret, ip: '198.51.100.7' });
    const ch2 = issueCaptcha(state.store, { keyId: verifier.keyId, keySecret, ip: '198.51.100.7' });
    assert.equal(verifyCaptcha(state.store, { keyId: verifier.keyId, keySecret, id: ch1.id, answer: -999, ip: '198.51.100.7' }), false);
    assert.equal(verifyCaptcha(state.store, { keyId: verifier.keyId, keySecret, id: ch2.id, answer: captchaAnswer(state.store, ch2.id).x, ip: '198.51.100.7' }), true);
    assert.equal(verifyCaptchaForLogin(state.store, { keyId: verifier.keyId, keySecret, id: ch2.id, answer: captchaAnswer(state.store, ch2.id).x, ip: '198.51.100.7' }), true);
    const summary = usageSummary(state.store, verifier.id);
    assert.equal(summary.totalIssues, 2);
    assert.equal(summary.totalPass, 1);
    assert.equal(summary.totalFail, 1);
    assert.equal(summary.successRateText, '50%');
    assert.equal(summary.todayIssues, 2);
    assert.ok(summary.lastUsedAt);
    assert.equal(recentUsages(state.store, verifier.id, 10).length, 4);
    const session = createSession(state.store, cu.id);
    const listPage = await fetch(state.base + '/captcha/verifiers', { headers: { cookie: 'aurora_session=' + session.sessionId } });
    assert.equal(listPage.status, 200);
    const listHtml = await listPage.text();
    assert.ok(listHtml.includes('累计签发挑战') && listHtml.includes('签发 2') && listHtml.includes('/captcha/verifiers/' + verifier.id + '/usage'));
    const usagePage = await fetch(state.base + '/captcha/verifiers/' + verifier.id + '/usage', { headers: { cookie: 'aurora_session=' + session.sessionId } });
    assert.equal(usagePage.status, 200);
    const usageHtml = await usagePage.text();
    assert.ok(usageHtml.includes('最近 7 天趋势') && usageHtml.includes('最近用量记录') && usageHtml.includes('50%') && usageHtml.includes('198.51.100.7'));
    assert.ok(usageHtml.includes('<svg class="usage-chart"'), '应渲染 7 天趋势 SVG 图');
    const other = await createUser(state.store, { email: 'usage-other@example.com', password: 'Password123', name: 'Other' });
    const otherSession = createSession(state.store, other.id);
    const forbidden = await fetch(state.base + '/captcha/verifiers/' + verifier.id + '/usage', { headers: { cookie: 'aurora_session=' + otherSession.sessionId } });
    assert.equal(forbidden.status, 404);
  });

  test('服务端裁剪模式：不返回缺口坐标，验证成功后才返回 targetX', async () => {
    const { client: c, user: cu } = await client('IMGMODE');
    const { verifier, keySecret } = createVerifier(state.store, { ownerUserId: cu.id, clientId: c.clientId, name: 'ImageMode' });
    const chRes = await fetch(state.base + '/captcha/challenge?keyId=' + encodeURIComponent(verifier.keyId) + '&keySecret=' + encodeURIComponent(keySecret) + '&clientId=' + encodeURIComponent(c.clientId));
    const ch = await chRes.json();
    assert.equal(ch.mode, 'image');
    assert.equal(ch.puzzleX, undefined, '响应不应包含缺口 X 坐标');
    assert.equal(ch.puzzleY, undefined, '响应不应包含缺口 Y 坐标');
    assert.equal(ch.tolerance, undefined);
    assert.ok(ch.holeImage.startsWith('data:image/png;base64,'), '应返回缺口遮罩图片');
    assert.ok(ch.pieceImage.startsWith('data:image/png;base64,'), '应返回拼图块图片');
    assert.equal(typeof ch.pieceY, 'number');
    const secret = captchaAnswer(state.store, ch.id);
    const bad = await (await fetch(state.base + '/captcha/verify', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ keyId: verifier.keyId, keySecret, id: ch.id, answer: -999 }),
    })).json();
    assert.equal(bad.ok, false);
    assert.equal(bad.targetX, undefined, '失败时不应返回坐标');
    const good = await (await fetch(state.base + '/captcha/verify', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ keyId: verifier.keyId, keySecret, id: ch.id, answer: secret.x }),
    })).json();
    assert.equal(good.ok, true);
    assert.equal(good.targetX, secret.x, '验证成功后可返回吸附目标坐标');
  });
});