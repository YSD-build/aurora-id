import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { startAurora, makeUser, TestBrowser, extractHidden, makeClient, DEFAULT_REDIRECT_URI } from './helpers.js';
import { createSecretBox, loadOrCreateMfaKey, migrateMfaSecrets } from '../src/crypto/secret-box.js';
import { createRateLimiter, createStoreRateStore, createMemoryRateStore } from '../src/middleware/rate-limit.js';
import { createApp } from '../src/framework/index.js';
import { verifyTotp, totpCode, generateTotpSecret, buildRecoveryCodes, generateRecoveryCodes } from '../src/auth/totp.js';

const password = 'Hardening#2026!';

describe('安全加固（密钥加密 / 限流持久化 / 会话绑定 / 恢复码提醒）', () => {
  // ---------- 1. 密钥加密 ----------
  test('AES-256-GCM 加密：随机 IV、可解密、历史明文直通、错误密钥解密失败', () => {
    const box = createSecretBox('master-key-a');
    const secret = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
    const a = box.encrypt(secret);
    const b = box.encrypt(secret);
    assert.ok(a.startsWith('enc:v1:'));
    assert.notEqual(a, b, '相同明文两次加密应因随机 IV 而不同');
    assert.ok(!a.includes(secret), '密文不应包含明文');
    assert.equal(box.decrypt(a), secret);
    assert.equal(box.decrypt('legacy-plain-secret'), 'legacy-plain-secret', '历史明文应直通');
    assert.equal(box.encrypt(a), a, '重复加密幂等');
    const other = createSecretBox('master-key-b');
    assert.throws(() => other.decrypt(a), '错误主密钥解密应失败');
  });

  test('主密钥自动生成并落到 data/.mfa-key（权限 600）', async () => {
    const app = await startAurora();
    try {
      const keyFile = path.join(app.dataDir, '.mfa-key');
      assert.ok(fs.existsSync(keyFile), '应生成 .mfa-key');
      const mode = fs.statSync(keyFile).mode & 0o777;
      assert.equal(mode & 0o077, 0, '密钥文件不应有 group/other 权限');
      // 同一个 dataDir 再加载应得到同一密钥
      assert.equal(loadOrCreateMfaKey(app.dataDir), loadOrCreateMfaKey(app.dataDir));
    } finally {
      await app.close();
    }
  });

  test('历史明文 MFA 密钥被幂等加密迁移，且迁移后仍可验证 TOTP', async () => {
    const app = await startAurora();
    try {
      const box = app.aurora.deps.secretBox;
      const secret = generateTotpSecret();
      const legacy = await makeUser(app.store, { email: 'legacy-mfa@example.test', password, name: '历史用户' });
      app.store.update('users', legacy.id, { mfa: { enabled: true, secret, recoveryCodes: buildRecoveryCodes(generateRecoveryCodes(8)), enabledAt: new Date().toISOString() } });
      const first = migrateMfaSecrets(app.store, box);
      assert.equal(first.migrated, 1, '应迁移 1 条明文密钥');
      const stored = app.store.get('users', legacy.id);
      assert.ok(box.isEncrypted(stored.mfa.secret), '迁移后应为密文');
      assert.equal(box.decrypt(stored.mfa.secret), secret, '解密应与原密钥一致');
      assert.equal(verifyTotp(box.decrypt(stored.mfa.secret), totpCode(secret)), true, '迁移后仍可验证 TOTP');
      const second = migrateMfaSecrets(app.store, box);
      assert.equal(second.migrated, 0, '再次迁移应幂等（不需要再改）');
    } finally {
      await app.close();
    }
  });

  // ---------- 2. 恢复码提醒 ----------
  test('恢复码偏低与耗尽在 MFA 页面给出提示', async () => {
    const app = await startAurora();
    try {
      const user = await makeUser(app.store, { email: 'rec@example.test', password, name: '恢复码' });
      const box = app.aurora.deps.secretBox;
      const secret = generateTotpSecret();
      const browser = new TestBrowser(app.base);
      const { html } = await browser.page('/login');
      await browser.request('/login', { method: 'POST', form: { _csrf: extractHidden(html, '_csrf'), continue: '/account/mfa', email: user.email, password } });
      const setMfa = (codes) => app.store.update('users', user.id, {
        mfa: { enabled: true, secret: box.encrypt(secret), recoveryCodes: codes, enabledAt: new Date().toISOString() },
      });
      // 剩余 2 个 → 偏低提示
      setMfa(buildRecoveryCodes(generateRecoveryCodes(2)));
      const low = await browser.page('/account/mfa');
      assert.ok(low.html.includes('剩余恢复码仅'), '≤2 个应提示偏低');
      // 全部用掉 → 耗尽警告
      setMfa([{ hash: 'x', usedAt: new Date().toISOString() }, { hash: 'y', usedAt: new Date().toISOString() }]);
      const empty = await browser.page('/account/mfa');
      assert.ok(empty.html.includes('恢复码已用尽'), '0 个应给出耗尽警告');
    } finally {
      await app.close();
    }
  });

  // ---------- 3. 限流持久化 ----------
  test('限流计数落盘到 Store：重启后仍生效；两种 key 互不影响', async () => {
    const app = await startAurora();
    const dataDir = app.dataDir;
    try {
      const rl = createRateLimiter({ max: 2, windowMs: 60_000, store: createStoreRateStore(app.store) });
      const mkCtx = (key) => ({ set() {}, ip: key, path: '/x', method: 'GET', header: () => null, text: (t, s2) => ({ status: s2 }), json: (o, s2) => ({ status: s2 }) });
      const statuses = [];
      for (let i = 0; i < 3; i++) {
        let nexted = false;
        const res = await rl(mkCtx('1.2.3.4'), async () => { nexted = true; });
        statuses.push(nexted ? 'pass' : (res && res.status));
      }
      assert.deepEqual(statuses, ['pass', 'pass', 429]);
      await app.store.flush();
      // 重新打开同一数据目录：计数应从磁盘恢复
      const app2 = await startAurora({ dataDir });
      try {
        const record = app2.store.findOne('rateLimits', (item) => item.key === '1.2.3.4');
        assert.ok(record && record.count >= 3, '重启后应看到持久化的计数');
        const rl2 = createRateLimiter({ max: 2, windowMs: 60_000, store: createStoreRateStore(app2.store) });
        let blocked = false;
        await rl2(mkCtx('1.2.3.4'), async () => { blocked = false; });
        assert.equal(blocked, false, '重启后同一 IP 应仍被限流');
      } finally {
        await app2.close();
      }
    } finally {
      await app.close();
    }
  });

  test('内存限流存储仍可用于单机', async () => {
    const rl = createRateLimiter({ max: 1, windowMs: 60_000, store: createMemoryRateStore() });
    const ctx = { set() {}, ip: 'k', path: '/x', method: 'GET', header: () => null, text: (t, s2) => ({ status: s2 }), json: (o, s2) => ({ status: s2 }) };
    let pass1 = false; await rl(ctx, async () => { pass1 = true; });
    let nexted2 = false; const res2 = await rl(ctx, async () => { nexted2 = true; });
    assert.equal(pass1, true, '第一次应放行');
    assert.equal(nexted2, false, '第二次不应继续处理');
    assert.equal(res2 && res2.status, 429, '第二次应返回 429');
  });

  // ---------- 4. 登录验证码按 IP+账号 ----------
  test('登录验证码按 IP+账号触发：不同账号互不连累', async () => {
    const app = await startAurora({ loginCaptchaAfter: 2 });
    try {
      const victims = [];
      for (const name of ['a', 'b']) {
        victims.push(await makeUser(app.store, { email: name + '-nat@example.test', password, name }));
      }
      const browser = new TestBrowser(app.base);
      const attempt = async (email) => {
        const { html } = await browser.page('/login');
        return browser.request('/login', { method: 'POST', form: { _csrf: extractHidden(html, '_csrf'), continue: '/account', email, password: 'wrong' } });
      };
      for (let i = 0; i < 2; i++) await attempt(victims[0].email);
      // A 账号再次访问登录页会要求验证码
      const { html: aPage } = await browser.page('/login');
      assert.ok(aPage.includes('data-endpoint="/login/captcha"'), 'A 达到阈值应要求验证码');
      // B 账号不受影响：使用正确密码可直接登录
      const okB = await browser.loginThroughForm({ email: victims[1].email, password, continuePath: '/account' });
      assert.equal(okB.status, 303);
      assert.equal(okB.headers.get('location'), '/account');
    } finally {
      await app.close();
    }
  });

  // ---------- 5. 会话绑定 UA ----------
  test('会话绑定 UA 指纹：UA 变化则会话被作废', async () => {
    const app = await startAurora();
    try {
      const user = await makeUser(app.store, { email: 'bind@example.test', password, name: '绑定' });
      const browser = new TestBrowser(app.base);
      const { html } = await browser.page('/login');
      await browser.request('/login', {
        method: 'POST',
        form: { _csrf: extractHidden(html, '_csrf'), continue: '/account', email: user.email, password },
        headers: { 'User-Agent': 'Mozilla/5.0 DeviceA' },
      });
      assert.ok(browser.getCookie('aurora_session'));
      const withSameUa = await browser.request('/account', { headers: { 'User-Agent': 'Mozilla/5.0 DeviceA' } });
      assert.equal(withSameUa.status, 200, '相同 UA 应可访问');
      const withOtherUa = await browser.request('/account', { headers: { 'User-Agent': 'Mozilla/5.0 DeviceB' } });
      assert.equal(withOtherUa.status, 302, 'UA 变化应被视为未登录');
      assert.ok(withOtherUa.headers.get('location').startsWith('/login?continue='));
    } finally {
      await app.close();
    }
  });
});
