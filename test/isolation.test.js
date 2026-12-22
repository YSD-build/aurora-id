import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { startAurora, withAurora, makeUser, TestBrowser, extractHidden, makeClient } from './helpers.js';
import { createVerifier } from '../src/captcha/verifiers.js';

const password = 'IsolatePassw0rd!2026';

describe('测试隔离（独立 Store / 数据目录）', () => {
  test('两个应用实例拥有独立数据目录与 Store，数据互不可见', async () => {
    const a = await startAurora();
    const b = await startAurora();
    try {
      assert.notEqual(a.dataDir, b.dataDir, '数据目录应不同');
      assert.notEqual(a.store, b.store, 'Store 实例应不同');
      const user = await makeUser(a.store, { email: 'only-in-a@example.test', password, name: 'A' });
      assert.equal(b.store.findOne('users', (u) => u.email === user.email), null, 'b 不应看到 a 的用户');
      assert.equal(a.store.findOne('users', (u) => u.email === user.email)?.id, user.id);
    } finally {
      await a.close();
      await b.close();
    }
  });

  test('限流计数不串：a 触发登录失败限流不影响 b', async () => {
    const a = await startAurora();
    const b = await startAurora();
    try {
      const userA = await makeUser(a.store, { email: 'limit-a@example.test', password, name: 'A' });
      const userB = await makeUser(b.store, { email: 'limit-b@example.test', password, name: 'B' });
      const browserA = new TestBrowser(a.base);
      const pageA = await browserA.page('/login');
      const csrfA = extractHidden(pageA.html, '_csrf');
      // 连续失败直到触发 429（LOGIN_MAX_FAILURES 默认 15）
      let lastStatus = 0;
      for (let i = 0; i < 20; i += 1) {
        const res = await browserA.request('/login', { method: 'POST', form: { _csrf: csrfA, continue: '/account', email: userA.email, password: 'wrong-password' } });
        lastStatus = res.status;
        if (lastStatus === 429) break;
      }
      assert.equal(lastStatus, 429, 'a 应被限流');
      // b 仍可正常登录
      const browserB = new TestBrowser(b.base);
      const pageB = await browserB.page('/login');
      const resB = await browserB.request('/login', { method: 'POST', form: { _csrf: extractHidden(pageB.html, '_csrf'), continue: '/account', email: userB.email, password } });
      assert.ok([302, 303].includes(resB.status), 'b 不应受 a 的限流影响');
      assert.equal(resB.headers.get('location'), '/account');
    } finally {
      await a.close();
      await b.close();
    }
  });

  test('验证器配额不串：a 用满 5 个不影响 b', async () => {
    const a = await startAurora();
    const b = await startAurora();
    try {
      const userA = await makeUser(a.store, { email: 'quota-a@example.test', password, name: 'A' });
      for (let i = 0; i < 5; i += 1) {
        const { client } = makeClient(a.store, userA.id);
        createVerifier(a.store, { ownerUserId: userA.id, clientId: client.clientId, name: 'v' + i });
      }
      assert.equal(a.store.find('captchaVerifiers', (v) => v.ownerUserId === userA.id).length, 5);
      const userB = await makeUser(b.store, { email: 'quota-b@example.test', password, name: 'B' });
      const { client: clientB } = makeClient(b.store, userB.id);
      const { verifier } = createVerifier(b.store, { ownerUserId: userB.id, clientId: clientB.clientId, name: 'vb' });
      assert.ok(verifier.id, 'b 应能创建自己的验证器');
      assert.equal(b.store.find('captchaVerifiers', (v) => v.ownerUserId === userB.id).length, 1);
    } finally {
      await a.close();
      await b.close();
    }
  });

  test('withAurora：自动创建与清理，结束后数据目录不存在', async () => {
    let dir = null;
    const result = await withAurora(async (app) => {
      dir = app.dataDir;
      assert.ok(fs.existsSync(dir));
      const user = await makeUser(app.store, { email: 'with-aurora@example.test', password, name: 'W' });
      return user.email;
    });
    assert.equal(result, 'with-aurora@example.test');
    assert.ok(dir && !fs.existsSync(dir), '结束后临时目录应被清理');
    // 支持传配置
    await withAurora({ storage: 'sqlite' }, async (app) => {
      assert.equal(app.config.storage, 'sqlite');
      assert.ok(fs.existsSync(app.dataDir + '/db.sqlite'));
    });
  });
});
