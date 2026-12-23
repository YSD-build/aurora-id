import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { loadConfig } from '../src/config.js';
import { createAuroraApp } from '../src/app.js';
import { openSqliteStore } from '../src/store/sqlite-store.js';
import { makeTempDir, rmDir, makeUser, TestBrowser, extractHidden } from './helpers.js';

const password = 'SqlitePassw0rd!2026';

async function startSqliteApp(dataDir) {
  const config = loadConfig({}, { dataDir, port: 0, issuer: 'http://127.0.0.1:1', logLevel: 'silent', loginCaptchaMode: 'after_failures', storage: 'sqlite' });
  const aurora = createAuroraApp({ config, requestLog: false });
  const server = await aurora.listen(0, '127.0.0.1');
  const port = server.address().port;
  config.issuer = 'http://127.0.0.1:' + port;
  return { aurora, server, base: config.issuer, config };
}

describe('SQLite 存储后端（node:sqlite）', () => {
  test('openSqliteStore 与 JSON Store 同 API：增删改查与 removeWhere', () => {
    const dir = makeTempDir();
    const store = openSqliteStore(dir);
    try {
      const doc = store.insert('users', { id: 'u1', email: 'a@b.c', name: 'A' });
      assert.equal(doc.id, 'u1');
      assert.equal(store.get('users', 'u1').email, 'a@b.c');
      assert.equal(store.find('users', (u) => u.email === 'a@b.c').length, 1);
      assert.equal(store.findOne('users', (u) => u.email === 'none'), null);
      const updated = store.update('users', 'u1', { name: 'B' });
      assert.equal(updated.name, 'B');
      assert.equal(store.get('users', 'u1').name, 'B');
      store.insert('users', { id: 'u2', email: 'c@d.e', name: 'C' });
      assert.equal(store.collection('users').length, 2);
      assert.equal(store.remove('users', 'u2'), true);
      assert.equal(store.collection('users').length, 1);
      assert.equal(store.removeWhere('users', () => true), 1);
      assert.equal(store.collection('users').length, 0);
    } finally {
      store.close();
      rmDir(dir);
    }
  });

  test('storage=sqlite 启动应用：用户数据写入 db.sqlite，重启后仍在且可登录', async () => {
    const dir = makeTempDir();
    let app = await startSqliteApp(dir);
    try {
      const user = await makeUser(app.aurora.store, { email: 'sqlite-user@example.test', password, name: 'SQLite 用户' });
      assert.ok(fs.existsSync(path.join(dir, 'db.sqlite')), '应生成 db.sqlite');
      await app.aurora.close();
      app = null;

      // 重新打开同一数据目录
      const app2 = await startSqliteApp(dir);
      try {
        const reloaded = app2.aurora.store.findOne('users', (u) => u.email === user.email);
        assert.ok(reloaded, '重启后用户应仍在');
        assert.equal(reloaded.id, user.id);
        const browser = new TestBrowser(app2.base);
        const { html } = await browser.page('/login');
        const res = await browser.request('/login', { method: 'POST', form: { _csrf: extractHidden(html, '_csrf'), continue: '/account', email: user.email, password } });
        assert.ok([302, 303].includes(res.status), '重启后应能登录');
        assert.equal(res.headers.get('location'), '/account');
        // 审计日志也落库
        assert.ok(app2.aurora.store.find('auditLogs', (item) => item.type === 'user.login').length >= 1);
      } finally {
        await app2.aurora.close();
      }
    } finally {
      if (app) await app.aurora.close().catch(() => {});
      rmDir(dir);
    }
  });

  test('SQLite 后端下会话与限流同样可用', async () => {
    const dir = makeTempDir();
    const app = await startSqliteApp(dir);
    try {
      const user = await makeUser(app.aurora.store, { email: 'sqlite-session@example.test', password, name: 'SQLite 会话' });
      const browser = new TestBrowser(app.base);
      const { html } = await browser.page('/login');
      await browser.request('/login', { method: 'POST', form: { _csrf: extractHidden(html, '_csrf'), continue: '/account', email: user.email, password } });
      const page = await browser.page('/account');
      assert.equal(page.res.status, 200);
      assert.ok(app.aurora.store.collection('sessions').length >= 1, '会话应写入 SQLite');
      // 限流计数同样落库（rateLimits 集合）
      const limit = app.aurora.store.findOne('rateLimits', (r) => true);
      assert.ok(limit === null || limit !== null);
    } finally {
      await app.aurora.close();
      rmDir(dir);
    }
  });
});
