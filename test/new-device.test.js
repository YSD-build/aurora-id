import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { loadConfig } from '../src/config.js';
import { createAuroraApp } from '../src/app.js';
import { makeTempDir, rmDir, makeUser, TestBrowser, extractHidden } from './helpers.js';

const password = 'NewDevicePassw0rd!2026';
const UA_A = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0 Safari/537.36';
const UA_B = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) Firefox/121.0';

async function startWithMailer() {
  const dataDir = makeTempDir();
  const sent = [];
  const mailer = { async sendMail(message) { sent.push(message); return { delivered: true, mode: 'test' }; } };
  const config = loadConfig({}, { dataDir, port: 0, issuer: 'http://127.0.0.1:1', logLevel: 'silent', loginCaptchaMode: 'after_failures' });
  const aurora = createAuroraApp({ config, mailer, requestLog: false });
  const server = await aurora.listen(0, '127.0.0.1');
  const port = server.address().port;
  config.issuer = 'http://127.0.0.1:' + port;
  return { aurora, base: config.issuer, sent, dataDir, async close() { await aurora.close(); rmDir(dataDir); } };
}

async function login(browser, email, userAgent) {
  const { html } = await browser.page('/login');
  return browser.request('/login', {
    method: 'POST',
    headers: { 'user-agent': userAgent },
    form: { _csrf: extractHidden(html, '_csrf'), continue: '/account', email, password },
  });
}

describe('新设备登录提醒与会话设备识别', () => {
  test('首次登录不提醒；同一设备再次登录不提醒；换设备登录触发提醒与邮件', async () => {
    const app = await startWithMailer();
    try {
      const user = await makeUser(app.aurora.store, { email: 'device-user@example.test', password, name: '设备用户' });
      // 首次登录（新账户，无历史登录记录）→ 不提醒
      const b1 = new TestBrowser(app.base);
      const first = await login(b1, user.email, UA_A);
      assert.ok([302, 303].includes(first.status));
      assert.equal(app.aurora.store.find('auditLogs', (i) => i.type === 'user.new_device').length, 0, '首次登录不应提醒');
      assert.equal(app.sent.length, 0);

      // 同一 UA 再次登录 → 不提醒
      const b2 = new TestBrowser(app.base);
      await login(b2, user.email, UA_A);
      assert.equal(app.aurora.store.find('auditLogs', (i) => i.type === 'user.new_device').length, 0);
      assert.equal(app.sent.length, 0);

      // 换设备登录 → 提醒
      const b3 = new TestBrowser(app.base);
      await login(b3, user.email, UA_B);
      const newDevices = app.aurora.store.find('auditLogs', (i) => i.type === 'user.new_device');
      assert.equal(newDevices.length, 1, '应记录一条新设备登录审计');
      assert.equal(newDevices[0].userId, user.id);
      assert.ok(newDevices[0].detail.includes('Firefox'), '审计详情应包含 UA');
      assert.equal(app.sent.length, 1, '应发送一封提醒邮件');
      assert.equal(app.sent[0].to, user.email);
      assert.ok(app.sent[0].subject.includes('新设备登录'));
      assert.ok(app.sent[0].text.includes('新设备'));
    } finally {
      await app.close();
    }
  });

  test('邮件发送失败不影响登录', async () => {
    const dataDir = makeTempDir();
    const config = loadConfig({}, { dataDir, port: 0, issuer: 'http://127.0.0.1:1', logLevel: 'silent', loginCaptchaMode: 'after_failures' });
    const mailer = { async sendMail() { throw new Error('smtp down'); } };
    const aurora = createAuroraApp({ config, mailer, requestLog: false });
    const server = await aurora.listen(0, '127.0.0.1');
    config.issuer = 'http://127.0.0.1:' + server.address().port;
    try {
      const user = await makeUser(aurora.store, { email: 'device-fail@example.test', password, name: '邮件失败用户' });
      const b1 = new TestBrowser(config.issuer);
      await login(b1, user.email, UA_A);
      const b2 = new TestBrowser(config.issuer);
      const res = await login(b2, user.email, UA_B);
      assert.ok([302, 303].includes(res.status), '邮件失败时登录仍应成功');
      assert.equal(res.headers.get('location'), '/account');
      assert.equal(aurora.store.find('auditLogs', (i) => i.type === 'user.new_device').length, 1);
    } finally {
      await aurora.close();
      rmDir(dataDir);
    }
  });

  test('活动页会话列表显示设备（浏览器 · 系统）', async () => {
    const app = await startWithMailer();
    try {
      const user = await makeUser(app.aurora.store, { email: 'device-list@example.test', password, name: '设备列表' });
      const browser = new TestBrowser(app.base);
      await login(browser, user.email, UA_A);
      const res = await browser.request('/activity', { headers: { 'user-agent': UA_A } });
      assert.equal(res.status, 200);
      const html = await res.text();
      assert.ok(html.includes('Chrome · Windows'), '会话列表应显示浏览器与系统');
      assert.ok(html.includes('登录会话'));
    } finally {
      await app.close();
    }
  });
});
