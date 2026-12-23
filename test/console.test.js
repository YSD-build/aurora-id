import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { loadConfig } from '../src/config.js';
import { openStore } from '../src/store/db.js';
import { loadOrCreateKeys } from '../src/crypto/keys.js';
import { createAuroraApp } from '../src/app.js';
import { createUser } from '../src/auth/users.js';
import { createSession } from '../src/auth/sessions.js';
import { recordAudit } from '../src/auth/audit.js';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const state = { dataDir: null, aurora: null, server: null, base: null, user: null, sessionId: null, csrf: null };

function extractHidden(html, name) {
  const m = new RegExp('name="' + name + '"[^>]*value="([^"]*)"').exec(html);
  return m ? m[1] : null;
}

describe('控制台侧边栏与扩展页面', () => {
  before(async () => {
    state.dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aurora-console-'));
    const config = loadConfig({}, { dataDir: state.dataDir, port: 0, issuer: 'http://127.0.0.1:1', logLevel: 'silent', loginCaptchaMode: 'after_failures' });
    state.aurora = createAuroraApp({ config, requestLog: false });
    state.server = await state.aurora.listen(0, '127.0.0.1');
    state.base = 'http://127.0.0.1:' + state.server.address().port;
    config.issuer = state.base;
    state.user = await createUser(state.aurora.store, { email: 'console@example.com', password: 'Password123', name: '控制台用户' });
    const session = createSession(state.aurora.store, state.user.id, { ttlSeconds: 3600 });
    state.sessionId = session.sessionId;
    recordAudit(state.aurora.store, { type: 'user.login', userId: state.user.id, ip: '127.0.0.1' });
    const res = await fetch(state.base + '/console', { headers: { cookie: 'aurora_session=' + state.sessionId } });
    const html = await res.text();
    state.csrf = extractHidden(html, '_csrf');
  });

  after(async () => {
    if (state.aurora) await state.aurora.close().catch(() => {});
    if (state.dataDir) fs.rmSync(state.dataDir, { recursive: true, force: true });
  });

  const get = async (pathname) => {
    const res = await fetch(state.base + pathname, { headers: { cookie: 'aurora_session=' + state.sessionId } });
    return { status: res.status, text: await res.text() };
  };

  test('侧边栏在控制台页面显示，含五个导航入口与退出登录', async () => {
    for (const [pathname, active] of [
      ['/console', '概览'], ['/apps', '我的应用'], ['/account', '账户设置'],
      ['/activity', '安全活动'], ['/docs', '开发者文档'],
    ]) {
      const r = await get(pathname);
      assert.equal(r.status, 200, pathname + ' 应 200');
      assert.ok(r.text.includes('dash-sidebar'), pathname + ' 应包含侧边栏');
      assert.ok(r.text.includes(active), pathname + ' 应包含导航项 ' + active);
      assert.ok(r.text.includes('/activity') && r.text.includes('/docs'), pathname + ' 应包含新导航链接');
      assert.ok(r.text.includes('action="/logout"'), pathname + ' 应包含退出登录表单');
    }
  });

  test('导航高亮按当前页面正确设置', async () => {
    for (const [pathname, href] of [['/console', '/console'], ['/docs', '/docs'], ['/activity', '/activity']]) {
      const r = await get(pathname);
      const activeLinks = [...r.text.matchAll(/class="dash-nav-item active"[^>]*href="([^"]+)"/g)].map((m) => m[1]);
      assert.ok(activeLinks.includes(href), pathname + ' 应高亮 ' + href + '，实际: ' + JSON.stringify(activeLinks));
      assert.equal(activeLinks.length, 1, pathname + ' 应只高亮一个导航项');
    }
  });

  test('概览页展示统计、最近活动与协议端点', async () => {
    const r = await get('/console');
    assert.ok(r.text.includes('概览') && r.text.includes('控制台用户'));
    assert.ok(r.text.includes('dash-stats') && r.text.includes('我的应用'));
    assert.ok(r.text.includes('最近活动') && r.text.includes('协议端点'));
    const apps = await get('/apps');
    assert.ok(apps.text.includes('dash-sidebar'), '应用列表也应带侧边栏');
  });

  test('安全活动页展示时间线与会话列表', async () => {
    const r = await get('/activity');
    assert.ok(r.text.includes('安全活动') && r.text.includes('活动记录') && r.text.includes('登录会话'));
    assert.ok(r.text.includes('timeline') && r.text.includes('登录成功'));
    assert.ok(r.text.includes('当前会话'), '应标记当前会话');
  });

  test('开发者文档页是完整集成指南：流程/端点参数/代码示例/令牌/错误码/常见坑', async () => {
    const r = await get('/docs');
    assert.equal(r.status, 200);
    assert.ok(r.text.includes('开发者文档') && r.text.includes('Issuer'));
    // 目录与六大章节
    for (const id of ['flow', 'endpoints', 'examples', 'tokens', 'errors', 'pitfalls']) {
      assert.ok(r.text.includes('id="' + id + '"'), '应包含章节 ' + id);
    }
    // 流程步骤
    assert.ok(r.text.includes('接入流程') && r.text.includes('注册应用') && r.text.includes('换取令牌'));
    // 端点参数表（必填列 + 参数名）
    assert.ok(r.text.includes('response_type') && r.text.includes('code_challenge_method'));
    assert.ok(r.text.includes('code_verifier') && r.text.includes('refresh_token'));
    assert.ok(r.text.includes('文档目录') || r.text.includes('docs-toc'));
    // 代码示例
    assert.ok(r.text.includes('crypto.randomBytes') && r.text.includes('createPublicKey'));
    assert.ok(r.text.includes('grant_type') && r.text.includes('id_token_hint'));
    // 令牌与声明
    assert.ok(r.text.includes('ID Token 声明') && r.text.includes('auth_time') && r.text.includes('email_verified'));
    // 错误码与常见坑
    assert.ok(r.text.includes('invalid_grant') && r.text.includes('access_denied'));
    assert.ok(r.text.includes('常见坑与最佳实践') && r.text.includes('redirect_uri 必须完全一致'));
  });

  test('未登录访问新页面会跳转登录页', async () => {
    for (const pathname of ['/console', '/activity', '/docs']) {
      const res = await fetch(state.base + pathname, { redirect: 'manual' });
      assert.equal(res.status, 302);
      assert.ok((res.headers.get('location') || '').startsWith('/login?continue='), pathname + ' 应跳转登录');
    }
  });

  test('首页与登录页不显示控制台侧边栏', async () => {
    const home = await fetch(state.base + '/');
    assert.ok(!(await home.text()).includes('dash-sidebar'));
    const login = await fetch(state.base + '/login');
    assert.ok(!(await login.text()).includes('dash-sidebar'));
  });
});
