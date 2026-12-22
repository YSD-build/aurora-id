import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startAurora, makeUser, TestBrowser, extractHidden } from './helpers.js';

const password = 'ExportPassw0rd!2026';

describe('管理员全量审计导出（/admin/audit/export）', () => {
  let app; let adminBrowser;

  before(async () => {
    app = await startAurora();
    const admin = await makeUser(app.store, { email: 'export-admin@example.test', password, name: '导出管理员', role: 'admin' });
    const member = await makeUser(app.store, { email: 'export-member@example.test', password, name: '导出成员' });
    adminBrowser = new TestBrowser(app.base);
    const { html } = await adminBrowser.page('/login');
    await adminBrowser.request('/login', { method: 'POST', form: { _csrf: extractHidden(html, '_csrf'), continue: '/admin', email: admin.email, password } });
    // 产生一条普通用户的登录失败审计
    const memberBrowser = new TestBrowser(app.base);
    const page = await memberBrowser.page('/login');
    await memberBrowser.request('/login', { method: 'POST', form: { _csrf: extractHidden(page.html, '_csrf'), continue: '/account', email: member.email, password: 'wrong-password' } });
  });
  after(async () => { await app.close(); });

  test('管理员导出 CSV：包含全部用户的审计记录', async () => {
    const res = await adminBrowser.request('/admin/audit/export');
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type') ?? '', /text\/csv/);
    assert.match(res.headers.get('content-disposition') ?? '', /attachment; filename="aurora-admin-audit\.csv"/);
    const csv = await res.text();
    const lines = csv.replace(/^\ufeff/, '').trim().split('\r\n');
    assert.equal(lines[0], 'time,type,userId,userEmail,clientId,ip,detail');
    assert.ok(lines.some((l) => l.includes('user.login_failed') && l.includes('export-member@example.test')), '应包含普通用户的登录失败记录');
    assert.ok(lines.some((l) => l.includes('user.login') && l.includes('export-admin@example.test')), '应包含管理员的登录记录');
  });

  test('按事件类型筛选导出', async () => {
    const res = await adminBrowser.request('/admin/audit/export?type=user.login_failed');
    assert.equal(res.status, 200);
    const lines = (await res.text()).replace(/^\ufeff/, '').trim().split('\r\n');
    assert.ok(lines.length >= 2);
    for (const line of lines.slice(1)) assert.ok(line.includes('user.login_failed'), '每行都应为 user.login_failed');
    // 导出动作本身会写入审计
    assert.ok(app.store.find('auditLogs', (item) => item.type === 'admin.audit_exported').length >= 1);
  });

  test('非管理员与未登录不能导出', async () => {
    const member = app.store.findOne('users', (u) => u.email === 'export-member@example.test');
    const memberBrowser = new TestBrowser(app.base);
    const page = await memberBrowser.page('/login');
    await memberBrowser.request('/login', { method: 'POST', form: { _csrf: extractHidden(page.html, '_csrf'), continue: '/account', email: member.email, password } });
    const forbidden = await memberBrowser.request('/admin/audit/export');
    assert.equal(forbidden.status, 403);
    const anon = new TestBrowser(app.base);
    const anonRes = await anon.request('/admin/audit/export');
    assert.equal(anonRes.status, 302);
    assert.ok(anonRes.headers.get('location').startsWith('/login'));
  });

  test('审计页导出按钮带当前筛选参数', async () => {
    const { html } = await adminBrowser.page('/admin/audit?type=user.login_failed');
    assert.ok(html.includes('href="/admin/audit/export?type=user.login_failed"'), '导出链接应携带筛选条件');
    assert.ok(html.includes('导出 CSV（当前筛选）'));
  });
});
