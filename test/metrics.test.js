import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startAurora, makeUser } from './helpers.js';

describe('Prometheus 指标（/metrics）', () => {
  let app;

  before(async () => {
    app = await startAurora();
    await makeUser(app.store, { email: 'metric-user@example.test', password: 'Passw0rd!2026', name: '指标用户' });
  });
  after(async () => { await app.close(); });

  test('返回 Prometheus 文本格式与核心指标', async () => {
    const res = await fetch(app.base + '/metrics');
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type') ?? '', /text\/plain; version=0\.0\.4/);
    const text = await res.text();
    for (const name of ['aurora_uptime_seconds', 'aurora_users_total', 'aurora_clients_total', 'aurora_sessions_active', 'aurora_audit_events_total', 'aurora_captcha_usage_total', 'aurora_mfa_users_total', 'aurora_clients_unclaimed_total']) {
      assert.ok(text.includes(name), '缺少指标 ' + name);
    }
    assert.match(text, /aurora_users_total \d+/);
    assert.ok(text.includes('# TYPE aurora_users_total gauge'));
    assert.ok(text.includes('# TYPE aurora_audit_events_total counter'));
    assert.ok(text.split('\n').filter((l) => l.startsWith('# HELP')).length >= 5);
  });

  test('用户数随数据变化', async () => {
    const before = Number(/aurora_users_total (\d+)/.exec(await (await fetch(app.base + '/metrics')).text())[1]);
    await makeUser(app.store, { email: 'metric-user2@example.test', password: 'Passw0rd!2026', name: '指标用户2' });
    const after = Number(/aurora_users_total (\d+)/.exec(await (await fetch(app.base + '/metrics')).text())[1]);
    assert.equal(after, before + 1);
  });

  test('配置 METRICS_TOKEN 后需要鉴权（Bearer 或 ?token=）', async () => {
    const guarded = await startAurora({ metricsToken: 'secret-metrics-token' });
    try {
      const denied = await fetch(guarded.base + '/metrics');
      assert.equal(denied.status, 401);
      assert.equal(denied.headers.get('www-authenticate'), 'Bearer');
      const wrong = await fetch(guarded.base + '/metrics', { headers: { Authorization: 'Bearer nope' } });
      assert.equal(wrong.status, 401);
      const bearer = await fetch(guarded.base + '/metrics', { headers: { Authorization: 'Bearer secret-metrics-token' } });
      assert.equal(bearer.status, 200);
      assert.ok((await bearer.text()).includes('aurora_users_total'));
      const query = await fetch(guarded.base + '/metrics?token=secret-metrics-token');
      assert.equal(query.status, 200);
    } finally {
      await guarded.close();
    }
  });
});
