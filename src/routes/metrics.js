import { formatDateTime } from '../util/format.js';

/**
 * Prometheus 文本格式指标（/metrics）。
 * 零依赖：直接从 Store 聚合用户、客户端、会话、审计事件与验证码用量。
 * 可选保护：设置 METRICS_TOKEN 后要求 Authorization: Bearer <token> 或 ?token=<token>。
 */
export function registerMetricsRoutes(app, deps) {
  const { store, config } = deps;
  const startedAt = Date.now();

  app.get('/metrics', async (ctx) => {
    const token = config.metricsToken ?? '';
    if (token) {
      const header = ctx.header('authorization') ?? '';
      const bearer = header.toLowerCase().startsWith('bearer ') ? header.slice(7).trim() : '';
      const provided = bearer || (ctx.query?.get ? ctx.query.get('token') : '') || '';
      if (provided !== token) {
        ctx.set('WWW-Authenticate', 'Bearer');
        return ctx.text('Unauthorized', 401);
      }
    }

    const now = Date.now();
    const users = store.collection('users');
    const clients = store.collection('clients');
    const sessions = store.collection('sessions');
    const audits = store.collection('auditLogs');
    const usages = store.collection('captchaUsages');

    const lines = [];
    const metric = (name, help, type, samples) => {
      lines.push('# HELP ' + name + ' ' + help);
      lines.push('# TYPE ' + name + ' ' + type);
      for (const sample of samples) lines.push(sample);
    };

    metric('aurora_uptime_seconds', 'Process uptime in seconds', 'gauge', [
      'aurora_uptime_seconds ' + Math.floor((now - startedAt) / 1000),
    ]);
    metric('aurora_users_total', 'Total number of users', 'gauge', [
      'aurora_users_total ' + users.length,
    ]);
    metric('aurora_users_disabled_total', 'Number of disabled users', 'gauge', [
      'aurora_users_disabled_total ' + users.filter((u) => u.disabled).length,
    ]);
    metric('aurora_mfa_users_total', 'Number of users with MFA enabled', 'gauge', [
      'aurora_mfa_users_total ' + users.filter((u) => u.mfa?.enabled).length,
    ]);
    metric('aurora_clients_total', 'Total number of OAuth clients', 'gauge', [
      'aurora_clients_total ' + clients.length,
    ]);
    metric('aurora_clients_unclaimed_total', 'DCR clients not yet claimed by a user', 'gauge', [
      'aurora_clients_unclaimed_total ' + clients.filter((c) => c.source === 'dcr' && !c.ownerUserId).length,
    ]);
    metric('aurora_sessions_active', 'Active login sessions', 'gauge', [
      'aurora_sessions_active ' + sessions.filter((s) => Date.parse(s.expiresAt) > now).length,
    ]);

    // 审计事件按类型聚合
    const auditCounts = new Map();
    for (const item of audits) auditCounts.set(item.type, (auditCounts.get(item.type) ?? 0) + 1);
    const auditSamples = [...auditCounts.entries()]
      .sort((a, b) => b[1] - a[1])
      .map(([type, count]) => 'aurora_audit_events_total{type="' + String(type).replace(/"/g, '') + '"} ' + count);
    if (auditSamples.length === 0) auditSamples.push('aurora_audit_events_total{type="none"} 0');
    metric('aurora_audit_events_total', 'Audit events by type', 'counter', auditSamples);

    // 验证码用量按类型聚合
    const usageCounts = new Map();
    for (const item of usages) usageCounts.set(item.type, (usageCounts.get(item.type) ?? 0) + 1);
    const usageSamples = [...usageCounts.entries()]
      .sort((a, b) => b[1] - a[1])
      .map(([type, count]) => 'aurora_captcha_usage_total{type="' + String(type).replace(/"/g, '') + '"} ' + count);
    if (usageSamples.length === 0) usageSamples.push('aurora_captcha_usage_total{type="none"} 0');
    metric('aurora_captcha_usage_total', 'Captcha usage by type (issue/pass/fail/bypass)', 'counter', usageSamples);

    ctx.set('Content-Type', 'text/plain; version=0.0.4; charset=utf-8');
    ctx.set('Cache-Control', 'no-store');
    return ctx.text(lines.join('\n') + '\n', 200);
  });
}
