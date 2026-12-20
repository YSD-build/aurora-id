import { listAudits } from '../auth/audit.js';

function csvCell(value) {
  const text = String(value ?? '');
  if (/[",\r\n]/.test(text)) return '"' + text.replaceAll('"', '""') + '"';
  return text;
}

/** 审计导出：GET /account/audit/export?format=csv 与 GET /account/audit（JSON 分页）。 */
export function registerAuditRoutes(app, deps) {
  const { store } = deps;

  app.get('/account/audit', async (ctx) => {
    const user = ctx.state.user;
    if (!user) return ctx.redirect('/login?continue=' + encodeURIComponent('/account/audit'), 302);
    const limit = Math.min(200, Math.max(1, Number(ctx.query.get('limit')) || 50));
    const offset = Math.max(0, Number(ctx.query.get('offset')) || 0);
    const all = listAudits(store, { userId: user.id, limit: offset + limit });
    const items = all.slice(offset, offset + limit).map((item) => ({
      at: item.at ?? item.createdAt,
      type: item.type,
      clientId: item.clientId ?? null,
      ip: item.ip ?? null,
      detail: item.detail ?? null,
    }));
    return ctx.json({ items, total: all.length, limit, offset });
  });

  app.get('/account/audit/export', async (ctx) => {
    const user = ctx.state.user;
    if (!user) return ctx.redirect('/login?continue=' + encodeURIComponent('/account/audit'), 302);
    const format = String(ctx.query.get('format') ?? 'csv').toLowerCase();
    if (format !== 'csv') return ctx.text('不支持的格式', 400);
    const all = listAudits(store, { userId: user.id, limit: 5000 });
    const header = 'time,type,clientId,ip,detail';
    const rows = all.map((item) => [item.at ?? item.createdAt, item.type, item.clientId, item.ip, item.detail].map(csvCell).join(','));
    const csv = '\ufeff' + [header, ...rows].join('\r\n') + '\r\n';
    ctx.set('Content-Type', 'text/csv; charset=utf-8');
    ctx.set('Content-Disposition', 'attachment; filename="aurora-audit.csv"');
    return ctx.text(csv, 200);
  });
}
