import { HttpError } from '../framework/errors.js';
import { listAudits, AUDIT_LABELS } from '../auth/audit.js';
import { findSession, destroySession } from '../auth/sessions.js';
import { formatDateTime } from '../util/format.js';
import { describeUserAgent } from '../util/user-agent.js';

function loginRedirect(ctx, target) {
  return ctx.redirect('/login?continue=' + encodeURIComponent(target), 302);
}

/**
 * 控制台扩展页面：概览、安全活动、开发者文档。
 */
export function registerConsoleRoutes(app, deps) {
  const { config, store } = deps;

  // ---------- 概览 ----------
  app.get('/console', async (ctx) => {
    const user = ctx.state.user;
    if (!user) return loginRedirect(ctx, '/console');

    const apps = store.find('clients', (client) => client.ownerUserId === user.id);
    const consents = store.find('consents', (consent) => consent.userId === user.id);
    const sessions = store.find('sessions', (session) => session.userId === user.id && Date.parse(session.expiresAt) > Date.now());
    const audits = listAudits(store, { userId: user.id, limit: 5 });
    const currentSession = ctx.state.session;

    const stats = [
      { label: '我的应用', value: apps.length, href: '/apps', tone: 'blue' },
      { label: '已授权应用', value: consents.length, href: '/account', tone: 'purple' },
      { label: '活动会话', value: sessions.length, href: '/activity', tone: 'green' },
    ];

    const activities = audits.map((item) => ({
      typeLabel: AUDIT_LABELS[item.type] ?? item.type,
      atText: formatDateTime(item.at ?? item.createdAt),
      detail: item.detail ?? '',
    }));

    ctx.renderPage('console-overview', {
      title: '控制台概览',
      userName: user.name,
      userEmail: user.email,
      createdAtText: formatDateTime(user.createdAt),
      loginAtText: formatDateTime(currentSession?.authTime ?? currentSession?.createdAt),
      stats,
      activities,
      endpoints: [
        { label: '发现文档', url: config.issuer + '/.well-known/openid-configuration' },
        { label: '授权端点', url: config.issuer + '/oauth2/auth' },
        { label: '令牌端点', url: config.issuer + '/oauth2/token' },
        { label: 'JWKS', url: config.issuer + '/oauth2/jwks' },
      ],
    });
  });

  // ---------- 安全活动 ----------
  app.get('/activity', async (ctx) => {
    const user = ctx.state.user;
    if (!user) return loginRedirect(ctx, '/activity');

    const audits = listAudits(store, { userId: user.id, limit: 50 });
    const activities = audits.map((item) => ({
      typeLabel: AUDIT_LABELS[item.type] ?? item.type,
      atText: formatDateTime(item.at ?? item.createdAt),
      detail: item.detail ?? '',
      clientId: item.clientId ?? '',
      ip: item.ip ?? '',
    }));
    const sessions = store
      .find('sessions', (session) => session.userId === user.id)
      .map((session) => ({
        id: session.id.slice(0, 8) + '…',
        fullId: session.id,
        createdAtText: formatDateTime(session.createdAt),
        expiresAtText: formatDateTime(session.expiresAt),
        ip: session.ip ?? '',
        deviceText: describeUserAgent(session.userAgent),
        current: session.id === ctx.state.sessionId,
        revokeAction: '/account/sessions/' + encodeURIComponent(session.id) + '/revoke',
      }));

    ctx.renderPage('activity', { title: '安全活动', activities, sessions });
  });

}
