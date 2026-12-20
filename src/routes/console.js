import { HttpError } from '../framework/errors.js';
import { listAudits, AUDIT_LABELS } from '../auth/audit.js';
import { findSession, destroySession } from '../auth/sessions.js';
import { formatDateTime } from '../util/format.js';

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
        createdAtText: formatDateTime(session.createdAt),
        expiresAtText: formatDateTime(session.expiresAt),
        ip: session.ip ?? '',
        current: session.id === ctx.state.sessionId,
      }));

    ctx.renderPage('activity', { title: '安全活动', activities, sessions });
  });

  // ---------- 开发者文档 ----------
  app.get('/docs', async (ctx) => {
    const user = ctx.state.user;
    if (!user) return loginRedirect(ctx, '/docs');
    ctx.renderPage('docs', {
      title: '开发者文档',
      issuer: config.issuer,
      repoUrl: config.repoUrl,
      endpoints: [
        { method: 'GET', path: '/.well-known/openid-configuration', desc: 'OpenID Provider 发现文档' },
        { method: 'GET', path: '/oauth2/auth', desc: '授权端点（授权码 + PKCE）' },
        { method: 'POST', path: '/oauth2/token', desc: '令牌端点（授权码 / 刷新令牌）' },
        { method: 'GET / POST', path: '/oauth2/userinfo', desc: '用户信息端点' },
        { method: 'GET', path: '/oauth2/jwks', desc: 'JWKS 公钥集合' },
        { method: 'POST', path: '/oauth2/revoke', desc: '令牌撤销端点' },
        { method: 'GET', path: '/logout', desc: '单点登出端点' },
      ],
      scopes: [
        { key: 'openid', desc: '验证用户身份（必需）' },
        { key: 'email', desc: '获取邮箱地址与验证状态' },
        { key: 'profile', desc: '获取姓名与头像' },
        { key: 'offline_access', desc: '获取刷新令牌' },
      ],
    });
  });
}
