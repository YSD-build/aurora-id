import { HttpError } from '../framework/errors.js';
import { verifyCsrf } from '../auth/csrf.js';
import { listConsents, revokeConsent } from '../auth/consents.js';
import { listAudits, AUDIT_LABELS, recordAudit } from '../auth/audit.js';
import { findClientByClientId } from '../oauth/clients.js';
import { describeScopes } from '../oauth/constants.js';
import { revokeGrantsForUserClient } from '../oauth/tokens.js';
import { formatDateTime } from '../util/format.js';
import { exportUserData, deleteUserAccount } from '../auth/account.js';
import { verifyUserCredentials } from '../auth/users.js';
import { clearSessionCookie } from '../auth/sessions.js';

function loginRedirect(ctx, target = '/account') {
  return ctx.redirect('/login?continue=' + encodeURIComponent(target), 302);
}

/**
 * 账户中心：个人资料、已授权应用、最近活动，以及撤销应用授权。
 */
export function registerAccountRoutes(app, deps) {
  const { store, config } = deps;

  app.get('/account', async (ctx) => {
    const user = ctx.state.user;
    if (!user) return loginRedirect(ctx, '/account');

    const consents = listConsents(store, user.id)
      .slice()
      .sort((a, b) => String(b.grantedAt ?? '').localeCompare(String(a.grantedAt ?? '')))
      .map((consent) => {
        const client = findClientByClientId(store, consent.clientId);
        if (!client) return null;
        const scopeText = describeScopes(consent.scopes ?? []).map((item) => item.title).join('、') || '基础身份';
        return {
          clientId: consent.clientId,
          clientName: client.name,
          clientDescription: client.description ?? '',
          scopesText: scopeText,
          grantedAtText: formatDateTime(consent.grantedAt ?? consent.createdAt),
          revokeAction: '/account/consents/' + encodeURIComponent(consent.clientId) + '/revoke',
        };
      })
      .filter(Boolean);

    const activities = listAudits(store, { userId: user.id, limit: 10 }).map((item) => ({
      typeLabel: AUDIT_LABELS[item.type] ?? item.type,
      atText: formatDateTime(item.at ?? item.createdAt),
      detail: item.detail ?? '',
    }));

    ctx.renderPage('account', {
      title: '账户中心',
      createdAtText: formatDateTime(user.createdAt),
      consents,
      activities,
      notice: null,
      mfaEnabled: Boolean(user.mfa?.enabled),
      deleteError: ctx.query.get('delete_error') === 'password' ? '密码不正确，账户未删除。' : ctx.query.get('delete_error') === 'confirm' ? '请输入 DELETE 以确认删除。' : null,
    });
  });

  // 数据导出（GDPR 风格）：下载当前用户的个人数据 JSON
  app.get('/account/export', async (ctx) => {
    const user = ctx.state.user;
    if (!user) return loginRedirect(ctx, '/account');
    const data = exportUserData(store, user);
    ctx.set('Content-Type', 'application/json; charset=utf-8');
    ctx.set('Content-Disposition', 'attachment; filename="aurora-account-export.json"');
    return ctx.text(JSON.stringify(data, null, 2), 200);
  });

  // 删除账户（需要密码 + 输入 DELETE 确认），级联清理关联数据
  app.post('/account/delete', async (ctx) => {
    const user = ctx.state.user;
    if (!user) return loginRedirect(ctx, '/account');
    const body = await ctx.body();
    verifyCsrf(ctx, body._csrf);
    const verified = await verifyUserCredentials(store, user.email, String(body.password ?? ''));
    if (!verified) return ctx.redirect('/account?delete_error=password', 303);
    if (String(body.confirm ?? '').trim() !== 'DELETE') return ctx.redirect('/account?delete_error=confirm', 303);
    const counts = deleteUserAccount(store, user);
    recordAudit(store, { type: 'user.account_deleted', userId: null, ip: ctx.ip, detail: user.email + ' clients=' + counts.clients + ' sessions=' + counts.sessions });
    clearSessionCookie(ctx, config);
    return ctx.redirect('/logged-out', 303);
  });

  app.post('/account/consents/:clientId/revoke', async (ctx) => {
    const body = await ctx.body();
    verifyCsrf(ctx, body._csrf);
    const user = ctx.state.user;
    if (!user) return loginRedirect(ctx, '/account');
    const clientId = ctx.params.clientId;
    if (!clientId) throw new HttpError(400, '缺少应用标识', { code: 'bad_request' });
    revokeConsent(store, user.id, clientId);
    revokeGrantsForUserClient(store, user.id, clientId, 'user_revoked');
    store.removeWhere('authRequests', (item) => item.userId === user.id && item.clientId === clientId);
    recordAudit(store, { type: 'account.consent_revoked', userId: user.id, clientId, ip: ctx.ip });
    return ctx.redirect('/account', 303);
  });
}
